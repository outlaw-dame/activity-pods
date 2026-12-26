/**
 * Retiring the did:plc identities of a hosted-staging provider before its data is wiped.
 *
 * Hosted staging registers its identities in the public PLC directory. A wipe of the staging stores would leave
 * those DIDs pointing at a PDS that no longer knows them, so the operator retires them first: every did:plc this
 * provider hosts gets a PLC tombstone, { type: 'plc_tombstone', prev: <CID of its latest operation>, sig }, as the
 * PLC specification defines it (https://web.plc.directory/spec/v0.1/did-plc), signed with the provider's own
 * rotation key by the signing service (signing.signAtprotoPlcTombstone) and submitted and read back by the existing
 * PLC submitter (atproto-plc-submitter.enqueueUpdate / submitUpdate).
 *
 * Who may run it: only the verified hosted-staging provider (paper-release-mode isHostedStagingProvider, checked by
 * the retirement action and again by the signer), and only from an explicit operator call: the retirement action
 * must be a top-level call (scripts/staging/retire-staging-dids.mjs calls it over the transporter), and the signer
 * signs a tombstone only for that action, one level below it. No HTTP route reaches either: every call that comes
 * through the API gateway has the gateway as its caller. The user-facing PLC flow (plcTransitionForRequest,
 * signAtprotoPlcUpdate) has no tombstone.
 *
 * Without confirm it only reports what it would retire (the default). A DID whose latest operation no longer names
 * the provider rotation key (a key of the user's moved it), or names another PDS than this provider's (the user
 * moved it to another host), is skipped and reported, as is a DID already tombstoned.
 */
import moleculer from 'moleculer';
import {
  buildPlcTombstoneOperation,
  encodeCanonicalCbor,
  normalizeOriginUrl,
  type CborValue
} from './atproto-signing-policy.mts';
import { validatePlcAuditLog, plcOperationCid } from './atproto-plc-log.mts';
import { fetchPlcAuditLog, type FetchLike } from '../utils/atproto-plc-submission.mts';
import paperReleaseMode from '../utils/paper-release-mode.mts';

const { MoleculerError } = moleculer.Errors;

export const STAGING_DID_RETIREMENT_SERVICE = 'atproto-staging-did-retirement';
const DID_PLC = /^did:plc:[a-z2-7]{24}$/;
const PAGE_SIZE = 100;

/** The parts of a Moleculer context the gates read. */
export interface OperatorCallContext {
  caller?: string | null;
  level?: number;
  parentID?: string | null;
  meta?: Record<string, unknown> | null;
  params?: unknown;
}

/** True only on the verified hosted-staging provider (re-read on every call). Never throws. */
export function stagingDidRetirementReleased(): boolean {
  return paperReleaseMode.isHostedStagingProvider() === true;
}

/**
 * The PDS origin this provider gives the DIDs it hosts, as provisioning writes it into each genesis
 * (atproto-provisioning _resolveLocalPdsUrl): APODS_ATPROTO_LOCAL_PDS_BASE_URL when set, otherwise the origin of
 * the account's WebID. A DID whose directory document names any other PDS has moved to another host (a user can do
 * that and keep the provider rotation key), so it is not this provider's to retire. Null when there is none.
 */
export function hostedPdsEndpoint(canonicalAccountId: string, env: NodeJS.ProcessEnv = process.env): string | null {
  const override = (env.APODS_ATPROTO_LOCAL_PDS_BASE_URL || '').trim();
  try {
    const url = new URL(override || canonicalAccountId);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
    return `${url.protocol}//${url.host}`;
  } catch {
    return null;
  }
}

/** Throws unless this is the verified hosted-staging provider. */
export function assertStagingDidRetirementReleased(): void {
  if (!stagingDidRetirementReleased()) {
    throw new MoleculerError(
      'Retiring staging DIDs is only possible on the verified hosted-staging provider',
      403,
      'PLC_TOMBSTONE_NOT_RELEASED',
      { retryable: false }
    );
  }
}

function operatorOnly(): never {
  throw new MoleculerError(
    'Retiring staging DIDs is an explicit operator call, never an HTTP request or another service',
    403,
    'PLC_TOMBSTONE_OPERATOR_ONLY',
    { retryable: false }
  );
}

/**
 * Throws unless the context is a top-level call: no calling service (an HTTP request always has the API gateway as
 * its caller), no parent context, and none of the request state the gateway adds.
 */
export function assertOperatorCall(ctx: OperatorCallContext): void {
  const meta = (ctx?.meta || {}) as Record<string, unknown>;
  const params = (ctx?.params || {}) as Record<string, unknown>;
  if (
    !ctx ||
    (ctx.caller !== null && ctx.caller !== undefined) ||
    ctx.level !== 1 ||
    (ctx.parentID !== null && ctx.parentID !== undefined) ||
    Object.keys(meta).some(key => key.startsWith('$') || key === 'webId' || key === 'req') ||
    params.req !== undefined ||
    params.res !== undefined
  ) {
    operatorOnly();
  }
}

/** Throws unless the signer is called by the retirement action, itself a top-level operator call. */
export function assertRetirementCaller(ctx: OperatorCallContext): void {
  if (!ctx || ctx.caller !== STAGING_DID_RETIREMENT_SERVICE || ctx.level !== 2) operatorOnly();
}

/** A hosted DID in the report. */
export interface RetirementEntry {
  did: string;
  canonicalAccountId: string;
  prev?: string;
  reason?: string;
  opCid?: string;
  status?: string;
}
export interface RetirementReport {
  dryRun: boolean;
  directory: string;
  /** Hosted DIDs that get (or, in a dry run, would get) a tombstone. */
  retirable: RetirementEntry[];
  retired: RetirementEntry[];
  pending: RetirementEntry[];
  alreadyRetired: RetirementEntry[];
  /** Hosted DIDs the provider key cannot sign for (a key of the user's moved them). */
  skipped: RetirementEntry[];
  failed: RetirementEntry[];
  /** Bindings that are not a did:plc this provider hosts. */
  notHosted: number;
}

interface Binding {
  canonicalAccountId?: string;
  atprotoDid?: string | null;
  atprotoSource?: string | null;
  atprotoManaged?: boolean | null;
}
type Call = (action: string, params: Record<string, unknown>, opts?: Record<string, unknown>) => Promise<unknown>;

function codeOf(error: unknown): string {
  const value = error as { type?: unknown; code?: unknown; message?: unknown } | null;
  if (typeof value?.type === 'string' && /^[A-Z0-9_]{3,80}$/.test(value.type)) return value.type;
  if (typeof value?.message === 'string' && /^[A-Z0-9_]{3,80}$/.test(value.message)) return value.message;
  return 'RETIREMENT_FAILED';
}

/**
 * Lists every hosted did:plc and, with confirm, submits a tombstone for each one the provider key can sign. The
 * caller has checked the release and the operator call; the signer checks both again.
 */
export async function retireStagingDids({
  call,
  confirm,
  directory,
  timeoutMs,
  signingMeta,
  fetchImpl
}: {
  call: Call;
  confirm: boolean;
  directory: string;
  timeoutMs: number;
  signingMeta: Record<string, unknown>;
  fetchImpl?: FetchLike;
}): Promise<RetirementReport> {
  const report: RetirementReport = {
    dryRun: !confirm,
    directory,
    retirable: [],
    retired: [],
    pending: [],
    alreadyRetired: [],
    skipped: [],
    failed: [],
    notHosted: 0
  };
  const seen = new Set<string>();
  let since: string | null = null;
  do {
    const page = (await call('identitybindings.list', { limit: PAGE_SIZE, ...(since ? { since } : {}) })) as {
      items?: Binding[];
      nextCursor?: string | null;
    };
    for (const binding of page?.items || []) {
      const did = binding.atprotoDid;
      const canonicalAccountId = binding.canonicalAccountId;
      if (
        typeof did !== 'string' ||
        !DID_PLC.test(did) ||
        typeof canonicalAccountId !== 'string' ||
        !canonicalAccountId ||
        binding.atprotoSource === 'external' ||
        binding.atprotoManaged === false
      ) {
        report.notHosted += 1;
        continue;
      }
      if (seen.has(did)) continue;
      seen.add(did);
      const entry: RetirementEntry = { did, canonicalAccountId };
      try {
        const key = (await call(
          'signing.getAtprotoPublicKey',
          { canonicalAccountId, purpose: 'rotation' },
          signingMeta
        )) as { publicKeyMultibase?: string } | null;
        if (!key?.publicKeyMultibase) throw new MoleculerError('No provider rotation key', 500, 'KEY_UNAVAILABLE');
        const rotationKey = `did:key:${key.publicKeyMultibase}`;
        let state;
        try {
          state = await validatePlcAuditLog(
            did,
            await fetchPlcAuditLog({ directory, did, timeoutMs, ...(fetchImpl ? { fetchImpl } : {}) })
          );
        } catch (error) {
          if ((error as { type?: string }).type === 'PLC_DID_TOMBSTONED') {
            report.alreadyRetired.push(entry);
            continue;
          }
          throw error;
        }
        if (!state.operation.rotationKeys.includes(rotationKey)) {
          report.skipped.push({ ...entry, reason: 'NOT_SIGNABLE_BY_PROVIDER_KEY' });
          continue;
        }
        const pdsEndpoint = hostedPdsEndpoint(canonicalAccountId);
        const pds = state.operation.services.atproto_pds;
        if (!pdsEndpoint || pds?.type !== 'AtprotoPersonalDataServer' || normalizeOriginUrl(pds.endpoint) !== pdsEndpoint) {
          report.skipped.push({ ...entry, reason: 'NOT_HOSTED_HERE' });
          continue;
        }
        const unsigned = buildPlcTombstoneOperation({ current: state, provider: { rotationKey }, pdsEndpoint });
        report.retirable.push({ ...entry, prev: unsigned.prev });
        if (!confirm) continue;

        const bytes = encodeCanonicalCbor(unsigned as unknown as CborValue);
        const signed = (await call(
          'signing.signAtprotoPlcTombstone',
          { canonicalAccountId, did, operationBytesBase64: bytes.toString('base64') },
          signingMeta
        )) as { signatureBase64Url?: string; prev?: string } | null;
        if (!signed?.signatureBase64Url || signed.prev !== unsigned.prev) {
          report.failed.push({ ...entry, reason: 'PLC_STATE_CHANGED' });
          continue;
        }
        const signedOp = { ...unsigned, sig: signed.signatureBase64Url };
        const opCid = plcOperationCid(signedOp);
        await call('atproto-plc-submitter.enqueueUpdate', {
          canonicalAccountId,
          did,
          signedOp,
          transition: { kind: 'tombstone' }
        });
        const result = (await call('atproto-plc-submitter.submitUpdate', { did })) as {
          status?: string;
          lastError?: unknown;
        } | null;
        const done = { ...entry, prev: unsigned.prev, opCid, status: result?.status || 'unknown' };
        if (result?.status === 'confirmed') report.retired.push(done);
        else if (result?.status === 'pending') report.pending.push(done);
        else {
          report.failed.push({
            ...done,
            reason: typeof result?.lastError === 'string' ? result.lastError.slice(0, 120) : 'PLC_SUBMIT_FAILED'
          });
        }
      } catch (error) {
        report.failed.push({ ...entry, reason: codeOf(error) });
      }
    }
    since = page?.nextCursor || null;
  } while (since);
  return report;
}
