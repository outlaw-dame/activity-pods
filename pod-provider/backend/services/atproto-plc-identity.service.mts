/**
 * The user's control over their did:plc identity, the way Bluesky's reference PDS gives it.
 *
 * Every did:plc this provider creates names one rotation key, the provider's. A user who wants their own key (most
 * people don't: https://atproto.com/guides/account-recovery) makes it on their own machine (goat key generate,
 * plc-touch) and adds it with the standard com.atproto.identity methods, which the ATProto sidecar serves and turns
 * into calls of the internal actions below (bearer ACTIVITYPODS_TOKEN, on /api/internal/atproto-identity):
 *
 *   POST /plc/request-signature  requestPlcOperationSignature: a single-use token (15 minutes) mailed to the account
 *   POST /plc/sign               signPlcOperation: with that token, sign the requested change with the provider
 *                                rotation key, only when one allowlisted transition makes exactly that change
 *                                (lib/atproto-signing-policy.mts plcTransitionForRequest); the token is used up
 *   POST /plc/submit             submitPlcOperation: check a signed operation as the reference PDS does and submit it
 *                                through the submitter (retries, one update per DID, read-back)
 *   POST /plc/recommended        getRecommendedDidCredentials
 *
 * The sidecar lets only the account owner's full-access session (password, not an app password; OAuth with the
 * identity scope) ask for a token or a signature, as the reference PDS does. The token is stored only as a hash.
 *
 * For the owner's Settings (read only):
 *   GET  /api/atproto-identity/status   DID, rotation keys (ours or others), recent operations, drift, pending update
 *   GET  /api/atproto-identity/notices  the notices of the operations signed or submitted for this account
 *
 * Every operation submitted for the user (genesis included) and every operation signed at their request gets a
 * notice: an in-app record they can list, and a mail through mail-notifications.
 *
 * A daily drift check compares each hosted DID's document in the directory with the identity binding and logs and
 * records the differences (shown on the status page). APODS_ATPROTO_PLC_DRIFT_CHECK=false turns it off.
 *
 * No private key material is handled here: user keys are public did:keys, provider keys stay in the signing service.
 */
import crypto from 'node:crypto';
import Redis from 'ioredis';
import moleculer from 'moleculer';
import { ulid } from 'ulid';
import moleculerWeb from 'moleculer-web';
import {
  assertPlcOperationLimits,
  assertPlcSignedOperationShape,
  buildPlcUpdateOperation,
  encodeCanonicalCbor,
  normalizeOriginUrl,
  plcSignedOperationSize,
  plcTransitionForRequest,
  PLC_MAX_OPERATION_BYTES,
  type CborValue,
  type PlcProviderKeys,
  type PlcSignedOperation,
  type PlcUpdateTransition
} from '../lib/atproto-signing-policy.mts';
import {
  comparePlcStateWithBinding,
  plcOperationCid,
  plcOperationSigner,
  validatePlcAuditLog,
  type PlcDrift,
  type PlcLogState
} from '../lib/atproto-plc-log.mts';
import {
  createPlcOperationToken,
  hashPlcOperationToken,
  normalizePlcOperationToken,
  sameTokenHash,
  PLC_OPERATION_TOKEN_MAX_ATTEMPTS,
  PLC_OPERATION_TOKEN_TTL_MS
} from '../lib/atproto-plc-operation-token.mts';
import { MOVING_IN_STATUS } from '../lib/atproto-move-in.mts';
import { callRepo, hasRepoService } from '../lib/atproto-repo/repo-router.mts';
import type { RouterBroker } from '../lib/atproto-repo/repo-router.mts';
import { plcSubmissionEnabled, resolvePlcDirectory } from '../utils/atproto-plc-directory-policy.mts';
import { fetchPlcAuditLog } from '../utils/atproto-plc-submission.mts';
import { loginOf, mailboxOf } from '../utils/login-of-identity.mts';
import { mailLanguage, pickTranslation } from '../utils/mail-language.mts';
import { identityChangeTexts, identityCodeMail } from '../utils/mail-texts.mts';
import type { MailTexts } from '../utils/mail-texts.mts';
import { enforceUserRateLimit } from '../utils/user-rate-limit.mts';

const { MoleculerError } = moleculer.Errors;
const { Errors: WebErrors } = moleculerWeb as unknown as {
  Errors: {
    UnAuthorizedError: new (type: string, data: unknown, message?: string) => Error;
    ERR_INVALID_TOKEN: string;
  };
};
const DID_PLC = /^did:plc:[a-z2-7]{24}$/;

const DEFAULT_REDIS_URL = process.env.SEMAPPS_REDIS_CACHE_URL || process.env.REDIS_URL || 'redis://localhost:6379';
/** An account its owner turned off on ATProto: it moved to another server, or takes a pause. */
const TURNED_OFF_STATUS = 'deactivated';
const DAY_MS = 24 * 60 * 60 * 1000;
const RECOVERY_WINDOW_MS = 72 * 60 * 60 * 1000;
const MAX_NOTICES = 100;
const MAX_STATUS_OPERATIONS = 20;

/** An identity binding, as identitybindings answers it. */
interface Binding {
  canonicalAccountId?: string;
  webId?: string | null;
  atprotoDid?: string | null;
  atprotoHandle?: string | null;
  atprotoPdsUrl?: string | null;
  atprotoSource?: string | null;
  atprotoManaged?: unknown;
  atSigningKeyRef?: string | null;
  atRotationKeyRef?: string | null;
  status?: string | null;
}
/** An operation the submitter announced (confirmed or failed). */
export interface PlcOperationEvent {
  canonicalAccountId: string;
  did: string;
  kind: string;
  opCid?: string | null;
  transition?: Record<string, unknown> | null;
  confirmedAt?: string;
  failedAt?: string;
  reason?: string;
}
/** confirmed or failed in the directory, or signed at the user's request (and not submitted by us). */
type NoticeStatus = 'confirmed' | 'failed' | 'signed';
/** What the token store keeps: a hash of the token, never the token. Tries are counted under their own key. */
interface StoredPlcToken {
  did: string;
  hash: string;
  issuedAt: number;
}
/** One in-app notice. */
export interface PlcNotice {
  id: string;
  at: string;
  did: string;
  kind: string;
  status: NoticeStatus;
  opCid: string | null;
  title: string;
  message: string;
  undoUntil: string | null;
}
interface CallOptions {
  meta?: Record<string, unknown>;
}
interface IdentityContext {
  params: Record<string, unknown>;
  meta: Record<string, unknown> & { webId?: string };
  call: <T = unknown>(action: string, params?: Record<string, unknown>, opts?: CallOptions) => Promise<T>;
}
interface IdentityServiceThis {
  settings: {
    internalBearerToken: string;
    redisUrl: string;
    plcDirectoryUrl: string;
    httpTimeoutMs: number;
    keyPrefix: string;
    driftCheckEnabled: boolean;
    driftCheckIntervalMs: number;
    driftCheckMaxDids: number;
    kemPublishEnabled: boolean;
    kemPublishIntervalMs: number;
    kemPublishMaxPerRun: number;
  };
  logger: { info: (m: string) => void; warn: (m: string) => void; error: (m: string) => void };
  broker: { call: IdentityContext['call'] };
  redis: Redis | null;
  driftTimer: NodeJS.Timeout | null;
  kemTimer: NodeJS.Timeout | null;
  requireWebId(ctx: IdentityContext): string;
  signingMeta(): CallOptions;
  getHostedBinding(
    ctx: Pick<IdentityContext, 'call'>,
    canonicalAccountId: string,
    options?: { movingIn?: boolean; turnedOff?: boolean }
  ): Promise<Binding & { atprotoDid: string }>;
  providerKeys(ctx: Pick<IdentityContext, 'call'>, canonicalAccountId: string): Promise<PlcProviderKeys>;
  readState(did: string): Promise<PlcLogState>;
  submitTransition(
    ctx: Pick<IdentityContext, 'call'>,
    input: {
      canonicalAccountId: string;
      did: string;
      state: PlcLogState;
      provider: PlcProviderKeys;
      transition: PlcUpdateTransition;
      newKeyRef?: string;
    }
  ): Promise<Record<string, unknown>>;
  requireBindingForDid(
    ctx: Pick<IdentityContext, 'call'>,
    canonicalAccountId: string,
    did: string,
    options: { hostedPlc: boolean; movingIn?: boolean; turnedOff?: boolean }
  ): Promise<Binding & { atprotoDid: string }>;
  endpointNamedHere(
    ctx: Pick<IdentityContext, 'call'>,
    canonicalAccountId: string,
    binding: Binding & { atprotoDid: string }
  ): Promise<string | null>;
  repoCall<T>(action: string, params: { did: string } & Record<string, unknown>): Promise<T | null>;
  didNamesThisServer(
    ctx: Pick<IdentityContext, 'call'>,
    canonicalAccountId: string,
    binding: Binding & { atprotoDid: string }
  ): Promise<boolean>;
  changingState(did: string, change: () => Promise<void>): Promise<void>;
  turnOff(ctx: Pick<IdentityContext, 'call'>, binding: Binding & { atprotoDid: string }): Promise<void>;
  consumeOperationToken(canonicalAccountId: string, did: string, token: unknown): Promise<void>;
  tokenKey(canonicalAccountId: string): string;
  requireRedis(): Redis;
  noticesKey(canonicalAccountId: string): string;
  driftKey(did: string): string;
  recordNotice(event: PlcOperationEvent, status: NoticeStatus): Promise<PlcNotice | null>;
  applyConfirmedTransition(event: PlcOperationEvent): Promise<void>;
  announceIdentity(event: PlcOperationEvent): Promise<void>;
  runDriftCheck(): Promise<Record<string, number>>;
  scheduleDriftCheck(): void;
  kemKey(did: string): string;
  publishKemKeys(): Promise<Record<string, number>>;
  scheduleKemPublish(): void;
}

function hashAccount(canonicalAccountId: string): string {
  return crypto.createHash('sha256').update(canonicalAccountId).digest('hex');
}

/** Whether the Authorization header carries the internal bearer token (constant time). */
export function internalTokenMatches(expected: string, header: unknown): boolean {
  const match = /^Bearer\s+(\S+)$/iu.exec(String(header || '').trim());
  if (!expected || !match) return false;
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(match[1] as string, 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

/** Plain text for a notice: no markup and no Handlebars braces (the mail template compiles it). */
function plain(value: unknown): string {
  return String(value ?? '').replace(/[{}<>]/g, '');
}

const operationTime = (event: PlcOperationEvent): string =>
  event.confirmedAt || event.failedAt || new Date().toISOString();

/**
 * Until when an operation signed with the provider's key can be undone (72 h) by a key that ranks above it. Not the
 * genesis, nor the one that puts the user's key above ours: no key outranks the added one, so only its holder can
 * undo it.
 */
function undoDeadline(event: PlcOperationEvent, status: NoticeStatus): string | null {
  const signedBy = event.transition?.signedBy;
  const providerSigned = signedBy === undefined || signedBy === 'provider';
  return status === 'confirmed' && providerSigned && event.kind !== 'genesis' && event.kind !== 'add-recovery-key'
    ? new Date(Date.parse(operationTime(event)) + RECOVERY_WINDOW_MS).toISOString()
    : null;
}

/** The user-facing summary of an operation, in every language, for its mail. */
export function plcNoticeMail(event: PlcOperationEvent, status: NoticeStatus): MailTexts {
  const transition = event.transition || {};
  return identityChangeTexts({
    did: plain(event.did),
    kind: plain(event.kind),
    status,
    nullified: event.reason === 'PLC_UPDATE_NULLIFIED',
    purpose: plain(transition.purpose),
    endpoint: plain(transition.endpoint),
    handle: plain(transition.handle),
    undoUntil: undoDeadline(event, status)
  });
}

/** The user-facing summary of an operation, as Settings lists it (in English). */
export function describePlcOperation(event: PlcOperationEvent, status: NoticeStatus): PlcNotice {
  const at = operationTime(event);
  const undoUntil = undoDeadline(event, status);
  const texts = plcNoticeMail(event, status);
  const title = texts.title.en!;
  const message = texts.content.en!;
  return {
    id: ulid(),
    at,
    did: event.did,
    kind: event.kind,
    status,
    opCid: event.opCid ?? null,
    title,
    message,
    undoUntil
  };
}

/** The transition as the submitter and the notices keep it: public values only, no re-authentication time. */
function transitionSummary(transition: PlcUpdateTransition, newKeyRef?: string): Record<string, unknown> {
  const summary: Record<string, unknown> = { ...transition };
  delete summary.userReauthenticatedAt;
  if (newKeyRef) summary.newKeyRef = newKeyRef;
  return summary;
}

export const AtprotoPlcIdentityService = {
  name: 'atproto-plc-identity',

  dependencies: ['api', 'identitybindings', 'signing', 'atproto-plc-submitter'],

  settings: {
    internalBearerToken: process.env.ACTIVITYPODS_TOKEN || '',
    redisUrl: DEFAULT_REDIS_URL,
    plcDirectoryUrl: resolvePlcDirectory(),
    httpTimeoutMs: Number(process.env.APODS_ATPROTO_PLC_HTTP_TIMEOUT_MS) || 10000,
    keyPrefix: process.env.APODS_ATPROTO_PLC_IDENTITY_REDIS_KEY_PREFIX || 'plc-identity:',
    driftCheckEnabled: process.env.APODS_ATPROTO_PLC_DRIFT_CHECK !== 'false',
    driftCheckIntervalMs: Math.max(60_000, Number(process.env.APODS_ATPROTO_PLC_DRIFT_CHECK_INTERVAL_MS) || DAY_MS),
    driftCheckMaxDids: Math.max(1, Number(process.env.APODS_ATPROTO_PLC_DRIFT_CHECK_MAX_DIDS) || 100_000),
    // Publishes each hosted account's KEM key (#atproto_kem, for permissioned spaces) in its DID document. On by
    // default; APODS_ATPROTO_KEM_PUBLISH=false stops it. At most kemPublishMaxPerRun PLC updates per run, so a large
    // provider spreads them over several runs and stays well inside the directory's rate limits.
    kemPublishEnabled: process.env.APODS_ATPROTO_KEM_PUBLISH !== 'false',
    kemPublishIntervalMs: Math.max(
      5 * 60_000,
      Number(process.env.APODS_ATPROTO_KEM_PUBLISH_INTERVAL_MS) || 60 * 60_000
    ),
    kemPublishMaxPerRun: Math.max(1, Number(process.env.APODS_ATPROTO_KEM_PUBLISH_MAX_PER_RUN) || 50)
  },

  created(this: IdentityServiceThis) {
    this.redis = null;
    this.driftTimer = null;
    this.kemTimer = null;
  },

  async started(this: IdentityServiceThis & { broker: { call: IdentityContext['call'] } }) {
    this.redis = new Redis(this.settings.redisUrl);
    await this.broker.call('api.addRoute', {
      route: {
        name: 'atproto-plc-identity',
        path: '/api/atproto-identity',
        authorization: true,
        authentication: true,
        bodyParsers: { json: { strict: true, limit: '16kb' } },
        aliases: {
          'GET /status': 'atproto-plc-identity.getStatus',
          'GET /notices': 'atproto-plc-identity.listNotices'
        }
      },
      toBottom: false
    });
    // The sidecar's com.atproto.identity PLC methods (it authenticates the account owner, we check the token).
    const bearerToken = this.settings.internalBearerToken;
    if (!bearerToken) {
      this.logger.warn('[atproto-plc-identity] No internal bearer token configured; the PLC identity methods are off');
    }
    await this.broker.call('api.addRoute', {
      route: {
        name: 'atproto-plc-identity-internal',
        path: '/api/internal/atproto-identity',
        authorization: false,
        authentication: false,
        // The sign request carries the mailed code: never log request params here.
        logging: false,
        bodyParsers: { json: { strict: true, limit: '32kb' } },
        onBeforeCall: (
          ctx: { meta: Record<string, unknown> },
          _route: unknown,
          req: { headers: Record<string, string | undefined> }
        ) => {
          if (!internalTokenMatches(bearerToken, req.headers.authorization || req.headers.Authorization)) {
            throw new WebErrors.UnAuthorizedError(WebErrors.ERR_INVALID_TOKEN, null, 'Unauthorized');
          }
          ctx.meta.$responseHeaders = { ...((ctx.meta.$responseHeaders as object) || {}), 'Cache-Control': 'no-store' };
        },
        aliases: {
          'POST /plc/request-signature': 'atproto-plc-identity.requestPlcOperationSignature',
          'POST /plc/sign': 'atproto-plc-identity.signPlcOperation',
          'POST /plc/submit': 'atproto-plc-identity.submitPlcOperation',
          'POST /plc/recommended': 'atproto-plc-identity.getRecommendedDidCredentials',
          'POST /plc/update-handle': 'atproto-handle.updateForSidecar',
          // com.atproto.server.checkAccountStatus, getSession, activateAccount and deactivateAccount.
          'POST /plc/account-status': 'atproto-plc-identity.accountStatus',
          'POST /plc/activate': 'atproto-plc-identity.activateAccount',
          'POST /plc/deactivate': 'atproto-plc-identity.deactivateAccount'
        }
      },
      toBottom: false
    });
    if (this.settings.driftCheckEnabled && plcSubmissionEnabled()) this.scheduleDriftCheck();
    if (this.settings.kemPublishEnabled && plcSubmissionEnabled()) this.scheduleKemPublish();
  },

  async stopped(this: IdentityServiceThis) {
    if (this.driftTimer) clearInterval(this.driftTimer);
    this.driftTimer = null;
    if (this.kemTimer) clearTimeout(this.kemTimer);
    this.kemTimer = null;
    if (this.redis) await this.redis.quit().catch(() => this.redis?.disconnect());
    this.redis = null;
  },

  actions: {
    getStatus: {
      async handler(this: IdentityServiceThis, ctx: IdentityContext) {
        const webId = this.requireWebId(ctx);
        // Each read fetches the audit log from the PLC directory, which rate-limits this provider as a whole.
        await enforceUserRateLimit(ctx, 'atproto_identity_status', webId, this.logger);
        let binding: Binding & { atprotoDid: string };
        try {
          binding = await this.getHostedBinding(ctx, webId);
        } catch (error) {
          if ((error as { type?: string }).type === 'ATPROTO_NO_PLC_IDENTITY') {
            return { available: false, reason: 'no-plc-identity', submissionEnabled: plcSubmissionEnabled() };
          }
          if ((error as { type?: string }).type === 'ATPROTO_IDENTITY_INACTIVE') {
            const off = (error as { data?: { status?: string } }).data?.status === TURNED_OFF_STATUS;
            return {
              available: false,
              reason: off ? 'turned-off' : 'not-active',
              submissionEnabled: plcSubmissionEnabled()
            };
          }
          throw error;
        }
        const did = binding.atprotoDid;
        const provider = await this.providerKeys(ctx, webId);
        const state = await this.readState(did);
        const op = state.operation;
        const ourIndex = op.rotationKeys.indexOf(provider.rotationKey);
        const drift = this.redis ? await this.redis.get(this.driftKey(did)) : null;
        let pendingUpdate: unknown = null;
        try {
          pendingUpdate = await ctx.call('atproto-plc-submitter.getUpdateStatus', { did });
        } catch {
          pendingUpdate = null;
        }
        return {
          available: true,
          submissionEnabled: plcSubmissionEnabled(),
          did,
          handle: (op.alsoKnownAs.find(uri => uri.startsWith('at://')) || '').slice('at://'.length) || null,
          pdsEndpoint: op.services.atproto_pds?.endpoint ?? null,
          // In priority order: a key listed before this provider's can override its operations for 72 hours.
          rotationKeys: op.rotationKeys.map((key, index) => ({
            didKey: key,
            holder: key === provider.rotationKey ? 'provider' : 'other',
            ranksAboveProvider: ourIndex >= 0 && index < ourIndex
          })),
          providerHasAuthority: ourIndex >= 0,
          operations: state.valid
            .slice(-MAX_STATUS_OPERATIONS)
            .reverse()
            .map(item => ({
              cid: item.cid,
              createdAt: item.createdAt,
              signedBy: item.signedBy === provider.rotationKey ? 'provider' : 'other'
            })),
          nullifiedOperations: state.nullified.map(entry => ({ cid: entry.cid, createdAt: entry.createdAt })),
          drift: drift ? JSON.parse(drift) : null,
          pendingUpdate
        };
      }
    },

    /**
     * com.atproto.identity.requestPlcOperationSignature (internal, for the sidecar): mail a single-use token to the
     * account's address, as the reference PDS does. Only a hash of the token is kept; a new request replaces it.
     */
    requestPlcOperationSignature: {
      params: {
        canonicalAccountId: { type: 'string', min: 1, max: 2048 },
        did: { type: 'string', min: 1, max: 2048 }
      },
      async handler(this: IdentityServiceThis, ctx: IdentityContext) {
        const canonicalAccountId = ctx.params.canonicalAccountId as string;
        const did = ctx.params.did as string;
        const redis = this.requireRedis();
        await enforceUserRateLimit(ctx, 'atproto_plc_token', canonicalAccountId, this.logger);
        await this.requireBindingForDid(ctx, canonicalAccountId, did, { hostedPlc: true });
        const account = await ctx.call<{ email?: string } | null>('auth.account.findByWebId', {
          webId: canonicalAccountId
        });
        const { to } = await mailboxOf(ctx, canonicalAccountId, account);
        if (!to) {
          throw new MoleculerError('account does not have an email address', 400, 'InvalidRequest');
        }
        const token = createPlcOperationToken();
        const record: StoredPlcToken = {
          did,
          hash: hashPlcOperationToken(did, token),
          issuedAt: Date.now()
        };
        // Kept past its expiry so a late try answers ExpiredToken rather than InvalidToken.
        await redis.set(
          this.tokenKey(canonicalAccountId),
          JSON.stringify(record),
          'PX',
          PLC_OPERATION_TOKEN_TTL_MS * 4
        );
        const minutes = Math.round(PLC_OPERATION_TOKEN_TTL_MS / 60_000);
        const language = await mailLanguage(ctx, canonicalAccountId);
        const mail = identityCodeMail(plain(did), token, minutes);
        const content = pickTranslation(mail.content, language)!;
        try {
          // Sent directly, not through the mail queue, so the code is not kept in the queue's store.
          await ctx.call('mail-notifications.send', {
            to,
            template: 'single-mail',
            data: {
              // The title is also the subject, which the mailer logs: never the code.
              title: pickTranslation(mail.title, language),
              content,
              contentWithBr: content.replace(/\n/g, '<br />'),
              actions: []
            }
          });
        } catch (error) {
          await redis.del(this.tokenKey(canonicalAccountId));
          this.logger.warn(
            `[atproto-plc-identity] could not mail a PLC operation code for ${did}: ${(error as Error).message}`
          );
          throw new MoleculerError('The code could not be mailed; try again later', 503, 'MAIL_UNAVAILABLE');
        }
        return {};
      }
    },

    /**
     * com.atproto.identity.signPlcOperation (internal, for the sidecar): with the mailed token, sign the requested
     * change with the provider rotation key when one allowlisted transition makes exactly that change. The token is
     * used up once it is accepted, as the reference PDS does (assertValidEmailTokenAndCleanup). The operation is
     * returned, not submitted: the user submits it here or at their new host.
     */
    signPlcOperation: {
      params: {
        canonicalAccountId: { type: 'string', min: 1, max: 2048 },
        did: { type: 'string', min: 1, max: 2048 },
        token: { type: 'any', optional: true },
        rotationKeys: { type: 'any', optional: true },
        alsoKnownAs: { type: 'any', optional: true },
        verificationMethods: { type: 'any', optional: true },
        services: { type: 'any', optional: true }
      },
      async handler(this: IdentityServiceThis, ctx: IdentityContext) {
        const canonicalAccountId = ctx.params.canonicalAccountId as string;
        const did = ctx.params.did as string;
        await enforceUserRateLimit(ctx, 'atproto_plc_sign', canonicalAccountId, this.logger);
        await this.requireBindingForDid(ctx, canonicalAccountId, did, { hostedPlc: true });
        if (ctx.params.token === undefined || ctx.params.token === null || ctx.params.token === '') {
          throw new MoleculerError('email confirmation token required to sign PLC operations', 400, 'InvalidRequest');
        }
        if (!plcSubmissionEnabled()) {
          throw new MoleculerError(
            'PLC operations are turned off on this provider (APODS_ATPROTO_ENABLE_PLC_SUBMISSION=false)',
            503,
            'ATPROTO_PLC_SUBMISSION_DISABLED'
          );
        }
        await this.consumeOperationToken(canonicalAccountId, did, ctx.params.token);

        const provider = await this.providerKeys(ctx, canonicalAccountId);
        const state = await this.readState(did);
        const { transition, operation } = plcTransitionForRequest({
          current: state,
          requested: {
            rotationKeys: ctx.params.rotationKeys,
            alsoKnownAs: ctx.params.alsoKnownAs,
            verificationMethods: ctx.params.verificationMethods,
            services: ctx.params.services
          },
          provider
        });
        const bytes = encodeCanonicalCbor(operation as unknown as CborValue);
        const signed = await ctx.call<{ signatureBase64Url?: string; prev?: string }>(
          'signing.signAtprotoPlcUpdate',
          { canonicalAccountId, did, operationBytesBase64: bytes.toString('base64'), transition },
          this.signingMeta()
        );
        if (!signed?.signatureBase64Url || signed.prev !== operation.prev) {
          throw new MoleculerError(
            'The identity changed while this operation was prepared; try again',
            409,
            'InvalidRequest'
          );
        }
        const signedOp: PlcSignedOperation = { ...operation, sig: signed.signatureBase64Url };
        await this.recordNotice(
          {
            canonicalAccountId,
            did,
            kind: transition.kind,
            opCid: plcOperationCid(signedOp),
            transition: { ...transitionSummary(transition), source: 'xrpc' }
          },
          'signed'
        );
        return { operation: signedOp };
      }
    },

    /**
     * com.atproto.identity.submitPlcOperation (internal, for the sidecar): the reference PDS's checks (the operation
     * keeps this host's rotation key, PDS endpoint, signing key and handle), then ours (the directory's limits, prev is
     * the DID's latest operation, signed by one of its rotation keys), then the submitter.
     */
    submitPlcOperation: {
      params: {
        canonicalAccountId: { type: 'string', min: 1, max: 2048 },
        did: { type: 'string', min: 1, max: 2048 },
        operation: { type: 'any' }
      },
      async handler(this: IdentityServiceThis, ctx: IdentityContext) {
        const canonicalAccountId = ctx.params.canonicalAccountId as string;
        const did = ctx.params.did as string;
        await enforceUserRateLimit(ctx, 'atproto_plc_submit', canonicalAccountId, this.logger);
        // The operation that brings an account here is submitted while it is still moving in.
        const binding = await this.requireBindingForDid(ctx, canonicalAccountId, did, {
          hostedPlc: true,
          movingIn: true
        });
        const invalidRequest = (message: string): never => {
          throw new MoleculerError(message, 400, 'InvalidRequest');
        };
        const op = ctx.params.operation;
        try {
          assertPlcSignedOperationShape(op);
        } catch {
          invalidRequest('Invalid operation');
        }
        const signedOp = op as PlcSignedOperation;
        if (typeof signedOp.prev !== 'string')
          invalidRequest('Invalid operation: a genesis operation is not submitted here');

        const provider = await this.providerKeys(ctx, canonicalAccountId);
        if (!signedOp.rotationKeys.includes(provider.rotationKey)) {
          invalidRequest("Rotation keys do not include server's rotation key");
        }
        const pds = signedOp.services.atproto_pds;
        if (pds?.type !== 'AtprotoPersonalDataServer') invalidRequest('Incorrect type on atproto_pds service');
        const ourEndpoint = normalizeOriginUrl(binding.atprotoPdsUrl);
        if (!ourEndpoint || pds?.endpoint !== ourEndpoint) invalidRequest('Incorrect endpoint on atproto_pds service');
        if (signedOp.verificationMethods.atproto !== provider.commitKey) invalidRequest('Incorrect signing key');
        if (binding.atprotoHandle && signedOp.alsoKnownAs[0] !== `at://${binding.atprotoHandle}`) {
          invalidRequest('Incorrect handle in alsoKnownAs');
        }
        try {
          assertPlcOperationLimits(signedOp);
        } catch (error) {
          invalidRequest((error as Error).message);
        }
        if (plcSignedOperationSize(signedOp) > PLC_MAX_OPERATION_BYTES) {
          invalidRequest(`A PLC operation must stay under ${PLC_MAX_OPERATION_BYTES} bytes`);
        }
        if (!plcSubmissionEnabled()) {
          throw new MoleculerError(
            'PLC submission is turned off on this provider (APODS_ATPROTO_ENABLE_PLC_SUBMISSION=false)',
            503,
            'ATPROTO_PLC_SUBMISSION_DISABLED'
          );
        }
        const state = await this.readState(did);
        if (signedOp.prev !== state.cid)
          invalidRequest('The operation does not follow the latest operation of this DID');
        const signer = await plcOperationSigner(signedOp, state.operation.rotationKeys);
        if (!signer) invalidRequest('The operation is not signed by a rotation key of this DID');

        // What it does, for the notice (an operation the user signed with their own key may be anything else).
        let kind = 'user-operation';
        try {
          kind = plcTransitionForRequest({ current: state, requested: signedOp, provider }).transition.kind;
        } catch {
          kind = 'user-operation';
        }
        const transition = { kind, source: 'xrpc', signedBy: signer === provider.rotationKey ? 'provider' : 'other' };
        const opCid = plcOperationCid(signedOp);
        await ctx.call('atproto-plc-submitter.enqueueUpdate', { canonicalAccountId, did, signedOp, transition });
        const result = await ctx.call<{ status?: string; lastError?: unknown }>('atproto-plc-submitter.submitUpdate', {
          did
        });
        if (result?.status === 'failed') {
          throw new MoleculerError(
            `The PLC directory refused the operation (${String(result.lastError || 'refused')})`,
            400,
            'InvalidRequest'
          );
        }
        return { did, opCid, status: result?.status || 'pending' };
      }
    },

    /**
     * Internal (no HTTP route): throws unless the DID's checked state in the directory names this server and the
     * account's commit key here. An account that moves in goes live only then.
     */
    assertNamesThisServer: {
      params: {
        canonicalAccountId: { type: 'string', min: 1, max: 2048 },
        did: { type: 'string', min: 1, max: 2048 }
      },
      async handler(this: IdentityServiceThis, ctx: IdentityContext) {
        const canonicalAccountId = ctx.params.canonicalAccountId as string;
        const did = ctx.params.did as string;
        const binding = await this.requireBindingForDid(ctx, canonicalAccountId, did, {
          hostedPlc: true,
          movingIn: true
        });
        const endpoint = await this.endpointNamedHere(ctx, canonicalAccountId, binding);
        if (!endpoint) {
          throw new MoleculerError('The identity does not point to this server yet', 409, 'ATPROTO_IDENTITY_NOT_MOVED');
        }
        return { did, endpoint };
      }
    },

    /** What the sidecar's checkAccountStatus and getSession need from here (internal). Works for an account that is off. */
    accountStatus: {
      params: {
        canonicalAccountId: { type: 'string', min: 1, max: 2048 },
        did: { type: 'string', min: 1, max: 2048 },
        // getSession: apps ask for it often, so it reads nothing but the address.
        emailOnly: { type: 'boolean', optional: true }
      },
      async handler(this: IdentityServiceThis, ctx: IdentityContext) {
        const canonicalAccountId = ctx.params.canonicalAccountId as string;
        const did = ctx.params.did as string;
        const binding = await this.requireBindingForDid(ctx, canonicalAccountId, did, { hostedPlc: false });
        const account = await ctx.call<{ email?: string } | null>('auth.account.findByWebId', {
          webId: canonicalAccountId
        });
        const { to } = await mailboxOf(ctx, canonicalAccountId, account);
        // The address may be that of the sign-in this Pod opens with (utils/login-of-identity.mts).
        const owner =
          to && !account?.email ? await loginOf(ctx, canonicalAccountId).catch(() => null) : canonicalAccountId;
        const proven = to
          ? await ctx
              .call('email-verification-api.provenAddress', { webId: owner ?? canonicalAccountId })
              .catch(() => null)
          : null;
        const address = to ? { email: to, emailConfirmed: proven === to } : {};
        if (ctx.params.emailOnly) return address;
        const [validDid, repo] = await Promise.all([
          did.startsWith('did:plc:')
            ? this.didNamesThisServer(ctx, canonicalAccountId, binding)
            : Promise.resolve(binding.status === 'active'),
          this.repoCall<Record<string, unknown>>('getImportState', { did })
        ]);
        return {
          ...address,
          validDid,
          repoCommit: repo?.repoCommit ?? null,
          repoRev: repo?.repoRev ?? null,
          repoBlocks: repo?.repoBlocks ?? 0,
          indexedRecords: repo?.indexedRecords ?? 0,
          expectedBlobs: repo?.expectedBlobs ?? 0
        };
      }
    },

    /**
     * com.atproto.server.deactivateAccount (internal, for the sidecar): the last step of a move to another server, or a
     * pause. From here on nothing of the account is published on ATProto. Its Pod and its fediverse profile stay as
     * they are. Nothing is deleted. Safe to repeat.
     */
    deactivateAccount: {
      params: {
        canonicalAccountId: { type: 'string', min: 1, max: 2048 },
        did: { type: 'string', min: 1, max: 2048 }
      },
      async handler(this: IdentityServiceThis, ctx: IdentityContext) {
        const canonicalAccountId = ctx.params.canonicalAccountId as string;
        const did = ctx.params.did as string;
        await enforceUserRateLimit(ctx, 'atproto_account_state', canonicalAccountId, this.logger);
        // A did:web account is not turned off: nothing here could check it before it comes back.
        await this.changingState(did, async () =>
          this.turnOff(
            ctx,
            await this.requireBindingForDid(ctx, canonicalAccountId, did, { hostedPlc: true, turnedOff: true })
          )
        );
        return { did, active: false };
      }
    },

    /**
     * com.atproto.server.activateAccount (internal, for the sidecar): an account that was turned off comes back, as long
     * as its DID names this server and its key here. Safe to repeat.
     */
    activateAccount: {
      params: {
        canonicalAccountId: { type: 'string', min: 1, max: 2048 },
        did: { type: 'string', min: 1, max: 2048 }
      },
      async handler(this: IdentityServiceThis, ctx: IdentityContext) {
        const canonicalAccountId = ctx.params.canonicalAccountId as string;
        const did = ctx.params.did as string;
        await enforceUserRateLimit(ctx, 'atproto_account_state', canonicalAccountId, this.logger);
        await this.changingState(did, async () => {
          const binding = await this.requireBindingForDid(ctx, canonicalAccountId, did, {
            hostedPlc: true,
            turnedOff: true
          });
          if (!(await this.endpointNamedHere(ctx, canonicalAccountId, binding))) {
            throw new MoleculerError(
              'The identity of this account names another server: the account is active there',
              400,
              'InvalidRequest'
            );
          }
          const head = await this.repoCall<{ cid?: string; rev?: string }>('activateRepo', {
            did,
            ...(binding.atprotoHandle ? { handle: binding.atprotoHandle } : {})
          });
          // One write: the account is active only together with the repository head it was activated at.
          await ctx.call('identitybindings.upsert', {
            canonicalAccountId,
            webId: canonicalAccountId,
            status: 'active',
            ...(head?.cid && head.rev ? { repoInitialized: true, repoRootCid: head.cid, repoRev: head.rev } : {})
          });
        });
        return { did, active: true };
      }
    },

    /** com.atproto.identity.getRecommendedDidCredentials (internal, for the sidecar). */
    getRecommendedDidCredentials: {
      params: {
        canonicalAccountId: { type: 'string', min: 1, max: 2048 },
        did: { type: 'string', min: 1, max: 2048 }
      },
      async handler(this: IdentityServiceThis, ctx: IdentityContext) {
        const canonicalAccountId = ctx.params.canonicalAccountId as string;
        const did = ctx.params.did as string;
        const binding = await this.requireBindingForDid(ctx, canonicalAccountId, did, { hostedPlc: false });
        const provider = await this.providerKeys(ctx, canonicalAccountId);
        const endpoint = normalizeOriginUrl(binding.atprotoPdsUrl);
        return {
          // For did:web the rotation keys mean nothing: left out.
          ...(did.startsWith('did:plc:') ? { rotationKeys: [provider.rotationKey] } : {}),
          ...(binding.atprotoHandle ? { alsoKnownAs: [`at://${binding.atprotoHandle}`] } : {}),
          verificationMethods: {
            atproto: provider.commitKey,
            ...(provider.kemKey ? { atproto_kem: provider.kemKey } : {})
          },
          services: endpoint ? { atproto_pds: { type: 'AtprotoPersonalDataServer', endpoint } } : {}
        };
      }
    },

    listNotices: {
      async handler(this: IdentityServiceThis, ctx: IdentityContext) {
        const webId = this.requireWebId(ctx);
        if (!this.redis) return { notices: [] };
        const raw = await this.redis.lrange(this.noticesKey(webId), 0, MAX_NOTICES - 1);
        const notices = raw.flatMap(item => {
          try {
            return [JSON.parse(item) as PlcNotice];
          } catch {
            return [];
          }
        });
        return { notices };
      }
    },

    /**
     * Internal: one allowlisted provider-signed transition for an account (no HTTP route). move-pds and
     * replace-recovery-key need the caller to have re-authenticated the user (userReauthenticatedAt); move-pds and
     * update-handle need userRequested. A provider key rotation makes the new key here and switches the binding to it
     * once the directory has confirmed the operation.
     */
    submitTransition: {
      params: {
        canonicalAccountId: { type: 'string', min: 1 },
        transition: { type: 'object' }
      },
      async handler(this: IdentityServiceThis, ctx: IdentityContext) {
        const canonicalAccountId = ctx.params.canonicalAccountId as string;
        let transition = ctx.params.transition as PlcUpdateTransition;
        const binding = await this.getHostedBinding(ctx, canonicalAccountId);
        const provider = await this.providerKeys(ctx, canonicalAccountId);
        const state = await this.readState(binding.atprotoDid);
        let newKeyRef: string | undefined;
        if (transition.kind === 'rotate-provider-key') {
          const dataset = new URL(canonicalAccountId).pathname.split('/').filter(Boolean)[0] || 'default';
          const generated = await ctx.call<{ keyRef?: string; publicKeyMultibase?: string }>(
            'keys.generateSecp256k1Key',
            { webId: canonicalAccountId, attachToWebId: false, publishKey: false },
            { meta: { dataset, webId: canonicalAccountId } }
          );
          if (!generated?.keyRef || !generated.publicKeyMultibase) {
            throw new MoleculerError('AT key generation failed', 500, 'ATPROTO_KEY_GENERATION_FAILED');
          }
          newKeyRef = generated.keyRef;
          transition = { ...transition, newKey: `did:key:${generated.publicKeyMultibase}` };
        }
        return this.submitTransition(ctx, {
          canonicalAccountId,
          did: binding.atprotoDid,
          state,
          provider,
          transition,
          newKeyRef
        });
      }
    },

    /** Internal: say the account's handle again (an `#identity` event), so that others look it up anew. */
    announceHandle: {
      params: { canonicalAccountId: { type: 'string', min: 1 } },
      async handler(this: IdentityServiceThis, ctx: IdentityContext) {
        const canonicalAccountId = ctx.params.canonicalAccountId as string;
        const { atprotoDid: did } = await this.getHostedBinding(ctx, canonicalAccountId);
        await this.announceIdentity({ canonicalAccountId, did, kind: 'handle-again' });
        return { did };
      }
    },

    runDriftCheck: {
      async handler(this: IdentityServiceThis) {
        return this.runDriftCheck();
      }
    },

    /** Run the KEM key publication now (operators; it also runs on its own every interval). */
    publishKemKeys: {
      async handler(this: IdentityServiceThis) {
        return this.publishKemKeys();
      }
    }
  },

  events: {
    'atproto-plc.operation-confirmed': {
      async handler(this: IdentityServiceThis, ctx: { params: PlcOperationEvent }) {
        await this.recordNotice(ctx.params, 'confirmed');
        await this.applyConfirmedTransition(ctx.params);
      }
    },
    'atproto-plc.operation-failed': {
      async handler(this: IdentityServiceThis, ctx: { params: PlcOperationEvent }) {
        await this.recordNotice(ctx.params, 'failed');
      }
    }
  },

  methods: {
    requireWebId(ctx: IdentityContext) {
      const webId = ctx.meta?.webId;
      if (!webId || webId === 'anon' || webId === 'system') {
        throw new MoleculerError('Authentication required', 401, 'UNAUTHORIZED');
      }
      return webId;
    },

    signingMeta(this: IdentityServiceThis) {
      return { meta: { $headers: { authorization: `Bearer ${this.settings.internalBearerToken}` } } };
    },

    async getHostedBinding(
      this: IdentityServiceThis,
      ctx: Pick<IdentityContext, 'call'>,
      canonicalAccountId: string,
      { movingIn = false, turnedOff = false }: { movingIn?: boolean; turnedOff?: boolean } = {}
    ) {
      const binding = await ctx.call<Binding | null>('identitybindings.getByCanonicalAccountId', {
        canonicalAccountId
      });
      if (
        !binding ||
        typeof binding.atprotoDid !== 'string' ||
        !binding.atprotoDid.startsWith('did:plc:') ||
        binding.atprotoSource === 'external' ||
        binding.atprotoManaged === false
      ) {
        throw new MoleculerError('This account has no did:plc hosted here', 404, 'ATPROTO_NO_PLC_IDENTITY');
      }
      const allowed =
        !binding.status ||
        binding.status === 'active' ||
        (movingIn && binding.status === MOVING_IN_STATUS) ||
        (turnedOff && binding.status === TURNED_OFF_STATUS);
      if (!allowed) {
        throw new MoleculerError('This identity is not active', 409, 'ATPROTO_IDENTITY_INACTIVE', {
          status: binding.status
        });
      }
      return binding as Binding & { atprotoDid: string };
    },

    /** This server's address when the DID's checked state names it together with the account's key here; else null. */
    async endpointNamedHere(
      this: IdentityServiceThis,
      ctx: Pick<IdentityContext, 'call'>,
      canonicalAccountId: string,
      binding: Binding & { atprotoDid: string }
    ) {
      const [{ operation }, provider] = await Promise.all([
        this.readState(binding.atprotoDid),
        this.providerKeys(ctx, canonicalAccountId)
      ]);
      const endpoint = normalizeOriginUrl(binding.atprotoPdsUrl);
      return endpoint &&
        operation.services.atproto_pds?.endpoint === endpoint &&
        operation.verificationMethods.atproto === provider.commitKey
        ? endpoint
        : null;
    },

    /** checkAccountStatus's validDid. The directory is read at most once a minute per account; unreadable is no. */
    async didNamesThisServer(
      this: IdentityServiceThis,
      ctx: Pick<IdentityContext, 'call'>,
      canonicalAccountId: string,
      binding: Binding & { atprotoDid: string }
    ) {
      const key = `${this.settings.keyPrefix}valid-did:${binding.atprotoDid}`;
      const known = await this.redis?.get(key);
      if (known) return known === 'yes';
      const valid = await this.endpointNamedHere(ctx, canonicalAccountId, binding).then(Boolean, () => false);
      await this.redis?.set(key, valid ? 'yes' : 'no', 'PX', 60_000);
      return valid;
    },

    /** One change of an account's state at a time: turning it on and off at once could leave its two halves apart. */
    async changingState(this: IdentityServiceThis, did: string, change: () => Promise<void>) {
      if (!this.redis) return change();
      const key = `${this.settings.keyPrefix}state-lock:${did}`;
      if ((await this.redis.set(key, '1', 'PX', 2 * 60_000, 'NX')) !== 'OK') {
        throw new MoleculerError('The account is being changed; try again', 409, 'ATPROTO_STATE_CHANGING');
      }
      try {
        await change();
      } finally {
        await this.redis.del(key);
      }
    },

    /** A call to the account's repository shard; null where the account has no repository or this server keeps none. */
    async repoCall<T>(this: IdentityServiceThis, action: string, params: { did: string } & Record<string, unknown>) {
      const broker = this.broker as unknown as RouterBroker;
      if (!broker.registry || !hasRepoService(broker)) return null;
      try {
        return await callRepo<T>(broker, this.broker as never, action, params);
      } catch (error) {
        if ((error as { type?: string }).type === 'RepoNotFound') return null;
        throw error;
      }
    },

    async turnOff(
      this: IdentityServiceThis,
      ctx: Pick<IdentityContext, 'call'>,
      binding: Binding & { atprotoDid: string }
    ) {
      const { atprotoDid: did, canonicalAccountId } = binding;
      if (binding.status && binding.status !== 'active' && binding.status !== TURNED_OFF_STATUS) {
        throw new MoleculerError('This account is not active here', 400, 'InvalidRequest');
      }
      // First nothing is written any more, then the repository says that the account is off.
      if (binding.status !== TURNED_OFF_STATUS) {
        await ctx.call('identitybindings.upsert', {
          canonicalAccountId,
          webId: canonicalAccountId,
          status: TURNED_OFF_STATUS
        });
      }
      const repo = await this.repoCall<{ active?: boolean }>('getRepoStatus', { did });
      if (repo?.active) {
        await this.repoCall('setAccountStatus', { did, active: false, status: TURNED_OFF_STATUS });
      }
      if (binding.status !== TURNED_OFF_STATUS || repo?.active) {
        this.logger.info(`[atproto-plc-identity] ${did} is turned off here`);
      }
    },

    async providerKeys(this: IdentityServiceThis, ctx: Pick<IdentityContext, 'call'>, canonicalAccountId: string) {
      const meta = this.signingMeta();
      const [rotation, commit] = await Promise.all([
        ctx.call<{ publicKeyMultibase?: string }>(
          'signing.getAtprotoPublicKey',
          { canonicalAccountId, purpose: 'rotation' },
          meta
        ),
        ctx.call<{ publicKeyMultibase?: string }>(
          'signing.getAtprotoPublicKey',
          { canonicalAccountId, purpose: 'commit' },
          meta
        )
      ]);
      if (!rotation?.publicKeyMultibase || !commit?.publicKeyMultibase) {
        throw new MoleculerError('Provider keys are unavailable', 500, 'KEY_UNAVAILABLE');
      }
      // The KEM key is optional (an account made before spaces support has none until it is published).
      // An unreadable KEM key leaves it out (and the drift check reports it), so it never blocks another update.
      const kem = await ctx
        .call<{
          publicKeyMultibase?: string;
        } | null>('signing.getAtprotoPublicKey', { canonicalAccountId, purpose: 'kem' }, meta)
        .catch((error: Error) => {
          this.logger.warn(`[atproto-plc-identity] KEM key of ${canonicalAccountId} unreadable: ${error.message}`);
          return null;
        });
      return {
        rotationKey: `did:key:${rotation.publicKeyMultibase}`,
        commitKey: `did:key:${commit.publicKeyMultibase}`,
        ...(kem?.publicKeyMultibase ? { kemKey: `did:key:${kem.publicKeyMultibase}` } : {})
      };
    },

    async readState(this: IdentityServiceThis, did: string) {
      let log: unknown;
      try {
        log = await fetchPlcAuditLog({
          directory: this.settings.plcDirectoryUrl,
          did,
          timeoutMs: this.settings.httpTimeoutMs
        });
      } catch (error) {
        throw new MoleculerError('The PLC directory could not be read', 503, 'PLC_DIRECTORY_UNAVAILABLE', {
          retryable: true,
          reason: (error as Error).message || null
        });
      }
      return validatePlcAuditLog(did, log);
    },

    async submitTransition(
      this: IdentityServiceThis,
      ctx: Pick<IdentityContext, 'call'>,
      {
        canonicalAccountId,
        did,
        state,
        provider,
        transition,
        newKeyRef
      }: Parameters<IdentityServiceThis['submitTransition']>[1]
    ) {
      if (!plcSubmissionEnabled()) {
        throw new MoleculerError(
          'PLC submission is turned off on this provider (APODS_ATPROTO_ENABLE_PLC_SUBMISSION=false)',
          503,
          'ATPROTO_PLC_SUBMISSION_DISABLED'
        );
      }
      // The same builder the signer checks against; the signer reads the current state again itself.
      const unsigned = buildPlcUpdateOperation({ current: state, transition, provider });
      const bytes = encodeCanonicalCbor(unsigned as unknown as CborValue);
      const signed = await ctx.call<{ signatureBase64Url?: string; prev?: string }>(
        'signing.signAtprotoPlcUpdate',
        {
          canonicalAccountId,
          did,
          operationBytesBase64: bytes.toString('base64'),
          transition,
          ...(newKeyRef ? { newKeyRef } : {})
        },
        this.signingMeta()
      );
      if (!signed?.signatureBase64Url || signed.prev !== unsigned.prev) {
        throw new MoleculerError(
          'The identity changed while this update was prepared; try again',
          409,
          'PLC_STATE_CHANGED',
          {
            retryable: true
          }
        );
      }
      const signedOp = { ...unsigned, sig: signed.signatureBase64Url };
      const summary = transitionSummary(transition, newKeyRef);
      await ctx.call('atproto-plc-submitter.enqueueUpdate', { canonicalAccountId, did, signedOp, transition: summary });
      const result = await ctx.call<Record<string, unknown>>('atproto-plc-submitter.submitUpdate', { did });
      return { did, opCid: plcOperationCid(signedOp), kind: transition.kind, ...result };
    },

    async requireBindingForDid(
      this: IdentityServiceThis,
      ctx: Pick<IdentityContext, 'call'>,
      canonicalAccountId: string,
      did: string,
      {
        hostedPlc,
        movingIn = false,
        turnedOff = false
      }: { hostedPlc: boolean; movingIn?: boolean; turnedOff?: boolean }
    ) {
      if (hostedPlc && !DID_PLC.test(did)) {
        throw new MoleculerError('This account has no did:plc hosted here', 400, 'InvalidRequest');
      }
      let binding: Binding & { atprotoDid: string };
      if (hostedPlc) {
        try {
          binding = await this.getHostedBinding(ctx, canonicalAccountId, { movingIn, turnedOff });
        } catch (error) {
          const type = (error as { type?: string }).type;
          if (type === 'ATPROTO_NO_PLC_IDENTITY' || type === 'ATPROTO_IDENTITY_INACTIVE') {
            throw new MoleculerError((error as Error).message, 400, 'InvalidRequest');
          }
          throw error;
        }
      } else {
        const found = await ctx.call<Binding | null>('identitybindings.getByCanonicalAccountId', {
          canonicalAccountId
        });
        if (!found?.atprotoDid || found.atprotoSource === 'external' || found.atprotoManaged === false) {
          throw new MoleculerError('This account is not hosted here', 400, 'InvalidRequest');
        }
        binding = found as Binding & { atprotoDid: string };
      }
      if (binding.atprotoDid !== did) {
        throw new MoleculerError('The session DID is not the DID of this account', 400, 'InvalidRequest');
      }
      return binding;
    },

    /**
     * Checks the mailed token and uses it up (atomically: of two requests with the same token, one gets it). Each try
     * is counted with INCR before it is compared, on a counter of this token alone: tries made at the same time are
     * each counted, and a try never writes the token record back (which could bring back a token just used up).
     */
    async consumeOperationToken(this: IdentityServiceThis, canonicalAccountId: string, did: string, token: unknown) {
      const redis = this.requireRedis();
      const key = this.tokenKey(canonicalAccountId);
      const raw = await redis.get(key);
      let record: StoredPlcToken | null = null;
      try {
        record = raw ? (JSON.parse(raw) as StoredPlcToken) : null;
      } catch {
        record = null;
      }
      const invalid = () => new MoleculerError('Token is invalid', 400, 'InvalidToken');
      if (!record || record.did !== did || typeof record.hash !== 'string') throw invalid();
      const attemptsKey = `${key}:tries:${Number(record.issuedAt) || 0}:${record.hash.slice(0, 16)}`;
      const tries = await redis.incr(attemptsKey);
      if (tries === 1) await redis.pexpire(attemptsKey, PLC_OPERATION_TOKEN_TTL_MS * 4);
      if (tries > PLC_OPERATION_TOKEN_MAX_ATTEMPTS) {
        await redis.del(key);
        throw invalid();
      }
      const normalized = normalizePlcOperationToken(token);
      if (!normalized || !sameTokenHash(record.hash, hashPlcOperationToken(did, normalized))) {
        if (tries >= PLC_OPERATION_TOKEN_MAX_ATTEMPTS) await redis.del(key);
        throw invalid();
      }
      if (Date.now() - record.issuedAt > PLC_OPERATION_TOKEN_TTL_MS) {
        await redis.del(key);
        throw new MoleculerError('Token is expired', 400, 'ExpiredToken');
      }
      if ((await redis.del(key)) !== 1) throw invalid();
    },

    tokenKey(this: IdentityServiceThis, canonicalAccountId: string) {
      return `${this.settings.keyPrefix}plc-operation-token:${hashAccount(canonicalAccountId)}`;
    },

    requireRedis(this: IdentityServiceThis) {
      if (!this.redis) throw new MoleculerError('The identity store is not available', 503, 'SERVICE_UNAVAILABLE');
      return this.redis;
    },

    noticesKey(this: IdentityServiceThis, canonicalAccountId: string) {
      return `${this.settings.keyPrefix}notices:${hashAccount(canonicalAccountId)}`;
    },

    driftKey(this: IdentityServiceThis, did: string) {
      return `${this.settings.keyPrefix}drift:${did}`;
    },

    async recordNotice(this: IdentityServiceThis, event: PlcOperationEvent, status: NoticeStatus) {
      if (!event?.canonicalAccountId || !event.did) return null;
      const notice = describePlcOperation(event, status);
      try {
        if (this.redis) {
          const key = this.noticesKey(event.canonicalAccountId);
          await this.redis.lpush(key, JSON.stringify(notice));
          await this.redis.ltrim(key, 0, MAX_NOTICES - 1);
        }
      } catch (error) {
        this.logger.warn(
          `[atproto-plc-identity] could not record a notice for ${event.did}: ${(error as Error).message}`
        );
      }
      // The KEM key publication is this host's own routine set-up, the same for every account: kept in the notices,
      // not mailed.
      if (event.kind === 'publish-kem-key') return notice;
      try {
        await this.broker.call('mail-notifications.notify', {
          template: plcNoticeMail(event, status),
          recipientUri: event.canonicalAccountId,
          activity: {
            actor: event.canonicalAccountId,
            type: 'apods:IdentityOperation',
            id: `urn:activitypods:plc-operation:${notice.id}`
          }
        });
      } catch (error) {
        this.logger.warn(
          `[atproto-plc-identity] could not mail a notice for ${event.did}: ${(error as Error).message}`
        );
      }
      return notice;
    },

    /** Bindings follow the directory: a confirmed provider key rotation or handle change switches the binding. */
    async applyConfirmedTransition(this: IdentityServiceThis, event: PlcOperationEvent) {
      const transition = event.transition || {};
      if (event.kind === 'rotate-provider-key' && typeof transition.newKeyRef === 'string') {
        const field = transition.purpose === 'commit' ? 'atSigningKeyRef' : 'atRotationKeyRef';
        await this.broker.call('identitybindings.upsert', {
          canonicalAccountId: event.canonicalAccountId,
          webId: event.canonicalAccountId,
          [field]: transition.newKeyRef
        });
      } else if (event.kind === 'update-handle' && typeof transition.handle === 'string' && !transition.source) {
        await this.broker.call('identitybindings.upsert', {
          canonicalAccountId: event.canonicalAccountId,
          webId: event.canonicalAccountId,
          atprotoHandle: transition.handle
        });
      }
      await this.announceIdentity(event);
    },

    /**
     * Every confirmed operation changes the DID document (handle, keys, or, for the genesis, makes it resolvable):
     * queue an `#identity` firehose event, with the current handle, in the Pod's repository outbox. Best effort: a
     * deployment without a repository service, or a DID with no repository here (not created yet, hosted elsewhere),
     * has nothing to announce; a failure is logged, not raised.
     */
    async announceIdentity(this: IdentityServiceThis, event: PlcOperationEvent) {
      const broker = this.broker as unknown as RouterBroker;
      if (!event?.did || !broker.registry || !hasRepoService(broker)) return;
      try {
        const transition = event.transition || {};
        let handle: string | null = null;
        if (event.kind === 'update-handle' && typeof transition.handle === 'string') {
          handle = transition.handle;
        } else {
          const binding = (await this.broker.call('identitybindings.getByCanonicalAccountId', {
            canonicalAccountId: event.canonicalAccountId
          })) as { atprotoDid?: string | null; atprotoHandle?: string | null } | null;
          if (binding?.atprotoDid === event.did && binding.atprotoHandle) handle = binding.atprotoHandle;
        }
        await callRepo(broker, this.broker as never, 'emitIdentity', {
          did: event.did,
          ...(handle ? { handle } : {})
        });
      } catch (error) {
        const type = (error as { type?: string }).type;
        if (type === 'RepoNotFound' || type === 'InvalidDid') return;
        this.logger.warn(
          `[atproto-plc-identity] could not queue the #identity event of ${event.did}: ${(error as Error).message}`
        );
      }
    },

    scheduleDriftCheck(this: IdentityServiceThis) {
      const run = () => {
        this.runDriftCheck().catch(error => {
          this.logger.warn(`[atproto-plc-identity] drift check failed: ${(error as Error).message}`);
        });
      };
      // Every replica schedules it; a Redis lock lets one run per interval.
      this.driftTimer = setInterval(run, Math.max(60_000, Math.floor(this.settings.driftCheckIntervalMs / 24)));
      this.driftTimer.unref?.();
    },

    kemKey(this: IdentityServiceThis, did: string) {
      return `${this.settings.keyPrefix}kem-published:${did}`;
    },

    scheduleKemPublish(this: IdentityServiceThis) {
      // The first run soon after start (new accounts, and every account the first time), then every interval. Every
      // replica schedules it; a Redis lock lets one run at a time.
      const run = (delay: number) => {
        this.kemTimer = setTimeout(() => {
          this.publishKemKeys()
            .catch(error =>
              this.logger.warn(`[atproto-plc-identity] KEM key publication failed: ${(error as Error).message}`)
            )
            .finally(() => {
              if (this.kemTimer) run(this.settings.kemPublishIntervalMs);
            });
        }, delay);
        this.kemTimer.unref?.();
      };
      run(2 * 60_000);
    },

    /**
     * Publish the KEM key of each hosted, active did:plc account whose DID document names none, as the reference PDS
     * does for permissioned spaces: make the key if the account has none, read the DID's current state from the
     * directory, and submit a publish-kem-key update signed with this provider's rotation key. A DID that already names
     * the key is marked done; one that names another KEM key, or no longer names our commit key, is left alone and
     * logged. The confirmed operation queues the account's #identity event, like every other identity change.
     */
    async publishKemKeys(this: IdentityServiceThis) {
      const summary = { ran: 0, checked: 0, published: 0, alreadyPublished: 0, unpublishable: 0, errors: 0 };
      if (!this.redis || !plcSubmissionEnabled()) return summary;
      const lockKey = `${this.settings.keyPrefix}kem-publish-lock`;
      const lockToken = ulid();
      const lock = await this.redis.set(lockKey, lockToken, 'PX', 30 * 60_000, 'NX');
      if (lock !== 'OK') return summary;
      summary.ran = 1;
      try {
        let since: string | null = null;
        do {
          const page: { items: Binding[]; nextCursor: string | null } = await this.broker.call(
            'identitybindings.list',
            {
              limit: 100,
              ...(since ? { since } : {})
            }
          );
          for (const binding of page.items || []) {
            // A run that keeps failing (the key store or the directory down) stops early and tries again later.
            if (summary.published >= this.settings.kemPublishMaxPerRun || summary.errors >= 20) break;
            const did = binding.atprotoDid;
            if (
              !did ||
              !DID_PLC.test(did) ||
              binding.atprotoSource === 'external' ||
              binding.atprotoManaged === false ||
              (binding.status && binding.status !== 'active') ||
              !binding.canonicalAccountId
            ) {
              continue;
            }
            if (await this.redis.exists(this.kemKey(did))) continue;
            summary.checked += 1;
            try {
              await this.broker.call(
                'signing.ensureAtprotoKemKey',
                { canonicalAccountId: binding.canonicalAccountId },
                this.signingMeta()
              );
              const provider = await this.providerKeys(this.broker, binding.canonicalAccountId);
              if (!provider.kemKey) throw new MoleculerError('The KEM key is unavailable', 500, 'KEY_UNAVAILABLE');
              const state = await this.readState(did);
              const named = state.operation.verificationMethods.atproto_kem;
              if (named === provider.kemKey) {
                summary.alreadyPublished += 1;
                await this.redis.set(this.kemKey(did), 'published', 'PX', 30 * DAY_MS);
                continue;
              }
              if (named !== undefined || state.operation.verificationMethods.atproto !== provider.commitKey) {
                summary.unpublishable += 1;
                this.logger.warn(
                  `[atproto-plc-identity] KEM key not published on ${did}: ${
                    named !== undefined ? 'it names another KEM key' : "it does not name this host's commit key"
                  }`
                );
                await this.redis.set(this.kemKey(did), 'unpublishable', 'PX', DAY_MS);
                continue;
              }
              await this.submitTransition(this.broker, {
                canonicalAccountId: binding.canonicalAccountId,
                did,
                state,
                provider,
                transition: { kind: 'publish-kem-key', kemKey: provider.kemKey }
              });
              summary.published += 1;
              // Until the directory confirms it; the next run after that marks it done for good.
              await this.redis.set(this.kemKey(did), 'submitted', 'PX', 6 * 60 * 60_000);
            } catch (error) {
              summary.errors += 1;
              const code = (error as { type?: string }).type || 'KEM_PUBLISH_FAILED';
              this.logger.warn(`[atproto-plc-identity] KEM key publication failed on ${did}: ${code}`);
            }
          }
          since = page.nextCursor;
        } while (since && summary.published < this.settings.kemPublishMaxPerRun && summary.errors < 20);
      } finally {
        if ((await this.redis.get(lockKey)) === lockToken) await this.redis.del(lockKey);
      }
      if (summary.checked > 0) {
        this.logger.info(
          `[atproto-plc-identity] KEM keys: ${summary.checked} checked, ${summary.published} submitted, ${summary.alreadyPublished} already published, ${summary.unpublishable} left alone, ${summary.errors} failed`
        );
      }
      return summary;
    },

    async runDriftCheck(this: IdentityServiceThis) {
      const summary = { checked: 0, drifted: 0, errors: 0, skipped: 0, left: 0, ran: 0 };
      if (!this.redis) return summary;
      const lock = await this.redis.set(
        `${this.settings.keyPrefix}drift-lock`,
        new Date().toISOString(),
        'PX',
        Math.max(60_000, this.settings.driftCheckIntervalMs - 60_000),
        'NX'
      );
      if (lock !== 'OK') return summary;
      summary.ran = 1;
      let since: string | null = null;
      do {
        const page: { items: Binding[]; nextCursor: string | null } = await this.broker.call('identitybindings.list', {
          limit: 100,
          ...(since ? { since } : {})
        });
        for (const binding of page.items || []) {
          if (summary.checked + summary.skipped >= this.settings.driftCheckMaxDids) break;
          const did = binding.atprotoDid;
          // Turned off, but perhaps its repository was not reached then: say it again until both agree.
          if (did && binding.status === TURNED_OFF_STATUS && binding.atprotoSource !== 'external') {
            await this.changingState(did, () =>
              this.turnOff(this.broker, binding as Binding & { atprotoDid: string })
            ).catch((error: Error) =>
              this.logger.warn(`[atproto-plc-identity] ${did} could not be turned off fully: ${error.message}`)
            );
          }
          if (
            !did ||
            !did.startsWith('did:plc:') ||
            binding.atprotoSource === 'external' ||
            binding.atprotoManaged === false ||
            (binding.status && binding.status !== 'active') ||
            !binding.canonicalAccountId
          ) {
            summary.skipped += 1;
            continue;
          }
          summary.checked += 1;
          let drift: PlcDrift[];
          try {
            const provider = await this.providerKeys(this.broker, binding.canonicalAccountId);
            const state = await this.readState(did);
            drift = comparePlcStateWithBinding({ state, binding, provider });
          } catch (error) {
            summary.errors += 1;
            const code = (error as { type?: string }).type || 'PLC_DRIFT_CHECK_FAILED';
            this.logger.warn(`[atproto-plc-identity] drift check could not read ${did}: ${code}`);
            await this.redis.set(
              this.driftKey(did),
              JSON.stringify({ checkedAt: new Date().toISOString(), error: code, differences: [] }),
              'PX',
              3 * DAY_MS
            );
            continue;
          }
          // Both its address and its key are another server's: the account lives there now, and the tool it was moved
          // with did not turn it off here. Two servers must not publish for one identity.
          const codes = new Set(drift.map(item => item.code));
          if (codes.has('pds-endpoint-mismatch') && codes.has('commit-key-mismatch')) {
            try {
              await this.changingState(did, () =>
                this.turnOff(this.broker, binding as Binding & { atprotoDid: string })
              );
              await this.redis.set(
                this.driftKey(did),
                JSON.stringify({ checkedAt: new Date().toISOString(), differences: drift }),
                'PX',
                3 * DAY_MS
              );
              summary.left += 1;
              continue;
            } catch (error) {
              this.logger.warn(
                `[atproto-plc-identity] ${did} moved away but could not be turned off: ${(error as Error).message}`
              );
            }
          }
          if (drift.length === 0) {
            await this.redis.del(this.driftKey(did));
            continue;
          }
          summary.drifted += 1;
          this.logger.warn(`[atproto-plc-identity] drift on ${did}: ${drift.map(item => item.code).join(', ')}`);
          await this.redis.set(
            this.driftKey(did),
            JSON.stringify({ checkedAt: new Date().toISOString(), differences: drift }),
            'PX',
            3 * DAY_MS
          );
        }
        since = page.nextCursor;
      } while (since && summary.checked + summary.skipped < this.settings.driftCheckMaxDids);
      this.logger.info(
        `[atproto-plc-identity] drift check: ${summary.checked} checked, ${summary.drifted} drifted, ${summary.left} moved away, ${summary.errors} unreadable`
      );
      return summary;
    }
  }
};

// Moleculer's service loader reads the default export.
export default AtprotoPlcIdentityService;
