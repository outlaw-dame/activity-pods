/**
 * The user's control over their did:plc identity.
 *
 * Today every did:plc this provider creates names one rotation key, the provider's. Here the user can add their own
 * recovery key (made in their browser, only its public did:key is sent) at rotationKeys index 0, above the
 * provider's key, so they can move their identity to any host without this provider's help, and undo within 72
 * hours any operation this provider signs. The provider builds the update operation, the signing service signs it
 * with the provider rotation key only for an allowlisted transition from the state it reads from the PLC directory
 * itself (lib/atproto-signing-policy.mts), and the submitter submits it with retries.
 *
 *   GET  /api/atproto-identity/status        DID, rotation keys, recovery key, recent operations, drift, pending update
 *   POST /api/atproto-identity/recovery-key  { recoveryKey, password }  add or replace the key (password required)
 *   GET  /api/atproto-identity/notices       the notices of the operations submitted for this account
 *
 * Every operation submitted for the user (genesis included) gets a notice: an in-app record they can list, and a
 * mail through mail-notifications, so the 72-hour window to undo a provider-signed operation is useful.
 *
 * A daily drift check compares each hosted DID's document in the directory with the identity binding and logs and
 * records the differences (shown on the status page). APODS_ATPROTO_PLC_DRIFT_CHECK=false turns it off.
 *
 * No private key material is handled here: recovery keys are public did:keys, provider keys stay in the signing
 * service.
 */
import crypto from 'node:crypto';
import Redis from 'ioredis';
import moleculer from 'moleculer';
import { ulid } from 'ulid';
import {
  buildPlcUpdateOperation,
  canonicalDidKey,
  encodeCanonicalCbor,
  type CborValue,
  type PlcProviderKeys,
  type PlcUpdateTransition
} from '../lib/atproto-signing-policy.mts';
import {
  comparePlcStateWithBinding,
  plcOperationCid,
  validatePlcAuditLog,
  type PlcDrift,
  type PlcLogState
} from '../lib/atproto-plc-log.mts';
import { plcSubmissionEnabled, resolvePlcDirectory } from '../utils/atproto-plc-directory-policy.mts';
import { fetchPlcAuditLog } from '../utils/atproto-plc-submission.mts';
import { enforceUserRateLimit } from '../utils/user-rate-limit.mts';

const { MoleculerError } = moleculer.Errors;

const DEFAULT_REDIS_URL = process.env.SEMAPPS_REDIS_CACHE_URL || process.env.REDIS_URL || 'redis://localhost:6379';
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
/** One in-app notice. */
export interface PlcNotice {
  id: string;
  at: string;
  did: string;
  kind: string;
  status: 'confirmed' | 'failed';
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
  };
  logger: { info: (m: string) => void; warn: (m: string) => void; error: (m: string) => void };
  broker: { call: IdentityContext['call'] };
  redis: Redis | null;
  driftTimer: NodeJS.Timeout | null;
  requireWebId(ctx: IdentityContext): string;
  signingMeta(): CallOptions;
  getHostedBinding(
    ctx: Pick<IdentityContext, 'call'>,
    canonicalAccountId: string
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
  verifyPassword(ctx: Pick<IdentityContext, 'call'>, canonicalAccountId: string, password: string): Promise<string>;
  noticesKey(canonicalAccountId: string): string;
  driftKey(did: string): string;
  recordNotice(event: PlcOperationEvent, status: 'confirmed' | 'failed'): Promise<PlcNotice | null>;
  applyConfirmedTransition(event: PlcOperationEvent): Promise<void>;
  runDriftCheck(): Promise<Record<string, number>>;
  scheduleDriftCheck(): void;
}

function hashAccount(canonicalAccountId: string): string {
  return crypto.createHash('sha256').update(canonicalAccountId).digest('hex');
}

/** Plain text for a notice: no markup and no Handlebars braces (the mail template compiles it). */
function plain(value: unknown): string {
  return String(value ?? '').replace(/[{}<>]/g, '');
}

/** The user-facing summary of an operation. */
export function describePlcOperation(event: PlcOperationEvent, status: 'confirmed' | 'failed'): PlcNotice {
  const did = plain(event.did);
  const transition = event.transition || {};
  const at = event.confirmedAt || event.failedAt || new Date().toISOString();
  let title: string;
  let message: string;
  if (status === 'failed') {
    title = 'A change to your identity was not applied';
    message =
      event.reason === 'PLC_UPDATE_NULLIFIED'
        ? `A change to ${did} (${plain(event.kind)}) was overridden by a higher-authority key, such as your recovery key.`
        : `A change to ${did} (${plain(event.kind)}) was not accepted by the PLC directory. Nothing changed.`;
  } else {
    switch (event.kind) {
      case 'genesis':
        title = 'Your ATProto identity was created';
        message = `Your identity ${did} was registered in the PLC directory. Add a recovery key in Settings so you can always move it to another provider.`;
        break;
      case 'add-recovery-key':
        title = 'Your recovery key was added';
        message = `Your recovery key now ranks above this provider's key on ${did}. Keep your recovery kit safe.`;
        break;
      case 'replace-recovery-key':
        title = 'Your recovery key was replaced';
        message = `${did} now has a new recovery key. The previous recovery key no longer has any authority over it.`;
        break;
      case 'rotate-provider-key':
        title = 'This provider rotated one of its keys';
        message = `This provider replaced its own ${plain(transition.purpose)} key for ${did}.`;
        break;
      case 'move-pds':
        title = 'Your identity points to a new host';
        message = `${did} now points to the PDS at ${plain(transition.endpoint)}.`;
        break;
      case 'update-handle':
        title = 'Your handle changed';
        message = `The handle of ${did} is now ${plain(transition.handle)}.`;
        break;
      default:
        title = 'Your identity changed';
        message = `An operation was applied to ${did}.`;
    }
  }
  // Every operation this provider submits is signed with the provider's key, which a recovery key outranks for 72 h.
  // Not the one that adds the recovery key: no key outranks the added one, so nobody but its holder can undo it.
  const undoUntil =
    status === 'confirmed' && event.kind !== 'genesis' && event.kind !== 'add-recovery-key'
      ? new Date(Date.parse(at) + RECOVERY_WINDOW_MS).toISOString()
      : null;
  if (undoUntil) {
    message += ` If you did not ask for this, you can undo it with your recovery key until ${undoUntil}.`;
  } else if (status === 'confirmed' && event.kind === 'add-recovery-key') {
    message += ' If you did not add this key, change your password now: only the holder of this key can remove it.';
  }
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
    driftCheckMaxDids: Math.max(1, Number(process.env.APODS_ATPROTO_PLC_DRIFT_CHECK_MAX_DIDS) || 100_000)
  },

  created(this: IdentityServiceThis) {
    this.redis = null;
    this.driftTimer = null;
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
          'POST /recovery-key': 'atproto-plc-identity.setRecoveryKey',
          'GET /notices': 'atproto-plc-identity.listNotices'
        }
      },
      toBottom: false
    });
    if (this.settings.driftCheckEnabled && plcSubmissionEnabled()) this.scheduleDriftCheck();
  },

  async stopped(this: IdentityServiceThis) {
    if (this.driftTimer) clearInterval(this.driftTimer);
    this.driftTimer = null;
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
          throw error;
        }
        const did = binding.atprotoDid;
        const provider = await this.providerKeys(ctx, webId);
        const state = await this.readState(did);
        const op = state.operation;
        const ourIndex = op.rotationKeys.indexOf(provider.rotationKey);
        const recoveryKey = ourIndex === 1 ? op.rotationKeys[0] : null;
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
          rotationKeys: op.rotationKeys.map(key => ({
            didKey: key,
            holder: key === provider.rotationKey ? 'provider' : key === recoveryKey ? 'recovery-key' : 'unknown'
          })),
          recoveryKey,
          providerHasAuthority: ourIndex >= 0,
          canAddRecoveryKey: ourIndex === 0 && op.rotationKeys.length === 1,
          canReplaceRecoveryKey: ourIndex === 1 && op.rotationKeys.length === 2,
          operations: state.valid
            .slice(-MAX_STATUS_OPERATIONS)
            .reverse()
            .map(item => ({
              cid: item.cid,
              createdAt: item.createdAt,
              signedBy:
                item.signedBy === provider.rotationKey
                  ? 'provider'
                  : item.signedBy === recoveryKey
                    ? 'recovery-key'
                    : 'other'
            })),
          nullifiedOperations: state.nullified.map(entry => ({ cid: entry.cid, createdAt: entry.createdAt })),
          drift: drift ? JSON.parse(drift) : null,
          pendingUpdate
        };
      }
    },

    /**
     * Add the user's recovery key at rotationKeys index 0, or replace it. Both need the account password (a fresh
     * re-authentication): whoever holds a session alone must not be able to set the key that outranks ours.
     */
    setRecoveryKey: {
      params: {
        recoveryKey: { type: 'string', min: 1, max: 256 },
        password: { type: 'string', optional: true, max: 1024 }
      },
      async handler(this: IdentityServiceThis, ctx: IdentityContext) {
        const webId = this.requireWebId(ctx);
        const recoveryKey = canonicalDidKey(ctx.params.recoveryKey, { rotation: true });
        if (!recoveryKey) {
          throw new MoleculerError(
            'The recovery key must be a P-256 or secp256k1 did:key',
            400,
            'INVALID_RECOVERY_KEY'
          );
        }
        await enforceUserRateLimit(ctx, 'atproto_recovery_key', webId, this.logger);
        const binding = await this.getHostedBinding(ctx, webId);
        const provider = await this.providerKeys(ctx, webId);
        const state = await this.readState(binding.atprotoDid);
        const keys = state.operation.rotationKeys;
        const adding = keys.length === 1 && keys[0] === provider.rotationKey;
        if (!adding && !(keys.length === 2 && keys[1] === provider.rotationKey)) {
          throw new MoleculerError(
            "This identity's rotation keys are not in a state this provider can change",
            409,
            'ATPROTO_RECOVERY_KEY_STATE_UNSUPPORTED'
          );
        }
        // Adding needs the password as much as replacing: the added key outranks ours, so once it is in place
        // nobody but its holder can undo it.
        const password = typeof ctx.params.password === 'string' ? ctx.params.password : '';
        if (!password) {
          throw new MoleculerError(
            'Setting the recovery key needs your password',
            401,
            'ATPROTO_RECOVERY_KEY_REAUTH_REQUIRED'
          );
        }
        const userReauthenticatedAt = await this.verifyPassword(ctx, webId, password);
        const transition: PlcUpdateTransition = adding
          ? { kind: 'add-recovery-key', recoveryKey }
          : { kind: 'replace-recovery-key', recoveryKey, userReauthenticatedAt };
        return this.submitTransition(ctx, {
          canonicalAccountId: webId,
          did: binding.atprotoDid,
          state,
          provider,
          transition
        });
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

    runDriftCheck: {
      async handler(this: IdentityServiceThis) {
        return this.runDriftCheck();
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

    async getHostedBinding(this: IdentityServiceThis, ctx: Pick<IdentityContext, 'call'>, canonicalAccountId: string) {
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
      if (binding.status && binding.status !== 'active') {
        throw new MoleculerError('This identity is not active', 409, 'ATPROTO_IDENTITY_INACTIVE');
      }
      return binding as Binding & { atprotoDid: string };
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
      return {
        rotationKey: `did:key:${rotation.publicKeyMultibase}`,
        commitKey: `did:key:${commit.publicKeyMultibase}`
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

    async verifyPassword(
      this: IdentityServiceThis,
      ctx: Pick<IdentityContext, 'call'>,
      canonicalAccountId: string,
      password: string
    ) {
      const account = await ctx.call<{ username?: string } | null>('auth.account.findByWebId', {
        webId: canonicalAccountId
      });
      if (!account?.username) throw new MoleculerError('Account not found', 404, 'ACCOUNT_NOT_FOUND');
      try {
        await ctx.call('auth.account.verify', { username: account.username, password });
      } catch {
        throw new MoleculerError('The password is not correct', 401, 'ATPROTO_RECOVERY_KEY_REAUTH_FAILED');
      }
      return new Date().toISOString();
    },

    noticesKey(this: IdentityServiceThis, canonicalAccountId: string) {
      return `${this.settings.keyPrefix}notices:${hashAccount(canonicalAccountId)}`;
    },

    driftKey(this: IdentityServiceThis, did: string) {
      return `${this.settings.keyPrefix}drift:${did}`;
    },

    async recordNotice(this: IdentityServiceThis, event: PlcOperationEvent, status: 'confirmed' | 'failed') {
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
      try {
        await this.broker.call('mail-notifications.notify', {
          template: { title: notice.title, content: notice.message },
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
      } else if (event.kind === 'update-handle' && typeof transition.handle === 'string') {
        await this.broker.call('identitybindings.upsert', {
          canonicalAccountId: event.canonicalAccountId,
          webId: event.canonicalAccountId,
          atprotoHandle: transition.handle
        });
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

    async runDriftCheck(this: IdentityServiceThis) {
      const summary = { checked: 0, drifted: 0, errors: 0, skipped: 0, ran: 0 };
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
        `[atproto-plc-identity] drift check: ${summary.checked} checked, ${summary.drifted} drifted, ${summary.errors} unreadable`
      );
      return summary;
    }
  }
};

// Moleculer's service loader reads the default export.
export default AtprotoPlcIdentityService;
