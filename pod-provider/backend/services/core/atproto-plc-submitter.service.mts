/**
 * did:plc operation submitter: the genesis operation of a new identity, and
 * the signed update operations (prev set) atproto-plc-identity builds for an
 * allowlisted transition (a key of the user's, a provider key rotation, a PDS
 * move, a handle change).
 *
 * On by default. APODS_ATPROTO_ENABLE_PLC_SUBMISSION=false is the escape
 * hatch. APODS_ATPROTO_PLC_DIRECTORY_URL selects the directory (default
 * https://plc.directory); for a sandbox, run a local directory from
 * https://github.com/did-method-plc/did-method-plc#running-the-server and set
 * it to http://localhost:2582. The production release fuse in
 * atproto-provisioning stays closed independently of this switch.
 *
 * Every operation confirmed or definitively refused is announced with the
 * events atproto-plc.operation-confirmed / atproto-plc.operation-failed, so
 * the user gets a notice for each operation submitted for them.
 *
 * The service persists submission state in Redis, uses decorrelated jitter
 * backoff, and self-heals on startup by reconciling pending operations.
 * It never stores or logs private keys. The signed PLC op is public once
 * accepted by a PLC directory, but logs still avoid printing signatures.
 */

import Redis from 'ioredis';
import moleculer from 'moleculer';
import { resolvePlcDirectory } from '../../utils/atproto-plc-directory-policy.mts';
import { plcSubmissionEnabled } from '../../utils/atproto-plc-directory-policy.mts';
import { readPlcUpdateState, submitPlcGenesis, submitPlcUpdate } from '../../utils/atproto-plc-submission.mts';
import { plcOperationCid } from '../../lib/atproto-plc-log.mts';
import type { PlcSubmissionResult } from '../../utils/atproto-plc-submission.mts';

/** A signed PLC genesis operation, as far as the service reads it. */
interface PlcSignedOp {
  [key: string]: unknown;
  type?: unknown;
  prev?: unknown;
  sig?: unknown;
  alsoKnownAs?: unknown[];
  services?: { atproto_pds?: { endpoint?: unknown } };
}
/** A submission state kept in Redis (pending, failed or confirmed). */
interface PlcState {
  canonicalAccountId: string;
  did: string;
  signedOp?: PlcSignedOp;
  attempts: number;
  firstAttemptAt?: string | null;
  lastAttemptAt?: string | null;
  nextAttemptAt: number;
  lastDelayMs?: number;
  lastError?: unknown;
  createdAt?: string;
  status?: string;
  failedAt?: string;
  confirmedAt?: string;
  /** Update operations only. */
  opCid?: string;
  transition?: PlcTransitionSummary;
}
/** What an update operation was for (no key material: public did:keys and handles only). */
interface PlcTransitionSummary {
  kind: string;
  [key: string]: unknown;
}
/** What plc-builder.buildAndSign answers, as far as the action reads it. */
interface BuiltOperation {
  did: string;
  signedOp: PlcSignedOp;
  signedOpCborBase64: string;
}
/** The parts of a Moleculer Context the actions use. */
interface PlcSubmitterContext {
  params: {
    canonicalAccountId: string;
    did: string;
    signedOp: PlcSignedOp;
    handle: string;
    pdsEndpoint: string;
    transition?: PlcTransitionSummary;
  };
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}
/** The parts of the service the lifecycle handlers, the actions and the methods use. */
interface PlcSubmitterServiceThis {
  settings: {
    enabled: boolean;
    redisUrl: string;
    plcDirectoryUrl: string;
    httpTimeoutMs: number;
    maxAttempts: number;
    baseDelayMs: number;
    maxDelayMs: number;
    reconcilerIntervalMs: number;
    keyPrefix: string;
  };
  logger: {
    info: (message: string) => void;
    warn: (message: string) => void;
    error: (message: string) => void;
  };
  redis: Redis | null;
  reconciler: NodeJS.Timeout | null;
  reconciling: boolean;
  _assertEnabled: () => void;
  _pendingKey: (canonicalAccountId: string) => string;
  _confirmedKey: (did: string) => string;
  _confirmedAccountKey: (canonicalAccountId: string) => string;
  _failedKey: (canonicalAccountId: string) => string;
  _loadJson: (key: string) => Promise<PlcState | null>;
  _saveJson: (key: string, value: unknown) => Promise<void>;
  _submitPending: (canonicalAccountId: string) => Promise<unknown>;
  _markFailed: (state: PlcState, reason: string) => Promise<unknown>;
  _attemptSubmission: (state: PlcState) => Promise<PlcSubmissionResult>;
  _attemptUpdateSubmission: (state: PlcState) => Promise<PlcSubmissionResult>;
  _updatePendingKey: (did: string) => string;
  _updateFailedKey: (did: string) => string;
  _submitUpdate: (did: string) => Promise<Record<string, unknown>>;
  _submitUpdateLocked: (did: string) => Promise<Record<string, unknown>>;
  _announce: (event: string, payload: Record<string, unknown>) => void;
  broker: { emit: (event: string, payload: unknown) => unknown };
  _decorrelatedJitter: (previousDelayMs: number) => number;
  _reconcile: () => Promise<{ reconciled: number; skipped?: boolean }>;
}
/** A service whose Redis connection is open, as the actions find it once _assertEnabled has passed. */
type EnabledPlcSubmitterServiceThis = PlcSubmitterServiceThis & { redis: Redis };

const { MoleculerError } = moleculer.Errors;

/** A signed did:plc tombstone: exactly { type: 'plc_tombstone', prev, sig } (https://web.plc.directory/spec/v0.1/did-plc). */
function isSignedTombstone(op: PlcSignedOp | null | undefined): boolean {
  return (
    !!op &&
    typeof op === 'object' &&
    op.type === 'plc_tombstone' &&
    Object.keys(op).length === 3 &&
    typeof op.prev === 'string' &&
    op.prev.length > 0 &&
    typeof op.sig === 'string' &&
    op.sig.length > 0
  );
}
const DEFAULT_REDIS_URL = process.env.SEMAPPS_REDIS_CACHE_URL || process.env.REDIS_URL || 'redis://localhost:6379';
const TRUNCATED_ERROR_BODY_BYTES = 256;

export const AtprotoPlcSubmitterService = {
  name: 'atproto-plc-submitter',

  dependencies: ['atproto-plc-builder'],

  settings: {
    enabled: plcSubmissionEnabled(),
    redisUrl: DEFAULT_REDIS_URL,
    plcDirectoryUrl: resolvePlcDirectory(),
    httpTimeoutMs: clampInt(process.env.APODS_ATPROTO_PLC_HTTP_TIMEOUT_MS, 10000, 1000, 120000),
    maxAttempts: clampInt(process.env.APODS_ATPROTO_PLC_MAX_ATTEMPTS, 12, 1, 50),
    baseDelayMs: clampInt(process.env.APODS_ATPROTO_PLC_BASE_DELAY_MS, 1000, 100, 60000),
    maxDelayMs: clampInt(process.env.APODS_ATPROTO_PLC_MAX_DELAY_MS, 5 * 60 * 1000, 1000, 30 * 60 * 1000),
    reconcilerIntervalMs: clampInt(process.env.APODS_ATPROTO_PLC_RECONCILER_INTERVAL_MS, 60000, 5000, 30 * 60 * 1000),
    keyPrefix: process.env.APODS_ATPROTO_PLC_REDIS_KEY_PREFIX || 'plc-submitter:'
  },

  created(this: PlcSubmitterServiceThis) {
    this.redis = null;
    this.reconciler = null;
    this.reconciling = false;
  },

  async started(this: PlcSubmitterServiceThis) {
    if (!this.settings.enabled) {
      this.logger.info('[atproto-plc-submitter] disabled by APODS_ATPROTO_ENABLE_PLC_SUBMISSION=false');
      return;
    }

    this.redis = new Redis(this.settings.redisUrl);
    this.logger.info(
      `[atproto-plc-submitter] enabled directory=${this.settings.plcDirectoryUrl} maxAttempts=${this.settings.maxAttempts}`
    );

    this.reconciler = setInterval(() => {
      this._reconcile().catch((err: unknown) => {
        this.logger.warn(`[atproto-plc-submitter] reconcile failed: ${sanitizeError(err)}`);
      });
    }, this.settings.reconcilerIntervalMs);
    this.reconciler.unref?.();

    setImmediate(() => {
      this._reconcile().catch((err: unknown) => {
        this.logger.warn(`[atproto-plc-submitter] startup reconcile failed: ${sanitizeError(err)}`);
      });
    });
  },

  async stopped(this: PlcSubmitterServiceThis) {
    if (this.reconciler) {
      clearInterval(this.reconciler);
      this.reconciler = null;
    }
    if (this.redis) {
      await this.redis.quit().catch(() => this.redis!.disconnect());
      this.redis = null;
    }
  },

  actions: {
    enqueue: {
      params: {
        canonicalAccountId: { type: 'string', min: 1 },
        did: { type: 'string', pattern: /^did:plc:[a-z2-7]{24}$/ },
        signedOp: { type: 'object' }
      },
      async handler(this: EnabledPlcSubmitterServiceThis, ctx: PlcSubmitterContext) {
        this._assertEnabled();
        const { canonicalAccountId, did, signedOp } = ctx.params;

        const confirmed = await this._loadJson(this._confirmedAccountKey(canonicalAccountId));
        if (confirmed) {
          if (confirmed.did !== did || confirmed.canonicalAccountId !== canonicalAccountId) {
            throw new MoleculerError('Confirmed PLC identity differs from requested operation',
              409, 'ATPROTO_PLC_CONFIRMED_IDENTITY_MISMATCH', { retryable: false });
          }
          return { enqueued: false, alreadyConfirmed: true, alreadyPending: false, did };
        }
        if (await this.redis.exists(this._confirmedKey(did))) {
          throw new MoleculerError('PLC identity confirmation requires account reconciliation',
            409, 'ATPROTO_PLC_CONFIRMED_IDENTITY_MISMATCH', { retryable: false });
        }

        const existingFailed = await this._loadJson(this._failedKey(canonicalAccountId));
        if (existingFailed) {
          throw new MoleculerError(
            'PLC submission has terminal failed state; manual review is required before retrying',
            409,
            'ATPROTO_PLC_FAILED_STATE_EXISTS',
            {
              canonicalAccountId,
              did: existingFailed.did || null,
              failedAt: existingFailed.failedAt || null,
              lastError: existingFailed.lastError || null
            }
          );
        }

        const existingPending = await this._loadJson(this._pendingKey(canonicalAccountId));
        if (existingPending) {
          if (existingPending.did !== did) {
            throw new MoleculerError(
              'Pending PLC submission DID does not match newly built DID; refusing to overwrite state',
              409,
              'ATPROTO_PLC_PENDING_DID_MISMATCH',
              {
                canonicalAccountId,
                pendingDid: existingPending.did,
                newDid: did
              }
            );
          }
          return { enqueued: false, alreadyConfirmed: false, alreadyPending: true, did };
        }

        const now = Date.now();
        const state: PlcState = {
          canonicalAccountId,
          did,
          signedOp,
          attempts: 0,
          firstAttemptAt: null,
          lastAttemptAt: null,
          nextAttemptAt: now,
          lastDelayMs: this.settings.baseDelayMs,
          lastError: null,
          createdAt: new Date(now).toISOString()
        };

        const inserted = await this.redis.set(this._pendingKey(canonicalAccountId), JSON.stringify(state), 'NX');
        if (inserted !== 'OK') {
          const racedPending = await this._loadJson(this._pendingKey(canonicalAccountId));
          if (racedPending && racedPending.did !== did) {
            throw new MoleculerError(
              'Concurrent PLC submission DID does not match newly built DID; refusing to overwrite state',
              409,
              'ATPROTO_PLC_PENDING_DID_MISMATCH',
              {
                canonicalAccountId,
                pendingDid: racedPending.did,
                newDid: did
              }
            );
          }
        }
        return {
          enqueued: inserted === 'OK',
          alreadyConfirmed: false,
          alreadyPending: inserted !== 'OK',
          did
        };
      }
    },

    buildAndEnqueue: {
      params: {
        canonicalAccountId: { type: 'string', min: 1 },
        handle: { type: 'string', min: 1 },
        pdsEndpoint: { type: 'string', min: 1 }
      },
      async handler(this: EnabledPlcSubmitterServiceThis, ctx: PlcSubmitterContext) {
        this._assertEnabled();
        // ECDSA signing may produce different genesis bytes on each call.
        // Preserve the queued operation/DID before attempting another signing
        // RPC, including after a lost submission acknowledgment.
        const pending = await this._loadJson(this._pendingKey(ctx.params.canonicalAccountId));
        if (pending) {
          const op = pending.signedOp;
          if (pending.canonicalAccountId !== ctx.params.canonicalAccountId ||
              op?.type !== 'plc_operation' || op.prev !== null ||
              typeof op.sig !== 'string' || !op.sig ||
              !/^did:plc:[a-z2-7]{24}$/.test(pending.did || '') ||
              op.alsoKnownAs?.length !== 1 || op.alsoKnownAs[0] !== `at://${ctx.params.handle}` ||
              op.services?.atproto_pds?.endpoint !== ctx.params.pdsEndpoint.replace(/\/+$/, '')) {
            throw new MoleculerError('Pending PLC identity differs from requested operation',
              409, 'ATPROTO_PLC_PENDING_INTENT_MISMATCH', { retryable: false });
          }
          const encoded = (await ctx.call('atproto-plc-builder.encodeCanonicalCbor', { value: op })) as string;
          return { enqueued: false, alreadyConfirmed: false, alreadyPending: true,
            did: pending.did, signedOpCborBase64: encoded };
        }
        if (await this._loadJson(this._confirmedAccountKey(ctx.params.canonicalAccountId)) ||
            await this._loadJson(this._failedKey(ctx.params.canonicalAccountId))) {
          throw new MoleculerError('Existing PLC identity requires reconciliation before rebuilding',
            409, 'ATPROTO_PLC_EXISTING_IDENTITY_REBUILD_REFUSED', { retryable: false });
        }
        const built = (await ctx.call('atproto-plc-builder.buildAndSign', ctx.params)) as BuiltOperation;
        const result = (await ctx.call('atproto-plc-submitter.enqueue', {
          canonicalAccountId: ctx.params.canonicalAccountId,
          did: built.did,
          signedOp: built.signedOp
        })) as Record<string, unknown>;
        return { ...result, did: built.did, signedOpCborBase64: built.signedOpCborBase64 };
      }
    },

    /**
     * Queue a signed PLC update operation. One update per DID is in flight at a time: a different operation for a
     * DID with one pending is refused (it would fork the DID's history), the same operation again is a no-op.
     */
    enqueueUpdate: {
      params: {
        canonicalAccountId: { type: 'string', min: 1 },
        did: { type: 'string', pattern: /^did:plc:[a-z2-7]{24}$/ },
        signedOp: { type: 'object' },
        transition: { type: 'object' }
      },
      async handler(this: EnabledPlcSubmitterServiceThis, ctx: PlcSubmitterContext) {
        this._assertEnabled();
        const { canonicalAccountId, did, signedOp, transition } = ctx.params;
        // A tombstone (exactly type, prev and sig) is queued only as the operator's staging DID retirement
        // (lib/atproto-staging-did-retirement.mts); the signer is what admits it, this only keeps the two apart.
        const tombstone = isSignedTombstone(signedOp);
        if (
          (signedOp?.type !== 'plc_operation' && !tombstone) ||
          typeof signedOp.prev !== 'string' ||
          typeof signedOp.sig !== 'string' ||
          tombstone !== (transition?.kind === 'tombstone')
        ) {
          throw new MoleculerError('Not a signed PLC update operation', 400, 'ATPROTO_PLC_UPDATE_INVALID');
        }
        let opCid: string;
        try {
          opCid = plcOperationCid(signedOp);
        } catch {
          throw new MoleculerError('Not a signed PLC update operation', 400, 'ATPROTO_PLC_UPDATE_INVALID');
        }
        const now = Date.now();
        const state: PlcState = {
          canonicalAccountId,
          did,
          signedOp,
          opCid,
          transition: transition as PlcTransitionSummary,
          attempts: 0,
          firstAttemptAt: null,
          lastAttemptAt: null,
          nextAttemptAt: now,
          lastDelayMs: this.settings.baseDelayMs,
          lastError: null,
          createdAt: new Date(now).toISOString()
        };
        const inserted = await this.redis.set(this._updatePendingKey(did), JSON.stringify(state), 'NX');
        if (inserted !== 'OK') {
          const pending = await this._loadJson(this._updatePendingKey(did));
          if (pending && pending.opCid !== opCid) {
            throw new MoleculerError(
              'Another PLC update for this DID is still being submitted',
              409,
              'ATPROTO_PLC_UPDATE_IN_FLIGHT',
              { did, pendingOpCid: pending.opCid || null, retryable: true }
            );
          }
          return { enqueued: false, alreadyPending: true, did, opCid };
        }
        await this.redis.del(this._updateFailedKey(did));
        return { enqueued: true, alreadyPending: false, did, opCid };
      }
    },

    submitUpdate: {
      params: {
        did: { type: 'string', pattern: /^did:plc:[a-z2-7]{24}$/ }
      },
      async handler(this: EnabledPlcSubmitterServiceThis, ctx: PlcSubmitterContext) {
        this._assertEnabled();
        return this._submitUpdate(ctx.params.did);
      }
    },

    getUpdateStatus: {
      params: {
        did: { type: 'string', pattern: /^did:plc:[a-z2-7]{24}$/ }
      },
      async handler(this: EnabledPlcSubmitterServiceThis, ctx: PlcSubmitterContext) {
        this._assertEnabled();
        const pending = await this._loadJson(this._updatePendingKey(ctx.params.did));
        const failed = await this._loadJson(this._updateFailedKey(ctx.params.did));
        return {
          pending: pending ? redactState(pending) : null,
          lastFailed: failed || null
        };
      }
    },

    submit: {
      params: {
        canonicalAccountId: { type: 'string', min: 1 }
      },
      async handler(this: EnabledPlcSubmitterServiceThis, ctx: PlcSubmitterContext) {
        this._assertEnabled();
        return this._submitPending(ctx.params.canonicalAccountId);
      }
    },

    getStatus: {
      params: {
        canonicalAccountId: { type: 'string', min: 1 },
        did: { type: 'string', optional: true }
      },
      async handler(this: EnabledPlcSubmitterServiceThis, ctx: PlcSubmitterContext) {
        this._assertEnabled();
        const { canonicalAccountId, did } = ctx.params;
        const pending = await this._loadJson(this._pendingKey(canonicalAccountId));
        const failed = await this._loadJson(this._failedKey(canonicalAccountId));
        const confirmedByDid = did ? await this.redis.get(this._confirmedKey(did)) : null;
        const confirmedByAccount = await this._loadJson(this._confirmedAccountKey(canonicalAccountId));
        return {
          status:
            confirmedByDid || confirmedByAccount ? 'confirmed' : failed ? 'failed' : pending ? 'pending' : 'missing',
          pending: pending ? redactState(pending) : null,
          failed,
          confirmed: confirmedByAccount || null,
          confirmedAt: confirmedByDid || confirmedByAccount?.confirmedAt || null
        };
      }
    },

    reconcile: {
      async handler(this: PlcSubmitterServiceThis) {
        this._assertEnabled();
        return this._reconcile();
      }
    }
  },

  methods: {
    _assertEnabled(this: PlcSubmitterServiceThis) {
      if (!this.settings.enabled || !this.redis) {
        throw new MoleculerError(
          'PLC submission is turned off (APODS_ATPROTO_ENABLE_PLC_SUBMISSION=false).',
          503,
          'ATPROTO_PLC_SUBMISSION_DISABLED'
        );
      }
    },

    _updatePendingKey(this: PlcSubmitterServiceThis, did: string) {
      return `${this.settings.keyPrefix}update-pending:${did}`;
    },

    _updateFailedKey(this: PlcSubmitterServiceThis, did: string) {
      return `${this.settings.keyPrefix}update-failed:${did}`;
    },

    _announce(this: PlcSubmitterServiceThis, event: string, payload: Record<string, unknown>) {
      try {
        this.broker.emit(event, payload);
      } catch (err) {
        this.logger.warn(`[atproto-plc-submitter] could not announce ${event}: ${sanitizeError(err)}`);
      }
    },

    /**
     * One submit per DID at a time (the immediate submit and the reconciler can meet): the loser answers pending and
     * the winner's outcome is announced once.
     */
    async _submitUpdate(this: EnabledPlcSubmitterServiceThis, did: string) {
      const lockKey = `${this.settings.keyPrefix}update-lock:${did}`;
      const token = `${process.pid}:${Date.now()}:${Math.random().toString(36).slice(2)}`;
      const ttlMs = this.settings.httpTimeoutMs * 3 + 5000;
      const locked = await this.redis.set(lockKey, token, 'PX', ttlMs, 'NX');
      if (!locked) {
        const pending = await this._loadJson(this._updatePendingKey(did));
        return { status: 'pending', did, ...(pending ? { opCid: pending.opCid, attempts: pending.attempts } : {}) };
      }
      try {
        return await this._submitUpdateLocked(did);
      } finally {
        if ((await this.redis.get(lockKey)) === token) await this.redis.del(lockKey);
      }
    },

    async _submitUpdateLocked(this: EnabledPlcSubmitterServiceThis, did: string) {
      const state = await this._loadJson(this._updatePendingKey(did));
      if (!state) {
        const failed = await this._loadJson(this._updateFailedKey(did));
        return failed ? { status: 'failed', did, opCid: failed.opCid, lastError: failed.lastError } : { status: 'missing', did };
      }
      const now = Date.now();
      if (state.nextAttemptAt && state.nextAttemptAt > now) {
        return { status: 'pending', did, opCid: state.opCid, nextAttemptAt: state.nextAttemptAt };
      }
      const summary = {
        canonicalAccountId: state.canonicalAccountId,
        did,
        kind: state.transition?.kind || 'update',
        transition: state.transition || null,
        opCid: state.opCid
      };
      const fail = async (reason: string) => {
        const failed = { ...redactState(state), status: 'failed', failedAt: new Date().toISOString(), lastError: reason };
        await this._saveJson(this._updateFailedKey(did), failed);
        await this.redis.del(this._updatePendingKey(did));
        this.logger.error(`[atproto-plc-submitter] update failed ${did}: ${reason}`);
        this._announce('atproto-plc.operation-failed', { ...summary, reason, failedAt: failed.failedAt });
        return { status: 'failed', did, opCid: state.opCid, attempts: state.attempts, lastError: reason };
      };
      const confirm = async (attempts: number) => {
        const confirmedAt = new Date().toISOString();
        await this.redis.del(this._updatePendingKey(did));
        this._announce('atproto-plc.operation-confirmed', { ...summary, confirmedAt });
        return { status: 'confirmed', did, opCid: state.opCid, attempts, confirmedAt };
      };
      if (state.attempts >= this.settings.maxAttempts) {
        // A POST whose answer was lost may still have committed: read the log once before giving up.
        const seen = await readPlcUpdateState({
          directory: this.settings.plcDirectoryUrl,
          did,
          signedOp: state.signedOp,
          timeoutMs: this.settings.httpTimeoutMs
        });
        if (seen === 'confirmed') return confirm(state.attempts);
        if (seen === 'nullified') return fail('PLC_UPDATE_NULLIFIED');
        return fail(`exhausted ${this.settings.maxAttempts} attempts`);
      }

      const nextState: PlcState = {
        ...state,
        attempts: state.attempts + 1,
        firstAttemptAt: state.firstAttemptAt || new Date(now).toISOString(),
        lastAttemptAt: new Date(now).toISOString()
      };
      await this._saveJson(this._updatePendingKey(did), nextState);

      const result = await this._attemptUpdateSubmission(nextState);
      if (result.kind === 'confirmed') return confirm(nextState.attempts);
      if (result.kind === 'failed') return fail(result.error);

      const delayMs = this._decorrelatedJitter(nextState.lastDelayMs || this.settings.baseDelayMs);
      const retryState = { ...nextState, lastDelayMs: delayMs, nextAttemptAt: Date.now() + delayMs, lastError: result.error };
      await this._saveJson(this._updatePendingKey(did), retryState);
      return {
        status: 'pending',
        did,
        opCid: state.opCid,
        attempts: retryState.attempts,
        nextAttemptAt: retryState.nextAttemptAt,
        lastError: retryState.lastError
      };
    },

    async _attemptUpdateSubmission(this: PlcSubmitterServiceThis, state: PlcState) {
      return submitPlcUpdate({
        directory: this.settings.plcDirectoryUrl,
        did: state.did,
        signedOp: state.signedOp,
        timeoutMs: this.settings.httpTimeoutMs
      });
    },

    _pendingKey(this: PlcSubmitterServiceThis, canonicalAccountId: string) {
      return `${this.settings.keyPrefix}pending:${canonicalAccountId}`;
    },

    _confirmedKey(this: PlcSubmitterServiceThis, did: string) {
      return `${this.settings.keyPrefix}confirmed:${did}`;
    },

    _confirmedAccountKey(this: PlcSubmitterServiceThis, canonicalAccountId: string) {
      return `${this.settings.keyPrefix}confirmed-account:${canonicalAccountId}`;
    },

    _failedKey(this: PlcSubmitterServiceThis, canonicalAccountId: string) {
      return `${this.settings.keyPrefix}failed:${canonicalAccountId}`;
    },

    async _loadJson(this: EnabledPlcSubmitterServiceThis, key: string): Promise<PlcState | null> {
      const raw = await this.redis.get(key);
      if (raw === null) return null;
      try {
        const state = JSON.parse(raw);
        if (!state || typeof state !== 'object' || Array.isArray(state)) throw new Error();
        return state;
      } catch {
        // Corrupt state is an uncertain identity outcome, not an absent
        // reservation. Keep it for reconciliation instead of allowing another
        // operation to be enqueued under the same account.
        throw new MoleculerError(
          'PLC submission state requires reconciliation',
          503, 'ATPROTO_PLC_STATE_CORRUPT', { retryable: false }
        );
      }
    },

    async _saveJson(this: EnabledPlcSubmitterServiceThis, key: string, value: unknown) {
      await this.redis.set(key, JSON.stringify(value));
    },

    async _submitPending(this: EnabledPlcSubmitterServiceThis, canonicalAccountId: string) {
      const confirmed = await this._loadJson(this._confirmedAccountKey(canonicalAccountId));
      if (confirmed) {
        return {
          status: 'confirmed',
          did: confirmed.did,
          attempts: confirmed.attempts || 0,
          confirmedAt: confirmed.confirmedAt
        };
      }

      const state = await this._loadJson(this._pendingKey(canonicalAccountId));
      if (!state) {
        const failed = await this._loadJson(this._failedKey(canonicalAccountId));
        if (failed) return { status: 'failed', state: failed };
        return { status: 'missing', canonicalAccountId };
      }

      const now = Date.now();
      if (state.nextAttemptAt && state.nextAttemptAt > now) {
        return { status: 'pending', nextAttemptAt: state.nextAttemptAt, state: redactState(state) };
      }

      if (state.attempts >= this.settings.maxAttempts) {
        return this._markFailed(state, `exhausted ${this.settings.maxAttempts} attempts`);
      }

      const nextState: PlcState = {
        ...state,
        attempts: state.attempts + 1,
        firstAttemptAt: state.firstAttemptAt || new Date(now).toISOString(),
        lastAttemptAt: new Date(now).toISOString()
      };
      await this._saveJson(this._pendingKey(canonicalAccountId), nextState);

      const result = await this._attemptSubmission(nextState);
      if (result.kind === 'confirmed') {
        const confirmedAt = new Date().toISOString();
        await this.redis.set(this._confirmedKey(nextState.did), confirmedAt);
        await this._saveJson(this._confirmedAccountKey(canonicalAccountId), {
          canonicalAccountId,
          did: nextState.did,
          attempts: nextState.attempts,
          confirmedAt
        });
        await this.redis.del(this._pendingKey(canonicalAccountId));
        this._announce('atproto-plc.operation-confirmed', {
          canonicalAccountId,
          did: nextState.did,
          kind: 'genesis',
          opCid: nextState.signedOp ? plcOperationCid(nextState.signedOp) : null,
          confirmedAt
        });
        return { status: 'confirmed', did: nextState.did, attempts: nextState.attempts };
      }

      if (result.kind === 'failed') {
        return this._markFailed(nextState, result.error);
      }

      const delayMs = this._decorrelatedJitter(nextState.lastDelayMs || this.settings.baseDelayMs);
      const retryState = {
        ...nextState,
        lastDelayMs: delayMs,
        nextAttemptAt: Date.now() + delayMs,
        lastError: result.error
      };
      await this._saveJson(this._pendingKey(canonicalAccountId), retryState);
      return {
        status: 'pending',
        did: retryState.did,
        attempts: retryState.attempts,
        nextAttemptAt: retryState.nextAttemptAt,
        lastError: retryState.lastError
      };
    },

    async _markFailed(this: EnabledPlcSubmitterServiceThis, state: PlcState, reason: string) {
      const failed = {
        ...redactState(state),
        status: 'failed',
        failedAt: new Date().toISOString(),
        lastError: reason
      };
      await this._saveJson(this._failedKey(state.canonicalAccountId), failed);
      await this.redis.del(this._pendingKey(state.canonicalAccountId));
      this.logger.error(`[atproto-plc-submitter] failed ${state.did}: ${reason}`);
      this._announce('atproto-plc.operation-failed', {
        canonicalAccountId: state.canonicalAccountId,
        did: state.did,
        kind: 'genesis',
        opCid: state.signedOp ? plcOperationCid(state.signedOp) : null,
        reason,
        failedAt: failed.failedAt
      });
      return { status: 'failed', did: state.did, attempts: state.attempts, lastError: reason };
    },

    async _attemptSubmission(this: PlcSubmitterServiceThis, state: PlcState) {
      return submitPlcGenesis({
        directory: this.settings.plcDirectoryUrl,
        did: state.did,
        signedOp: state.signedOp,
        timeoutMs: this.settings.httpTimeoutMs
      });
    },

    _decorrelatedJitter(this: PlcSubmitterServiceThis, previousDelayMs: number) {
      const lower = this.settings.baseDelayMs;
      const upper = Math.max(lower, previousDelayMs) * 3;
      return Math.min(this.settings.maxDelayMs, Math.floor(lower + Math.random() * (upper - lower)));
    },

    async _reconcile(this: EnabledPlcSubmitterServiceThis) {
      if (this.reconciling) return { reconciled: 0, skipped: true };
      this.reconciling = true;
      let cursor = '0';
      let reconciled = 0;
      try {
        do {
          const [nextCursor, keys] = await this.redis.scan(
            cursor,
            'MATCH',
            `${this.settings.keyPrefix}pending:*`,
            'COUNT',
            100
          );
          cursor = nextCursor;
          for (const key of keys) {
            const state = await this._loadJson(key);
            if (!state || state.nextAttemptAt > Date.now()) continue;
            try {
              await this._submitPending(state.canonicalAccountId);
              reconciled += 1;
            } catch (err) {
              this.logger.warn(`[atproto-plc-submitter] reconcile item failed: ${sanitizeError(err)}`);
            }
          }
        } while (cursor !== '0');
        do {
          const [nextCursor, keys] = await this.redis.scan(
            cursor,
            'MATCH',
            `${this.settings.keyPrefix}update-pending:*`,
            'COUNT',
            100
          );
          cursor = nextCursor;
          for (const key of keys) {
            const state = await this._loadJson(key);
            if (!state || state.nextAttemptAt > Date.now()) continue;
            try {
              await this._submitUpdate(state.did);
              reconciled += 1;
            } catch (err) {
              this.logger.warn(`[atproto-plc-submitter] reconcile update failed: ${sanitizeError(err)}`);
            }
          }
        } while (cursor !== '0');
        return { reconciled };
      } finally {
        this.reconciling = false;
      }
    }
  }
};

function sanitizeError(error: unknown) {
  const err = error as { name?: unknown; code?: unknown; message?: unknown } | null | undefined;
  if (!err) return 'unknown error';
  if (err.name === 'AbortError') return 'request timed out';
  if (err.code)
    return redactSensitiveText(`${err.code}: ${err.message || 'request failed'}`).slice(0, TRUNCATED_ERROR_BODY_BYTES);
  return redactSensitiveText(String(err.message || err)).slice(0, TRUNCATED_ERROR_BODY_BYTES);
}

function redactSensitiveText(text: unknown) {
  return String(text || '')
    .replace(/("sig"\s*:\s*")[^"]+(")/gi, '$1<redacted>$2')
    .replace(/("rotationKeys"\s*:\s*)\[[^\]]*\]/gi, '$1["<redacted>"]');
}

function redactState(state: PlcState) {
  if (!state) return state;
  const { signedOp, ...rest } = state;
  return {
    ...rest,
    signedOpPresent: Boolean(signedOp)
  };
}

function clampInt(value: string | undefined, fallback: number, min: number, max: number) {
  const parsed = Number.parseInt(String(value || ''), 10);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.max(min, Math.min(max, parsed));
}

// Moleculer's service loader reads the default export.
export default AtprotoPlcSubmitterService;
