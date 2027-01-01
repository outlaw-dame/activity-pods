/**
 * FEP-7628 "Move actor" — account migration compatible with Mastodon and GoToSocial.
 *
 * Receiving side (someone moves *to* this pod):
 *   POST /api/fediverse-move/aliases          { alias }  add an old account to alsoKnownAs
 *   POST /api/fediverse-move/aliases/remove   { alias }  remove it again
 *   The person then presses "Move followers" on their old server, which sends a
 *   Move to their followers; the followers' servers check this pod's alsoKnownAs.
 *
 * Sending side (this pod moves out):
 *   POST /api/fediverse-move/move             { target } set movedTo, send Move + Update
 *   POST /api/fediverse-move/move/cancel                 clear movedTo, send Update
 *   GET  /api/fediverse-move/status                      aliases, movedTo, cooldown
 *
 * Inbound Move (an actor followed by a local pod moves):
 *   The inbox only accepts activities whose actor is the HTTP-signature signer
 *   (activitypub.inbox.post / v6-inbox-receiver / internal bridge). Here we also
 *   require actor === object, fetch the target fresh and require its alsoKnownAs
 *   to list the moved actor, then Follow the target and Undo the old Follow.
 */

import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import fetch from 'node-fetch';
import moleculer from 'moleculer';
import QueueService from 'moleculer-bull';
import { ActivitiesHandlerMixin } from '@semapps/activitypub';
import { assertSafeTarget, guardedAgent } from '../utils/oauth-http.mts';
import { retryWithBackoff } from '../utils/backoff.mts';
import { serverBlocks } from '../utils/server-blocks.mts';
import { enforceUserRateLimit } from '../utils/user-rate-limit.mts';
import {
  AS_ALSO_KNOWN_AS,
  AS_MOVED_TO,
  FEP_7628_NAMESPACE,
  MAX_ALIASES,
  idOf,
  normalizeHttpIri,
  isMoveActivity,
  isActorDocument,
  extractAliases,
  extractMovedTo,
  blockedCollectionOf,
  isRequestTimeout,
  isTransientError,
  isTransientLocalError,
  parseAccountHandle,
  extractActivityPubHref,
  validateInboundMove,
  verifyTargetAliases,
  evaluateMoveCooldown,
  buildLastMoveQuery,
  buildMoveLookupQuery,
  buildBlockLookupQuery,
  buildFollowLookupQuery,
  type AccountHandle
} from '../utils/fediverse-move.mts';

const { MoleculerError } = moleculer.Errors;

/** A JSON-LD document (an actor, an activity), as read from the network or a local action. */
type JsonDocument = Record<string, unknown>;
/** A SPARQL SELECT answer row, as triplestore.query answers it. */
type SparqlRow = Record<string, { value: string } | undefined>;
/** The parts of a Moleculer Context, or of the broker (retries), that the methods use. */
interface FediverseMoveCaller {
  call: <T = unknown>(action: string, params?: object, opts?: object) => Promise<T>;
}
/** The parts of a Moleculer Context the actions use. */
interface FediverseMoveContext extends FediverseMoveCaller {
  params: { alias: string; target: string; identifier: string; url: string; signAs?: string };
  meta: { webId?: string };
}
interface FediverseMoveLogger {
  info: (message: string, details?: Record<string, unknown>) => void;
  warn: (message: string, details?: Record<string, unknown>) => void;
  error: (message: string, details?: Record<string, unknown>) => void;
  debug: (message: string, details?: Record<string, unknown>) => void;
}
interface FediverseMoveSettings {
  baseUrl: string;
  allowInsecureTargets: boolean;
  requestTimeoutMs: number;
  maxResponseBytes: number;
  maxRedirects: number;
  fetchRetries: number;
  verificationCacheTtlMs: number;
  failedVerificationTtlMs: number;
  inboundRateLimit: { windowMs: number; max: number };
  inboundRetry: { maxAttempts: number; baseDelayMs: number; maxDelayMs: number; maxPending: number };
  processedTtlMs: number;
  maxTrackedEntries: number;
}
/** An error from resolving or fetching a remote account, or any other error, as publicCodeOf reads it. */
interface ResolveErrorLike {
  publicCode?: ResolveErrorCode;
  code?: unknown;
  reason?: unknown;
  message?: string;
}
type ResolveErrorCode = 'invalid_target' | 'target_unreachable' | 'not_an_actor';
/** A Move activity, as received or as rebuilt for a retry. */
interface InboundActivity {
  id?: unknown;
  '@id'?: unknown;
  [key: string]: unknown;
}
/** The Move a retry applies again (built by handleInboundMove). */
interface RetryMove extends InboundActivity {
  id: string | null;
  type: 'Move';
  actor: string;
  object: string;
  target: string;
}
interface RetryPayload {
  recipientUri: string;
  attempt: number;
  move: RetryMove;
}
/** What handleInboundMove answers, for tests and logs. */
interface InboundMoveResult {
  status: string;
  reason?: string;
  followed?: boolean;
  transient?: boolean;
  retryInMs?: number | null;
}
/** The verdict on a Move target: verifyTargetAliases's, or a fetch failure or the rate limit. */
interface TargetVerdict {
  ok: boolean;
  reason?: string;
  transient?: boolean;
}
/** See getBlockState. */
interface BlockState {
  blocked?: boolean;
  reason?: string;
  unknown?: boolean;
  transient?: boolean;
}
interface OutboundOperation {
  kind: 'move' | 'cancel';
  target?: string;
}
interface FetchJsonOptions {
  accept?: string;
  signAs?: string;
}
/** Local RDF/JS terms (see namedNode and triple). */
interface RdfTerm {
  termType: string;
  value: string;
  equals(other: RdfTerm | null | undefined): boolean;
}
interface RdfQuad extends RdfTerm {
  subject: RdfTerm;
  predicate: RdfTerm;
  object: RdfTerm;
  graph: RdfTerm;
}
type Quad = ReturnType<typeof triple>;
/** The service: its settings, the state created() sets up, the mixins' members and the methods. */
interface FediverseMoveServiceThis {
  settings: FediverseMoveSettings;
  logger: FediverseMoveLogger;
  broker: FediverseMoveCaller;
  verifiedTargets: BoundedTtlMap<TargetVerdict>;
  verificationAttempts: BoundedTtlMap<number>;
  processedMoves: BoundedTtlMap<{ targetUri: string; status: string }>;
  inFlight: Map<string, Promise<unknown>>;
  serialLocks: Map<string, Promise<undefined>>;
  outboundInFlight: Map<string, OutboundOperation & { promise: Promise<unknown> }>;
  pendingRetries: Map<string, ReturnType<typeof setTimeout>>;
  /** From the Bull mixin, when a queue is configured. */
  createJob?: (queueName: string, jobName: string, payload: RetryPayload, opts: object) => Promise<unknown>;
  requireWebId(ctx: FediverseMoveContext): string;
  isLocalUri(uri: unknown): boolean;
  withLock<R>(key: string, fn: () => R | Promise<R>): Promise<R>;
  withSerialLock<R>(key: string, fn: () => R | Promise<R>): Promise<R>;
  runOutbound<R>(webId: string, operation: OutboundOperation, fn: () => R | Promise<R>): Promise<R>;
  publicResolveError(error: unknown, identifier: unknown, type: string): InstanceType<typeof MoleculerError>;
  getLocalActor(ctx: FediverseMoveCaller, actorUri: string): Promise<{ actor: JsonDocument; dataset: string }>;
  patchActor(
    ctx: FediverseMoveCaller,
    actorUri: string,
    dataset: string,
    triples: { add?: Quad[]; remove?: Quad[] }
  ): Promise<void>;
  announceActorUpdate(ctx: FediverseMoveCaller, actor: JsonDocument): Promise<void>;
  getLastMoveAt(ctx: FediverseMoveCaller, actor: JsonDocument, dataset: string): Promise<string | null>;
  performOutboundMove(
    ctx: FediverseMoveCaller,
    webId: string,
    targetInput: string
  ): Promise<{ movedTo: string; moveActivity: string | null }>;
  removeStoredMoves(
    ctx: FediverseMoveCaller,
    actor: JsonDocument,
    targetUri: string,
    dataset: string,
    sinceMs: number
  ): Promise<void>;
  handleInboundMove(
    ctx: FediverseMoveCaller,
    activity: InboundActivity,
    recipientUri: string,
    options?: { attempt?: number }
  ): Promise<InboundMoveResult>;
  attachRetry(result: InboundMoveResult, move: RetryMove, recipientUri: string, attempt: number): InboundMoveResult;
  retryDelayMs(attempt: number): number;
  scheduleInboundRetry(move: RetryMove, recipientUri: string, attempt: number): { delayMs: number | null } | null;
  runInboundRetry(payload: RetryPayload): Promise<InboundMoveResult>;
  verifyInboundTarget(
    ctx: FediverseMoveCaller,
    oldActor: string,
    targetUri: string,
    signAs: string
  ): Promise<TargetVerdict>;
  migrateFollow(
    ctx: FediverseMoveCaller,
    recipientUri: string,
    oldActor: string,
    targetUri: string
  ): Promise<InboundMoveResult>;
  hasPendingFollow(ctx: FediverseMoveCaller, outbox: unknown, followedUri: unknown, dataset: string): Promise<boolean>;
  isFollowing(ctx: FediverseMoveCaller, follower: string, following: string, dataset: string): Promise<boolean>;
  getBlockState(
    ctx: FediverseMoveCaller,
    recipient: JsonDocument,
    recipientUri: string,
    targetUri: string,
    dataset: string
  ): Promise<BlockState>;
  findFollowActivity(
    ctx: FediverseMoveCaller,
    outbox: unknown,
    followedUri: unknown,
    dataset: string
  ): Promise<string | null>;
  resolveActorIdentifier(
    ctx: FediverseMoveCaller,
    identifier: unknown,
    signAs?: string
  ): Promise<{ actorUri: string; actor: JsonDocument }>;
  webfinger(ctx: FediverseMoveCaller, handle: AccountHandle): Promise<string>;
  fetchActorDocument(ctx: FediverseMoveCaller, actorUri: string, signAs?: string): Promise<JsonDocument>;
  safeFetchJson(ctx: FediverseMoveCaller, url: string, options?: FetchJsonOptions): Promise<unknown>;
  safeFetchJsonOnce(ctx: FediverseMoveCaller, url: string, options: FetchJsonOptions): Promise<unknown>;
  assertFetchable(url: string): Promise<void>;
}

// middlewares/trust-evaluator.mts is read with require(), as before.
const require = createRequire(import.meta.url);
const { findActorDomainBlock } = require('../middlewares/trust-evaluator.mts') as {
  findActorDomainBlock: (
    ctx: FediverseMoveCaller,
    webId: string,
    actorUri: string,
    options: { strict: boolean }
  ) => Promise<unknown>;
};

const AS_PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';
const ACTIVITY_ACCEPT =
  'application/activity+json, application/ld+json; profile="https://www.w3.org/ns/activitystreams"';
const JRD_ACCEPT = 'application/jrd+json, application/json';
const USER_AGENT = 'ActivityPods (FEP-7628 account move)';
const RETRY_QUEUE = 'fediverseMoveRetry';
// Same setting as CONFIG.QUEUE_SERVICE_URL (config/config.js), read directly so
// this module loads without the full configuration.
const QUEUE_SERVICE_URL = process.env.SEMAPPS_QUEUE_SERVICE_URL;

// Local RDF/JS terms, as in activitypub-blocked-collection.service.mts.
const DEFAULT_GRAPH = {
  termType: 'DefaultGraph',
  value: '',
  equals(other: RdfTerm | null | undefined) {
    return Boolean(other) && other!.termType === 'DefaultGraph';
  }
};

const namedNode = (value: string): RdfTerm => ({
  termType: 'NamedNode',
  value,
  equals(other: RdfTerm | null | undefined) {
    return Boolean(other) && other!.termType === 'NamedNode' && other!.value === value;
  }
});

const triple = (subject: string, predicate: string, object: string) => ({
  termType: 'Quad',
  subject: namedNode(subject),
  predicate: namedNode(predicate),
  object: namedNode(object),
  graph: DEFAULT_GRAPH,
  value: '',
  equals(other: RdfQuad | null | undefined) {
    return (
      Boolean(other) &&
      other!.termType === 'Quad' &&
      this.subject.equals(other!.subject) &&
      this.predicate.equals(other!.predicate) &&
      this.object.equals(other!.object) &&
      this.graph.equals(other!.graph)
    );
  }
});

/**
 * Errors from resolving or fetching a remote account carry one of these codes;
 * clients only ever see the code and a fixed message, never the upstream text.
 *   invalid_target      not an https actor URI or @user@host handle, or an IP address
 *   target_unreachable  DNS, connection, HTTP or private-network failure
 *   not_an_actor        the document is not an ActivityPub actor for that URI
 */
const RESOLVE_ERROR_MESSAGES: Record<ResolveErrorCode, string> = {
  invalid_target: 'Enter an https:// profile address or an @user@server account address',
  target_unreachable: 'Could not reach an ActivityPub account at that address',
  not_an_actor: 'That address is not an ActivityPub account'
};

const resolveError = (publicCode: ResolveErrorCode, message: string) =>
  Object.assign(new Error(message), { publicCode });

const publicCodeOf = (error: ResolveErrorLike | null | undefined): ResolveErrorCode => {
  if (error?.publicCode && RESOLVE_ERROR_MESSAGES[error.publicCode]) return error.publicCode;
  if (error?.code === 'UNSAFE_TARGET') {
    // A name that resolves to a private address looks like any unreachable
    // name to the client, so the endpoint cannot be used to probe internal DNS.
    return error.reason === 'private_address' ? 'target_unreachable' : 'invalid_target';
  }
  return 'target_unreachable';
};

const hostForLog = (value: unknown) => {
  try {
    return new URL(String(value)).host;
  } catch {
    const handle = parseAccountHandle(String(value || ''));
    return handle ? handle.domain : null;
  }
};

const hashKey = (value: string) => crypto.createHash('sha256').update(value).digest('hex').slice(0, 32);

/**
 * Small insertion-ordered map with per-entry expiry and a hard size cap, used
 * for dedupe markers and rate-limit windows so memory stays bounded.
 */
class BoundedTtlMap<V> {
  declare maxEntries: number;
  declare entries: Map<string, { value: V; expiresAt: number }>;

  constructor(maxEntries: number) {
    this.maxEntries = maxEntries;
    this.entries = new Map();
  }

  get(key: string, now: number = Date.now()) {
    const entry = this.entries.get(key);
    if (!entry) return undefined;
    if (entry.expiresAt <= now) {
      this.entries.delete(key);
      return undefined;
    }
    return entry.value;
  }

  set(key: string, value: V, ttlMs: number, now: number = Date.now()) {
    this.entries.delete(key);
    this.entries.set(key, { value, expiresAt: now + ttlMs });
    while (this.entries.size > this.maxEntries) {
      this.entries.delete(this.entries.keys().next().value as string);
    }
  }

  /** Adds one to a counter whose window starts with its first increment. */
  increment(this: BoundedTtlMap<number>, key: string, ttlMs: number, now: number = Date.now()) {
    const entry = this.entries.get(key);
    if (entry && entry.expiresAt > now) {
      entry.value += 1;
      return entry.value;
    }
    this.set(key, 1, ttlMs, now);
    return 1;
  }

  delete(key: string) {
    this.entries.delete(key);
  }
}

export const FediverseMoveService = {
  name: 'fediverse-move',
  // The Bull queue (when configured) carries delayed retries of inbound Moves
  // across restarts; without it they are kept in memory (see scheduleInboundRetry).
  mixins: [ActivitiesHandlerMixin, ...(QUEUE_SERVICE_URL ? [QueueService(QUEUE_SERVICE_URL)] : [])],
  dependencies: ['api', 'ldp.resource', 'ontologies', 'activitypub.outbox', 'activitypub.follow'],

  settings: {
    baseUrl: process.env.SEMAPPS_HOME_URL || '',
    // Development only: permits http:// and private-network targets (local multi-pod testing).
    allowInsecureTargets: process.env.FEDIVERSE_MOVE_ALLOW_INSECURE_TARGETS === 'true',
    requestTimeoutMs: 8000,
    maxResponseBytes: 512 * 1024,
    maxRedirects: 3,
    fetchRetries: 2,
    // A positive target verification is reused for this long by every recipient.
    verificationCacheTtlMs: 10 * 60 * 1000,
    // A failed one (unreachable target, missing alias) is reused briefly, so the
    // other local recipients of the same Move do not each refetch the target.
    failedVerificationTtlMs: 60 * 1000,
    // Target fetches allowed per (moved actor, target) per window. Fetches that
    // fail transiently (time-out, 5xx, 429) do not count.
    inboundRateLimit: { windowMs: 60 * 60 * 1000, max: 5 },
    // Recipients whose Move could not be verified yet (target unreachable for
    // now, or rate limited) are retried later with exponential backoff.
    inboundRetry: { maxAttempts: 5, baseDelayMs: 10 * 60 * 1000, maxDelayMs: 6 * 60 * 60 * 1000, maxPending: 1000 },
    // A processed (recipient, moved actor) pair is ignored for this long.
    processedTtlMs: 7 * 24 * 60 * 60 * 1000,
    maxTrackedEntries: 10000
  },

  created(this: FediverseMoveServiceThis) {
    this.verifiedTargets = new BoundedTtlMap(this.settings.maxTrackedEntries);
    this.verificationAttempts = new BoundedTtlMap(this.settings.maxTrackedEntries);
    this.processedMoves = new BoundedTtlMap(this.settings.maxTrackedEntries);
    this.inFlight = new Map();
    this.serialLocks = new Map();
    this.outboundInFlight = new Map();
    this.pendingRetries = new Map();
  },

  stopped(this: FediverseMoveServiceThis) {
    for (const timer of this.pendingRetries.values()) clearTimeout(timer);
    this.pendingRetries.clear();
  },

  async started(this: FediverseMoveServiceThis) {
    // Mastodon reads `movedTo` as a plain compact term, and the cached
    // ActivityStreams context does not define it. Registering it in the local
    // context makes as:movedTo compact to `movedTo` with an IRI value.
    try {
      await this.broker.call('ontologies.register', {
        prefix: 'fep7628',
        namespace: FEP_7628_NAMESPACE,
        jsonldContext: {
          movedTo: { '@id': AS_MOVED_TO, '@type': '@id' }
        }
      });
    } catch (error) {
      this.logger.warn('[fediverse-move] unable to register the movedTo JSON-LD term', {
        error: (error as Error).message
      });
    }

    await this.broker.call('api.addRoute', {
      route: {
        path: '/api/fediverse-move',
        authorization: true,
        authentication: true,
        bodyParsers: { json: { strict: true, limit: '16kb' } },
        aliases: {
          'GET /status': 'fediverse-move.getStatus',
          'POST /aliases': 'fediverse-move.addAlias',
          'POST /aliases/remove': 'fediverse-move.removeAlias',
          'POST /move': 'fediverse-move.moveTo',
          'POST /move/cancel': 'fediverse-move.cancelMove'
        }
      },
      toBottom: false
    });
  },

  actions: {
    getStatus: {
      async handler(this: FediverseMoveServiceThis, ctx: FediverseMoveContext) {
        const webId = this.requireWebId(ctx);
        const { actor, dataset } = await this.getLocalActor(ctx, webId);
        const lastMoveAt = await this.getLastMoveAt(ctx, actor, dataset);
        const cooldown = evaluateMoveCooldown(lastMoveAt);
        return {
          actorUri: webId,
          aliases: extractAliases(actor),
          movedTo: extractMovedTo(actor),
          lastMoveAt,
          nextMoveAllowedAt: cooldown.retryAt
        };
      }
    },

    addAlias: {
      params: {
        alias: { type: 'string', min: 3, max: 2048, trim: true }
      },
      async handler(this: FediverseMoveServiceThis, ctx: FediverseMoveContext) {
        const webId = this.requireWebId(ctx);
        await enforceUserRateLimit(ctx, 'fediverse_move_alias', webId, this.logger);
        const { actor, dataset } = await this.getLocalActor(ctx, webId);
        const aliases = extractAliases(actor);

        const resolved = await this.resolveActorIdentifier(ctx, ctx.params.alias, webId).catch(error => {
          throw this.publicResolveError(error, ctx.params.alias, 'ALIAS_NOT_RESOLVABLE');
        });
        const aliasUri = resolved.actorUri;

        if (aliasUri === webId) {
          throw new MoleculerError('An account cannot be an alias of itself', 400, 'ALIAS_IS_SELF');
        }
        if (aliases.includes(aliasUri)) {
          return { aliases, added: false };
        }
        if (aliases.length >= MAX_ALIASES) {
          throw new MoleculerError(`At most ${MAX_ALIASES} aliases are allowed`, 400, 'TOO_MANY_ALIASES');
        }

        await this.patchActor(ctx, webId, dataset, { add: [triple(webId, AS_ALSO_KNOWN_AS, aliasUri)] });
        await this.announceActorUpdate(ctx, actor);
        return { aliases: [...aliases, aliasUri], added: true };
      }
    },

    removeAlias: {
      params: {
        alias: { type: 'string', min: 3, max: 2048, trim: true }
      },
      async handler(this: FediverseMoveServiceThis, ctx: FediverseMoveContext) {
        const webId = this.requireWebId(ctx);
        await enforceUserRateLimit(ctx, 'fediverse_move_alias', webId, this.logger);
        const { actor, dataset } = await this.getLocalActor(ctx, webId);
        const aliases = extractAliases(actor);

        // Removal works on the stored value; a handle is matched by resolving it.
        let aliasUri = aliases.find(alias => alias === ctx.params.alias) || null;
        if (!aliasUri && parseAccountHandle(ctx.params.alias)) {
          const resolved = await this.resolveActorIdentifier(ctx, ctx.params.alias, webId).catch(() => null);
          aliasUri = resolved && aliases.includes(resolved.actorUri) ? resolved.actorUri : null;
        }
        if (!aliasUri) {
          return { aliases, removed: false };
        }

        await this.patchActor(ctx, webId, dataset, { remove: [triple(webId, AS_ALSO_KNOWN_AS, aliasUri)] });
        await this.announceActorUpdate(ctx, actor);
        return { aliases: aliases.filter(alias => alias !== aliasUri), removed: true };
      }
    },

    moveTo: {
      params: {
        target: { type: 'string', min: 3, max: 2048, trim: true }
      },
      async handler(this: FediverseMoveServiceThis, ctx: FediverseMoveContext) {
        const webId = this.requireWebId(ctx);
        await enforceUserRateLimit(ctx, 'fediverse_move', webId, this.logger);
        return this.runOutbound(webId, { kind: 'move', target: ctx.params.target }, () =>
          this.performOutboundMove(ctx, webId, ctx.params.target)
        );
      }
    },

    cancelMove: {
      async handler(this: FediverseMoveServiceThis, ctx: FediverseMoveContext) {
        const webId = this.requireWebId(ctx);
        return this.runOutbound(webId, { kind: 'cancel' }, async () => {
          const { actor, dataset } = await this.getLocalActor(ctx, webId);
          const movedTo = extractMovedTo(actor);
          if (!movedTo) return { movedTo: null, cancelled: false };

          await this.patchActor(ctx, webId, dataset, { remove: [triple(webId, AS_MOVED_TO, movedTo)] });
          await this.announceActorUpdate(ctx, actor);
          return { movedTo: null, cancelled: true };
        });
      }
    },

    /**
     * Resolves a handle (@user@host) or an actor URI to a freshly fetched actor
     * document. Shared with the Mastodon CSV importer.
     */
    resolveActor: {
      visibility: 'public',
      params: {
        identifier: { type: 'string', min: 3, max: 2048, trim: true },
        signAs: { type: 'string', optional: true }
      },
      async handler(this: FediverseMoveServiceThis, ctx: FediverseMoveContext) {
        return this.resolveActorIdentifier(ctx, ctx.params.identifier, ctx.params.signAs).catch(error => {
          throw this.publicResolveError(error, ctx.params.identifier, 'ACTOR_NOT_RESOLVABLE');
        });
      }
    },

    /** Reads a document of another server, signed as `signAs`, with the guards above (services/old-posts.service.mts). */
    fetchDocument: {
      visibility: 'public',
      params: {
        url: { type: 'string', max: 2048 },
        signAs: { type: 'string', optional: true }
      },
      async handler(this: FediverseMoveServiceThis, ctx: FediverseMoveContext) {
        return this.safeFetchJson(ctx, ctx.params.url, { accept: ACTIVITY_ACCEPT, signAs: ctx.params.signAs });
      }
    }
  },

  activities: {
    move: {
      async match(activity: InboundActivity) {
        return { match: isMoveActivity(activity), dereferencedActivity: activity };
      },
      async onReceive(
        this: FediverseMoveServiceThis,
        ctx: FediverseMoveCaller,
        activity: InboundActivity,
        recipientUri: string
      ) {
        try {
          return await this.handleInboundMove(ctx, activity, recipientUri);
        } catch (error) {
          this.logger.warn('[fediverse-move] inbound Move processing failed', {
            recipientUri,
            activityId: idOf(activity?.id || activity?.['@id']),
            error: (error as Error).message
          });
          return { status: 'error' };
        }
      }
    }
  },

  // Processed only when the Bull mixin is present (SEMAPPS_QUEUE_SERVICE_URL set).
  queues: {
    [RETRY_QUEUE]: {
      name: '*',
      concurrency: 2,
      async process(this: FediverseMoveServiceThis, job: { data: RetryPayload }) {
        return this.runInboundRetry(job.data);
      }
    }
  },

  methods: {
    requireWebId(this: FediverseMoveServiceThis, ctx: FediverseMoveContext) {
      const webId = ctx.meta.webId;
      if (!webId || webId === 'anon' || webId === 'system') {
        throw new MoleculerError('Authentication required', 401, 'UNAUTHORIZED');
      }
      return webId;
    },

    isLocalUri(this: FediverseMoveServiceThis, uri: unknown) {
      const base = this.settings.baseUrl;
      if (!base || typeof uri !== 'string') return false;
      try {
        return new URL(uri).origin === new URL(base).origin;
      } catch {
        return false;
      }
    },

    /** Concurrent callers with the same key share one run and its result. */
    async withLock<R>(this: FediverseMoveServiceThis, key: string, fn: () => R | Promise<R>) {
      if (this.inFlight.has(key)) {
        return this.inFlight.get(key) as Promise<R>;
      }
      const promise = Promise.resolve()
        .then(fn)
        .finally(() => this.inFlight.delete(key));
      this.inFlight.set(key, promise);
      return promise;
    },

    /** Callers with the same key run one after the other, each with its own result. */
    withSerialLock<R>(this: FediverseMoveServiceThis, key: string, fn: () => R | Promise<R>) {
      const previous = this.serialLocks.get(key) || Promise.resolve();
      const run = previous.then(fn);
      const tail = run.then(
        () => undefined,
        () => undefined
      );
      this.serialLocks.set(key, tail);
      tail.then(() => {
        if (this.serialLocks.get(key) === tail) this.serialLocks.delete(key);
      });
      return run;
    },

    /**
     * One outbound move operation per account at a time. A repeat of the same
     * request shares the running one; a different one (another target, or a
     * cancel during a move) is refused instead of silently getting the first
     * request's result.
     */
    runOutbound<R>(
      this: FediverseMoveServiceThis,
      webId: string,
      operation: OutboundOperation,
      fn: () => R | Promise<R>
    ) {
      const current = this.outboundInFlight.get(webId);
      if (current) {
        if (current.kind === operation.kind && current.target === operation.target)
          return current.promise as Promise<R>;
        throw new MoleculerError(
          'Another move operation is already in progress for this account',
          409,
          'MOVE_IN_PROGRESS'
        );
      }
      const promise = Promise.resolve()
        .then(fn)
        .finally(() => this.outboundInFlight.delete(webId));
      this.outboundInFlight.set(webId, { ...operation, promise });
      return promise;
    },

    /** Turns a resolution failure into a client error with a fixed message and code. */
    publicResolveError(this: FediverseMoveServiceThis, error: unknown, identifier: unknown, type: string) {
      const reason = publicCodeOf(error as ResolveErrorLike | null | undefined);
      this.logger.info('[fediverse-move] could not resolve account', {
        host: hostForLog(identifier),
        reason,
        error: (error as ResolveErrorLike | null | undefined)?.message
      });
      return new MoleculerError(RESOLVE_ERROR_MESSAGES[reason], 422, type, { reason });
    },

    async getLocalActor(this: FediverseMoveServiceThis, ctx: FediverseMoveCaller, actorUri: string) {
      const account = await ctx.call<{ username?: string } | null>('auth.account.findByWebId', { webId: actorUri });
      const dataset = account?.username;
      if (!dataset) {
        throw new MoleculerError(`No local account for ${actorUri}`, 404, 'ACCOUNT_NOT_FOUND');
      }
      const actor = await ctx.call<JsonDocument | null>(
        'activitypub.actor.get',
        { actorUri, webId: 'system' },
        { meta: { dataset } }
      );
      if (!actor) throw new MoleculerError(`Actor not found: ${actorUri}`, 404, 'ACTOR_NOT_FOUND');
      return { actor, dataset };
    },

    async patchActor(
      this: FediverseMoveServiceThis,
      ctx: FediverseMoveCaller,
      actorUri: string,
      dataset: string,
      { add = [], remove = [] }: { add?: Quad[]; remove?: Quad[] }
    ) {
      await ctx.call(
        'ldp.resource.patch',
        {
          resourceUri: actorUri,
          ...(add.length > 0 ? { triplesToAdd: add } : {}),
          ...(remove.length > 0 ? { triplesToRemove: remove } : {}),
          webId: 'system'
        },
        // The explicit Update below replaces the generic object-watcher announcement.
        { meta: { dataset, skipObjectsWatcher: true } }
      );
    },

    /**
     * Best-effort Update(actor) to followers so remote servers refetch the actor.
     * The object is the actor URI (not an embedded copy): SemApps then does not
     * rewrite the local actor, and receivers such as Mastodon dereference it.
     */
    async announceActorUpdate(this: FediverseMoveServiceThis, ctx: FediverseMoveCaller, actor: JsonDocument) {
      const actorUri = idOf(actor?.id || actor?.['@id']);
      const outbox = idOf(actor?.outbox);
      const followers = idOf(actor?.followers);
      if (!actorUri || !outbox) return;
      try {
        await ctx.call('activitypub.outbox.post', {
          collectionUri: outbox,
          '@context': 'https://www.w3.org/ns/activitystreams',
          type: 'Update',
          actor: actorUri,
          object: actorUri,
          to: followers ? [followers, AS_PUBLIC] : [AS_PUBLIC]
        });
      } catch (error) {
        this.logger.warn('[fediverse-move] could not send actor Update', { actorUri, error: (error as Error).message });
      }
    },

    async getLastMoveAt(
      this: FediverseMoveServiceThis,
      ctx: FediverseMoveCaller,
      actor: JsonDocument,
      dataset: string
    ) {
      const actorUri = idOf(actor?.id || actor?.['@id']);
      const outbox = normalizeHttpIri(actor?.outbox, { allowHttp: true });
      if (!actorUri || !outbox) return null;
      const result = await ctx.call<SparqlRow[] | null>('triplestore.query', {
        query: buildLastMoveQuery(outbox, actorUri),
        webId: 'system',
        dataset
      });
      return result?.[0]?.published?.value || null;
    },

    async performOutboundMove(
      this: FediverseMoveServiceThis,
      ctx: FediverseMoveCaller,
      webId: string,
      targetInput: string
    ) {
      const { actor, dataset } = await this.getLocalActor(ctx, webId);

      const currentMovedTo = extractMovedTo(actor);
      if (currentMovedTo) {
        throw new MoleculerError(
          'This account has already moved. Cancel the existing move before moving again.',
          409,
          'ALREADY_MOVED',
          { movedTo: currentMovedTo }
        );
      }

      const cooldown = evaluateMoveCooldown(await this.getLastMoveAt(ctx, actor, dataset));
      if (!cooldown.allowed) {
        throw new MoleculerError('An account can only be moved once every 30 days', 429, 'MOVE_COOLDOWN', {
          retryAt: cooldown.retryAt
        });
      }

      const resolved = await this.resolveActorIdentifier(ctx, targetInput, webId).catch(error => {
        throw this.publicResolveError(error, targetInput, 'TARGET_NOT_RESOLVABLE');
      });
      const targetUri = resolved.actorUri;
      if (targetUri === webId) {
        throw new MoleculerError('An account cannot move to itself', 400, 'TARGET_IS_SELF');
      }

      const verification = verifyTargetAliases(resolved.actor, targetUri, webId);
      if (!verification.ok) {
        throw new MoleculerError(
          'The new account must list this account as an alias ("Move from an account") before moving',
          422,
          'TARGET_MISSING_ALIAS',
          { reason: verification.reason }
        );
      }

      const followers = idOf(actor.followers);
      if (!followers || !idOf(actor.outbox)) {
        throw new MoleculerError('This actor has no followers collection or outbox', 409, 'ACTOR_NOT_MOVABLE');
      }

      await this.patchActor(ctx, webId, dataset, { add: [triple(webId, AS_MOVED_TO, targetUri)] });

      const startedAt = Date.now();
      let moveActivity: JsonDocument | null | undefined;
      try {
        moveActivity = await ctx.call<JsonDocument | null>('activitypub.outbox.post', {
          collectionUri: idOf(actor.outbox),
          '@context': 'https://www.w3.org/ns/activitystreams',
          type: 'Move',
          actor: webId,
          object: webId,
          target: targetUri,
          to: followers
        });
      } catch (error) {
        if (isRequestTimeout(error)) {
          // The post may still complete after the call timed out, so neither
          // movedTo nor a stored Move is undone; the status shows movedTo and
          // the owner can cancel.
          this.logger.warn('[fediverse-move] Move post timed out; keeping movedTo', { webId, targetUri });
          throw new MoleculerError(
            'The move is taking longer than expected. Check its status again in a moment.',
            504,
            'MOVE_PENDING'
          );
        }
        this.logger.error('[fediverse-move] Move could not be posted; rolling back', {
          webId,
          error: (error as Error).message
        });
        // Do not leave a redirect in place when no Move went out, nor a stored
        // Move that would start the 30-day cooldown.
        await this.patchActor(ctx, webId, dataset, { remove: [triple(webId, AS_MOVED_TO, targetUri)] }).catch(
          rollbackError =>
            this.logger.error('[fediverse-move] movedTo rollback failed', { webId, error: rollbackError.message })
        );
        await this.removeStoredMoves(ctx, actor, targetUri, dataset, startedAt);
        throw new MoleculerError('The move could not be sent. Nothing was changed.', 502, 'MOVE_FAILED');
      }

      await this.announceActorUpdate(ctx, actor);

      return {
        movedTo: targetUri,
        moveActivity: idOf(moveActivity?.id || moveActivity?.['@id'])
      };
    },

    /**
     * Removes Moves to `targetUri` stored since `sinceMs` from the outbox (and
     * deletes them), after a failed send. Best effort: failures are logged.
     */
    async removeStoredMoves(
      this: FediverseMoveServiceThis,
      ctx: FediverseMoveCaller,
      actor: JsonDocument,
      targetUri: string,
      dataset: string,
      sinceMs: number
    ) {
      const actorUri = idOf(actor?.id || actor?.['@id']);
      const outbox = normalizeHttpIri(actor?.outbox, { allowHttp: true });
      const target = normalizeHttpIri(targetUri, { allowHttp: true });
      if (!actorUri || !outbox || !target) return;
      try {
        const rows = await ctx.call<SparqlRow[] | null>('triplestore.query', {
          query: buildMoveLookupQuery(outbox, actorUri, target),
          webId: 'system',
          dataset
        });
        // Allow for clock differences between this process and the triplestore writer.
        const since = sinceMs - 60 * 1000;
        const moves = (Array.isArray(rows) ? rows : [])
          .filter(row => {
            const published = Date.parse(row?.published?.value || '');
            return !Number.isFinite(published) || published >= since;
          })
          .map(row => row?.move?.value)
          .filter(Boolean) as string[];
        for (const moveUri of moves) {
          await ctx.call(
            'activitypub.collection.remove',
            { collectionUri: outbox, itemUri: moveUri },
            { meta: { dataset } }
          );
          await ctx
            .call('ldp.resource.delete', { resourceUri: moveUri, webId: 'system' }, { meta: { dataset } })
            .catch(error =>
              this.logger.warn('[fediverse-move] could not delete a failed Move', { moveUri, error: error.message })
            );
          this.logger.info('[fediverse-move] removed a Move that was not sent', { moveUri });
        }
      } catch (error) {
        this.logger.error('[fediverse-move] could not clean up a failed Move', {
          actorUri,
          error: (error as Error).message
        });
      }
    },

    /**
     * Inbound Move. Returns a status for tests and logs; never throws for a Move
     * that simply fails verification (those are ignored), nor when applying it
     * fails (status 'error', retried later when the failure was transient).
     *
     * One Move per (recipient, moved actor) is applied: the lock and the
     * processed marker leave the target out, so two Moves of the same account
     * to different targets cannot both apply.
     */
    async handleInboundMove(
      this: FediverseMoveServiceThis,
      ctx: FediverseMoveCaller,
      activity: InboundActivity,
      recipientUri: string,
      { attempt = 0 }: { attempt?: number } = {}
    ): Promise<InboundMoveResult> {
      const check = validateInboundMove(activity);
      if (!check.ok) {
        this.logger.info('[fediverse-move] ignoring invalid Move', { reason: check.reason, recipientUri });
        return { status: 'ignored', reason: check.reason };
      }

      const allowHttp = this.settings.allowInsecureTargets;
      const oldActor = normalizeHttpIri(check.objectUri, { allowHttp: allowHttp || this.isLocalUri(check.objectUri) });
      const targetUri = normalizeHttpIri(check.targetUri, { allowHttp: allowHttp || this.isLocalUri(check.targetUri) });
      if (!oldActor || !targetUri) return { status: 'ignored', reason: 'invalid_iri' };
      if (!recipientUri || recipientUri === oldActor || recipientUri === targetUri) {
        return { status: 'ignored', reason: 'recipient_is_party' };
      }

      const retryMove: RetryMove = {
        id: idOf(activity.id || activity['@id']),
        type: 'Move',
        actor: check.actorUri,
        object: check.objectUri,
        target: check.targetUri
      };
      const processedKey = `${recipientUri}\n${oldActor}`;
      const alreadyProcessed = () => {
        const done = this.processedMoves.get(processedKey);
        if (!done) return null;
        return done.targetUri === targetUri ? { status: 'duplicate' } : { status: 'ignored', reason: 'already_moved' };
      };
      const early = alreadyProcessed();
      if (early) return early;

      return this.withSerialLock(`inbound:${processedKey}`, async () => {
        const processed = alreadyProcessed();
        if (processed) return processed;

        const verification = await this.verifyInboundTarget(ctx, oldActor, targetUri, recipientUri);
        if (!verification.ok) {
          this.logger.info('[fediverse-move] ignoring unverified Move', {
            oldActor,
            targetUri,
            reason: verification.reason
          });
          const result: InboundMoveResult = { status: 'ignored', reason: verification.reason };
          const retriable =
            verification.reason === 'rate_limited' ||
            (verification.reason === 'target_unreachable' && verification.transient);
          if (retriable) this.attachRetry(result, retryMove, recipientUri, attempt);
          return result;
        }

        let result: InboundMoveResult;
        try {
          result = await this.migrateFollow(ctx, recipientUri, oldActor, targetUri);
        } catch (error) {
          // A local call (broker, triplestore) failed part way. A transient
          // failure is retried later with the same backoff and attempt limit;
          // migrateFollow checks what is already done, so a retry does not
          // send a second Follow. The Move is not marked processed either way.
          const transient = isTransientLocalError(error);
          this.logger.warn('[fediverse-move] could not migrate a follow', {
            recipientUri,
            oldActor,
            targetUri,
            attempt,
            transient,
            error: (error as Error).message
          });
          const failed: InboundMoveResult = { status: 'error', reason: 'migration_failed' };
          if (transient) this.attachRetry(failed, retryMove, recipientUri, attempt);
          return failed;
        }
        if (result.status === 'block_check_failed') {
          // Nothing was changed; try again later rather than following blindly.
          if (result.transient) this.attachRetry(result, retryMove, recipientUri, attempt);
          delete result.transient;
          return result;
        }
        this.processedMoves.set(processedKey, { targetUri, status: result.status }, this.settings.processedTtlMs);
        return result;
      });
    },

    attachRetry(
      this: FediverseMoveServiceThis,
      result: InboundMoveResult,
      move: RetryMove,
      recipientUri: string,
      attempt: number
    ) {
      const scheduled = this.scheduleInboundRetry(move, recipientUri, attempt);
      if (scheduled) result.retryInMs = scheduled.delayMs;
      return result;
    },

    /** Delay before retry number `attempt + 1`: exponential, capped, half jittered. */
    retryDelayMs(this: FediverseMoveServiceThis, attempt: number) {
      const { baseDelayMs, maxDelayMs } = this.settings.inboundRetry;
      const ceiling = Math.min(maxDelayMs, baseDelayMs * 2 ** attempt);
      return Math.floor(ceiling / 2 + Math.random() * (ceiling / 2));
    },

    /**
     * Schedules a later attempt for one recipient of a Move that could not be
     * verified or applied yet (target unreachable, rate limited, blocks not
     * readable, a local call that failed transiently). Uses the Bull queue when
     * one is configured (survives restarts, shared by all nodes); otherwise a
     * bounded in-memory timer.
     * Returns { delayMs } or null when no retry was scheduled.
     */
    scheduleInboundRetry(this: FediverseMoveServiceThis, move: RetryMove, recipientUri: string, attempt: number) {
      const { maxAttempts, maxPending } = this.settings.inboundRetry;
      const logContext = { recipientUri, oldActor: move.object, targetUri: move.target, attempt: attempt + 1 };
      if (attempt >= maxAttempts) {
        this.logger.warn('[fediverse-move] giving up on an inbound Move after retries', logContext);
        return null;
      }
      const key = `${recipientUri}\n${move.object}\n${move.target}`;
      const delayMs = this.retryDelayMs(attempt);
      const payload: RetryPayload = { recipientUri, attempt: attempt + 1, move };

      if (typeof this.createJob === 'function') {
        Promise.resolve()
          .then(() =>
            this.createJob!(RETRY_QUEUE, 'retry', payload, {
              delay: delayMs,
              jobId: `fediverse-move:${hashKey(key)}:${attempt + 1}`,
              attempts: 1,
              removeOnComplete: true,
              removeOnFail: 100
            })
          )
          .catch(error =>
            this.logger.warn('[fediverse-move] could not queue an inbound Move retry', {
              ...logContext,
              error: error.message
            })
          );
        this.logger.info('[fediverse-move] inbound Move retry queued', { ...logContext, delayMs });
        return { delayMs };
      }

      if (this.pendingRetries.has(key)) return { delayMs: null };
      if (this.pendingRetries.size >= maxPending) {
        this.logger.warn('[fediverse-move] too many pending inbound Move retries; dropping one', logContext);
        return null;
      }
      const timer = setTimeout(() => {
        this.pendingRetries.delete(key);
        this.runInboundRetry(payload).catch(error =>
          this.logger.warn('[fediverse-move] inbound Move retry failed', { ...logContext, error: error.message })
        );
      }, delayMs);
      if (typeof timer.unref === 'function') timer.unref();
      this.pendingRetries.set(key, timer);
      this.logger.info('[fediverse-move] inbound Move retry scheduled in memory (no job queue configured)', {
        ...logContext,
        delayMs
      });
      return { delayMs };
    },

    async runInboundRetry(this: FediverseMoveServiceThis, { recipientUri, attempt, move }: RetryPayload) {
      const result = await this.handleInboundMove(this.broker, move, recipientUri, { attempt });
      this.logger.info('[fediverse-move] inbound Move retry result', {
        recipientUri,
        oldActor: move?.object,
        attempt,
        status: result.status,
        reason: result.reason
      });
      return result;
    },

    /**
     * Fetches the target once per (moved actor, target) for all local
     * recipients. Verdicts are cached (successes for longer than failures) and
     * definitive fetches are limited per (moved actor, target) and window, so a
     * remote cannot make us refetch in a loop; transient failures do not count.
     */
    async verifyInboundTarget(
      this: FediverseMoveServiceThis,
      ctx: FediverseMoveCaller,
      oldActor: string,
      targetUri: string,
      signAs: string
    ): Promise<TargetVerdict> {
      const cacheKey = `${oldActor}\n${targetUri}`;
      const cached = this.verifiedTargets.get(cacheKey);
      if (cached) return cached;

      return this.withLock(`verify:${cacheKey}`, async () => {
        const again = this.verifiedTargets.get(cacheKey);
        if (again) return again;

        const { windowMs, max } = this.settings.inboundRateLimit;
        const attempts = this.verificationAttempts.get(cacheKey) || 0;
        if (attempts >= max) {
          this.logger.warn('[fediverse-move] Move verification rate limit reached', { oldActor, targetUri });
          return { ok: false, reason: 'rate_limited' };
        }

        let targetDocument;
        try {
          // There is no instance actor in a pod provider: the request is signed
          // as the recipient, for servers that require signed fetches.
          targetDocument = await this.fetchActorDocument(ctx, targetUri, signAs);
        } catch (error) {
          const transient = isTransientError(error);
          this.logger.info('[fediverse-move] could not fetch Move target', {
            targetUri,
            transient,
            error: (error as Error).message
          });
          if (!transient) this.verificationAttempts.increment(cacheKey, windowMs);
          const verdict = { ok: false, reason: 'target_unreachable', transient };
          this.verifiedTargets.set(cacheKey, verdict, this.settings.failedVerificationTtlMs);
          return verdict;
        }

        this.verificationAttempts.increment(cacheKey, windowMs);
        const verdict = verifyTargetAliases(targetDocument, targetUri, oldActor);
        this.verifiedTargets.set(
          cacheKey,
          verdict,
          verdict.ok ? this.settings.verificationCacheTtlMs : this.settings.failedVerificationTtlMs
        );
        return verdict;
      });
    },

    async migrateFollow(
      this: FediverseMoveServiceThis,
      ctx: FediverseMoveCaller,
      recipientUri: string,
      oldActor: string,
      targetUri: string
    ) {
      const { actor: recipient, dataset } = await this.getLocalActor(ctx, recipientUri);

      const followsOld = await this.isFollowing(ctx, recipientUri, oldActor, dataset);
      if (!followsOld) return { status: 'not_following' };
      // Nobody here can follow an account on a server this provider blocks: the old follow stays.
      if (await serverBlocks().isSuspended(targetUri)) return { status: 'target_blocked', reason: 'server_blocked' };

      const blockState = await this.getBlockState(ctx, recipient, recipientUri, targetUri, dataset);
      if (blockState.blocked) {
        // Keep the existing relationship rather than following an account this person blocked.
        return { status: 'target_blocked', reason: blockState.reason };
      }
      if (blockState.unknown) {
        // Fail closed: without knowing the blocks, do not follow anyone on this person's behalf.
        return { status: 'block_check_failed', transient: blockState.transient };
      }

      const outbox = idOf(recipient.outbox);
      let followed = false;
      // A Follow already accepted (in the following collection) or sent
      // recently and not answered yet is not sent again: a retry after a failed
      // Undo must not post a second Follow. An accepted Follow whose account
      // has since left the collection (e.g. a reconciled unfollow) is sent again.
      const alreadyFollowing =
        (await this.isFollowing(ctx, recipientUri, targetUri, dataset)) ||
        (await this.hasPendingFollow(ctx, outbox, targetUri, dataset));
      if (!alreadyFollowing) {
        await ctx.call('activitypub.outbox.post', {
          collectionUri: outbox,
          '@context': 'https://www.w3.org/ns/activitystreams',
          type: 'Follow',
          actor: recipientUri,
          object: targetUri,
          to: targetUri
        });
        followed = true;
      }

      const originalFollow = await this.findFollowActivity(ctx, outbox, oldActor, dataset);
      await ctx.call('activitypub.outbox.post', {
        collectionUri: outbox,
        '@context': 'https://www.w3.org/ns/activitystreams',
        type: 'Undo',
        actor: recipientUri,
        // SemApps' undoFollow side effect reads object.object, so embed the Follow.
        object: {
          ...(originalFollow ? { id: originalFollow } : {}),
          type: 'Follow',
          actor: recipientUri,
          object: oldActor
        },
        to: oldActor
      });

      this.logger.info('[fediverse-move] migrated follow', { recipientUri, oldActor, targetUri, followed });
      return { status: 'migrated', followed };
    },

    /**
     * Whether the outbox holds a Follow of `followedUri` that may still be
     * waiting for an answer: recent, not undone, no Accept or Reject stored
     * (buildFollowLookupQuery pendingOnly). Errors propagate: a failed lookup
     * must not read as "no Follow", or a retry could follow twice.
     */
    async hasPendingFollow(
      this: FediverseMoveServiceThis,
      ctx: FediverseMoveCaller,
      outbox: unknown,
      followedUri: unknown,
      dataset: string
    ) {
      const outboxUri = normalizeHttpIri(outbox, { allowHttp: true });
      const followed = normalizeHttpIri(followedUri, { allowHttp: true });
      if (!outboxUri || !followed) return false;
      const rows = await ctx.call('triplestore.query', {
        query: buildFollowLookupQuery(outboxUri, followed, { pendingOnly: true }),
        webId: 'system',
        dataset
      });
      return Array.isArray(rows) && rows.length > 0;
    },

    async isFollowing(
      this: FediverseMoveServiceThis,
      ctx: FediverseMoveCaller,
      follower: string,
      following: string,
      dataset: string
    ) {
      return Boolean(await ctx.call('activitypub.follow.isFollowing', { follower, following }, { meta: { dataset } }));
    },

    /**
     * Whether the recipient blocks the target, through their FEP-c648 blocked
     * collection or a domain-blocklist trust source. Returns
     *   { blocked: true, reason }        blocked
     *   { unknown: true, transient }     could not be determined (callers fail closed)
     *   {}                               not blocked
     */
    async getBlockState(
      this: FediverseMoveServiceThis,
      ctx: FediverseMoveCaller,
      recipient: JsonDocument,
      recipientUri: string,
      targetUri: string,
      dataset: string
    ): Promise<BlockState> {
      const blocked = normalizeHttpIri(blockedCollectionOf(recipient), { allowHttp: true });
      const target = normalizeHttpIri(targetUri, { allowHttp: true });
      if (!blocked || !target) {
        this.logger.warn("[fediverse-move] blocked collection unknown; not following on the recipient's behalf", {
          recipientUri
        });
        return { unknown: true, transient: false };
      }
      try {
        const rows = await ctx.call('triplestore.query', {
          query: buildBlockLookupQuery(blocked, target),
          webId: 'system',
          dataset
        });
        if (Array.isArray(rows) && rows.length > 0) return { blocked: true, reason: 'blocked_actor' };
      } catch (error) {
        this.logger.warn('[fediverse-move] block lookup failed', { error: (error as Error).message });
        return { unknown: true, transient: true };
      }
      try {
        // Strict: a trust source that cannot be read fails closed (retried below)
        // instead of reading as "not blocked".
        const domainBlock = await findActorDomainBlock(ctx, recipientUri, target, { strict: true });
        if (domainBlock) return { blocked: true, reason: 'blocked_domain' };
      } catch (error) {
        this.logger.warn('[fediverse-move] domain block lookup failed', { error: (error as Error).message });
        return { unknown: true, transient: true };
      }
      return {};
    },

    async findFollowActivity(
      this: FediverseMoveServiceThis,
      ctx: FediverseMoveCaller,
      outbox: unknown,
      followedUri: unknown,
      dataset: string
    ) {
      const outboxUri = normalizeHttpIri(outbox, { allowHttp: true });
      const followed = normalizeHttpIri(followedUri, { allowHttp: true });
      if (!outboxUri || !followed) return null;
      try {
        const rows = await ctx.call<SparqlRow[] | null>('triplestore.query', {
          query: buildFollowLookupQuery(outboxUri, followed),
          webId: 'system',
          dataset
        });
        return rows?.[0]?.follow?.value || null;
      } catch (error) {
        this.logger.warn('[fediverse-move] Follow lookup failed', { error: (error as Error).message });
        return null;
      }
    },

    /**
     * identifier: actor URI or @user@host. Returns { actorUri, actor } where the
     * actor document was fetched fresh and is a valid ActivityPub actor.
     */
    async resolveActorIdentifier(
      this: FediverseMoveServiceThis,
      ctx: FediverseMoveCaller,
      identifier: unknown,
      signAs?: string
    ) {
      const value = String(identifier || '').trim();
      let actorUri: string;

      const isUrl = value.startsWith('http://') || value.startsWith('https://');
      const handle = isUrl ? null : parseAccountHandle(value);
      if (handle) {
        actorUri = await this.webfinger(ctx, handle);
      } else if (isUrl) {
        actorUri = value;
      } else {
        throw resolveError('invalid_target', 'not an https:// ActivityPub actor URI or @user@host handle');
      }

      const allowHttp = this.settings.allowInsecureTargets || this.isLocalUri(actorUri);
      const safeUri = normalizeHttpIri(actorUri, { allowHttp });
      if (!safeUri) {
        // A WebFinger answer pointing elsewhere is the remote's fault, not the input's.
        throw resolveError(
          handle ? 'not_an_actor' : 'invalid_target',
          'not an https:// ActivityPub actor URI or @user@host handle'
        );
      }

      const actor = await this.fetchActorDocument(ctx, safeUri, signAs);
      if (!isActorDocument(actor)) throw resolveError('not_an_actor', 'the document is not an ActivityPub actor');
      if (idOf(actor.id || actor['@id']) !== safeUri) {
        throw resolveError('not_an_actor', 'the actor id does not match its URI');
      }
      return { actorUri: safeUri, actor };
    },

    async webfinger(this: FediverseMoveServiceThis, ctx: FediverseMoveCaller, handle: AccountHandle) {
      const localHost = this.settings.baseUrl ? new URL(this.settings.baseUrl).host.toLowerCase() : null;
      const resource = `acct:${handle.acct}`;

      let jrd: unknown;
      if (localHost && handle.domain === localHost) {
        jrd = await ctx.call('webfinger.get', { resource });
      } else {
        const url = `https://${handle.domain}/.well-known/webfinger?resource=${encodeURIComponent(resource)}`;
        jrd = await this.safeFetchJson(ctx, url, { accept: JRD_ACCEPT });
      }

      const href = extractActivityPubHref(jrd);
      if (!href) throw resolveError('not_an_actor', 'WebFinger returned no ActivityPub actor link');
      return href;
    },

    async fetchActorDocument(
      this: FediverseMoveServiceThis,
      ctx: FediverseMoveCaller,
      actorUri: string,
      signAs?: string
    ): Promise<JsonDocument> {
      if (this.isLocalUri(actorUri)) {
        const account = await ctx
          .call<{ username?: string } | null>('auth.account.findByWebId', { webId: actorUri })
          .catch(() => null);
        if (account?.username) {
          const { actor } = await this.getLocalActor(ctx, actorUri);
          return actor;
        }
      }
      return this.safeFetchJson(ctx, actorUri, { accept: ACTIVITY_ACCEPT, signAs }) as Promise<JsonDocument>;
    },

    /**
     * GET a JSON document from the network with SSRF guards: https only, DNS
     * names only (no IP literals), every hop's host must resolve to public
     * addresses only, and the connection itself goes through an agent whose
     * lookup validates the addresses again (DNS rebinding). Redirects are
     * followed by hand (max 3, re-validated), bounded size and time,
     * transient retries. When signAs is a local actor the request carries an
     * HTTP signature so servers in authorized-fetch mode answer.
     */
    async safeFetchJson(
      this: FediverseMoveServiceThis,
      ctx: FediverseMoveCaller,
      url: string,
      { accept, signAs }: FetchJsonOptions = {}
    ) {
      return retryWithBackoff(() => this.safeFetchJsonOnce(ctx, url, { accept, signAs }), {
        maxRetries: this.settings.fetchRetries,
        baseDelayMs: 250,
        maxDelayMs: 2000,
        retryIf: isTransientError
      });
    },

    async safeFetchJsonOnce(
      this: FediverseMoveServiceThis,
      ctx: FediverseMoveCaller,
      url: string,
      { accept, signAs }: FetchJsonOptions
    ) {
      let currentUrl = url;
      for (let hop = 0; hop <= this.settings.maxRedirects; hop += 1) {
        await this.assertFetchable(currentUrl);

        const headers: Record<string, string> = { Accept: accept || 'application/json', 'User-Agent': USER_AGENT };
        if (signAs && this.isLocalUri(signAs)) {
          try {
            const signatureHeaders = await ctx.call<Record<string, string>>('signature.generateSignatureHeaders', {
              url: currentUrl,
              method: 'GET',
              actorUri: signAs
            });
            Object.assign(headers, signatureHeaders);
          } catch (error) {
            this.logger.debug('[fediverse-move] unsigned fetch (signature unavailable)', {
              error: (error as Error).message
            });
          }
        }

        const response = await fetch(currentUrl, {
          method: 'GET',
          headers,
          redirect: 'manual',
          timeout: this.settings.requestTimeoutMs,
          size: this.settings.maxResponseBytes,
          ...(this.settings.allowInsecureTargets ? {} : { agent: guardedAgent })
        });

        if (response.status >= 300 && response.status < 400) {
          const location = response.headers.get('location');
          if (!location) throw Object.assign(new Error('redirect without location'), { status: response.status });
          currentUrl = new URL(location, currentUrl).href;
          continue;
        }
        if (!response.ok) {
          throw Object.assign(new Error(`remote server answered ${response.status}`), { status: response.status });
        }
        return response.json();
      }
      throw new Error('too many redirects');
    },

    async assertFetchable(this: FediverseMoveServiceThis, url: string) {
      if (this.settings.allowInsecureTargets) return;
      const safe = normalizeHttpIri(url);
      if (!safe) throw resolveError('invalid_target', 'only https:// URLs can be fetched');
      await assertSafeTarget(safe, false, { rejectIpLiteral: true });
    }
  }
};

// Moleculer's service loader reads the default export.
export default FediverseMoveService;
