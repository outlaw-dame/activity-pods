/**
 * POST /api/internal/atproto-bridge/receive
 *
 * A post, like, repost, follow, edit, delete or profile change that one of our own users makes in a Bluesky app is
 * an ATProto commit to their repository. The fedify-sidecar projects that commit into an ActivityPub activity
 * (src/protocol-bridge/projectors/activitypub) and POSTs it here (ActivityPubBridgeIngressClient), so that the
 * same action is also in the user's Pod and goes out on ActivityPub: one identity, present on both networks.
 *
 * Request: `Authorization: Bearer <ACTIVITYPODS_TOKEN>`, JSON `{ actorUri, activity, bridge }`, where bridge is the
 * sidecar's ActivityPubBridgeMetadata (canonicalIntentId, sourceProtocol, provenance, activityPubHints?).
 * The sidecar reads any 2xx as done, 429 and 5xx as "retry later", any other status as a permanent refusal.
 *
 *  - The actor must be a Pod of this provider with an account, and the activity's actor must be that actor.
 *  - The bridge metadata must say the action was made on ATProto (provenance.originProtocol "atproto").
 *  - The activity is posted to the actor's own outbox with activitypub.outbox.post, as that actor. The Pod mints
 *    its own ids (the sidecar's ids are dropped) and returns them: `{ activityId, objectId?, canonicalIntentId }`.
 *    The sidecar's id is remembered as an alias of the Pod's id, so a later Delete, Update or Undo that names the
 *    sidecar's id acts on the Pod's resource.
 *  - Deliveries are at least once: a repeated canonicalIntentId is not posted again (see
 *    utils/atproto-bridge-receive-store.mts) and gets the first result back with 200.
 *  - The bridge metadata goes with the post (meta.protocolBridge), and outbox-emitter passes it on to the sidecar,
 *    so the sidecar does not project the Pod's copy back to ATProto.
 *
 * On by default. Off switch: ATPROTO_BRIDGE_RECEIVE_ENABLED=false (read on every call; the endpoint then answers 404,
 * as it did before it existed).
 */
import crypto from 'node:crypto';
import Redis from 'ioredis';
import moleculerWeb from 'moleculer-web';
import { MIME_TYPES } from '@semapps/mime-types';
import { sanitizeProtocolBridge } from '../utils/protocol-bridge-metadata.mts';
import type { ProtocolBridgeMetadata } from '../utils/protocol-bridge-metadata.mts';
import { podDatasetOf, isPodActorUri } from '../utils/pod-dataset-of.mts';
import { AtprotoBridgeReceiveStore, intentKey } from '../utils/atproto-bridge-receive-store.mts';
import type { ReceiveResult, RedisLike } from '../utils/atproto-bridge-receive-store.mts';

interface WebErrorsUsed {
  UnAuthorizedError: new (type: string, data: unknown, message: string) => Error;
  ERR_INVALID_TOKEN: string;
}
const { Errors: WebErrors } = moleculerWeb as unknown as { Errors: WebErrorsUsed };

type JsonRecord = Record<string, unknown>;

/** The activity types the sidecar's ActivityPub projectors produce. */
export const RECEIVABLE_TYPES = new Set(['Create', 'Update', 'Delete', 'Announce', 'Like', 'EmojiReact', 'Follow', 'Undo']);

/** Properties of a created object that the Pod manages itself, or that the sidecar derived from its own ids. */
const SERVER_MANAGED_OBJECT_KEYS = ['replies', 'likes', 'shares', 'quotes', 'context', 'contextHistory'];

/** Properties of a post an edit replaces: one the edit leaves out is removed. */
const OBJECT_EDIT_KEYS = [
  'content',
  'contentMap',
  'summary',
  'summaryMap',
  'name',
  'nameMap',
  'sensitive',
  'tag',
  'attachment',
  'updated',
  'interactionPolicy',
  'mediaType',
  'source',
  'icon',
  'preview',
  'endTime',
  'oneOf',
  'anyOf'
];
/** Properties of a profile an edit may change: one the edit leaves out is kept as it is. */
const ACTOR_EDIT_KEYS = [
  'name',
  'summary',
  'url',
  'tag',
  'icon',
  'image',
  'attachment',
  'manuallyApprovesFollowers',
  'discoverable',
  'indexable'
];
const ACTOR_TYPES = new Set(['Person', 'Service', 'Group', 'Organization', 'Application']);
/** Properties of a post that name another post, which may be one the sidecar named by its own id. */
const OBJECT_REF_KEYS = ['inReplyTo', 'quote', 'quoteUrl', 'quoteUri', '_misskey_quote'];

const MAX_ACTOR_URI_LENGTH = 2048;
const MAX_REF_LENGTH = 4096;

function isRecord(value: unknown): value is JsonRecord {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function idOf(value: unknown): string | null {
  if (typeof value === 'string') return value;
  if (isRecord(value)) {
    const id = value.id ?? value['@id'];
    return typeof id === 'string' ? id : null;
  }
  return null;
}

function typeOf(value: unknown): string | null {
  if (!isRecord(value)) return null;
  const type = value.type ?? value['@type'];
  if (typeof type === 'string') return type;
  if (Array.isArray(type)) return type.find((t): t is string => typeof t === 'string') ?? null;
  return null;
}

const arrayOf = (value: unknown): unknown[] => (value === undefined || value === null ? [] : Array.isArray(value) ? value : [value]);

function readEnabled(value: unknown) {
  return String(value ?? '').trim().toLowerCase() !== 'false';
}

function positiveInt(value: unknown, fallback: number) {
  const n = Number(value);
  return Number.isInteger(n) && n > 0 ? n : fallback;
}

/** Every reference the sidecar may have named by its own id, for one alias lookup. */
export function collectSourceRefs(activity: JsonRecord): string[] {
  const refs: string[] = [];
  const add = (value: unknown) => {
    if (typeof value === 'string' && value.length > 0 && value.length <= MAX_REF_LENGTH) refs.push(value);
  };
  const type = typeOf(activity);
  const object = activity.object;
  if (type !== 'Create') {
    add(idOf(object));
    if (isRecord(object)) add(idOf(object.object));
  }
  if ((type === 'Create' || type === 'Update') && isRecord(object)) {
    for (const key of OBJECT_REF_KEYS) add(object[key]);
    for (const tag of arrayOf(object.tag)) if (isRecord(tag) && typeOf(tag) === 'Link') add(tag.href);
  }
  return refs;
}

/**
 * The activity as the Pod's outbox takes it: without the sidecar's ids (the Pod mints its own), with the
 * properties the Pod manages itself left out of a new object, and with every reference to something the sidecar
 * projected earlier turned into the Pod's id for it.
 */
export function prepareActivity(activity: JsonRecord, aliases: Map<string, string>): JsonRecord {
  const prepared = JSON.parse(JSON.stringify(activity)) as JsonRecord;
  const mapRef = (value: unknown) => (typeof value === 'string' ? aliases.get(value) ?? value : value);
  const type = typeOf(prepared);
  delete prepared.id;
  delete prepared['@id'];

  const object = prepared.object;
  if (type === 'Create' && isRecord(object)) {
    const sourceObjectId = idOf(object);
    delete object.id;
    delete object['@id'];
    for (const key of SERVER_MANAGED_OBJECT_KEYS) delete object[key];
    if (sourceObjectId && object.url === sourceObjectId) delete object.url;
  } else if (typeof object === 'string') {
    prepared.object = mapRef(object);
  } else if (isRecord(object)) {
    if (typeof object.id === 'string') object.id = mapRef(object.id);
    if (typeof object['@id'] === 'string') object['@id'] = mapRef(object['@id']);
    if (type === 'Undo' && typeof object.object === 'string') object.object = mapRef(object.object);
  }

  if ((type === 'Create' || type === 'Update') && isRecord(prepared.object)) {
    const target = prepared.object as JsonRecord;
    for (const key of OBJECT_REF_KEYS) if (typeof target[key] === 'string') target[key] = mapRef(target[key]);
    if (Array.isArray(target.tag)) {
      target.tag = target.tag.map(tag =>
        isRecord(tag) && typeOf(tag) === 'Link' && typeof tag.href === 'string' ? { ...tag, href: mapRef(tag.href) } : tag
      );
    }
  }
  return prepared;
}

/**
 * An Update as SemApps applies it replaces the whole stored resource (ldp.resource.put). The edit therefore goes
 * on top of the stored resource: a post's editable properties are replaced, a profile's are changed only where
 * the edit gives them, and everything else the Pod stores (its collections, conversation, keys, inbox and outbox)
 * stays. The stored resource's own JSON-LD context is added after the edit's, so its properties read as stored.
 */
export function mergeUpdate(activity: JsonRecord, stored: JsonRecord): JsonRecord {
  const edit = activity.object as JsonRecord;
  const { '@context': storedContext, ...storedRest } = stored;
  const isActor = ACTOR_TYPES.has(typeOf(stored) ?? '');
  const merged: JsonRecord = { ...storedRest };
  if (isActor) {
    for (const key of ACTOR_EDIT_KEYS) if (edit[key] !== undefined) merged[key] = edit[key];
  } else {
    for (const key of OBJECT_EDIT_KEYS) {
      if (edit[key] !== undefined) merged[key] = edit[key];
      else delete merged[key];
    }
  }
  delete merged['@id'];
  merged.id = idOf(edit);
  const contexts = [...arrayOf(activity['@context']), ...arrayOf(storedContext)];
  return {
    ...activity,
    ...(contexts.length > 0 ? { '@context': contexts.length === 1 ? contexts[0] : contexts } : {}),
    object: merged
  };
}

interface CodedError {
  message?: string;
  code?: unknown;
  type?: unknown;
}

/** The status the sidecar gets for an error of the outbox: 4xx is a permanent refusal, the rest a retry. */
export function statusForPostError(err: CodedError | null | undefined): number {
  const code = Number(err?.code);
  if (Number.isInteger(code) && code >= 400 && code < 500) {
    if (code === 408 || code === 429) return 503;
    if (code === 401) return 403;
    return code;
  }
  return 500;
}

interface ReceiveParams {
  actorUri?: unknown;
  activity?: unknown;
  bridge?: unknown;
}
interface ReceiveContext {
  params?: ReceiveParams;
  meta: { $statusCode?: number; $responseHeaders?: Record<string, string> } & JsonRecord;
  call: <T = unknown>(action: string, params: JsonRecord, opts?: { meta: JsonRecord }) => Promise<T>;
}
interface ReceiveServiceThis {
  settings: {
    auth: { bearerToken: string };
    routePath: string;
    baseUrl: string;
    redisUrl: string;
    maxActivityBytes: number;
    claimTtlSec: number;
    resultTtlSec: number;
    aliasTtlSec: number;
  };
  store: AtprotoBridgeReceiveStore;
  redis: Redis | null;
  broker: { call: (action: string, params: JsonRecord) => Promise<unknown> };
  logger: {
    info: (message: string, details?: JsonRecord) => void;
    warn: (message: string, details?: JsonRecord) => void;
    error: (message: string, details?: JsonRecord) => void;
  };
  parseBearerToken: (authHeader: string) => string | null;
  safeTokenEquals: (expected: string, provided: string | null) => boolean;
  postToOutbox: (
    ctx: ReceiveContext,
    input: { actorUri: string; dataset: string; activity: JsonRecord; bridge: ProtocolBridgeMetadata; type: string }
  ) => Promise<{ result: ReceiveResult; aliases: Map<string, string> }>;
}

function refuse(ctx: ReceiveContext, status: number, error: string, message: string) {
  ctx.meta.$statusCode = status;
  return { error, message };
}

export const InternalAtprotoBridgeApiService = {
  name: 'internal-atproto-bridge-api',

  dependencies: ['api'],

  settings: {
    auth: {
      // Only the sidecar -> ActivityPods credential, as on /api/internal/activitypub-bridge.
      bearerToken: process.env.ACTIVITYPODS_TOKEN || ''
    },
    routePath: '/api/internal/atproto-bridge',
    baseUrl: process.env.SEMAPPS_HOME_URL || '',
    redisUrl: process.env.SEMAPPS_REDIS_CACHE_URL || '',
    // The sidecar sends at most 512,000 bytes (ActivityPubBridgeIngressClient maxPayloadBytes).
    maxActivityBytes: positiveInt(process.env.ATPROTO_BRIDGE_MAX_ACTIVITY_BYTES, 512_000),
    // How long a delivery that is still posting holds its intent.
    claimTtlSec: positiveInt(process.env.ATPROTO_BRIDGE_CLAIM_TTL_SECONDS, 300),
    // How long a repeat of a posted intent gets the first result back (longer than the sidecar's redelivery window).
    resultTtlSec: positiveInt(process.env.ATPROTO_BRIDGE_RESULT_TTL_SECONDS, 30 * 24 * 3600),
    // How long the sidecar's id of a projected post maps to the Pod's id.
    aliasTtlSec: positiveInt(process.env.ATPROTO_BRIDGE_ALIAS_TTL_SECONDS, 400 * 24 * 3600)
  },

  created(this: ReceiveServiceThis) {
    this.redis = null;
    this.store = new AtprotoBridgeReceiveStore(null, this.settings);
  },

  async started(this: ReceiveServiceThis) {
    const bearerToken = this.settings.auth.bearerToken;
    if (!bearerToken) {
      this.logger.warn('[AtprotoBridgeApi] No ACTIVITYPODS_TOKEN configured; all requests will be rejected');
    }
    if (!this.settings.baseUrl) {
      this.logger.warn('[AtprotoBridgeApi] SEMAPPS_HOME_URL is not set; every actor will be refused as not local');
    }

    if (this.settings.redisUrl) {
      try {
        const redis = new Redis(this.settings.redisUrl, { lazyConnect: true, maxRetriesPerRequest: 2 });
        // eslint-disable-next-line @typescript-eslint/no-empty-function -- command errors surface on each call
        redis.on('error', () => {});
        await redis.connect();
        this.redis = redis;
        this.store = new AtprotoBridgeReceiveStore(redis as unknown as RedisLike, this.settings);
      } catch (error) {
        this.logger.warn(
          '[AtprotoBridgeApi] Redis unavailable; repeated deliveries are only recognised within this process',
          { error: (error as Error)?.message || String(error) }
        );
      }
    }

    await this.broker.call('api.addRoute', {
      route: {
        name: 'atproto-bridge-internal',
        path: this.settings.routePath,
        authorization: false,
        authentication: false,
        bodyParsers: { json: { strict: false, limit: '512kb' } },
        onBeforeCall: (ctx: ReceiveContext, route: unknown, req: { headers: Record<string, string | undefined> }) => {
          const authHeader = (req.headers.authorization || req.headers.Authorization || '').trim();
          const token = this.parseBearerToken(authHeader);
          if (!this.safeTokenEquals(bearerToken, token)) {
            throw new WebErrors.UnAuthorizedError(WebErrors.ERR_INVALID_TOKEN, null, 'Unauthorized');
          }
          ctx.meta.$responseHeaders = {
            ...(ctx.meta.$responseHeaders || {}),
            'Cache-Control': 'no-store',
            Pragma: 'no-cache',
            'X-Content-Type-Options': 'nosniff',
            'X-Frame-Options': 'DENY'
          };
        },
        aliases: {
          'POST /receive': 'internal-atproto-bridge-api.receive'
        }
      },
      toBottom: false
    });

    this.logger.info('[AtprotoBridgeApi] Internal route registered: POST /api/internal/atproto-bridge/receive', {
      store: this.store.backend
    });
  },

  async stopped(this: ReceiveServiceThis) {
    if (this.redis) await this.redis.quit().catch(() => this.redis?.disconnect());
  },

  actions: {
    receive: {
      async handler(this: ReceiveServiceThis, ctx: ReceiveContext) {
        if (!readEnabled(process.env.ATPROTO_BRIDGE_RECEIVE_ENABLED)) {
          return refuse(ctx, 404, 'disabled', 'ATProto bridge receive is switched off on this provider');
        }
        const { actorUri, activity, bridge }: ReceiveParams = ctx.params || {};

        if (typeof actorUri !== 'string' || actorUri.length === 0 || actorUri.length > MAX_ACTOR_URI_LENGTH) {
          return refuse(ctx, 400, 'invalid_request', 'actorUri is required');
        }
        if (!isRecord(activity)) return refuse(ctx, 400, 'invalid_request', 'activity must be an object');
        const activityBytes = Buffer.byteLength(JSON.stringify(activity), 'utf8');
        if (activityBytes > this.settings.maxActivityBytes) {
          return refuse(ctx, 413, 'payload_too_large', `activity exceeds ${this.settings.maxActivityBytes} bytes`);
        }
        const bridgeMeta = sanitizeProtocolBridge(bridge);
        if (!bridgeMeta) return refuse(ctx, 422, 'invalid_bridge', 'bridge metadata is missing or malformed');
        if (bridgeMeta.provenance.originProtocol !== 'atproto') {
          return refuse(ctx, 422, 'unsupported_origin', 'only actions made on ATProto are received here');
        }
        if (idOf(activity.actor) !== actorUri) {
          return refuse(ctx, 403, 'actor_mismatch', 'activity.actor does not match actorUri');
        }
        const type = typeOf(activity);
        if (!type || !RECEIVABLE_TYPES.has(type)) {
          return refuse(ctx, 422, 'unsupported_type', `activity type ${String(type)} is not received here`);
        }
        const dataset = podDatasetOf(actorUri, this.settings.baseUrl);
        if (!dataset || !isPodActorUri(actorUri, this.settings.baseUrl)) {
          return refuse(ctx, 403, 'not_local_actor', 'actorUri is not a Pod of this provider');
        }
        let account: { username?: unknown } | null;
        try {
          account = await ctx.call<{ username?: unknown } | null>('auth.account.findByWebId', { webId: actorUri });
        } catch (err) {
          this.logger.error('[AtprotoBridgeApi] Account lookup failed', { actorUri, error: (err as Error).message });
          return refuse(ctx, 503, 'unavailable', 'account lookup failed');
        }
        if (!account || (typeof account.username === 'string' && account.username !== dataset)) {
          return refuse(ctx, 403, 'unknown_actor', 'actorUri has no account on this provider');
        }

        const key = intentKey(actorUri, bridgeMeta.canonicalIntentId);
        let claim;
        try {
          claim = await this.store.claim(key);
        } catch (err) {
          this.logger.error('[AtprotoBridgeApi] Intent store unavailable', { error: (err as Error).message });
          return refuse(ctx, 503, 'unavailable', 'intent store unavailable');
        }
        if (claim.state === 'done') {
          ctx.meta.$statusCode = 200;
          return { ...claim.result, duplicate: true };
        }
        if (claim.state === 'pending') {
          ctx.meta.$responseHeaders = { ...(ctx.meta.$responseHeaders || {}), 'Retry-After': '5' };
          return refuse(ctx, 503, 'in_progress', 'this intent is being posted; retry later');
        }

        let outcome;
        try {
          outcome = await this.postToOutbox(ctx, { actorUri, dataset, activity, bridge: bridgeMeta, type });
        } catch (err) {
          await this.store.release(key, claim.token).catch(releaseError =>
            this.logger.warn('[AtprotoBridgeApi] Could not release intent claim', {
              error: (releaseError as Error).message
            })
          );
          const status = statusForPostError(err as CodedError);
          const log = status >= 500 ? this.logger.error : this.logger.warn;
          log.call(this.logger, '[AtprotoBridgeApi] Outbox post failed', {
            actorUri,
            type,
            canonicalIntentId: bridgeMeta.canonicalIntentId,
            status,
            error: (err as Error).message
          });
          return refuse(ctx, status, status >= 500 ? 'processing_error' : 'rejected', (err as Error).message);
        }

        // The post is done: a failure to record it must not make the sidecar post it again only for that.
        try {
          await this.store.complete(key, outcome.result);
          await this.store.putAliases(outcome.aliases);
        } catch (err) {
          this.logger.warn('[AtprotoBridgeApi] Posted, but could not record the result', {
            canonicalIntentId: bridgeMeta.canonicalIntentId,
            error: (err as Error).message
          });
        }

        this.logger.info(`[AtprotoBridgeApi] ${type} from ATProto posted to ${actorUri}`, {
          activityId: outcome.result.activityId,
          canonicalIntentId: bridgeMeta.canonicalIntentId
        });
        ctx.meta.$statusCode = 202;
        return outcome.result;
      }
    }
  },

  methods: {
    parseBearerToken(authHeader: string) {
      if (!authHeader || typeof authHeader !== 'string') return null;
      const match = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
      return match ? (match[1] as string) : null;
    },

    safeTokenEquals(expected: string, provided: string | null) {
      if (!expected || !provided) return false;
      const exp = Buffer.from(String(expected), 'utf8');
      const got = Buffer.from(String(provided), 'utf8');
      if (exp.length !== got.length) return false;
      return crypto.timingSafeEqual(exp, got);
    },

    async postToOutbox(
      this: ReceiveServiceThis,
      ctx: ReceiveContext,
      {
        actorUri,
        dataset,
        activity,
        bridge,
        type
      }: { actorUri: string; dataset: string; activity: JsonRecord; bridge: ProtocolBridgeMetadata; type: string }
    ) {
      const actor = await ctx.call<JsonRecord | null>('activitypub.actor.get', { actorUri, webId: 'system' });
      const outbox = idOf(actor?.outbox);
      if (!outbox || podDatasetOf(outbox, this.settings.baseUrl) !== dataset) {
        const error: CodedError & Error = new Error(`No outbox found for ${actorUri}`);
        error.code = 503;
        throw error;
      }

      const aliases = await this.store.getAliases(collectSourceRefs(activity));
      let prepared = prepareActivity(activity, aliases);

      if (type === 'Update' && isRecord(prepared.object)) {
        const objectId = idOf(prepared.object);
        if (objectId && podDatasetOf(objectId, this.settings.baseUrl) === dataset) {
          const stored = await ctx.call<JsonRecord | null>(
            'ldp.resource.get',
            { resourceUri: objectId, accept: MIME_TYPES.JSON, webId: 'system' },
            { meta: { webId: 'system', dataset } }
          );
          if (isRecord(stored)) prepared = mergeUpdate(prepared, stored);
        }
      }

      const posted = await ctx.call<JsonRecord | null>(
        'activitypub.outbox.post',
        { ...prepared, collectionUri: outbox },
        {
          meta: {
            webId: actorUri,
            dataset,
            protocolBridge: bridge,
            protocolBridgeActorUri: actorUri,
            protocolBridgeActivityType: type
          }
        }
      );
      const activityId = idOf(posted);
      if (!activityId) {
        const error: CodedError & Error = new Error('The outbox returned no activity id');
        error.code = 500;
        throw error;
      }

      const result: ReceiveResult = { activityId, canonicalIntentId: bridge.canonicalIntentId };
      const learned = new Map<string, string>();
      const sourceActivityId = idOf(activity);
      if (sourceActivityId && sourceActivityId !== activityId) learned.set(sourceActivityId, activityId);
      if (type === 'Create') {
        const objectId = idOf(posted?.object);
        if (objectId) {
          result.objectId = objectId;
          const sourceObjectId = idOf(activity.object);
          if (sourceObjectId && sourceObjectId !== objectId) learned.set(sourceObjectId, objectId);
        }
      } else {
        const objectId = idOf(posted?.object);
        if (objectId) result.objectId = objectId;
      }
      return { result, aliases: learned };
    }
  }
};

export default InternalAtprotoBridgeApiService;
