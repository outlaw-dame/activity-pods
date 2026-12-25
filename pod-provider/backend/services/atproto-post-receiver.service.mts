/**
 * Posts one of our accounts made in an ATProto app (the Bluesky app, for one), published to the fediverse.
 *
 * An account here is one identity on both networks. A post written to its Pod goes to ATProto through the sidecar;
 * this is the other direction: the sidecar sees a post commit in the account's own ATProto repository and hands the
 * matching ActivityPub activity to this service, which posts it to the account's outbox like any post of theirs.
 * The Pod gives the post its id, stores it, signs it and delivers it, so blocks, reply policies and followers apply
 * as usual. The answer carries the id, which the sidecar needs for a later edit or delete.
 *
 * Route: POST /api/internal/atproto-bridge/receive (Bearer ACTIVITYPODS_TOKEN, the sidecar's credential)
 * Body:  { actorUri, activity, bridge: { canonicalIntentId, sourceProtocol, provenance, object? } }
 *
 *  - Only a Create, Update or Delete of a Note or Article by a local account, that ATProto is the origin of.
 *  - An Update or a Delete must name a post in that account's own Pod.
 *  - One canonicalIntentId is posted once: a repeat gets the first answer, a repeat while the first is still being
 *    posted gets 503 and is tried again.
 *  - The posted event carries `meta.protocolBridge`, so the sidecar does not write the post to ATProto again.
 *
 * Off switch: POD_ATPROTO_POSTS_TO_FEDIVERSE=false (every request is then answered 200, skipped).
 */
import crypto from 'crypto';
import Redis from 'ioredis';
import moleculerWeb from 'moleculer-web';
import { getDatasetFromUri } from '@semapps/ldp';
import { idOf, isObject, isOnActorPod, listOf, namesOnly, sameIri } from '../lib/actor-binding.mts';

/** moleculer-web's errors, as the route hook uses them (its declarations leave the third parameter out). */
interface WebErrorsUsed {
  UnAuthorizedError: new (type: string, data: unknown, message: string) => Error;
  ERR_INVALID_TOKEN: string;
}
const { Errors: WebErrors } = moleculerWeb as unknown as { Errors: WebErrorsUsed };

type JsonRecord = Record<string, unknown>;

const AS_NAMESPACE = 'https://www.w3.org/ns/activitystreams#';
const AS_PUBLIC = `${AS_NAMESPACE}Public`;
const INTENT_ID = /^[a-f0-9]{64}$/u;
const POST_TYPES = new Set(['Note', 'Article']);
const ACTIVITY_TYPES = new Set(['Create', 'Update', 'Delete']);
/** How long a claimed post may take before a repeat may try it again. */
const PENDING_TTL_SEC = 600;
/** The sidecar's own projection record lives as long. */
const DONE_TTL_SEC = 14 * 24 * 60 * 60;
/** Fields the Pod decides for a post it stores; the sidecar's values name ids that don't exist here. */
const POD_FIELDS = ['id', '@id', '@context', 'context', 'contextHistory', 'replies', 'url'];
/** Fields an edit made in an ATProto app replaces; the post keeps the rest (audience, reply target, quote). */
const EDITED_FIELDS = ['content', 'summary', 'sensitive', 'tag'];
/** Other renderings of the text, which would still say what the post said before the edit. */
const STALE_AFTER_EDIT = ['source', 'contentMap', 'summaryMap', 'nameMap'];

interface RedisUsed {
  get: (key: string) => Promise<string | null>;
  set: (...args: (string | number)[]) => Promise<unknown>;
  del: (key: string) => Promise<unknown>;
}
interface ReceiverContext {
  params: { actorUri?: unknown; activity?: unknown; bridge?: unknown };
  meta: { $statusCode?: number };
  call: <T = unknown>(action: string, params: JsonRecord, opts?: { meta?: JsonRecord }) => Promise<T>;
}
interface ReceiverThis {
  settings: { bearerToken: string; redisUrl: string; keyPrefix: string };
  redis: RedisUsed & { quit: () => Promise<unknown>; disconnect: () => void };
  broker: { call: (action: string, params: JsonRecord) => Promise<unknown> };
  logger: {
    info: (message: string, details?: JsonRecord) => void;
    warn: (message: string, details?: JsonRecord) => void;
    error: (message: string, details?: JsonRecord) => void;
  };
}
/** An error as Moleculer, SemApps or our middlewares throw it. */
interface ErrorLike {
  message?: string;
  code?: unknown;
  type?: unknown;
}
/** The answer to the sidecar. */
export interface ReceiverAnswer {
  success: boolean;
  activityId?: string | null;
  objectId?: string | null;
  skipped?: string;
  error?: string;
  message?: string;
}

const isEnabled = () => !/^(false|off|0|no)$/iu.test((process.env.POD_ATPROTO_POSTS_TO_FEDIVERSE || '').trim());
const isExternalDelivery = () =>
  (process.env.SEMAPPS_ACTIVITYPUB_REMOTE_DELIVERY_MODE || '').trim().toLowerCase() === 'external';

function tokenEquals(expected: string, header: unknown): boolean {
  const match = /^Bearer\s+(\S+)$/iu.exec(typeof header === 'string' ? header.trim() : '');
  if (!expected || !match) return false;
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(match[1] as string, 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

/** A list of addresses with the sidecar's guess at the followers collection replaced by the account's own. */
function addresses(value: unknown, actorUri: string, followers: string | null): string[] {
  const list = (Array.isArray(value) ? value : [value]).filter((item): item is string => typeof item === 'string');
  return [
    ...new Set(
      list
        .map(item => (item === `${actorUri}/followers` ? followers : item))
        .filter((item): item is string => !!item)
    )
  ];
}

/** When the author's app says the post was written, never later than now. */
function publishedAt(value: unknown): string {
  const time = typeof value === 'string' ? Date.parse(value) : Number.NaN;
  return new Date(Number.isNaN(time) ? Date.now() : Math.min(time, Date.now())).toISOString();
}

/** The post as the Pod should store it: no ids of ours made up elsewhere, addressed to the account's followers. */
export function newPost(
  object: JsonRecord,
  actorUri: string,
  followers: string | null,
  context: unknown[]
): JsonRecord {
  const post = { ...object };
  for (const field of POD_FIELDS) delete post[field];
  post['@context'] = context;
  post.attributedTo = actorUri;
  post.published = publishedAt(object.published);
  post.to = addresses(object.to, actorUri, followers);
  post.cc = addresses(object.cc, actorUri, followers);
  return post;
}

/**
 * The people and custom emojis the stored post names that ATProto has no way to name (someone on the fediverse only,
 * for one), as long as the new text still holds them.
 */
function tagsStillInText(stored: JsonRecord, object: JsonRecord): unknown[] {
  const text = typeof object.content === 'string' ? object.content : '';
  const names = new Set(listOf(object.tag).map(tag => (isObject(tag) ? tag.name : undefined)));
  return listOf(stored.tag).filter(
    tag =>
      isObject(tag) &&
      (tag.type === 'Mention' || tag.type === 'Emoji') &&
      typeof tag.name === 'string' &&
      tag.name.length > 1 &&
      !names.has(tag.name) &&
      text.includes(tag.name)
  );
}

/** The stored post with what the edit changed. */
export function editedPost(stored: JsonRecord, object: JsonRecord, context: unknown[]): JsonRecord {
  const post = { ...stored };
  // A term the Pod's own context lacks (sensitive) is read back as as:sensitive.
  for (const field of [...EDITED_FIELDS, ...STALE_AFTER_EDIT]) {
    for (const prefix of ['', 'as:', AS_NAMESPACE]) delete post[`${prefix}${field}`];
  }
  post['@context'] = [...new Set([...listOf(stored['@context']), ...context])];
  for (const field of EDITED_FIELDS) if (object[field] !== undefined) post[field] = object[field];
  // The sidecar leaves the media out when the post holds more of it here than on ATProto.
  if (object.attachment !== undefined) post.attachment = object.attachment;
  const kept = tagsStillInText(stored, object);
  if (kept.length > 0) post.tag = [...listOf(object.tag), ...kept];
  if (object.updated !== undefined) post.updated = object.updated;
  return post;
}

const isNotFound = (error: ErrorLike) => error?.code === 404 || error?.type === 'NOT_FOUND';

export const AtprotoPostReceiverService = {
  name: 'atproto-post-receiver',

  dependencies: ['api', 'jsonld.context', 'auth.account', 'activitypub.outbox', 'activitypub.actor'],

  settings: {
    bearerToken: process.env.ACTIVITYPODS_TOKEN || '',
    redisUrl: process.env.SEMAPPS_REDIS_CACHE_URL || process.env.REDIS_URL || 'redis://localhost:6379',
    keyPrefix: 'atproto-bridge:post:'
  },

  async started(this: ReceiverThis) {
    this.redis = new Redis(this.settings.redisUrl, { maxRetriesPerRequest: 2 }) as unknown as ReceiverThis['redis'];
    if (!this.settings.bearerToken) {
      this.logger.warn('[atproto-post-receiver] ACTIVITYPODS_TOKEN is not set; every request will be refused');
    }
    await this.broker.call('api.addRoute', {
      route: {
        name: 'atproto-post-receiver',
        path: '/api/internal/atproto-bridge',
        authorization: false,
        authentication: false,
        bodyParsers: { json: { strict: false, limit: '600kb' } },
        onBeforeCall: (_ctx: unknown, _route: unknown, req: { headers: Record<string, unknown> }) => {
          if (!tokenEquals(this.settings.bearerToken, req.headers.authorization)) {
            throw new WebErrors.UnAuthorizedError(WebErrors.ERR_INVALID_TOKEN, null, 'Unauthorized');
          }
        },
        aliases: { 'POST /receive': 'atproto-post-receiver.receive' }
      },
      toBottom: false
    });
  },

  async stopped(this: ReceiverThis) {
    if (this.redis) await this.redis.quit().catch(() => this.redis.disconnect());
  },

  actions: {
    receive: {
      async handler(this: ReceiverThis, ctx: ReceiverContext): Promise<ReceiverAnswer> {
        const answer = (status: number, body: ReceiverAnswer) => {
          ctx.meta.$statusCode = status;
          return body;
        };
        const refuse = (status: number, error: string, message: string) =>
          answer(status, { success: false, error, message });

        if (!isEnabled()) return answer(200, { success: true, skipped: 'switched_off' });
        // External delivery hands the sidecar a fixed plan with no room for the mark that this post came from
        // ATProto, so the sidecar would write it there a second time.
        if (isExternalDelivery()) return refuse(422, 'unsupported_delivery_mode', 'Not supported with external delivery');

        const { actorUri, activity, bridge } = ctx.params || {};
        if (typeof actorUri !== 'string' || !isObject(activity) || !isObject(bridge)) {
          return refuse(400, 'invalid_request', 'actorUri, activity and bridge are required');
        }
        const type = activity.type;
        const provenance = isObject(bridge.provenance) ? bridge.provenance : {};
        const intentId = bridge.canonicalIntentId;
        if (typeof type !== 'string' || !ACTIVITY_TYPES.has(type)) {
          return refuse(400, 'invalid_request', 'Only Create, Update and Delete are accepted');
        }
        if (typeof intentId !== 'string' || !INTENT_ID.test(intentId)) {
          return refuse(400, 'invalid_request', 'bridge.canonicalIntentId is required');
        }
        if (provenance.originProtocol !== 'atproto' || provenance.projectionMode === 'mirrored') {
          return refuse(400, 'invalid_request', 'Only posts that originate on ATProto are accepted');
        }
        if (!sameIri(idOf(activity.actor), actorUri)) {
          return refuse(400, 'actor_mismatch', 'activity.actor does not match actorUri');
        }
        const object = activity.object;
        if (type !== 'Delete' && !(isObject(object) && POST_TYPES.has(object.type as string))) {
          return refuse(400, 'invalid_request', 'The object must be a Note or an Article');
        }
        if (type !== 'Delete' && !namesOnly((object as JsonRecord).attributedTo, actorUri)) {
          return refuse(400, 'actor_mismatch', 'The object is not by actorUri');
        }
        const objectUri = type === 'Create' ? null : idOf(object);
        if (type !== 'Create' && (!objectUri || !isOnActorPod(objectUri, actorUri) || sameIri(objectUri, actorUri))) {
          return refuse(400, 'invalid_request', 'The post is not in the account\'s Pod');
        }
        const account = await ctx.call<JsonRecord | null>('auth.account.findByWebId', { webId: actorUri });
        const dataset = getDatasetFromUri(actorUri);
        if (!account || account.deletedAt || !dataset) {
          return refuse(403, 'forbidden', 'actorUri is not hosted here');
        }
        // Every read and write below is in the account's own Pod: without its dataset, SemApps takes the actor for a
        // remote one and fetches it over HTTP.
        const meta = { webId: actorUri, dataset };

        const key = `${this.settings.keyPrefix}${intentId}`;
        if ((await this.redis.set(key, 'pending', 'EX', PENDING_TTL_SEC, 'NX')) !== 'OK') {
          const earlier = await this.redis.get(key);
          if (earlier && earlier !== 'pending') return answer(200, JSON.parse(earlier) as ReceiverAnswer);
          return refuse(503, 'in_progress', 'This post is being published');
        }

        let posted: JsonRecord | null = null;
        try {
          const actor = await ctx.call<JsonRecord | null>(
            'activitypub.actor.get',
            { actorUri, webId: actorUri },
            { meta }
          );
          const outbox = idOf(actor?.outbox);
          const followers = idOf(actor?.followers);
          if (!outbox) {
            await this.redis.del(key);
            return refuse(404, 'not_found', 'The account has no outbox');
          }

          // The Pod's own terms (Hashtag, for one) and those the sidecar wrote the post with: the store drops what it has
          // no term for.
          const context = [
            ...new Set([...listOf(await ctx.call('jsonld.context.get', {})), ...listOf(activity['@context'])])
          ];
          let params: JsonRecord;
          if (type === 'Create') {
            const post = newPost(object as JsonRecord, actorUri, followers, context);
            params = { '@context': context, type, actor: actorUri, object: post, to: post.to, cc: post.cc };
          } else {
            const stored = await ctx
              .call<JsonRecord | null>(
                'ldp.resource.get',
                { resourceUri: objectUri, accept: 'application/ld+json', webId: actorUri },
                { meta }
              )
              .catch((error: ErrorLike) => {
                if (isNotFound(error)) return null;
                throw error;
              });
            const gone = !stored || stored.type === 'Tombstone';
            if (gone || !namesOnly(stored.attributedTo, actorUri)) {
              await this.redis.del(key);
              if (gone) return answer(200, { success: true, objectId: objectUri, skipped: 'gone' });
              return refuse(403, 'forbidden', 'The post is not by this account');
            }
            // A post its author later narrowed (to followers, for one) keeps its audience.
            const to = addresses(stored.to, actorUri, followers);
            const cc = addresses(stored.cc, actorUri, followers);
            params = {
              '@context': context,
              type,
              actor: actorUri,
              object: type === 'Update' ? editedPost(stored, object as JsonRecord, context) : objectUri,
              to: to.length + cc.length > 0 ? to : [AS_PUBLIC],
              cc: to.length + cc.length > 0 ? cc : followers ? [followers] : []
            };
          }

          posted = await ctx.call<JsonRecord>(
            'activitypub.outbox.post',
            { collectionUri: outbox, ...params },
            {
              meta: {
                ...meta,
                protocolBridge: {
                  activityType: type,
                  canonicalIntentId: intentId,
                  sourceProtocol: 'atproto',
                  provenance: { ...provenance, projectionMode: 'mirrored' },
                  ...(isObject(bridge.object) ? { object: bridge.object } : {})
                }
              }
            }
          );
        } catch (error) {
          await this.redis.del(key).catch(() => undefined);
          const code = Number((error as ErrorLike)?.code);
          const refused = code >= 400 && code < 500 && code !== 408 && code !== 429;
          this.logger[refused ? 'warn' : 'error']('[atproto-post-receiver] The post was not published', {
            type,
            actorUri,
            error: (error as ErrorLike)?.message
          });
          return refused
            ? refuse(422, 'rejected', String((error as ErrorLike)?.message))
            : refuse(500, 'processing_error', String((error as ErrorLike)?.message));
        }

        const result: ReceiverAnswer = {
          success: true,
          activityId: idOf(posted),
          objectId: type === 'Create' ? idOf(posted?.object) : objectUri
        };
        // The post is out: failing to note it must not make the sidecar send it again.
        await this.redis.set(key, JSON.stringify(result), 'EX', DONE_TTL_SEC).catch((error: Error) => {
          this.logger.warn('[atproto-post-receiver] Could not note a published post', { error: error.message });
        });
        return answer(200, result);
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default AtprotoPostReceiverService;
