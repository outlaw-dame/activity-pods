/**
 * Applies this server's blocks and word lists (utils/server-blocks.mts) where a Pod meets other servers without the
 * sidecar in between:
 *
 *   activitypub.inbox.post                an activity delivered straight to a Pod's inbox gets the sidecar's check.
 *                                         Refused: answered 202, as the sidecar does, so the sender learns nothing
 *                                         (one from a blocked server got a 401 before, for its signature).
 *                                         Nobody to ask: 503, so it is sent again. What the sidecar passes on, and
 *                                         what the shared inbox took in, is checked already.
 *   signature.verifyHttpSignature         a request signed by a blocked server isn't valid; its key isn't fetched.
 *   activitypub.outbox.post               nobody here can follow an account on a blocked server.
 *   activitypub.activity.getRecipients    nothing is sent to a blocked server, and its actors aren't read for it.
 *   signature.proxy.query                 nothing is read from a blocked server, however reads are routed
 *   ldp.remote.getNetwork                 (POD_REMOTE_FETCH).
 *
 * A limited server's accounts can be followed and read, as on Mastodon; discovery leaves them out.
 */
import moleculer from 'moleculer';
import { hasType, idOf } from '../lib/block-enforcement.mts';
import { serverBlocks } from '../utils/server-blocks.mts';
import { signatureKeyId } from './signer-key-cache.mts';

const { MoleculerError } = moleculer.Errors;

type JsonRecord = Record<string, unknown>;
interface ServerBlocksContext {
  params: JsonRecord;
  meta: JsonRecord & { webId?: unknown; $statusCode?: number };
  broker: {
    call: (action: string, params: JsonRecord) => Promise<unknown>;
    logger?: { info: (message: string, data?: unknown) => void };
  };
}
type ActionHandler = (ctx: ServerBlocksContext) => unknown;

const listOf = (value: unknown): unknown[] => (Array.isArray(value) ? value : [value]);
/** A property of an activity, its name written short or the long way. */
const stated = (activity: JsonRecord, name: string): unknown[] =>
  [name, `as:${name}`, `https://www.w3.org/ns/activitystreams#${name}`].flatMap(key => listOf(activity[key]));

function wrapInboxPost(next: ActionHandler, ownOrigin: string | null): ActionHandler {
  return async ctx => {
    const activity: JsonRecord = { ...ctx.params };
    delete activity.collectionUri;
    const actorUri = idOf(activity.actor);
    // inbox.post itself refuses an activity whose sender isn't its actor.
    if (ctx.meta?.skipSignatureValidation || !actorUri || actorUri !== ctx.meta?.webId || originOf(actorUri) === ownOrigin) {
      return next(ctx);
    }
    // A body that isn't the one signed goes on to inbox.post, which refuses it.
    const { rawBody, originalHeaders } = ctx.meta;
    const signed =
      rawBody && originalHeaders
        ? await ctx.broker.call('signature.verifyDigest', { body: rawBody, headers: originalHeaders }).catch(() => false)
        : false;
    if (!signed) return next(ctx);
    const verdict = await serverBlocks().screen(activity, actorUri);
    if ('unavailable' in verdict) {
      throw new MoleculerError('Service temporarily unavailable, try again later', 503, 'MODERATION_UNAVAILABLE');
    }
    if (verdict.accepted) return next(ctx);
    ctx.broker.logger?.info('[server-blocks] dropped an activity delivered to a Pod', {
      activityId: idOf(activity),
      actorUri,
      by: verdict.by
    });
    ctx.meta.$statusCode = 202;
    return undefined;
  };
}

function originOf(value: unknown): string | null {
  try {
    return new URL(String(value)).origin;
  } catch {
    return null;
  }
}

function wrapOutboxPost(next: ActionHandler): ActionHandler {
  return async ctx => {
    if (hasType(ctx.params, 'Follow')) {
      const wanted = [...stated(ctx.params, 'object'), ...stated(ctx.params, 'to')].map(target => idOf(target));
      for (const target of wanted) {
        if (await serverBlocks().isSuspended(target)) {
          throw new MoleculerError('This provider blocks the server of that account', 403, 'SERVER_BLOCKED');
        }
      }
    }
    return next(ctx);
  };
}

function wrapGetRecipients(next: ActionHandler): ActionHandler {
  return async ctx => {
    const recipients = await next(ctx);
    if (!Array.isArray(recipients) || recipients.length === 0) return recipients;
    const blocked = await Promise.all(recipients.map(uri => serverBlocks().isSuspended(uri)));
    return blocked.includes(true) ? recipients.filter((_, index) => !blocked[index]) : recipients;
  };
}

export const ServerBlocksMiddleware = ({ baseUrl }: { baseUrl?: string } = {}) => {
  const ownOrigin = originOf(baseUrl);
  return {
    name: 'ServerBlocksMiddleware',
    localAction(next: ActionHandler, action: { name: string }): ActionHandler {
      switch (action.name) {
        case 'activitypub.inbox.post':
          return wrapInboxPost(next, ownOrigin);
        case 'activitypub.outbox.post':
          return wrapOutboxPost(next);
        case 'activitypub.activity.getRecipients':
          return wrapGetRecipients(next);
        case 'signature.verifyHttpSignature':
          return async ctx => {
            if (await serverBlocks().isSuspended(signatureKeyId(ctx.params?.headers))) return { isValid: false };
            // A header can name two keys: whoever the signature turned out to be from counts.
            const verified = (await next(ctx)) as { actorUri?: unknown } | undefined;
            return (await serverBlocks().isSuspended(verified?.actorUri)) ? { isValid: false } : verified;
          };
        case 'signature.proxy.query':
          return async ctx =>
            (await serverBlocks().isSuspended(ctx.params?.url))
              ? { ok: false, status: 403, statusText: 'domain-blocked', headers: {} }
              : next(ctx);
        case 'ldp.remote.getNetwork':
          return async ctx => {
            if (await serverBlocks().isSuspended(ctx.params?.resourceUri)) throw new MoleculerError('domain-blocked', 403);
            return next(ctx);
          };
        default:
          return next;
      }
    }
  };
};
