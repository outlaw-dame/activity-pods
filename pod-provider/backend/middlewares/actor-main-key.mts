import { presentActivityStreamsActor, presentMainKey } from '../utils/activitypub-main-key.mts';

type ActionHandler = (ctx: unknown) => unknown;

// An ActivityPub server asks for application/activity+json, or for JSON-LD with the ActivityStreams profile.
const ACTIVITY_STREAMS_ACCEPT =
  /application\/activity\+json|profile\s*=\s*"?https:\/\/www\.w3\.org\/ns\/activitystreams/iu;

// SemApps' negotiateAccept rewrites meta.headers.accept to application/ld+json for any JSON flavour, so the
// request's own Accept is read from meta.originalHeaders (kept by parseHeader).
export const wantsActivityStreams = (ctx: unknown): boolean => {
  const meta = (ctx as { meta?: { originalHeaders?: { accept?: unknown }; headers?: { accept?: unknown } } } | null)
    ?.meta;
  const accept = meta?.originalHeaders?.accept ?? meta?.headers?.accept;
  return typeof accept === 'string' && ACTIVITY_STREAMS_ACCEPT.test(accept);
};

export const varyOnAccept = (ctx: unknown): void => {
  const meta = (ctx as { meta?: Record<string, unknown> } | null)?.meta;
  if (!meta || typeof meta !== 'object') return;
  const headers = (
    meta.$responseHeaders && typeof meta.$responseHeaders === 'object' ? meta.$responseHeaders : {}
  ) as Record<string, unknown>;
  const existingKey = Object.keys(headers).find(key => key.toLowerCase() === 'vary') ?? 'Vary';
  const existing = typeof headers[existingKey] === 'string' ? (headers[existingKey] as string) : '';
  const values = existing
    .split(',')
    .map(value => value.trim())
    .filter(Boolean);
  if (values.includes('*') || values.some(value => value.toLowerCase() === 'accept')) return;
  meta.$responseHeaders = { ...headers, [existingKey]: [...values, 'Accept'].join(', ') };
};

const presentResult = (result: unknown, activityStreams: boolean): unknown => {
  if (typeof result === 'string') {
    const trimmed = result.trimStart();
    if (!trimmed.startsWith('{')) return result;
    let parsed: unknown;
    try {
      parsed = JSON.parse(result);
    } catch {
      return result;
    }
    // A JSON string is itself an application/activity+json read.
    const presented = presentActivityStreamsActor(presentMainKey(parsed));
    return presented === parsed ? result : JSON.stringify(presented);
  }
  if (!result || typeof result !== 'object' || Buffer.isBuffer(result)) return result;
  const presented = presentMainKey(result);
  return activityStreams ? presentActivityStreamsActor(presented) : presented;
};

/**
 * Presents a Pod's actor document to other servers with its key at
 * `<actor>#main-key`, as Mastodon does (see utils/activitypub-main-key.mts).
 *
 * Only `ldp.api.get`, the HTTP read of a resource, is rewritten: internal
 * callers (webid.get, keys.*, the signer) keep seeing SemApps' own key
 * resource, which they match against `rdfs:seeAlso`. For an
 * `application/activity+json` request, ldp.api.get returns the document as a
 * JSON string (SemApps frames only `application/ld+json` into an object), so
 * both forms are handled. A read that asks for ActivityStreams (activity+json,
 * or JSON-LD with the ActivityStreams profile), as other ActivityPub servers
 * do, also gets a single ActivityStreams actor type and the security context
 * (presentActivityStreamsActor); a plain JSON-LD or Turtle read, as Solid
 * clients make, keeps its full typing.
 */
export const ActorMainKeyMiddleware = () => ({
  name: 'ActorMainKeyMiddleware',
  localAction(next: ActionHandler, action: { name: string }) {
    if (action.name !== 'ldp.api.get') return next;
    return async (ctx: unknown) => {
      const result = await next(ctx);
      const presented = presentResult(result, wantsActivityStreams(ctx));
      // The actor document now differs by Accept, so a cache in front of the provider must key on it.
      if (presented !== result) varyOnAccept(ctx);
      return presented;
    };
  }
});

export default ActorMainKeyMiddleware;
