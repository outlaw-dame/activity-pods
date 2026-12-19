/**
 * RemoteProfileMediaMiddleware
 *
 * Keeps the media pipeline's copies of other servers' profile pictures and banners current, and ready before
 * anyone looks at them:
 *
 *  - activitypub.inbox.post: a remote actor's Update of itself (a profile change) asks the pipeline to fetch its
 *    `icon` and `image` again, so a picture replaced at the same address is not served stale for weeks.
 *  - activitypub.outbox.post: a Follow of a remote actor asks the pipeline to fetch that actor's `icon` and
 *    `image` now, so the first view of the profile doesn't wait on the copy.
 *
 * ATProto avatars and banners are named by their blob CID, so a changed picture already has a new address.
 *
 * Neither path waits on the pipeline or changes what is stored; a failed or skipped refresh only means the
 * first view fetches the picture, as before. The pipeline applies its own limits per remote host and skips
 * copies fetched in the last ten minutes, and a URL asked for here is not asked for again within that time.
 *
 * Settings: those of utils/remote-media-links.mts (MEDIA_PIPELINE_INGRESS_URL, MEDIA_PIPELINE_TOKEN;
 * POD_REMOTE_MEDIA_PROXY=false turns this off too). On by default. Off switch: POD_REMOTE_PROFILE_MEDIA=false.
 */
import { readRemoteMediaSettings, type RemoteMediaSettings } from '../utils/remote-media-links.mts';

type JsonRecord = Record<string, unknown>;

const ACTOR_TYPES = new Set(['Person', 'Service', 'Application', 'Group', 'Organization']);
const REQUEST_TIMEOUT_MS = 3000;
const RECENT_TTL_MS = 10 * 60 * 1000;
const RECENT_MAX = 2000;
const MAX_URLS = 4;

interface ResponseLike {
  ok: boolean;
  status: number;
}
type RefreshFetch = (
  url: string,
  init: { method: string; headers: Record<string, string>; body: string; signal: AbortSignal }
) => Promise<ResponseLike>;

interface MiddlewareContext {
  params?: JsonRecord | null;
  meta?: JsonRecord | null;
  call: (action: string, params: JsonRecord, opts?: JsonRecord) => Promise<unknown>;
}
type ActionHandler = (ctx: MiddlewareContext) => unknown;

export interface RemoteProfileMediaOptions {
  baseUrl?: string;
  enabled?: boolean;
  settings?: Pick<RemoteMediaSettings, 'enabled' | 'pipelineOrigin' | 'token'>;
  fetchImpl?: RefreshFetch;
  logger?: { warn: (message: string) => void };
  now?: () => number;
}

const listOf = (value: unknown): unknown[] => (value === undefined || value === null ? [] : Array.isArray(value) ? value : [value]);

const idOf = (value: unknown): string | null => {
  if (typeof value === 'string' && value) return value;
  if (value && typeof value === 'object') {
    const record = value as JsonRecord;
    const id = record.id ?? record['@id'];
    if (typeof id === 'string' && id) return id;
  }
  return null;
};

const typesOf = (value: unknown): string[] => {
  if (!value || typeof value !== 'object') return [];
  const record = value as JsonRecord;
  return listOf(record.type ?? record['@type'])
    .filter((type): type is string => typeof type === 'string')
    .map(type => type.replace(/^(as:|https:\/\/www\.w3\.org\/ns\/activitystreams#)/, ''));
};

const httpUrl = (value: unknown): string | null => {
  if (typeof value !== 'string') return null;
  try {
    const { protocol } = new URL(value);
    return protocol === 'https:' || protocol === 'http:' ? value : null;
  } catch {
    return null;
  }
};

/** The first http(s) URL of an ActivityStreams Image (or Link, or bare URL), as icon and image are given. */
export function imageUrlOf(value: unknown): string | null {
  for (const entry of listOf(value)) {
    const direct = httpUrl(entry);
    if (direct) return direct;
    if (!entry || typeof entry !== 'object') continue;
    const record = entry as JsonRecord;
    for (const candidate of listOf(record.url ?? record.href)) {
      const url = httpUrl(candidate) ?? httpUrl((candidate as JsonRecord | null)?.href);
      if (url) return url;
    }
  }
  return null;
}

/** The avatar and banner URLs of an actor document. */
export function profileMediaUrls(actor: unknown): string[] {
  if (!actor || typeof actor !== 'object') return [];
  const record = actor as JsonRecord;
  return [...new Set([imageUrlOf(record.icon), imageUrlOf(record.image)].filter((url): url is string => Boolean(url)))];
}

export function RemoteProfileMediaMiddleware({
  baseUrl,
  enabled = process.env.POD_REMOTE_PROFILE_MEDIA !== 'false',
  settings = readRemoteMediaSettings(),
  fetchImpl = fetch,
  logger = console,
  now = Date.now
}: RemoteProfileMediaOptions = {}) {
  const localOrigin = (() => {
    try {
      return baseUrl ? new URL(baseUrl).origin : null;
    } catch {
      return null;
    }
  })();
  const isRemote = (uri: string | null): uri is string => {
    if (!uri) return false;
    try {
      const { origin, protocol } = new URL(uri);
      return (protocol === 'https:' || protocol === 'http:') && origin !== localOrigin;
    } catch {
      return false;
    }
  };
  const active = enabled && Boolean(settings.enabled && settings.pipelineOrigin && settings.token);

  // A URL asked for recently is not asked for again: one remote Update reaches every follower's inbox here.
  const recent = new Map<string, number>();
  const takeFresh = (urls: string[]): string[] => {
    const at = now();
    for (const [url, when] of recent) {
      if (at - when < RECENT_TTL_MS && recent.size <= RECENT_MAX) break;
      recent.delete(url);
    }
    return urls.filter(url => {
      const when = recent.get(url);
      if (when !== undefined && at - when < RECENT_TTL_MS) return false;
      recent.delete(url);
      recent.set(url, at);
      return true;
    });
  };

  const refresh = async (urls: string[], account: string) => {
    const fresh = takeFresh(urls.slice(0, MAX_URLS));
    if (fresh.length === 0) return;
    const response = await fetchImpl(`${settings.pipelineOrigin}/internal/remote-media/refresh`, {
      method: 'POST',
      headers: { authorization: `Bearer ${settings.token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ items: fresh.map(url => ({ url, account })) }),
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
    });
    if (!response.ok) throw new Error(`status ${response.status}`);
  };

  const quietly = (work: Promise<void>) => {
    work.catch(error => {
      logger.warn(`[RemoteProfileMedia] Refresh skipped (${(error as Error | null)?.message || error}); the first view fetches it`);
    });
  };

  /** A remote actor's Update of itself, as it reached an inbox here. */
  const onInbound = (activity: JsonRecord) => {
    if (!typesOf(activity).includes('Update')) return;
    const actorUri = idOf(activity.actor);
    const object = activity.object;
    if (!isRemote(actorUri) || !object || typeof object !== 'object' || idOf(object) !== actorUri) return;
    if (!typesOf(object).some(type => ACTOR_TYPES.has(type))) return;
    const urls = profileMediaUrls(object);
    if (urls.length) quietly(refresh(urls, actorUri));
  };

  /** A Follow one of our accounts sent to a remote actor. */
  const onFollow = (ctx: MiddlewareContext, activity: JsonRecord) => {
    if (!typesOf(activity).includes('Follow')) return;
    const target = idOf(activity.object);
    if (!isRemote(target)) return;
    quietly(
      (async () => {
        const actor = await ctx.call('activitypub.actor.get', { actorUri: target, webId: 'system' });
        const urls = idOf(actor) === target ? profileMediaUrls(actor) : [];
        if (urls.length) await refresh(urls, target);
      })()
    );
  };

  return {
    name: 'RemoteProfileMediaMiddleware',
    localAction(next: ActionHandler, action: { name?: string }) {
      if (!active) return next;
      if (action?.name === 'activitypub.inbox.post') {
        return async (ctx: MiddlewareContext) => {
          const result = await next(ctx);
          if (ctx.params) onInbound(ctx.params);
          return result;
        };
      }
      if (action?.name === 'activitypub.outbox.post') {
        return async (ctx: MiddlewareContext) => {
          const result = await next(ctx);
          if (ctx.params) onFollow(ctx, ctx.params);
          return result;
        };
      }
      return next;
    }
  };
}
