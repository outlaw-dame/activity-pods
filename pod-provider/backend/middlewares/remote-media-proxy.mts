/**
 * RemoteMediaProxyMiddleware
 *
 * Apps that read posts straight from a pod (the pod's own resources and
 * collections through `ldp.api.get`, remote objects through the pod's
 * `/proxy`) get other servers' media as the media pipeline's processed copy,
 * the same links the sidecar feed hands out, for ActivityPub and ATProto
 * media alike. The reader never contacts the remote server and never gets
 * its metadata (location included); takedowns and the 45-day cache apply.
 *
 * Scope: only responses read by an account of this pod provider (an app
 * acting for its user). Anonymous readers and other servers get objects
 * unchanged, so federation and signatures are untouched. Stored objects are
 * never modified; only the response is.
 *
 * Fields: media under `attachment`, `image`, `icon` and `preview`, at any depth. Under
 * `attachment` only items that are media are rewritten: type Image, Video,
 * Audio or Document, or a mediaType image/*, video/* or audio/*. Link
 * previews and other links (`{type: 'Link', mediaType: 'text/html'}`,
 * FEP-0ea0) are left as they are. Under `icon`, `image` and `preview` an
 * untyped value is taken as an image. A media item's link may be `url`,
 * `href`, or only its `id`. Media of our own origins (this pod, the media
 * CDN) is left alone.
 *
 * A media object that is itself the post (PeerTube's top-level Video, an
 * Audio from Funkwhale or Castopod) has its media links in its own `url`:
 * those are proxied too, and its page links (text/html) left alone.
 *
 * Streaming manifests (HLS .m3u8, DASH .mpd) can't be proxied: they name
 * their segments on the remote server, so a player would fetch those
 * directly. They are removed, like media the pipeline refuses; the file
 * links next to them (PeerTube lists MP4s too) stay, proxied.
 *
 * When the pipeline refuses a URL (blocked, taken down), that media is
 * removed from the response rather than handed to the app. When the
 * pipeline can't answer at all (down, or without the links endpoint), media
 * is passed through unchanged, as before this middleware existed.
 */

import { RemoteMediaLinks, readRemoteMediaSettings, originOf, linkKey } from '../utils/remote-media-links.mts';
import type { RemoteMediaEntry, RemoteMediaSettings } from '../utils/remote-media-links.mts';

type JsonRecord = Record<string, unknown>;
/** Called for each media URL with the account that owns it; its return value replaces the URL (undefined drops it). */
type VisitUrl = (url: string, owner: string | undefined) => unknown;
interface LinksSource {
  linksFor: (entries: Iterable<RemoteMediaEntry>) => Promise<Map<string, string>>;
}
interface Logger {
  warn: (message: string) => void;
}
/** The parts of a Moleculer Context the middleware reads and writes. */
interface ProxyContext {
  meta?: { webId?: unknown; $responseHeaders?: Record<string, unknown> } | null;
  service?: { logger?: Logger } | null;
}
type ActionHandler = (ctx: ProxyContext) => Promise<unknown>;
export interface RemoteMediaProxyOptions {
  baseUrl?: string;
  settings?: RemoteMediaSettings;
  links?: LinksSource | null;
}

const MEDIA_KEYS = new Set<string>(['attachment', 'image', 'icon', 'preview']);
// Keys whose untyped values are images (ActivityStreams range: Image | Link).
const IMAGE_KEYS = new Set<string>(['image', 'icon', 'preview']);
// Types of objects that are media themselves when they are the post.
const TOP_LEVEL_MEDIA_TYPES = new Set<string>(['Video', 'Audio', 'Image']);
const STREAM_MANIFEST_MIME = /^application\/(x-mpegurl|vnd\.apple\.mpegurl|dash\+xml)$/i;
const MEDIA_OBJECT_TYPES = new Set<string>(['Image', 'Video', 'Audio', 'Document']);
const MEDIA_MIME = /^(image|video|audio)\//i;
const READ_ACTIONS = new Set<string>(['ldp.api.get', 'signature.proxy.api_query']);
const ACTOR_TYPES = new Set<string>(['Person', 'Service', 'Application', 'Group', 'Organization']);
const MAX_DEPTH = 32;
// stripMedia runs past MAX_DEPTH; anything nested deeper than this is dropped.
const MAX_STRIP_DEPTH = 256;
const MAX_URLS = 500;

const isHttpUrl = (value: unknown): value is string =>
  typeof value === 'string' && /^https?:\/\//i.test(value) && value.length <= 2048;

const idOf = (value: unknown): string | undefined =>
  typeof value === 'string'
    ? value
    : value && typeof (value as JsonRecord).id === 'string'
      ? ((value as JsonRecord).id as string)
      : undefined;

const typesOf = (input: unknown): string[] => {
  const value = input as JsonRecord | null | undefined;
  const type = value && (value.type ?? value['@type']);
  return (Array.isArray(type) ? type : [type]).filter((entry): entry is string => typeof entry === 'string');
};

/**
 * The account whose media this object carries: its author (`attributedTo`,
 * or `actor` for an activity), or the actor itself for an actor's avatar
 * and banner. Media links carry it so suspending the account stops them.
 */
const ownerOf = (value: JsonRecord, inherited: string | undefined): string | undefined => {
  const author =
    idOf(Array.isArray(value.attributedTo) ? value.attributedTo[0] : value.attributedTo) ?? idOf(value.actor);
  if (author) return author;
  if (typesOf(value).some(type => ACTOR_TYPES.has(type)) && typeof value.id === 'string') return value.id;
  return inherited;
};

/**
 * 'media' for a media item, 'other' for an object that says it is something
 * else (a typed Link to a page, a PropertyValue...), 'unknown' when it says
 * neither.
 */
const isStreamManifest = (value: unknown) =>
  Boolean(value) &&
  typeof value === 'object' &&
  typeof (value as JsonRecord).mediaType === 'string' &&
  STREAM_MANIFEST_MIME.test((value as JsonRecord).mediaType as string);

const classify = (value: JsonRecord): 'media' | 'other' | 'unknown' => {
  const types = typesOf(value);
  const mediaType = typeof value.mediaType === 'string' ? value.mediaType : '';
  if (types.some(type => MEDIA_OBJECT_TYPES.has(type)) || MEDIA_MIME.test(mediaType)) return 'media';
  return types.length > 0 || mediaType ? 'other' : 'unknown';
};

/**
 * Removes every media key, at any depth (used past the depth limit: fail
 * closed). Bounded too: anything nested past MAX_STRIP_DEPTH is dropped.
 */
const stripMedia = (value: unknown, depth = 0): unknown => {
  if (!value || typeof value !== 'object') return value;
  if (depth > MAX_STRIP_DEPTH) return undefined;
  if (Array.isArray(value)) {
    return value.map(entry => stripMedia(entry, depth + 1)).filter(entry => entry !== undefined);
  }
  const next: JsonRecord = {};
  for (const [key, child] of Object.entries(value)) {
    if (MEDIA_KEYS.has(key)) continue;
    const stripped = stripMedia(child, depth + 1);
    if (stripped !== undefined) next[key] = stripped;
  }
  return next;
};

/** Calls visit(url, owner) for each media URL under a media key; its return value replaces the URL. */
/**
 * onRemoved: called when a link is removed by policy alone (a streaming
 * manifest), so a caller knows the response changed even with nothing to ask
 * the pipeline about.
 */
export const walkMedia = (
  root: unknown,
  visit: VisitUrl,
  onTruncated: () => void = () => undefined,
  onRemoved: () => void = () => undefined
): unknown => {
  const tooDeep = (depth: number) => {
    if (depth <= MAX_DEPTH) return false;
    onTruncated();
    return true;
  };

  /** A media item: its url/href links, or its id when it has neither. Undefined drops it. */
  const visitMediaObject = (value: JsonRecord, depth: number, owner: string | undefined): unknown => {
    const next: JsonRecord = { ...value };
    let hadLink = false;
    for (const key of ['url', 'href']) {
      if (next[key] === undefined) continue;
      hadLink = true;
      const rewritten = visitLinks(next[key], depth + 1, owner);
      if (rewritten === undefined || (Array.isArray(rewritten) && rewritten.length === 0)) delete next[key];
      else next[key] = rewritten;
    }
    if (hadLink) {
      // A media object whose every link was removed is dropped whole, so
      // apps don't get an attachment with nothing to load.
      if (next.url === undefined && next.href === undefined) return undefined;
    } else if (typeof next.id === 'string') {
      const rewritten = visit(next.id, owner);
      if (rewritten === undefined) return undefined;
      next.id = rewritten;
    }
    // Its links are done; walk the rest (nested media, an embedded author).
    return walkObject(next, depth + 1, owner, true);
  };

  /** The url/href value of a media item: strings and untyped or media links are media. */
  const visitLinks = (value: unknown, depth: number, owner: string | undefined): unknown => {
    if (tooDeep(depth)) return undefined;
    if (typeof value === 'string') return visit(value, owner);
    if (Array.isArray(value)) {
      return value.map(entry => visitLinks(entry, depth + 1, owner)).filter(entry => entry !== undefined);
    }
    if (value && typeof value === 'object') {
      if (isStreamManifest(value)) {
        onRemoved();
        return undefined;
      }
      return classify(value as JsonRecord) === 'other'
        ? walkObject(value, depth + 1, owner)
        : visitMediaObject(value as JsonRecord, depth, owner);
    }
    return value;
  };

  /**
   * The own `url` of a media object that is the post: media links are
   * proxied, page links walked as they are, manifests removed. A bare string
   * says nothing about what it is, so it is left alone.
   */
  const visitTopLevelUrls = (value: unknown, depth: number, owner: string | undefined): unknown => {
    if (tooDeep(depth)) return undefined;
    if (typeof value === 'string') return value;
    if (Array.isArray(value)) {
      return value.map(entry => visitTopLevelUrls(entry, depth + 1, owner)).filter(entry => entry !== undefined);
    }
    if (value && typeof value === 'object') {
      if (isStreamManifest(value)) {
        onRemoved();
        return undefined;
      }
      return classify(value as JsonRecord) === 'media'
        ? visitMediaObject(value as JsonRecord, depth, owner)
        : walkObject(value, depth + 1, owner);
    }
    return value;
  };

  /** A value under a media key. `implicitImage`: untyped values are images (icon, image). */
  const visitMediaValue = (value: unknown, depth: number, owner: string | undefined, implicitImage: boolean): unknown => {
    if (tooDeep(depth)) return undefined;
    if (typeof value === 'string') return implicitImage ? visit(value, owner) : value;
    if (Array.isArray(value)) {
      return value
        .map(entry => visitMediaValue(entry, depth + 1, owner, implicitImage))
        .filter(entry => entry !== undefined);
    }
    if (value && typeof value === 'object') {
      const kind = classify(value as JsonRecord);
      if (kind === 'media' || (kind === 'unknown' && implicitImage)) {
        return visitMediaObject(value as JsonRecord, depth, owner);
      }
      return walkObject(value, depth + 1, owner);
    }
    return value;
  };
  const walkObject = (value: unknown, depth: number, inheritedOwner: string | undefined, linksDone = false): unknown => {
    if (!value || typeof value !== 'object') return value;
    if (depth > MAX_DEPTH) {
      onTruncated();
      return stripMedia(value);
    }
    if (Array.isArray(value)) return value.map(entry => walkObject(entry, depth + 1, inheritedOwner));
    const owner = ownerOf(value as JsonRecord, inheritedOwner);
    const next: JsonRecord = {};
    const mediaPost = !linksDone && typesOf(value).some(type => TOP_LEVEL_MEDIA_TYPES.has(type));
    for (const [key, child] of Object.entries(value)) {
      if (mediaPost && key === 'url') {
        const rewritten = visitTopLevelUrls(child, depth + 1, owner);
        if (rewritten !== undefined && !(Array.isArray(rewritten) && rewritten.length === 0)) next[key] = rewritten;
      } else if (MEDIA_KEYS.has(key)) {
        const rewritten = visitMediaValue(child, depth + 1, owner, IMAGE_KEYS.has(key));
        if (rewritten !== undefined) next[key] = rewritten;
      } else if (child && typeof child === 'object') {
        // An actor embedded as attributedTo/actor carries its own avatar.
        next[key] = walkObject(
          child,
          depth + 1,
          key === 'attributedTo' || key === 'actor' ? (idOf(child) ?? owner) : owner
        );
      } else {
        next[key] = child;
      }
    }
    return next;
  };
  return walkObject(root, 0, undefined);
};

export const RemoteMediaProxyMiddleware = ({
  baseUrl,
  settings: settingsOverride,
  links: linksOverride
}: RemoteMediaProxyOptions = {}) => {
  const settings = settingsOverride || readRemoteMediaSettings();
  const baseOrigin = originOf(baseUrl || '');
  const localOrigins = new Set([baseOrigin, ...settings.localOrigins].filter(Boolean));
  const links: LinksSource | null =
    linksOverride ||
    (settings.enabled
      ? new RemoteMediaLinks({
          pipelineOrigin: settings.pipelineOrigin,
          token: settings.token,
          timeoutMs: settings.timeoutMs
        })
      : null);

  const isOwnAccount = (webId: unknown) => typeof webId === 'string' && Boolean(baseOrigin) && webId.startsWith(`${baseOrigin}/`);

  const isRemote = (url: unknown) => {
    const origin = originOf(url);
    return Boolean(origin) && !localOrigins.has(origin);
  };

  const rewrite = async (body: unknown, logger: Logger): Promise<{ body: unknown; changed: boolean }> => {
    const remote = new Map<string, RemoteMediaEntry>();
    let truncated = false;
    let removed = false;
    const scanned = walkMedia(
      body,
      (url, owner) => {
        if (isHttpUrl(url) && isRemote(url) && remote.size < MAX_URLS)
          remote.set(linkKey(url, owner), { url, account: owner });
        return url;
      },
      () => {
        truncated = true;
      },
      () => {
        removed = true;
      }
    );
    // Nothing remote to link: hand back the body as is, unless media past the
    // depth limit or a manifest had to be removed (never pass those through).
    if (remote.size === 0) return truncated || removed ? { body: scanned, changed: true } : { body, changed: false };
    let map: Map<string, string>;
    // null: the pipeline answered for every URL. A Set: it could not answer
    // (down, or no links endpoint); URLs outside it pass through unchanged.
    let answered: Set<string> | null = null;
    try {
      map = await (links as LinksSource).linksFor([...remote.values()]);
    } catch (caught) {
      const error = caught as { message?: string; links?: unknown; answered?: unknown } | null;
      logger.warn(`[RemoteMedia] ${(error as Error).message}`);
      map = error?.links instanceof Map ? (error.links as Map<string, string>) : new Map<string, string>();
      answered = error?.answered instanceof Set ? (error.answered as Set<string>) : new Set<string>();
      if (map.size === 0 && answered.size === 0)
        return truncated || removed ? { body: scanned, changed: true } : { body, changed: false };
    }
    const next = walkMedia(body, (url, owner) => {
      if (!isHttpUrl(url) || !isRemote(url)) return url;
      const key = linkKey(url, owner);
      const link = map.get(key);
      if (link) return link;
      if (answered && !answered.has(key)) return url; // fail open: never asked successfully
      return undefined; // refused by the pipeline: removed
    });
    return { body: next, changed: true };
  };

  return {
    name: 'RemoteMediaProxyMiddleware',
    localAction(next: ActionHandler, action: { name: string }) {
      if (!READ_ACTIONS.has(action.name) || !links) return next;

      return async (ctx: ProxyContext) => {
        const result = await next(ctx);
        if (!isOwnAccount(ctx.meta?.webId) || result === null || result === undefined) return result;
        const logger = ctx.service?.logger || console;

        if (typeof result === 'string') {
          const headers = (ctx.meta as NonNullable<ProxyContext['meta']>).$responseHeaders || {};
          const contentType = String(headers['content-type'] || headers['Content-Type'] || '');
          if (!/json/i.test(contentType)) return result;
          let parsed: unknown;
          try {
            parsed = JSON.parse(result);
          } catch {
            return result;
          }
          const { body, changed } = await rewrite(parsed, logger);
          if (!changed) return result;
          for (const name of Object.keys(headers)) if (name.toLowerCase() === 'content-length') delete headers[name];
          return JSON.stringify(body);
        }

        if (typeof result !== 'object' || Buffer.isBuffer(result) || typeof (result as JsonRecord).pipe === 'function') {
          return result;
        }
        return (await rewrite(result, logger)).body;
      };
    }
  };
};
