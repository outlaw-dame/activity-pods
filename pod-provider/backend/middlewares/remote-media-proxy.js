'use strict';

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
 * Fields: media URLs under `attachment`, `image` and `icon`, at any depth.
 * Media of our own origins (pods, CDN) is left alone. When the pipeline
 * cannot make a link, that remote media is removed from the response rather
 * than handed to the app.
 */

const { RemoteMediaLinks, readRemoteMediaSettings, originOf, linkKey } = require('../utils/remote-media-links');

const MEDIA_KEYS = new Set(['attachment', 'image', 'icon']);
const READ_ACTIONS = new Set(['ldp.api.get', 'signature.proxy.api_query']);
const ACTOR_TYPES = new Set(['Person', 'Service', 'Application', 'Group', 'Organization']);
const MAX_DEPTH = 32;
const MAX_URLS = 500;

const isHttpUrl = value => typeof value === 'string' && /^https?:\/\//i.test(value) && value.length <= 2048;

const idOf = value =>
  typeof value === 'string' ? value : value && typeof value.id === 'string' ? value.id : undefined;

const typesOf = value => {
  const type = value && (value.type ?? value['@type']);
  return (Array.isArray(type) ? type : [type]).filter(entry => typeof entry === 'string');
};

/**
 * The account whose media this object carries: its author (`attributedTo`,
 * or `actor` for an activity), or the actor itself for an actor's avatar
 * and banner. Media links carry it so suspending the account stops them.
 */
const ownerOf = (value, inherited) => {
  const author =
    idOf(Array.isArray(value.attributedTo) ? value.attributedTo[0] : value.attributedTo) ?? idOf(value.actor);
  if (author) return author;
  if (typesOf(value).some(type => ACTOR_TYPES.has(type)) && typeof value.id === 'string') return value.id;
  return inherited;
};

/** Removes every media key, at any depth (used past the depth limit: fail closed). */
const stripMedia = value => {
  if (Array.isArray(value)) return value.map(stripMedia);
  if (!value || typeof value !== 'object') return value;
  const next = {};
  for (const [key, child] of Object.entries(value)) if (!MEDIA_KEYS.has(key)) next[key] = stripMedia(child);
  return next;
};

/** Calls visit(url, owner) for each media URL under a media key; its return value replaces the URL. */
const walkMedia = (root, visit, onTruncated = () => {}) => {
  const visitMediaValue = (value, depth, owner) => {
    if (depth > MAX_DEPTH) {
      onTruncated();
      return undefined;
    }
    if (typeof value === 'string') return visit(value, owner);
    if (Array.isArray(value)) {
      return value.map(entry => visitMediaValue(entry, depth + 1, owner)).filter(entry => entry !== undefined);
    }
    if (value && typeof value === 'object') {
      const next = { ...value };
      let hadLink = false;
      for (const key of ['url', 'href']) {
        if (next[key] === undefined) continue;
        hadLink = true;
        const rewritten = visitMediaValue(next[key], depth + 1, owner);
        if (rewritten === undefined || (Array.isArray(rewritten) && rewritten.length === 0)) delete next[key];
        else next[key] = rewritten;
      }
      // A media object whose every link was removed is dropped whole, so
      // apps don't get an attachment with nothing to load.
      if (hadLink && next.url === undefined && next.href === undefined) return undefined;
      return walkObject(next, depth + 1, owner);
    }
    return value;
  };
  const walkObject = (value, depth, inheritedOwner) => {
    if (!value || typeof value !== 'object') return value;
    if (depth > MAX_DEPTH) {
      onTruncated();
      return stripMedia(value);
    }
    if (Array.isArray(value)) return value.map(entry => walkObject(entry, depth + 1, inheritedOwner));
    const owner = ownerOf(value, inheritedOwner);
    const next = {};
    for (const [key, child] of Object.entries(value)) {
      if (MEDIA_KEYS.has(key)) {
        const rewritten = visitMediaValue(child, depth + 1, owner);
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

const RemoteMediaProxyMiddleware = ({ baseUrl, settings: settingsOverride, links: linksOverride } = {}) => {
  const settings = settingsOverride || readRemoteMediaSettings();
  const baseOrigin = originOf(baseUrl || '');
  const localOrigins = new Set([baseOrigin, ...settings.localOrigins].filter(Boolean));
  const links =
    linksOverride ||
    (settings.enabled
      ? new RemoteMediaLinks({
          pipelineOrigin: settings.pipelineOrigin,
          token: settings.token,
          timeoutMs: settings.timeoutMs
        })
      : null);

  const isOwnAccount = webId => typeof webId === 'string' && Boolean(baseOrigin) && webId.startsWith(`${baseOrigin}/`);

  const isRemote = url => {
    const origin = originOf(url);
    return Boolean(origin) && !localOrigins.has(origin);
  };

  const rewrite = async (body, logger) => {
    const remote = new Map();
    let truncated = false;
    const scanned = walkMedia(
      body,
      (url, owner) => {
        if (isHttpUrl(url) && isRemote(url) && remote.size < MAX_URLS)
          remote.set(linkKey(url, owner), { url, account: owner });
        return url;
      },
      () => {
        truncated = true;
      }
    );
    // Nothing remote to link: hand back the body as is, unless media past the
    // depth limit had to be removed (never pass unchecked media through).
    if (remote.size === 0) return truncated ? { body: scanned, changed: true } : { body, changed: false };
    let map = new Map();
    try {
      map = await links.linksFor([...remote.values()]);
    } catch (error) {
      logger.warn(`[RemoteMedia] ${error.message}`);
    }
    const next = walkMedia(body, (url, owner) => {
      if (!isHttpUrl(url) || !isRemote(url)) return url;
      return map.get(linkKey(url, owner)); // undefined removes it
    });
    return { body: next, changed: true };
  };

  return {
    name: 'RemoteMediaProxyMiddleware',
    localAction(next, action) {
      if (!READ_ACTIONS.has(action.name) || !links) return next;

      return async ctx => {
        const result = await next(ctx);
        if (!isOwnAccount(ctx.meta?.webId) || result === null || result === undefined) return result;
        const logger = ctx.service?.logger || console;

        if (typeof result === 'string') {
          const headers = ctx.meta.$responseHeaders || {};
          const contentType = String(headers['content-type'] || headers['Content-Type'] || '');
          if (!/json/i.test(contentType)) return result;
          let parsed;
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

        if (typeof result !== 'object' || Buffer.isBuffer(result) || typeof result.pipe === 'function') return result;
        return (await rewrite(result, logger)).body;
      };
    }
  };
};

module.exports = RemoteMediaProxyMiddleware;
module.exports.walkMedia = walkMedia;
