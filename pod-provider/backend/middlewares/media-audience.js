'use strict';

/**
 * MediaAudienceMiddleware
 *
 * Uploads are private to the pod owner (services/files.js). When the owner
 * posts a Create or Update whose object attaches one of their own files, this
 * middleware gives the file the post's audience:
 *
 *   - public post: anonymous read on the file, and the media pipeline is asked
 *     to promote the file to the public tier (CDN, immutable cache);
 *   - any other audience: read for the post's recipients, the same actors
 *     SemApps gives read on the post itself.
 *
 * For a non-public post it also rewrites the attachment URL to an expiring
 * capability link (`<file>?cap=<exp>.<sig>`) when POD_MEDIA_CAPABILITY_SECRET
 * is set. Mastodon and Pleroma download media without signing the request, so
 * without this a followers-only post's media would not load on their servers.
 * The link is accepted until it expires (POD_MEDIA_FEDERATION_LINK_TTL_SECONDS,
 * 30 days by default); after that only readers the pod can authenticate get
 * the file. Today's alternative was a permanent public URL.
 *
 * Grants only ever add readers, like SemApps' own handling of Update: narrowing
 * a post's audience later does not revoke access already granted.
 *
 * Failures to grant are logged and never fail the post.
 */

const { readMediaPrivacySettings } = require('../utils/media-privacy-settings');
const {
  alignedExpiry,
  hasUsableSecret,
  signFileCapability,
  splitCapability,
  withCapability
} = require('../utils/media-signing');

const PUBLIC_AUDIENCE = new Set(['https://www.w3.org/ns/activitystreams#Public', 'as:Public', 'Public']);
const OBJECT_BEARING_TYPES = new Set(['Create', 'Update']);
const MEDIA_FIELDS = ['attachment', 'image'];
const SEMAPPS_FILE_TYPE = 'http://semapps.org/ns/core#File';

const toArray = value => (value === undefined || value === null ? [] : Array.isArray(value) ? value : [value]);

const typesOf = value => toArray(value?.type ?? value?.['@type']).filter(type => typeof type === 'string');

const isObjectBearing = activity => typesOf(activity).some(type => OBJECT_BEARING_TYPES.has(type));

const audienceOf = activity =>
  ['to', 'cc', 'bto', 'bcc', 'audience'].flatMap(field => [
    ...toArray(activity?.[field]),
    ...toArray(activity?.object?.[field])
  ]);

const isPublicActivity = activity =>
  audienceOf(activity).some(value => typeof value === 'string' && PUBLIC_AUDIENCE.has(value));

/** Every URL string referenced from attachment/image fields, wherever it sits. */
const collectMediaUrls = object => {
  const urls = [];
  const visit = value => {
    if (typeof value === 'string') {
      urls.push(value);
      return;
    }
    if (Array.isArray(value)) {
      value.forEach(visit);
      return;
    }
    if (value && typeof value === 'object') {
      visit(value.url);
      visit(value.href);
      if (typeof value.id === 'string' && value.url === undefined && value.href === undefined) visit(value.id);
    }
  };
  for (const field of MEDIA_FIELDS) visit(object?.[field]);
  return urls;
};

/** Returns a copy of the object with matching URL strings replaced. */
const rewriteMediaUrls = (object, replace) => {
  const rewrite = value => {
    if (typeof value === 'string') return replace(value);
    if (Array.isArray(value)) return value.map(rewrite);
    if (value && typeof value === 'object') {
      const next = { ...value };
      if (value.url !== undefined) next.url = rewrite(value.url);
      if (value.href !== undefined) next.href = rewrite(value.href);
      return next;
    }
    return value;
  };
  const next = { ...object };
  for (const field of MEDIA_FIELDS) {
    if (object[field] !== undefined) next[field] = rewrite(object[field]);
  }
  return next;
};

const actorOf = (activity, collectionUri) => {
  if (typeof activity?.actor === 'string') return activity.actor;
  if (typeof activity?.actor?.id === 'string') return activity.actor.id;
  if (typeof collectionUri === 'string' && collectionUri.endsWith('/outbox')) return collectionUri.slice(0, -7);
  return null;
};

const MediaAudienceMiddleware = ({ baseUrl, settings: settingsOverride } = {}) => {
  const baseOrigin = (() => {
    try {
      return baseUrl ? new URL(baseUrl).origin : null;
    } catch {
      return null;
    }
  })();

  /** Local semapps:File resources in the actor's own pod, keyed by bare URI. */
  const resolveOwnFiles = async (ctx, actorUri, urls) => {
    const files = new Set();
    for (const url of urls) {
      const { uri } = splitCapability(url);
      let parsed;
      try {
        parsed = new URL(uri);
      } catch {
        continue;
      }
      if (baseOrigin && parsed.origin !== baseOrigin) continue;
      if (!uri.startsWith(`${actorUri}/`) || files.has(uri)) continue;
      try {
        const types = await ctx.call('ldp.resource.getTypes', { resourceUri: uri }, { meta: { webId: 'system' } });
        if (toArray(types).includes(SEMAPPS_FILE_TYPE)) files.add(uri);
      } catch {
        // Not a resource of this pod (or already gone): leave the URL alone.
      }
    }
    return files;
  };

  return {
    name: 'MediaAudienceMiddleware',
    localAction(next, action) {
      if (action.name !== 'activitypub.outbox.post') return next;

      return async ctx => {
        if (!ctx.params || typeof ctx.params !== 'object') return next(ctx);
        const { collectionUri, ...activity } = ctx.params;
        if (!isObjectBearing(activity) || !activity.object || typeof activity.object !== 'object') {
          return next(ctx);
        }

        const urls = collectMediaUrls(activity.object);
        if (urls.length === 0) return next(ctx);

        const actorUri = actorOf(activity, collectionUri);
        if (!actorUri) return next(ctx);

        const logger = ctx.service?.logger || console;
        const settings = settingsOverride || readMediaPrivacySettings();
        const isPublic = isPublicActivity(activity);

        let files;
        try {
          files = await resolveOwnFiles(ctx, actorUri, urls);
        } catch (error) {
          logger.warn(`[MediaAudience] Could not resolve attached files: ${error.message}`);
          return next(ctx);
        }
        if (files.size === 0) return next(ctx);

        if (!isPublic && settings.federationLinkTtlSeconds > 0 && hasUsableSecret(settings.capabilitySecret)) {
          const exp = alignedExpiry(Date.now() / 1000, settings.federationLinkTtlSeconds, 3600);
          const object = rewriteMediaUrls(activity.object, value => {
            const { uri } = splitCapability(value);
            return files.has(uri)
              ? withCapability(uri, signFileCapability(uri, { secret: settings.capabilitySecret, exp }))
              : value;
          });
          ctx.params = { ...(collectionUri ? { collectionUri } : {}), ...activity, object };
        }

        const result = await next(ctx);

        try {
          if (isPublic) {
            for (const resourceUri of files) {
              await ctx.call('webacl.resource.addRights', {
                resourceUri,
                additionalRights: { anon: { read: true } },
                webId: 'system'
              });
              try {
                await ctx.call('media-pipeline-emitter.promote', { resourceUri });
              } catch (error) {
                logger.warn(`[MediaAudience] Could not promote ${resourceUri} to the public tier: ${error.message}`);
              }
            }
          } else {
            const recipients = toArray(
              await ctx.call('activitypub.activity.getRecipients', {
                activity: result && typeof result === 'object' ? result : activity
              })
            ).filter(uri => typeof uri === 'string' && uri !== actorUri);
            if (recipients.length > 0) {
              for (const resourceUri of files) {
                await ctx.call('webacl.resource.addRights', {
                  resourceUri,
                  additionalRights: { user: { uri: recipients, read: true } },
                  webId: 'system'
                });
              }
            }
          }
        } catch (error) {
          logger.error(`[MediaAudience] Could not share attached files with the post's audience: ${error.message}`);
        }

        return result;
      };
    }
  };
};

module.exports = MediaAudienceMiddleware;
module.exports.collectMediaUrls = collectMediaUrls;
module.exports.isPublicActivity = isPublicActivity;
