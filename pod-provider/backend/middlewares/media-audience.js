'use strict';

/**
 * MediaAudienceMiddleware
 *
 * Uploads are private to the pod owner (services/files.mts). When the owner
 * posts a Create or Update whose object attaches one of their own files, or a
 * bare object (Note, Article...) that the outbox wraps in a Create, this
 * middleware gives the file the post's audience:
 *
 *   - public post: anonymous read on the file, granted before the post is
 *     delivered (and taken back if posting fails), and the media pipeline is
 *     asked to promote the file to the public tier (CDN, immutable cache);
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
 * Profile media: the actor document is public, so the files its `icon`
 * (avatar) and `image` (banner) point at are made public whenever the owner
 * writes them onto their actor: an outbox Update of the actor (whatever its
 * addressing), and an LDP PUT or PATCH of the actor resource by the actor
 * itself (the pod frontend sets the avatar that way). Only files in the
 * owner's own pod are touched.
 *
 * Rollback when posting fails only takes back public read nobody else relies
 * on: grants are reference-counted across posts in flight, and once any post
 * (or profile write) attaching the file succeeds it is never revoked.
 *
 * Promotion to the pipeline's public tier runs for all files at once, and the
 * post waits for it at most POD_MEDIA_PROMOTE_WAIT_MS (3 s); slower
 * promotions finish in the background.
 *
 * A post attaching an uploaded GIF is held until the pipeline's result for it
 * is on the file (POD_MEDIA_GIF_HOLD_MS, 20 s at most), so it goes out already
 * describing what readers get: the pipeline publishes an opaque animated GIF
 * as a silent MP4, and a post sent before that would call it an image/gif
 * while its URL serves video. For a public post the file is promoted first and
 * the post waits for the public result. Mastodon and Bluesky's app wait for
 * processed media in the same way. Without a pipeline, or past the limit, the
 * post goes out as written.
 *
 * Failures to grant are logged and never fail the post.
 */

const { readMediaPrivacySettings } = require('../utils/media-privacy-settings.mts');
const { isProcessedPublicUrl, readerDeliveryUrl } = require('./media-file-access');
const { originOf, readBindingSecret, readMediaOrigins } = require('../utils/media-delivery-binding.mts');
const {
  alignedExpiry,
  hasUsableSecret,
  isPrivateMediaUrl,
  signFileCapability,
  splitCapability,
  withCapability
} = require('../utils/media-signing.mts');

const PUBLIC_AUDIENCE = new Set(['https://www.w3.org/ns/activitystreams#Public', 'as:Public', 'Public']);
const OBJECT_BEARING_TYPES = new Set(['Create', 'Update']);
// Object types SemApps' activitypub.object.wrap puts in a Create when they are
// posted to the outbox on their own (OBJECT_TYPES in @semapps/activitypub).
const WRAPPED_OBJECT_TYPES = new Set([
  'Article',
  'Audio',
  'Document',
  'Event',
  'Image',
  'Note',
  'Page',
  'Place',
  'Profile',
  'Relationship',
  'Tombstone',
  'Video'
]);
const MEDIA_FIELDS = ['attachment', 'image', 'icon'];
const PROFILE_FIELDS = ['icon', 'image', 'as:icon', 'as:image'];
const LDP_WRITE_ACTIONS = new Set(['ldp.resource.put', 'ldp.resource.patch']);
const SEMAPPS_FILE_TYPE = 'http://semapps.org/ns/core#File';

const toArray = value => (value === undefined || value === null ? [] : Array.isArray(value) ? value : [value]);

const typesOf = value => toArray(value?.type ?? value?.['@type']).filter(type => typeof type === 'string');

const isObjectBearing = activity => typesOf(activity).some(type => OBJECT_BEARING_TYPES.has(type));

/** A bare object posted to the outbox, which SemApps wraps in a Create (same type test as object.wrap). */
const isBareObject = activity => {
  const type = activity?.type ?? activity?.['@type'];
  return typeof type === 'string' && WRAPPED_OBJECT_TYPES.has(type);
};

/** The Create SemApps makes of a bare object: to and cc move to the activity, attributedTo is the actor. */
const wrapBareObject = bare => {
  const { to, cc, '@id': _id, ...object } = bare;
  return { type: 'Create', to, cc, actor: bare.attributedTo, object };
};

const audienceOf = activity =>
  ['to', 'cc', 'bto', 'bcc', 'audience'].flatMap(field => [
    ...toArray(activity?.[field]),
    ...toArray(activity?.object?.[field])
  ]);

const isPublicActivity = activity =>
  audienceOf(activity).some(value => typeof value === 'string' && PUBLIC_AUDIENCE.has(value));

/** Every URL string referenced from attachment/image/icon fields, wherever it sits. */
const collectMediaUrls = (object, fields = MEDIA_FIELDS) => {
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
  for (const field of fields) visit(object?.[field]);
  return urls;
};

/**
 * Returns a copy of the object with matching URL strings replaced.
 *
 * A media object found through its `id` alone (no url/href, as collectMediaUrls
 * reads it) keeps that id, which names the object, and gets the replacement as
 * its `url`, where receiving servers look for the bytes to fetch. Rewriting
 * the id would give the attachment a different, expiring identity per post.
 */
const rewriteMediaUrls = (object, replace) => {
  const rewrite = value => {
    if (typeof value === 'string') return replace(value);
    if (Array.isArray(value)) return value.map(rewrite);
    if (value && typeof value === 'object') {
      const next = { ...value };
      if (value.url !== undefined) next.url = rewrite(value.url);
      if (value.href !== undefined) next.href = rewrite(value.href);
      if (typeof value.id === 'string' && value.url === undefined && value.href === undefined) {
        const replaced = replace(value.id);
        if (replaced !== value.id) next.url = replaced;
      }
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

const idOf = value => (typeof value === 'string' ? value : typeof value?.id === 'string' ? value.id : value?.['@id']);

const actorOf = (activity, collectionUri) => {
  if (typeof activity?.actor === 'string') return activity.actor;
  if (typeof activity?.actor?.id === 'string') return activity.actor.id;
  if (typeof collectionUri === 'string' && collectionUri.endsWith('/outbox')) return collectionUri.slice(0, -7);
  return null;
};

const baseMimeType = value => (typeof value === 'string' ? value.split(';')[0].trim().toLowerCase() : '');

/**
 * A file the media pipeline turned from an animated GIF into a short silent
 * MP4, to be shown like a GIF (services/internal-media-pipeline-api.service.mts).
 */
const isGifVideoFile = file =>
  ['presentation', 'apods:presentation'].some(key => toArray(file?.[key]).includes('gif')) &&
  baseMimeType(file?.mediaType) === 'video/mp4';

/** The poster frame the pipeline put on the file, when it is on a public media origin. */
const posterOf = (file, publicOrigins) => {
  const icon = toArray(file?.icon)[0];
  const url = typeof icon === 'string' ? icon : typeof icon?.url === 'string' ? icon.url : null;
  if (!url || !url.startsWith('https://') || isPrivateMediaUrl(url) || !publicOrigins.has(originOf(url))) return null;
  const poster = { type: 'Image', url };
  if (typeof icon?.mediaType === 'string' && icon.mediaType.startsWith('image/')) poster.mediaType = icon.mediaType;
  return poster;
};

/**
 * What the pipeline recorded about each attached file, for the attachment:
 *  - width, height, duration and blurhash describe the media itself, whatever
 *    copy a reader gets, so every post carries them (Mastodon sizes the
 *    preview box and paints the placeholder from them);
 *  - mediaType (and digestMultibase, when recorded for exactly those bytes)
 *    describe the processed public copy, so only a public post whose file is
 *    already served from the public tier carries them, and only when the pod
 *    does send readers there (MediaFileAccessMiddleware: a delivery URL the
 *    pipeline reported for this file, on a media origin); otherwise readers
 *    get the upload and the poster's type stands;
 *  - a GIF the pipeline published as an MP4 is described as what its readers
 *    are sent to (MediaFileAccessMiddleware), on any post: a Video, its MP4
 *    type, presentation "gif" and the poster. A post that called it an
 *    image/gif Image would otherwise point at a URL that serves video. While
 *    the pod still serves the GIF itself (not processed yet, or no copy it
 *    can send readers to), the attachment stays as written.
 */
const describeProcessedFiles = async (ctx, files, { includeDigest, delivery }) => {
  const described = new Map();
  for (const resourceUri of files) {
    try {
      const file = await ctx.call('ldp.resource.get', { resourceUri, accept: 'application/ld+json', webId: 'system' });
      const info = {};
      for (const key of ['width', 'height']) {
        const value = Number(file?.[key]);
        if (Number.isInteger(value) && value > 0) info[key] = value;
      }
      if (typeof file?.duration === 'string' && /^P/.test(file.duration)) info.duration = file.duration;
      const blurhash = typeof file?.blurhash === 'string' ? file.blurhash.trim() : '';
      if (/^[0-9A-Za-z#$%*+,\-.:;=?@[\]^_{|}~]{6,}$/.test(blurhash)) info.blurhash = blurhash;
      if (includeDigest) {
        // Only a copy the pod really sends readers to: one the pipeline
        // reported for this file (pod-signed binding), on a media origin.
        const deliveryUrl = readerDeliveryUrl(file, resourceUri, { isPublic: true, ...delivery });
        if (deliveryUrl && isProcessedPublicUrl(file, deliveryUrl, resourceUri)) {
          // Readers get the processed copy: its type always, its digest when
          // the pipeline recorded one for exactly those bytes (not for a
          // video's playback rendition).
          if (typeof file.mediaType === 'string') info.mediaType = file.mediaType;
          const digest = typeof file?.digestMultibase === 'string' ? file.digestMultibase.trim() : '';
          if (digest) info.digestMultibase = digest;
        }
      }
      if (isGifVideoFile(file)) {
        // A public post made the file public before this (holdPublic).
        let fileIsPublic = includeDigest;
        if (!fileIsPublic) {
          try {
            fileIsPublic = Boolean(await ctx.call('webacl.resource.isPublic', { resourceUri }));
          } catch {
            fileIsPublic = false;
          }
        }
        if (readerDeliveryUrl(file, resourceUri, { isPublic: fileIsPublic, ...delivery })) {
          info.type = 'Video';
          info.mediaType = file.mediaType;
          info.presentation = 'gif';
          const poster = posterOf(file, delivery.origins.publicOrigins);
          if (poster) info.icon = poster;
        }
      }
      if (Object.keys(info).length > 0) described.set(resourceUri, info);
    } catch {
      // Not processed yet or unreadable: the attachment stays as written.
    }
  }
  return described;
};

/** Adds what is known about each file to the attachment/image objects that point at it; the poster's own values win. */
const addMediaDescriptions = (object, described) => {
  const describe = value => {
    if (Array.isArray(value)) return value.map(describe);
    if (!value || typeof value !== 'object') return value;
    const url = typeof value.url === 'string' ? value.url : typeof value.href === 'string' ? value.href : null;
    const info = url ? described.get(splitCapability(url).uri) : null;
    if (!info) return value;
    const { digestMultibase, mediaType, type, presentation, icon, ...facts } = info;
    const next = { ...value };
    for (const [key, fieldValue] of Object.entries(facts)) {
      if (next[key] === undefined || next[key] === null || next[key] === '') next[key] = fieldValue;
    }
    // Both describe the processed bytes readers are sent to, so the type the
    // poster wrote (the upload's, say video/quicktime) yields to the served one.
    if (mediaType) next.mediaType = mediaType;
    // A GIF served as an MP4: the AS type and the presentation follow the
    // bytes too, whatever the poster wrote (Image, Document, no type).
    if (type) next.type = type;
    if (presentation) {
      delete next['apods:presentation'];
      next.presentation = presentation;
    }
    if (icon && (next.icon === undefined || next.icon === null)) next.icon = icon;
    if (digestMultibase && !value.digestMultibase) next.digestMultibase = digestMultibase;
    return next;
  };
  const next = { ...object };
  for (const field of MEDIA_FIELDS) {
    if (object[field] !== undefined) next[field] = describe(object[field]);
  }
  return next;
};

const MediaAudienceMiddleware = ({
  baseUrl,
  settings: settingsOverride,
  origins: originsOverride,
  bindingSecret: bindingSecretOverride
} = {}) => {
  // The same origins and binding key MediaFileAccessMiddleware redirects with.
  const origins = originsOverride || readMediaOrigins();
  const bindingSecret = bindingSecretOverride ?? readBindingSecret();

  const baseOrigin = (() => {
    try {
      return baseUrl ? new URL(baseUrl).origin : null;
    } catch {
      return null;
    }
  })();

  /**
   * Public read held by posts in flight, per file: how many hold it, whether
   * one of them granted it (so a rollback may take it back), and whether a
   * post or profile write relying on it has succeeded. A success is kept
   * apart from `revocable`, which a grant still in flight when the success
   * came may set afterwards: once anything relying on the file succeeded,
   * public read is never taken back.
   * In-process: posts handled by another node don't see these holds.
   */
  const publicHolds = new Map();

  /** Makes files public before delivery; returns the holds to release. */
  const holdPublic = async (ctx, files, logger) => {
    const held = [];
    for (const resourceUri of files) {
      const entry = publicHolds.get(resourceUri) || { holders: 0, revocable: false, succeeded: false };
      entry.holders += 1;
      publicHolds.set(resourceUri, entry);
      const hold = { resourceUri, granted: false };
      held.push(hold);
      try {
        const alreadyPublic = await ctx.call('webacl.resource.isPublic', { resourceUri });
        if (alreadyPublic) continue;
        await ctx.call('webacl.resource.addRights', {
          resourceUri,
          additionalRights: { anon: { read: true } },
          webId: 'system'
        });
        entry.revocable = true;
        hold.granted = true;
      } catch (error) {
        logger.error(`[MediaAudience] Could not make ${resourceUri} public: ${error.message}`);
      }
    }
    return held;
  };

  /** Releases holds; on failure, takes back grants no other post still relies on. */
  const releasePublic = async (ctx, held, succeeded, logger) => {
    for (const { resourceUri } of held) {
      const entry = publicHolds.get(resourceUri);
      if (!entry) continue;
      entry.holders -= 1;
      if (succeeded) entry.succeeded = true;
      if (entry.holders > 0) continue;
      publicHolds.delete(resourceUri);
      if (entry.succeeded || !entry.revocable) continue;
      try {
        await ctx.call('webacl.resource.removeRights', {
          resourceUri,
          rights: { anon: { read: true } },
          webId: 'system'
        });
      } catch (revokeError) {
        logger.error(`[MediaAudience] Could not take back public read on ${resourceUri}: ${revokeError.message}`);
      }
    }
  };

  /**
   * Holds the post until every attached upload that was a GIF has the
   * pipeline's result: any result for a non-public post, the public-tier one
   * for a public post (asked for here, before delivery). Returns the files
   * promoted here, so they are not promoted a second time after delivery.
   */
  const holdForGifResults = async (ctx, files, { isPublic, settings, logger }) => {
    const promoted = new Set();
    if (!(settings.gifHoldMs > 0)) return promoted;
    const readFile = async resourceUri => {
      try {
        return await ctx.call('ldp.resource.get', { resourceUri, accept: 'application/ld+json', webId: 'system' });
      } catch {
        return null;
      }
    };
    const pipelineVisibility = file => file?.['apods:mediaPipelineVisibility'] ?? file?.mediaPipelineVisibility;
    const isReady = file => (isPublic ? pipelineVisibility(file) === 'public' : Boolean(pipelineVisibility(file)));

    const waiting = new Set();
    for (const resourceUri of files) {
      const file = await readFile(resourceUri);
      if (!file || baseMimeType(file['semapps:mimeType'] ?? file.mimeType) !== 'image/gif' || isReady(file)) continue;
      waiting.add(resourceUri);
    }
    if (waiting.size === 0) return promoted;

    let active = false;
    try {
      active = Boolean(await ctx.call('media-pipeline-emitter.isActive'));
    } catch {
      active = false;
    }
    if (!active) return promoted;

    if (isPublic) {
      for (const resourceUri of [...waiting]) {
        try {
          const { queued } = (await ctx.call('media-pipeline-emitter.promote', { resourceUri })) || {};
          if (queued) promoted.add(resourceUri);
          else waiting.delete(resourceUri);
        } catch (error) {
          waiting.delete(resourceUri);
          logger.warn(`[MediaAudience] Could not promote ${resourceUri} to the public tier: ${error.message}`);
        }
      }
    }

    const deadline = Date.now() + settings.gifHoldMs;
    while (waiting.size > 0 && Date.now() < deadline) {
      await new Promise(resolve => setTimeout(resolve, Math.max(10, settings.gifHoldPollMs ?? 250)));
      for (const resourceUri of [...waiting]) {
        if (isReady(await readFile(resourceUri))) waiting.delete(resourceUri);
      }
    }
    if (waiting.size > 0) {
      logger.warn(
        `[MediaAudience] Sending a post before the media pipeline finished ${waiting.size} GIF(s); held ${settings.gifHoldMs} ms`
      );
    }
    return promoted;
  };

  /** Asks the pipeline to promote files, all at once; waits at most promoteWaitMs. */
  const promoteAll = async (ctx, files, settings, logger) => {
    if (files.length === 0) return;
    const promotions = Promise.all(
      files.map(resourceUri =>
        Promise.resolve()
          .then(() => ctx.call('media-pipeline-emitter.promote', { resourceUri }))
          .catch(error =>
            logger.warn(`[MediaAudience] Could not promote ${resourceUri} to the public tier: ${error.message}`)
          )
      )
    );
    let timer;
    const waited = new Promise(resolve => {
      timer = setTimeout(resolve, Math.max(0, settings.promoteWaitMs ?? 3000));
      if (typeof timer.unref === 'function') timer.unref();
    });
    await Promise.race([promotions, waited]);
    clearTimeout(timer);
  };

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

  const isLocalUri = uri => {
    if (typeof uri !== 'string') return false;
    try {
      return !baseOrigin || new URL(uri).origin === baseOrigin;
    } catch {
      return false;
    }
  };

  /** Profile files (icon, image) of an actor object that are files in the actor's own pod. */
  const profileFiles = async (ctx, actorUri, actor) => {
    const urls = collectMediaUrls(actor, PROFILE_FIELDS);
    return urls.length === 0 ? new Set() : resolveOwnFiles(ctx, actorUri, urls);
  };

  /**
   * LDP PUT/PATCH of an actor resource by that actor: the avatar and banner it
   * references become public. A PUT's JSON-LD is read before the write, so
   * the files are public by the time anyone sees the new profile (and taken
   * back if the write fails); a PATCH, or a PUT with a non-JSON body, is read
   * back after the write.
   */
  const profileWriteHandler = (next, action) => async ctx => {
    const isPut = action.name === 'ldp.resource.put';
    const writer = ctx.params?.webId || ctx.meta?.webId;
    const resourceUri = isPut ? idOf(ctx.params?.resource) : ctx.params?.resourceUri;
    if (typeof writer !== 'string' || writer !== resourceUri || !isLocalUri(resourceUri)) return next(ctx);

    const logger = ctx.service?.logger || console;
    const settings = settingsOverride || readMediaPrivacySettings();
    let held = [];
    try {
      if (isPut && !ctx.params.body) {
        held = await holdPublic(ctx, await profileFiles(ctx, resourceUri, ctx.params.resource), logger);
      }
    } catch (error) {
      logger.warn(`[MediaAudience] Could not resolve profile media: ${error.message}`);
    }

    let result;
    try {
      result = await next(ctx);
    } catch (error) {
      await releasePublic(ctx, held, false, logger);
      throw error;
    }
    await releasePublic(ctx, held, true, logger);

    try {
      if (!isPut || ctx.params.body) {
        const actor = await ctx.call('ldp.resource.get', {
          resourceUri,
          accept: 'application/ld+json',
          webId: 'system'
        });
        const after = await holdPublic(ctx, await profileFiles(ctx, resourceUri, actor), logger);
        await releasePublic(ctx, after, true, logger);
        held = held.concat(after);
      }
      await promoteAll(
        ctx,
        held.filter(hold => hold.granted).map(hold => hold.resourceUri),
        settings,
        logger
      );
    } catch (error) {
      logger.error(`[MediaAudience] Could not make profile media public: ${error.message}`);
    }
    return result;
  };

  return {
    name: 'MediaAudienceMiddleware',
    localAction(next, action) {
      if (LDP_WRITE_ACTIONS.has(action.name)) return profileWriteHandler(next, action);
      if (action.name !== 'activitypub.outbox.post') return next;

      return async ctx => {
        if (!ctx.params || typeof ctx.params !== 'object') return next(ctx);
        const { collectionUri, ...posted } = ctx.params;
        // A bare object (a Note, an Article...) is wrapped in a Create by the
        // outbox: it is handled as that Create, its media being on the object
        // itself. What is passed on keeps the shape it was posted in.
        const bare = !isObjectBearing(posted) && isBareObject(posted);
        if (!bare && (!isObjectBearing(posted) || !posted.object || typeof posted.object !== 'object')) {
          return next(ctx);
        }
        const activity = bare ? wrapBareObject(posted) : posted;
        // The outbox handler strips bto/bcc from what it posts and returns
        // (createPrivacySafeOutboxContext), and routes an activity's top-level
        // blind recipients only through its own context. They are kept here,
        // as posted, so the files can be shared with them too; they go
        // nowhere but the ACL grant. A bare object's bto/bcc are not lifted
        // onto the Create by object.wrap, so nobody receives the post that way.
        const blindRecipients = bare ? [] : [...toArray(posted.bto), ...toArray(posted.bcc)];
        /** The object carrying the media, as it currently stands in ctx.params. */
        const postedObject = () => {
          if (!bare) return ctx.params.object;
          const { collectionUri: _collectionUri, ...object } = ctx.params;
          return object;
        };
        const setPostedObject = object => {
          ctx.params = bare ? { ...(collectionUri ? { collectionUri } : {}), ...object } : { ...ctx.params, object };
        };

        const urls = collectMediaUrls(activity.object);
        if (urls.length === 0) return next(ctx);

        const actorUri = actorOf(activity, collectionUri);
        if (!actorUri) return next(ctx);

        const logger = ctx.service?.logger || console;
        const settings = settingsOverride || readMediaPrivacySettings();
        // The actor document is public: media an Update of the actor itself
        // carries (avatar, banner) is public whatever the activity's addressing.
        const isProfileUpdate = typesOf(activity).includes('Update') && idOf(activity.object) === actorUri;
        const isPublic = isProfileUpdate || isPublicActivity(activity);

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
          setPostedObject(
            rewriteMediaUrls(postedObject(), value => {
              const { uri } = splitCapability(value);
              return files.has(uri)
                ? withCapability(uri, signFileCapability(uri, { secret: settings.capabilitySecret, exp }))
                : value;
            })
          );
        }

        // A public post is delivered while next() runs, and receiving servers
        // fetch its media straight away, so anonymous read is granted first.
        // If posting then fails, grants made here are taken back unless
        // another post relies on them; files already public stay as they were.
        const held = isPublic ? await holdPublic(ctx, files, logger) : [];

        // An uploaded GIF may become a video: wait for the pipeline's result so
        // the post goes out describing what its readers will get.
        let promotedEarly = new Set();
        try {
          promotedEarly = await holdForGifResults(ctx, files, { isPublic, settings, logger });
        } catch (error) {
          logger.warn(`[MediaAudience] Could not wait for the media pipeline: ${error.message}`);
        }

        // Size, duration and placeholder for every post; for a public post,
        // readers other than the owner are sent to the processed public copy
        // (MediaFileAccessMiddleware), so it can also describe those bytes:
        // digestMultibase (FEP-1311 / Data Integrity) and their type.
        const described = await describeProcessedFiles(ctx, files, {
          includeDigest: isPublic,
          delivery: { origins, bindingSecret, mediaUrlSigningSecret: settings.mediaUrlSigningSecret }
        });
        if (described.size > 0) setPostedObject(addMediaDescriptions(postedObject(), described));

        let result;
        try {
          result = await next(ctx);
        } catch (error) {
          await releasePublic(ctx, held, false, logger);
          throw error;
        }
        await releasePublic(ctx, held, true, logger);

        try {
          if (isPublic) {
            await promoteAll(
              ctx,
              [...files].filter(resourceUri => !promotedEarly.has(resourceUri)),
              settings,
              logger
            );
          } else {
            const visibleRecipients = await ctx.call('activitypub.activity.getRecipients', {
              activity: result && typeof result === 'object' ? result : { ...activity, actor: actorUri }
            });
            const hiddenRecipients =
              blindRecipients.length > 0
                ? await ctx.call('activitypub.activity.getRecipients', {
                    activity: { actor: actorUri, bcc: blindRecipients }
                  })
                : [];
            const recipients = [...new Set([...toArray(visibleRecipients), ...toArray(hiddenRecipients)])].filter(
              uri => typeof uri === 'string' && uri !== actorUri
            );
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
