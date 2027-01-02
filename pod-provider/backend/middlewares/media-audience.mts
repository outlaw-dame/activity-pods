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
 * capability link (`<file>?cap=<exp>.<sig>`), when the pod has a key for it
 * (utils/media-privacy-settings.mts). Mastodon and Pleroma download media without signing the request, so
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
 * itself (the pod frontend sets the avatar that way) or by an application the
 * owner lets change their actor (apods:UpdateWebId). An application publishes
 * only files it may read itself. Only files in the owner's own pod are touched.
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
 * A new public post attaching pictures is held too, more briefly (POD_MEDIA_REVIEW_HOLD_MS, 5 s at most): the
 * pipeline looks at what becomes public, and a file that may show nudity or gore makes the post sensitive before it
 * goes out, so every server and app covers it. The author's own mark is never taken off, and only a new post is
 * marked: in an edit, what the author says of it stands.
 *
 * Failures to grant are logged and never fail the post.
 */

import { readMediaPrivacySettings } from '../utils/media-privacy-settings.mts';
import type { MediaPrivacySettings } from '../utils/media-privacy-settings.mts';
import { isProcessedPublicUrl, readerDeliveryUrl } from './media-file-access.mts';
import type { ReaderDeliveryOptions } from './media-file-access.mts';
import { originOf, readBindingSecret, readMediaOrigins } from '../utils/media-delivery-binding.mts';
import type { MediaOrigins } from '../utils/media-delivery-binding.mts';
import {
  alignedExpiry,
  hasUsableSecret,
  isPrivateMediaUrl,
  signFileCapability,
  splitCapability,
  withCapability
} from '../utils/media-signing.mts';

type JsonRecord = Record<string, unknown>;
/** A JSON-LD value read here: an object's fields are read only after checking what they are. */
type Loose = JsonRecord | null | undefined;
interface Logger {
  warn: (message: string) => void;
  error: (message: string) => void;
}
/** The parts of a Moleculer Context the middleware reads and writes. */
interface AudienceContext {
  params: JsonRecord;
  meta?: { webId?: unknown } | null;
  service?: { logger?: Logger } | null;
  call: (action: string, params?: JsonRecord, options?: JsonRecord) => Promise<unknown>;
}
type ActionHandler = (ctx: AudienceContext) => Promise<unknown>;
interface Hold {
  resourceUri: string;
  granted: boolean;
}
interface HoldEntry {
  holders: number;
  revocable: boolean;
  succeeded: boolean;
}
/** What the pipeline recorded about a file, for its attachments. */
interface MediaFacts {
  width?: number;
  height?: number;
  duration?: string;
  blurhash?: string;
  mediaType?: string;
  digestMultibase?: string;
  type?: string;
  presentation?: string;
  icon?: { type: string; url: string; mediaType?: string };
  /** The pipeline found that it may show nudity or gore. Said of the post, not of the attachment. */
  sensitive?: boolean;
}
type Delivery = Omit<ReaderDeliveryOptions, 'isPublic'>;
export interface MediaAudienceOptions {
  baseUrl?: string;
  settings?: MediaPrivacySettings;
  origins?: MediaOrigins;
  bindingSecret?: string;
}

const PUBLIC_AUDIENCE = new Set<unknown>(['https://www.w3.org/ns/activitystreams#Public', 'as:Public', 'Public']);
const OBJECT_BEARING_TYPES = new Set<unknown>(['Create', 'Update']);
// Object types SemApps' activitypub.object.wrap puts in a Create when they are
// posted to the outbox on their own (OBJECT_TYPES in @semapps/activitypub).
const WRAPPED_OBJECT_TYPES = new Set<unknown>([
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
const LDP_WRITE_ACTIONS = new Set<unknown>(['ldp.resource.put', 'ldp.resource.patch']);
const SEMAPPS_FILE_TYPE = 'http://semapps.org/ns/core#File';

const toArray = (value: unknown): unknown[] =>
  value === undefined || value === null ? [] : Array.isArray(value) ? value : [value];

const typesOf = (value: Loose) =>
  toArray(value?.type ?? value?.['@type']).filter((type): type is string => typeof type === 'string');

const isObjectBearing = (activity: Loose) => typesOf(activity).some(type => OBJECT_BEARING_TYPES.has(type));

/** A bare object posted to the outbox, which SemApps wraps in a Create (same type test as object.wrap). */
const isBareObject = (activity: Loose) => {
  const type = activity?.type ?? activity?.['@type'];
  return typeof type === 'string' && WRAPPED_OBJECT_TYPES.has(type);
};

/** The Create SemApps makes of a bare object: to and cc move to the activity, attributedTo is the actor. */
const wrapBareObject = (bare: JsonRecord): JsonRecord => {
  // eslint-disable-next-line @typescript-eslint/no-unused-vars -- the Create's object has no @id of its own
  const { to, cc, '@id': _id, ...object } = bare;
  return { type: 'Create', to, cc, actor: bare.attributedTo, object };
};

const audienceOf = (activity: Loose) =>
  ['to', 'cc', 'bto', 'bcc', 'audience'].flatMap(field => [
    ...toArray(activity?.[field]),
    ...toArray((activity?.object as Loose)?.[field])
  ]);

export const isPublicActivity = (activity: Loose) =>
  audienceOf(activity).some(value => typeof value === 'string' && PUBLIC_AUDIENCE.has(value));

/** Every URL string referenced from attachment/image/icon fields, wherever it sits. */
export const collectMediaUrls = (object: Loose, fields = MEDIA_FIELDS): string[] => {
  const urls: string[] = [];
  const visit = (value: unknown): void => {
    if (typeof value === 'string') {
      urls.push(value);
      return;
    }
    if (Array.isArray(value)) {
      value.forEach(visit);
      return;
    }
    if (value && typeof value === 'object') {
      const media = value as JsonRecord;
      visit(media.url);
      visit(media.href);
      // A video's captions are files of their own, shared with the same readers.
      visit(media.subtitleLanguage);
      if (typeof media.id === 'string' && media.url === undefined && media.href === undefined) visit(media.id);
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
const rewriteMediaUrls = (object: JsonRecord, replace: (url: string) => string): JsonRecord => {
  const rewrite = (input: unknown): unknown => {
    if (typeof input === 'string') return replace(input);
    if (Array.isArray(input)) return input.map(rewrite);
    if (input && typeof input === 'object') {
      const value = input as JsonRecord;
      const next = { ...value };
      if (value.url !== undefined) next.url = rewrite(value.url);
      if (value.href !== undefined) next.href = rewrite(value.href);
      if (value.subtitleLanguage !== undefined) next.subtitleLanguage = rewrite(value.subtitleLanguage);
      if (typeof value.id === 'string' && value.url === undefined && value.href === undefined) {
        const replaced = replace(value.id);
        if (replaced !== value.id) next.url = replaced;
      }
      return next;
    }
    return input;
  };
  const next = { ...object };
  for (const field of MEDIA_FIELDS) {
    if (object[field] !== undefined) next[field] = rewrite(object[field]);
  }
  return next;
};

const idOf = (input: unknown): unknown => {
  const value = input as Loose;
  return typeof input === 'string' ? input : typeof value?.id === 'string' ? value.id : value?.['@id'];
};

const actorOf = (activity: Loose, collectionUri: unknown): string | null => {
  if (typeof activity?.actor === 'string') return activity.actor;
  const actor = activity?.actor as Loose;
  if (typeof actor?.id === 'string') return actor.id;
  if (typeof collectionUri === 'string' && collectionUri.endsWith('/outbox')) return collectionUri.slice(0, -7);
  return null;
};

const baseMimeType = (value: unknown) =>
  typeof value === 'string' ? (value.split(';')[0] as string).trim().toLowerCase() : '';

/**
 * A file the media pipeline turned from an animated GIF into a short silent
 * MP4, to be shown like a GIF (services/internal-media-pipeline-api.service.mts).
 */
const isGifVideoFile = (file: Loose) =>
  ['presentation', 'apods:presentation'].some(key => toArray(file?.[key]).includes('gif')) &&
  baseMimeType(file?.mediaType) === 'video/mp4';

/** The media policy marked the file sensitive (services/internal-media-pipeline-api.service.mts). */
const isMarkedSensitive = (file: Loose) => {
  const action = file?.['apods:mediaPipelineModerationAction'] ?? file?.mediaPipelineModerationAction;
  const marked = file?.sensitive ?? file?.['as:sensitive'];
  const isTrue = (value: unknown) => value === true || value === 'true' || (value as Loose)?.['@value'] === 'true';
  return typeof action === 'string' && action !== 'accept' && isTrue(marked);
};

const SENSITIVE_CONTEXT = { sensitive: 'as:sensitive' };

/** The poster frame the pipeline put on the file, when it is on a public media origin. */
const posterOf = (file: Loose, publicOrigins: Set<string>) => {
  const iconValue = toArray(file?.icon)[0];
  const icon = iconValue as Loose;
  const url = typeof iconValue === 'string' ? iconValue : typeof icon?.url === 'string' ? icon.url : null;
  if (!url || !url.startsWith('https://') || isPrivateMediaUrl(url) || !publicOrigins.has(originOf(url) as string)) {
    return null;
  }
  const poster: { type: string; url: string; mediaType?: string } = { type: 'Image', url };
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
const describeProcessedFiles = async (
  ctx: AudienceContext,
  files: Set<string>,
  { includeDigest, delivery }: { includeDigest: boolean; delivery: Delivery }
) => {
  const described = new Map<string, MediaFacts>();
  for (const resourceUri of files) {
    try {
      const file = (await ctx.call('ldp.resource.get', {
        resourceUri,
        accept: 'application/ld+json',
        webId: 'system'
      })) as Loose;
      const info: MediaFacts = {};
      for (const key of ['width', 'height'] as const) {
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
          if (typeof (file as JsonRecord).mediaType === 'string')
            info.mediaType = (file as JsonRecord).mediaType as string;
          const digest = typeof file?.digestMultibase === 'string' ? file.digestMultibase.trim() : '';
          if (digest) info.digestMultibase = digest;
        }
      }
      if (isMarkedSensitive(file)) info.sensitive = true;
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
          info.mediaType = (file as JsonRecord).mediaType as string;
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
const addMediaDescriptions = (object: JsonRecord, described: Map<string, MediaFacts>): JsonRecord => {
  const describe = (input: unknown): unknown => {
    if (Array.isArray(input)) return input.map(describe);
    if (!input || typeof input !== 'object') return input;
    const value = input as JsonRecord;
    const url = typeof value.url === 'string' ? value.url : typeof value.href === 'string' ? value.href : null;
    const info = url ? described.get(splitCapability(url).uri) : null;
    if (!info) return value;
    const { digestMultibase, mediaType, type, presentation, icon, ...facts } = info;
    delete facts.sensitive; // said on the post
    const next: JsonRecord = { ...value };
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

export const MediaAudienceMiddleware = ({
  baseUrl,
  settings: settingsOverride,
  origins: originsOverride,
  bindingSecret: bindingSecretOverride
}: MediaAudienceOptions = {}) => {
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
  const publicHolds = new Map<string, HoldEntry>();

  /** Makes files public before delivery; returns the holds to release. */
  const holdPublic = async (ctx: AudienceContext, files: Iterable<string>, logger: Logger) => {
    const held: Hold[] = [];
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
        logger.error(`[MediaAudience] Could not make ${resourceUri} public: ${(error as Error).message}`);
      }
    }
    return held;
  };

  /** Releases holds; on failure, takes back grants no other post still relies on. */
  const releasePublic = async (ctx: AudienceContext, held: Hold[], succeeded: boolean, logger: Logger) => {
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
        logger.error(
          `[MediaAudience] Could not take back public read on ${resourceUri}: ${(revokeError as Error).message}`
        );
      }
    }
  };

  /**
   * Holds the post until every attached upload that was a GIF has the
   * pipeline's result: any result for a non-public post, the public-tier one
   * for a public post (asked for here, before delivery). With `review`, for a
   * new public post, its other pictures are waited for too, each kind at most
   * as long as its own setting says. Returns the files promoted here, so they
   * are not promoted a second time after delivery.
   */
  const holdForResults = async (
    ctx: AudienceContext,
    files: Set<string>,
    {
      isPublic,
      review,
      settings,
      logger
    }: { isPublic: boolean; review: boolean; settings: MediaPrivacySettings; logger: Logger }
  ) => {
    const promoted = new Set<string>();
    const holdOf = (mimeType: string) =>
      mimeType === 'image/gif'
        ? settings.gifHoldMs
        : review && mimeType.startsWith('image/')
          ? settings.reviewHoldMs
          : 0;
    const readFile = async (resourceUri: string) => {
      try {
        return (await ctx.call('ldp.resource.get', {
          resourceUri,
          accept: 'application/ld+json',
          webId: 'system'
        })) as Loose;
      } catch {
        return null;
      }
    };
    const pipelineVisibility = (file: Loose) =>
      file?.['apods:mediaPipelineVisibility'] ?? file?.mediaPipelineVisibility;
    const isReady = (file: Loose) =>
      isPublic ? pipelineVisibility(file) === 'public' : Boolean(pipelineVisibility(file));

    /** Each file waited for, and for how long. */
    const waiting = new Map<string, number>();
    for (const resourceUri of files) {
      const file = await readFile(resourceUri);
      const holdMs = file ? holdOf(baseMimeType(file['semapps:mimeType'] ?? file.mimeType)) : 0;
      if (holdMs > 0 && !isReady(file)) waiting.set(resourceUri, holdMs);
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
      for (const resourceUri of [...waiting.keys()]) {
        try {
          const { queued } = ((await ctx.call('media-pipeline-emitter.promote', { resourceUri })) || {}) as {
            queued?: unknown;
          };
          if (queued) promoted.add(resourceUri);
          else waiting.delete(resourceUri);
        } catch (error) {
          waiting.delete(resourceUri);
          logger.warn(
            `[MediaAudience] Could not promote ${resourceUri} to the public tier: ${(error as Error).message}`
          );
        }
      }
    }

    const started = Date.now();
    let late = 0;
    while (waiting.size > 0) {
      await new Promise(resolve => setTimeout(resolve, Math.max(10, settings.gifHoldPollMs ?? 250)));
      for (const [resourceUri, holdMs] of [...waiting]) {
        if (isReady(await readFile(resourceUri))) waiting.delete(resourceUri);
        else if (Date.now() - started >= holdMs) {
          waiting.delete(resourceUri);
          late += 1;
        }
      }
    }
    if (late > 0) {
      logger.warn(
        `[MediaAudience] Sending a post before the media pipeline finished ${late} file(s); held ${Date.now() - started} ms`
      );
    }
    return promoted;
  };

  /** Asks the pipeline to promote files, all at once; waits at most promoteWaitMs. */
  const promoteAll = async (ctx: AudienceContext, files: string[], settings: MediaPrivacySettings, logger: Logger) => {
    if (files.length === 0) return;
    const promotions = Promise.all(
      files.map(resourceUri =>
        Promise.resolve()
          .then(() => ctx.call('media-pipeline-emitter.promote', { resourceUri }))
          .catch((error: Error) =>
            logger.warn(`[MediaAudience] Could not promote ${resourceUri} to the public tier: ${error.message}`)
          )
      )
    );
    let timer: ReturnType<typeof setTimeout> | undefined;
    const waited = new Promise(resolve => {
      timer = setTimeout(resolve, Math.max(0, settings.promoteWaitMs ?? 3000));
      if (typeof timer.unref === 'function') timer.unref();
    });
    await Promise.race([promotions, waited]);
    clearTimeout(timer);
  };

  /** Local semapps:File resources in the actor's own pod, keyed by bare URI. */
  const resolveOwnFiles = async (ctx: AudienceContext, actorUri: string, urls: string[]) => {
    const files = new Set<string>();
    for (const url of urls) {
      const { uri } = splitCapability(url);
      let parsed: URL;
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

  const isLocalUri = (uri: unknown) => {
    if (typeof uri !== 'string') return false;
    try {
      return !baseOrigin || new URL(uri).origin === baseOrigin;
    } catch {
      return false;
    }
  };

  /** Profile files (icon, image) of an actor object that are files in the actor's own pod. */
  const profileFiles = async (ctx: AudienceContext, actorUri: string, actor: unknown) => {
    const urls = collectMediaUrls(actor as Loose, PROFILE_FIELDS);
    return urls.length === 0 ? new Set<string>() : resolveOwnFiles(ctx, actorUri, urls);
  };

  /** An account's own resource: one path segment under this provider's address. */
  const isAccountUri = (uri: unknown) => {
    if (typeof uri !== 'string' || !baseUrl) return false;
    const base = `${baseUrl.replace(/\/+$/, '')}/`;
    return uri.startsWith(base) && /^[^/?#]+$/.test(uri.slice(base.length));
  };

  /**
   * The profile files a write of the actor by `writer` makes public. The owner's own write publishes all of them.
   * Anyone else, an application in practice, must be allowed to write the actor, and publishes only the files they
   * can read: otherwise pointing the avatar at a private file would open it to everyone.
   */
  const publishableProfileFiles = async (ctx: AudienceContext, actorUri: string, actor: unknown, writer: string) => {
    const files = await profileFiles(ctx, actorUri, actor);
    if (writer === actorUri || files.size === 0) return files;
    const mayWrite = (await ctx.call('webacl.resource.hasRights', {
      resourceUri: actorUri,
      rights: { write: true },
      webId: writer
    })) as { write?: unknown } | null | undefined;
    if (mayWrite?.write !== true) return new Set<string>();
    const readable = new Set<string>();
    for (const resourceUri of files) {
      const mayRead = (await ctx.call('webacl.resource.hasRights', {
        resourceUri,
        rights: { read: true },
        webId: writer
      })) as { read?: unknown } | null | undefined;
      if (mayRead?.read === true) readable.add(resourceUri);
    }
    return readable;
  };

  /**
   * LDP PUT/PATCH of an actor resource by that actor, or by an application it
   * allowed to: the avatar and banner it references become public. A PUT's
   * JSON-LD is read before the write, so the files are public by the time
   * anyone sees the new profile (and taken back if the write fails); a PATCH,
   * or a PUT with a non-JSON body, is read back after the write.
   */
  const profileWriteHandler = (next: ActionHandler, action: { name: string }) => async (ctx: AudienceContext) => {
    const isPut = action.name === 'ldp.resource.put';
    const writer = ctx.params?.webId || ctx.meta?.webId;
    const resourceUri = isPut ? idOf(ctx.params?.resource) : ctx.params?.resourceUri;
    if (typeof writer !== 'string' || !isLocalUri(resourceUri)) return next(ctx);
    if (writer !== resourceUri && (writer === 'system' || writer === 'anon' || !isAccountUri(resourceUri)))
      return next(ctx);
    const actorUri = resourceUri as string;

    const logger = ctx.service?.logger || console;
    const settings = settingsOverride || readMediaPrivacySettings();
    let held: Hold[] = [];
    try {
      if (isPut && !ctx.params.body) {
        held = await holdPublic(ctx, await publishableProfileFiles(ctx, actorUri, ctx.params.resource, writer), logger);
      }
    } catch (error) {
      logger.warn(`[MediaAudience] Could not resolve profile media: ${(error as Error).message}`);
    }

    let result: unknown;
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
        const after = await holdPublic(ctx, await publishableProfileFiles(ctx, actorUri, actor, writer), logger);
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
      logger.error(`[MediaAudience] Could not make profile media public: ${(error as Error).message}`);
    }
    return result;
  };

  return {
    name: 'MediaAudienceMiddleware',
    localAction(next: ActionHandler, action: { name: string }) {
      if (LDP_WRITE_ACTIONS.has(action.name)) return profileWriteHandler(next, action);
      if (action.name !== 'activitypub.outbox.post') return next;

      return async (ctx: AudienceContext) => {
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
        const postedObject = (): JsonRecord => {
          if (!bare) return ctx.params.object as JsonRecord;
          // eslint-disable-next-line @typescript-eslint/no-unused-vars -- the outbox address is not part of the object
          const { collectionUri: _collectionUri, ...object } = ctx.params;
          return object;
        };
        const setPostedObject = (object: JsonRecord) => {
          ctx.params = bare ? { ...(collectionUri ? { collectionUri } : {}), ...object } : { ...ctx.params, object };
        };

        const urls = collectMediaUrls(activity.object as Loose);
        if (urls.length === 0) return next(ctx);

        const actorUri = actorOf(activity, collectionUri);
        if (!actorUri) return next(ctx);

        const logger = ctx.service?.logger || console;
        const settings = settingsOverride || readMediaPrivacySettings();
        // The actor document is public: media an Update of the actor itself
        // carries (avatar, banner) is public whatever the activity's addressing.
        const isProfileUpdate = typesOf(activity).includes('Update') && idOf(activity.object) === actorUri;
        const isPublic = isProfileUpdate || isPublicActivity(activity);

        let files: Set<string>;
        try {
          files = await resolveOwnFiles(ctx, actorUri, urls);
        } catch (error) {
          logger.warn(`[MediaAudience] Could not resolve attached files: ${(error as Error).message}`);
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

        // An uploaded GIF may become a video, and a picture may need covering: wait for the pipeline's result so the
        // post goes out describing what its readers will get.
        const isNew = typesOf(activity).includes('Create');
        let promotedEarly = new Set<string>();
        try {
          promotedEarly = await holdForResults(ctx, files, { isPublic, review: isPublic && isNew, settings, logger });
        } catch (error) {
          logger.warn(`[MediaAudience] Could not wait for the media pipeline: ${(error as Error).message}`);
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
        if (isNew && postedObject().sensitive !== true && [...described.values()].some(facts => facts.sensitive)) {
          setPostedObject({ ...postedObject(), sensitive: true });
          // ActivityStreams doesn't define the term: without this it would be lost when the post is stored.
          const context = ctx.params['@context'] ?? (await ctx.call('jsonld.context.get'));
          ctx.params = { ...ctx.params, '@context': [...toArray(context), SENSITIVE_CONTEXT] };
        }

        let result: unknown;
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
          logger.error(
            `[MediaAudience] Could not share attached files with the post's audience: ${(error as Error).message}`
          );
        }

        return result;
      };
    }
  };
};
