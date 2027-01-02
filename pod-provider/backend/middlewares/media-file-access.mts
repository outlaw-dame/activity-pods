/**
 * MediaFileAccessMiddleware
 *
 * Wraps the LDP GET of a pod file's bytes (semapps:File, non-RDF accept):
 *
 * 1. `?cap=<exp>.<sig>` capability links (see MediaAudienceMiddleware) are
 *    honoured while valid, so servers that fetch media without signing in can
 *    read a followers-only post's media they were sent. An invalid or expired
 *    capability is ignored, and the normal access check applies.
 * 2. When the media pipeline holds the file in its private tier, an authorised
 *    reader is redirected to a short-lived signed CDN link
 *    (POD_MEDIA_SIGNED_URL_TTL_SECONDS) instead of being served from the pod.
 * 3. Public files the pipeline has processed redirect readers other than the
 *    owner to the processed public copy on the CDN.
 * 4. Files that are not publicly readable are no longer sent with
 *    `Cache-Control: public, max-age=31536000`, which let shared caches keep
 *    and re-serve them to anyone; they get `private` with a short max-age.
 *    Public files served from the pod (the original bytes: not processed yet,
 *    or no verifiable processed copy) get a short public max-age, so a later
 *    promotion or takedown reaches shared caches within minutes.
 *
 * Steps 2 and 3 only use a delivery URL the pipeline reported for this very
 * file (pod-signed binding, utils/media-delivery-binding.mts) on one of the
 * configured media origins. The file's `url` is writable by its owner, so an
 * unverified one is never redirected to or signed; the file is served as is.
 *
 * Bytes the pod serves itself are streamed from its disk, whole or the part a
 * player asks for (utils/file-parts.mts), once the checks above let the reader
 * have them. SemApps would read the whole file into memory and never send a part.
 *
 * Unauthorised requests fall through to SemApps unchanged, so status codes
 * (401/403/404) stay as they were.
 */

import urlJoin from 'url-join';
import { sendFile, uploadedFile } from '../utils/file-parts.mts';
import { readMediaPrivacySettings } from '../utils/media-privacy-settings.mts';
import type { MediaPrivacySettings } from '../utils/media-privacy-settings.mts';
import { readRemoteMediaSettings } from '../utils/remote-media-links.mts';
import { MediaTakedownStatus } from '../utils/media-takedown-status.mts';
import {
  bindingOf,
  originOf,
  readBindingSecret,
  readMediaOrigins,
  verifyDeliveryBinding
} from '../utils/media-delivery-binding.mts';
import type { MediaOrigins } from '../utils/media-delivery-binding.mts';
import {
  alignedExpiry,
  hasUsableSecret,
  isPrivateMediaUrl,
  signPrivateMediaUrl,
  verifyFileCapability
} from '../utils/media-signing.mts';

type JsonRecord = Record<string, unknown>;
/** A pod file as ldp.resource.get returns it, in the parts read here. */
type MediaFile = JsonRecord | null | undefined;
interface TakedownCheck {
  isTakenDown: (urls: { sourceUrl?: string | null; deliveryUrl?: string | null }) => Promise<boolean>;
}
/** The parts of a Moleculer Context the middleware reads and writes. */
interface FileAccessContext {
  params: JsonRecord;
  meta: {
    webId?: string;
    originalHeaders?: { accept?: string; range?: string; 'if-range'?: string };
    $responseType?: unknown;
    $responseHeaders?: Record<string, unknown>;
    $statusCode?: number;
    $location?: string;
    [key: string]: unknown;
  };
  call: (action: string, params: JsonRecord) => Promise<unknown>;
}
type ActionHandler = (ctx: FileAccessContext) => Promise<unknown>;
export interface ReaderDeliveryOptions {
  isPublic: boolean;
  origins: MediaOrigins;
  bindingSecret: unknown;
  mediaUrlSigningSecret: unknown;
}
export interface MediaFileAccessOptions {
  baseUrl?: string;
  settings?: MediaPrivacySettings;
  takedowns?: TakedownCheck | null;
  origins?: MediaOrigins;
  bindingSecret?: string;
  /** Where SemApps keeps uploads (ldp.resource.upload). */
  uploadsRoot?: string;
}

const SEMAPPS_FILE_TYPE = 'http://semapps.org/ns/core#File';
const FILE_TYPE_NAMES = new Set<unknown>(['semapps:File', SEMAPPS_FILE_TYPE]);
const RDF_ACCEPTS = new Set<unknown>(['application/ld+json', 'text/turtle']);

const toArray = (value: unknown): unknown[] =>
  value === undefined || value === null ? [] : Array.isArray(value) ? value : [value];

/** A browser opening the file's address may be sent to a page about it, and a few readers ask for it as data: SemApps answers those. */
const asksForOtherThanBytes = (accept: unknown) =>
  typeof accept === 'string' && /text\/html|json|turtle/iu.test(accept);

const firstString = (value: unknown) => toArray(value).find((item): item is string => typeof item === 'string');

/** True when the file resource points at the pipeline's public processed copy. */
export const isProcessedPublicUrl = (file: MediaFile, deliveryUrl: string | null | undefined, resourceUri: string) => {
  if (!deliveryUrl || deliveryUrl === resourceUri || isPrivateMediaUrl(deliveryUrl)) return false;
  const visibility = file?.['apods:mediaPipelineVisibility'] ?? file?.mediaPipelineVisibility;
  if (visibility !== 'public') return false;
  try {
    return new URL(deliveryUrl).protocol === 'https:';
  } catch {
    return false;
  }
};

/** The file's delivery URL, if the pipeline reported it for this file (pod-signed binding) and it is on `allowed` origins. */
const verifiedDeliveryUrl = (file: MediaFile, resourceUri: string, allowed: Set<string>, bindingSecret: unknown) => {
  const deliveryUrl = firstString(file?.url);
  if (!deliveryUrl || !allowed.has(originOf(deliveryUrl) as string)) return null;
  return verifyDeliveryBinding(resourceUri, deliveryUrl, bindingOf(file), bindingSecret) ? deliveryUrl : null;
};

/**
 * Where a reader other than the owner is sent for this file's bytes, as the
 * middleware below decides it: the private tier through a signed link, or,
 * for a publicly readable file, the processed public copy. null when the pod
 * serves the uploaded bytes itself. Used to describe a post's attachments by
 * the bytes their readers will get (middlewares/media-audience.mts).
 */
export const readerDeliveryUrl = (
  file: MediaFile,
  resourceUri: string,
  { isPublic, origins, bindingSecret, mediaUrlSigningSecret }: ReaderDeliveryOptions
) => {
  const privateUrl = verifiedDeliveryUrl(file, resourceUri, origins.privateOrigins, bindingSecret);
  if (privateUrl && isPrivateMediaUrl(privateUrl) && hasUsableSecret(mediaUrlSigningSecret)) return privateUrl;
  const publicUrl = isPublic ? verifiedDeliveryUrl(file, resourceUri, origins.publicOrigins, bindingSecret) : null;
  return publicUrl && isProcessedPublicUrl(file, publicUrl, resourceUri) ? publicUrl : null;
};

// Every way a caller can identify itself to the pod.
const CALLER_VARY = 'Accept, Authorization, Signature, Cookie';

export const MediaFileAccessMiddleware = ({
  baseUrl,
  settings: settingsOverride,
  takedowns: takedownsOverride,
  origins: originsOverride,
  bindingSecret: bindingSecretOverride,
  uploadsRoot = './uploads'
}: MediaFileAccessOptions = {}) => {
  const pipeline = readRemoteMediaSettings();
  const { publicOrigins, privateOrigins } = originsOverride || readMediaOrigins();
  const bindingSecret = bindingSecretOverride ?? readBindingSecret();

  const takedowns: TakedownCheck | null =
    takedownsOverride === undefined
      ? pipeline.pipelineOrigin && pipeline.token
        ? new MediaTakedownStatus({
            pipelineOrigin: pipeline.pipelineOrigin,
            token: pipeline.token,
            timeoutMs: pipeline.timeoutMs
          })
        : null
      : takedownsOverride;
  return {
    name: 'MediaFileAccessMiddleware',
    localAction(next: ActionHandler, action: { name: string }) {
      if (action.name !== 'ldp.api.get') return next;

      return async (ctx: FileAccessContext) => {
        const { username, slugParts } = ctx.params || {};
        if (!username || !slugParts) return next(ctx);
        if (RDF_ACCEPTS.has(ctx.meta?.originalHeaders?.accept)) return next(ctx);

        const resourceUri = urlJoin(baseUrl as string, username as string, ...(toArray(slugParts) as string[]));

        // Cheap gate first: only resources whose parent container is registered
        // for semapps:File get the extra checks below. The registry lookup by
        // container URI is in memory; every other LDP GET pays nothing.
        const containerUri = resourceUri.replace(/\/[^/]+\/?$/, '');
        try {
          const registration = (await ctx.call('ldp.registry.getByUri', { containerUri })) as JsonRecord | null;
          const accepted = toArray(registration?.acceptedTypes);
          if (!accepted.some(type => FILE_TYPE_NAMES.has(type))) return next(ctx);
        } catch {
          return next(ctx);
        }

        let types: unknown[];
        try {
          types = toArray(await ctx.call('ldp.resource.getTypes', { resourceUri }));
        } catch {
          return next(ctx);
        }
        if (!types.includes(SEMAPPS_FILE_TYPE)) return next(ctx);

        const settings = settingsOverride || readMediaPrivacySettings();
        const nowSeconds = Math.floor(Date.now() / 1000);
        const callerWebId = ctx.meta.webId || 'anon';

        let capability: { ok: true; exp: number } | null = null;
        if (typeof ctx.params.cap === 'string') {
          const verdict = verifyFileCapability(resourceUri, ctx.params.cap, {
            secret: settings.capabilitySecret,
            nowSeconds,
            maxTtlSeconds: settings.capabilityMaxTtlSeconds
          });
          if (verdict.ok) capability = verdict;
        }

        let file: MediaFile;
        try {
          file = (await ctx.call('ldp.resource.get', {
            resourceUri,
            accept: 'application/ld+json',
            webId: capability ? 'system' : callerWebId
          })) as MediaFile;
        } catch {
          // Not readable by this caller (or gone): let SemApps answer as before.
          return next(ctx);
        }

        let isPublic = false;
        try {
          isPublic = Boolean(await ctx.call('webacl.resource.isPublic', { resourceUri }));
        } catch {
          isPublic = false;
        }

        const headers = (ctx.meta.$responseHeaders = ctx.meta.$responseHeaders || {});

        // Moderation takedown: refused for everyone, the owner included, before
        // any redirect or byte is served.
        if (
          takedowns &&
          (await takedowns.isTakenDown({ sourceUrl: resourceUri, deliveryUrl: firstString(file?.url) }))
        ) {
          ctx.meta.$statusCode = 410;
          Object.assign(headers, { 'Cache-Control': 'no-store', 'Content-Length': 0 });
          return undefined;
        }
        const linkLifetime = capability
          ? Math.min(settings.signedUrlTtlSeconds, capability.exp - nowSeconds)
          : settings.signedUrlTtlSeconds;

        const privateUrl = verifiedDeliveryUrl(file, resourceUri, privateOrigins, bindingSecret);
        if (privateUrl && isPrivateMediaUrl(privateUrl) && hasUsableSecret(settings.mediaUrlSigningSecret)) {
          const exp = alignedExpiry(nowSeconds, Math.max(1, linkLifetime), Math.min(300, Math.max(1, linkLifetime)));
          ctx.meta.$statusCode = 302;
          ctx.meta.$location = signPrivateMediaUrl(privateUrl, { secret: settings.mediaUrlSigningSecret, exp });
          Object.assign(headers, {
            'Cache-Control': 'private, no-store',
            'Referrer-Policy': 'no-referrer',
            'Content-Length': 0
          });
          return undefined;
        }

        // Public files the pipeline has processed: readers other than the owner
        // get the processed copy on the CDN (orientation applied, metadata such
        // as GPS removed), the same bytes ATProto readers get and the bytes an
        // attachment's digestMultibase describes. The owner still gets the
        // original upload from the pod.
        // That makes the answer depend on who asks, so both answers vary on the
        // credentials and the owner's is never stored by a shared cache.
        const ownerWebId = urlJoin(baseUrl as string, username as string);
        const publicUrl = isPublic ? verifiedDeliveryUrl(file, resourceUri, publicOrigins, bindingSecret) : null;
        const answerDependsOnCaller = Boolean(publicUrl) && isProcessedPublicUrl(file, publicUrl, resourceUri);
        if (answerDependsOnCaller && callerWebId !== ownerWebId) {
          ctx.meta.$statusCode = 302;
          ctx.meta.$location = publicUrl as string;
          Object.assign(headers, {
            'Cache-Control': 'public, max-age=3600',
            Vary: CALLER_VARY,
            'Content-Length': 0
          });
          return undefined;
        }

        const wanted = ctx.meta.originalHeaders;
        const stored = asksForOtherThanBytes(wanted?.accept)
          ? null
          : await uploadedFile(file?.['semapps:localPath'], uploadsRoot);
        let result: unknown;
        if (stored) {
          ctx.meta.$responseType = file?.['semapps:mimeType'];
          // No version of a file is ever named (they don't change), so a part that depends on one is the whole file.
          result = sendFile(ctx.meta, stored.filePath, stored.size, wanted?.['if-range'] ? undefined : wanted?.range);
        } else if (capability) {
          const previous = ctx.meta.webId;
          ctx.meta.webId = 'system';
          try {
            result = await next(ctx);
          } finally {
            ctx.meta.webId = previous;
          }
        } else {
          result = await next(ctx);
        }

        if (answerDependsOnCaller) {
          const outgoing = (ctx.meta.$responseHeaders = ctx.meta.$responseHeaders || {});
          outgoing['Cache-Control'] = 'private, no-cache';
          outgoing.Vary = CALLER_VARY;
        } else if (isPublic) {
          // The original bytes, served to anyone. Never SemApps' year-long
          // public cache: the pipeline may process (and strip) or take down
          // this file later, and shared caches must pick that up.
          const outgoing = (ctx.meta.$responseHeaders = ctx.meta.$responseHeaders || {});
          outgoing['Cache-Control'] = `public, max-age=${settings.publicOriginalMaxCacheSeconds}`;
          outgoing.Vary = CALLER_VARY;
        }

        if (!isPublic) {
          const outgoing = (ctx.meta.$responseHeaders = ctx.meta.$responseHeaders || {});
          const maxAge = Math.max(
            0,
            Math.min(
              settings.privateMaxCacheSeconds,
              capability ? capability.exp - nowSeconds : settings.privateMaxCacheSeconds
            )
          );
          outgoing['Cache-Control'] = `private, max-age=${maxAge}`;
          outgoing.Vary = 'Accept, Authorization, Signature';
          if (capability) outgoing['Referrer-Policy'] = 'no-referrer';
        }

        return result;
      };
    }
  };
};
