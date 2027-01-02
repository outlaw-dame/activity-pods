/**
 * Settings for non-public media. Read from the environment so the media
 * pipeline sidecar and the pod can share MEDIA_URL_SIGNING_SECRET.
 *
 * POD_UPLOADS_PUBLIC_BY_DEFAULT=true      old behaviour: every upload is world-readable
 * MEDIA_URL_SIGNING_SECRET                shared with the sidecar; enables signed private CDN links
 * POD_MEDIA_SIGNED_URL_TTL_SECONDS=600    lifetime of a private CDN link issued after the access check
 * POD_MEDIA_CAPABILITY_SECRET             pod-only; enables expiring links in followers-only posts
 * POD_MEDIA_FEDERATION_LINK_TTL_SECONDS   lifetime of those links (default 30 days; 0 turns them off)
 * POD_MEDIA_CAPABILITY_MAX_TTL_SECONDS    longest capability the pod accepts (default 90 days)
 * POD_MEDIA_PRIVATE_MAX_CACHE_SECONDS=3600 browser cache cap for non-public files
 * POD_MEDIA_PUBLIC_ORIGINAL_CACHE_SECONDS=300 cache lifetime of a public file's original bytes served by the pod
 * POD_MEDIA_PROMOTE_WAIT_MS=3000          longest a public post waits for its media to be promoted
 * POD_MEDIA_GIF_HOLD_MS=20000            longest a post waits for its GIFs' pipeline result (0: no wait)
 * POD_MEDIA_REVIEW_HOLD_MS=5000          longest a new public post waits for its pictures to be looked at (0: no wait)
 */

const DAY = 24 * 60 * 60;

export interface MediaPrivacySettings {
  uploadsPublicByDefault: boolean;
  mediaUrlSigningSecret: string;
  signedUrlTtlSeconds: number;
  capabilitySecret: string;
  federationLinkTtlSeconds: number;
  capabilityMaxTtlSeconds: number;
  privateMaxCacheSeconds: number;
  publicOriginalMaxCacheSeconds: number;
  promoteWaitMs: number;
  gifHoldMs: number;
  gifHoldPollMs: number;
  reviewHoldMs: number;
}

const parsePositiveInt = (value: string | undefined, fallback: number): number => {
  const parsed = Number.parseInt(String(value ?? ''), 10);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : fallback;
};

export const readMediaPrivacySettings = (env: NodeJS.ProcessEnv = process.env): MediaPrivacySettings => ({
  uploadsPublicByDefault: String(env.POD_UPLOADS_PUBLIC_BY_DEFAULT || '').toLowerCase() === 'true',
  mediaUrlSigningSecret: env.MEDIA_URL_SIGNING_SECRET || '',
  signedUrlTtlSeconds: Math.max(30, parsePositiveInt(env.POD_MEDIA_SIGNED_URL_TTL_SECONDS, 600)),
  capabilitySecret: env.POD_MEDIA_CAPABILITY_SECRET || '',
  federationLinkTtlSeconds: parsePositiveInt(env.POD_MEDIA_FEDERATION_LINK_TTL_SECONDS, 30 * DAY),
  capabilityMaxTtlSeconds: parsePositiveInt(env.POD_MEDIA_CAPABILITY_MAX_TTL_SECONDS, 90 * DAY),
  privateMaxCacheSeconds: parsePositiveInt(env.POD_MEDIA_PRIVATE_MAX_CACHE_SECONDS, 3600),
  publicOriginalMaxCacheSeconds: Math.min(3600, parsePositiveInt(env.POD_MEDIA_PUBLIC_ORIGINAL_CACHE_SECONDS, 300)),
  promoteWaitMs: parsePositiveInt(env.POD_MEDIA_PROMOTE_WAIT_MS, 3000),
  gifHoldMs: Math.min(120_000, parsePositiveInt(env.POD_MEDIA_GIF_HOLD_MS, 20_000)),
  gifHoldPollMs: 250,
  reviewHoldMs: Math.min(60_000, parsePositiveInt(env.POD_MEDIA_REVIEW_HOLD_MS, 5000))
});
