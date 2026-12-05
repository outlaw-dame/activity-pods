/**
 * Signed links for non-public media.
 *
 * Two kinds of link, both HMAC-SHA256, both checked in constant time:
 *
 * 1. Private CDN links, issued by the pod after its access check and verified
 *    by the media pipeline sidecar (or a CDN in front of it):
 *
 *      <base>/_s/<exp>/<sig>/private/<name>/<role>
 *      sig = base64url(HMAC(MEDIA_URL_SIGNING_SECRET, "apods-media-v1\n<exp>\n" + "private/<name>/"))
 *
 *    The algorithm is shared with mastopod-federation-architecture
 *    (media-pipeline-sidecar/src/storage/mediaSigning.ts); both test suites
 *    pin the same vector.
 *
 * 2. File capabilities, verified by this pod only. They let a server that
 *    fetches media without signing in (Mastodon does) read the media of a
 *    followers-only post it received, until the link expires:
 *
 *      <file resource URI>?cap=<exp>.<sig>
 *      sig = base64url(HMAC(POD_MEDIA_CAPABILITY_SECRET, "apods-file-cap-v1\n<exp>\n<file resource URI>"))
 */

import { createHmac, timingSafeEqual } from 'crypto';

const MEDIA_CONTEXT = 'apods-media-v1';
const CAPABILITY_CONTEXT = 'apods-file-cap-v1';
const SIGNED_PATH_MARKER = '_s';
const PRIVATE_KEY_PATTERN =
  /^private\/([0-9a-f]{64})\/((?:[A-Za-z0-9_-][A-Za-z0-9._-]*)(?:\/[A-Za-z0-9_-][A-Za-z0-9._-]*)*)$/;
const CAPABILITY_PATTERN = /^(\d{1,12})\.([A-Za-z0-9_-]{43})$/;
const MIN_SECRET_LENGTH = 32;

export interface PrivateMediaKey {
  name: string;
  role: string;
  scope: string;
}

export interface SigningOptions {
  secret: unknown;
  exp: number | string;
}

export interface CapabilityVerifyOptions {
  secret: unknown;
  nowSeconds: number;
  maxTtlSeconds: number;
}

export type CapabilityVerdict = { ok: true; exp: number } | { ok: false; reason: string };

export const hasUsableSecret = (secret: unknown): boolean => typeof secret === 'string' && secret.length >= MIN_SECRET_LENGTH;

function requireSecret(secret: unknown, name: string): asserts secret is string {
  if (!hasUsableSecret(secret)) {
    throw new Error(`${name} must be set to at least ${MIN_SECRET_LENGTH} characters`);
  }
}

const hmac = (secret: string, message: string): string => createHmac('sha256', secret).update(message).digest('base64url');

const safeEqual = (a: unknown, b: unknown): boolean => {
  const left = Buffer.from(String(a));
  const right = Buffer.from(String(b));
  return left.length === right.length && timingSafeEqual(left, right);
};

/**
 * Expiry rounded up to a window so readers in the same window share one URL,
 * which keeps browser and CDN caches useful.
 */
export const alignedExpiry = (nowSeconds: number, ttlSeconds: number, windowSeconds: number = Math.min(300, ttlSeconds)): number => {
  const target = Math.floor(nowSeconds) + Math.max(1, Math.floor(ttlSeconds));
  const window = Math.max(1, Math.floor(windowSeconds));
  return Math.ceil(target / window) * window;
};

export const parsePrivateKey = (key: string): PrivateMediaKey | null => {
  const match = PRIVATE_KEY_PATTERN.exec(key);
  if (!match) return null;
  return { name: match[1] as string, role: match[2] as string, scope: `private/${match[1]}/` };
};

/** True when the URL is an unsigned private-tier media URL from the sidecar. */
export const isPrivateMediaUrl = (url: unknown): boolean => {
  try {
    const { pathname } = new URL(url as string);
    const index = pathname.indexOf('/private/');
    return index >= 0 && Boolean(parsePrivateKey(decodeURIComponent(pathname.slice(index + 1))));
  } catch {
    return false;
  }
};

export const signPrivateMediaUrl = (url: string, { secret, exp }: SigningOptions): string => {
  requireSecret(secret, 'MEDIA_URL_SIGNING_SECRET');
  const parsed = new URL(url);
  const index = parsed.pathname.indexOf('/private/');
  if (index < 0) throw new Error('URL does not point at a private media object');
  const key = decodeURIComponent(parsed.pathname.slice(index + 1));
  const privateKey = parsePrivateKey(key);
  if (!privateKey) throw new Error('URL does not point at a private media object');
  const sig = hmac(secret, `${MEDIA_CONTEXT}\n${exp}\n${privateKey.scope}`);
  parsed.pathname = `${parsed.pathname.slice(0, index)}/${SIGNED_PATH_MARKER}/${exp}/${sig}/${key}`;
  parsed.search = '';
  parsed.hash = '';
  return parsed.toString();
};

export const signFileCapability = (resourceUri: string, { secret, exp }: SigningOptions): string => {
  requireSecret(secret, 'POD_MEDIA_CAPABILITY_SECRET');
  return `${exp}.${hmac(secret, `${CAPABILITY_CONTEXT}\n${exp}\n${resourceUri}`)}`;
};

export const verifyFileCapability = (
  resourceUri: string,
  token: unknown,
  { secret, nowSeconds, maxTtlSeconds }: CapabilityVerifyOptions
): CapabilityVerdict => {
  if (!hasUsableSecret(secret)) return { ok: false, reason: 'disabled' };
  const match = CAPABILITY_PATTERN.exec(typeof token === 'string' ? token : '');
  if (!match) return { ok: false, reason: 'malformed' };
  const exp = Number(match[1]);
  if (exp <= nowSeconds) return { ok: false, reason: 'expired' };
  if (exp - nowSeconds > maxTtlSeconds) return { ok: false, reason: 'too-long' };
  const expected = hmac(secret as string, `${CAPABILITY_CONTEXT}\n${exp}\n${resourceUri}`);
  return safeEqual(expected, match[2]) ? { ok: true, exp } : { ok: false, reason: 'bad-signature' };
};

/** Splits `cap` off a URL; returns the bare URL and the token, if any. */
export const splitCapability = (url: string): { uri: string; cap: string | null } => {
  try {
    const parsed = new URL(url);
    const cap = parsed.searchParams.get('cap');
    if (cap === null) return { uri: url, cap: null };
    parsed.searchParams.delete('cap');
    const uri = parsed.toString().replace(/\?$/, '');
    return { uri, cap };
  } catch {
    return { uri: url, cap: null };
  }
};

export const withCapability = (resourceUri: string, token: string): string => {
  const parsed = new URL(resourceUri);
  parsed.searchParams.set('cap', token);
  return parsed.toString();
};
