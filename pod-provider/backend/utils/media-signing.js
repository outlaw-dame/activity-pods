'use strict';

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

const { createHmac, timingSafeEqual } = require('crypto');

const MEDIA_CONTEXT = 'apods-media-v1';
const CAPABILITY_CONTEXT = 'apods-file-cap-v1';
const SIGNED_PATH_MARKER = '_s';
const PRIVATE_KEY_PATTERN =
  /^private\/([0-9a-f]{64})\/((?:[A-Za-z0-9_-][A-Za-z0-9._-]*)(?:\/[A-Za-z0-9_-][A-Za-z0-9._-]*)*)$/;
const CAPABILITY_PATTERN = /^(\d{1,12})\.([A-Za-z0-9_-]{43})$/;
const MIN_SECRET_LENGTH = 32;

const hasUsableSecret = secret => typeof secret === 'string' && secret.length >= MIN_SECRET_LENGTH;

const requireSecret = (secret, name) => {
  if (!hasUsableSecret(secret)) {
    throw new Error(`${name} must be set to at least ${MIN_SECRET_LENGTH} characters`);
  }
};

const hmac = (secret, message) => createHmac('sha256', secret).update(message).digest('base64url');

const safeEqual = (a, b) => {
  const left = Buffer.from(String(a));
  const right = Buffer.from(String(b));
  return left.length === right.length && timingSafeEqual(left, right);
};

/**
 * Expiry rounded up to a window so readers in the same window share one URL,
 * which keeps browser and CDN caches useful.
 */
const alignedExpiry = (nowSeconds, ttlSeconds, windowSeconds = Math.min(300, ttlSeconds)) => {
  const target = Math.floor(nowSeconds) + Math.max(1, Math.floor(ttlSeconds));
  const window = Math.max(1, Math.floor(windowSeconds));
  return Math.ceil(target / window) * window;
};

const parsePrivateKey = key => {
  const match = PRIVATE_KEY_PATTERN.exec(key);
  if (!match) return null;
  return { name: match[1], role: match[2], scope: `private/${match[1]}/` };
};

/** True when the URL is an unsigned private-tier media URL from the sidecar. */
const isPrivateMediaUrl = url => {
  try {
    const { pathname } = new URL(url);
    const index = pathname.indexOf('/private/');
    return index >= 0 && Boolean(parsePrivateKey(decodeURIComponent(pathname.slice(index + 1))));
  } catch {
    return false;
  }
};

const signPrivateMediaUrl = (url, { secret, exp }) => {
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

const signFileCapability = (resourceUri, { secret, exp }) => {
  requireSecret(secret, 'POD_MEDIA_CAPABILITY_SECRET');
  return `${exp}.${hmac(secret, `${CAPABILITY_CONTEXT}\n${exp}\n${resourceUri}`)}`;
};

/**
 * @returns {{ ok: true, exp: number } | { ok: false, reason: string }}
 */
const verifyFileCapability = (resourceUri, token, { secret, nowSeconds, maxTtlSeconds }) => {
  if (!hasUsableSecret(secret)) return { ok: false, reason: 'disabled' };
  const match = CAPABILITY_PATTERN.exec(typeof token === 'string' ? token : '');
  if (!match) return { ok: false, reason: 'malformed' };
  const exp = Number(match[1]);
  if (exp <= nowSeconds) return { ok: false, reason: 'expired' };
  if (exp - nowSeconds > maxTtlSeconds) return { ok: false, reason: 'too-long' };
  const expected = hmac(secret, `${CAPABILITY_CONTEXT}\n${exp}\n${resourceUri}`);
  return safeEqual(expected, match[2]) ? { ok: true, exp } : { ok: false, reason: 'bad-signature' };
};

/** Splits `cap` off a URL; returns the bare URL and the token, if any. */
const splitCapability = url => {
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

const withCapability = (resourceUri, token) => {
  const parsed = new URL(resourceUri);
  parsed.searchParams.set('cap', token);
  return parsed.toString();
};

module.exports = {
  alignedExpiry,
  hasUsableSecret,
  isPrivateMediaUrl,
  parsePrivateKey,
  signFileCapability,
  signPrivateMediaUrl,
  splitCapability,
  verifyFileCapability,
  withCapability
};
