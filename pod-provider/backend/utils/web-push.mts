/**
 * Web Push without a dependency: message encryption (RFC 8291, aes128gcm content coding of RFC 8188)
 * and VAPID (RFC 8292), on node:crypto alone.
 *
 * Every browser's push service (Apple's for Safari and Home Screen web apps on iPhone and iPad, Google's,
 * Mozilla's, Microsoft's) and UnifiedPush distributors take the same request, so one sender reaches them all.
 */
import crypto from 'node:crypto';

export interface VapidKeys {
  /** The uncompressed P-256 public key (65 bytes), base64url: the application server key apps subscribe with. */
  publicKey: string;
  /** The private scalar (32 bytes), base64url. */
  privateKey: string;
}

const RECORD_SIZE = 4096;
/** The most a push service must accept (RFC 8030 section 7.2); the encrypted record adds 103 octets. */
export const MAX_PLAINTEXT = 3993;

export function b64url(buf: Buffer | Uint8Array): string {
  return Buffer.from(buf).toString('base64url');
}

export function fromB64url(value: string): Buffer {
  return Buffer.from(value, 'base64url');
}

function hmac(key: Buffer, data: Buffer): Buffer {
  return crypto.createHmac('sha256', key).update(data).digest();
}

/** A subscription's p256dh key: an uncompressed P-256 point. Null when it isn't one. */
export function parseUaPublic(value: unknown): Buffer | null {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+={0,2}$/.test(value)) return null;
  const key = fromB64url(value.replace(/=+$/, ''));
  if (key.length !== 65 || key[0] !== 0x04) return null;
  try {
    // Throws when the point is not on the curve.
    crypto.ECDH.convertKey(key, 'prime256v1', undefined, undefined, 'uncompressed');
    return key;
  } catch {
    return null;
  }
}

/** A subscription's auth secret: 16 octets. Null when it isn't. */
export function parseAuthSecret(value: unknown): Buffer | null {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+={0,2}$/.test(value)) return null;
  const secret = fromB64url(value.replace(/=+$/, ''));
  return secret.length === 16 ? secret : null;
}

export function generateVapidKeys(): VapidKeys {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.generateKeys();
  return { publicKey: b64url(ecdh.getPublicKey()), privateKey: b64url(ecdh.getPrivateKey()) };
}

/** True when the two halves belong together (a key set in the environment can be mistyped). */
export function vapidKeysMatch(keys: VapidKeys): boolean {
  try {
    const ecdh = crypto.createECDH('prime256v1');
    ecdh.setPrivateKey(fromB64url(keys.privateKey));
    return b64url(ecdh.getPublicKey()) === keys.publicKey;
  } catch {
    return false;
  }
}

/**
 * Encrypts one push message for one subscription (RFC 8291 section 3.4, one record).
 * `salt` and `asPrivate` are for the RFC's test vector only; each message gets fresh ones.
 */
export function encryptPushPayload(
  plaintext: Buffer,
  uaPublic: Buffer,
  authSecret: Buffer,
  fixed: { salt?: Buffer; asPrivate?: Buffer } = {}
): Buffer {
  if (plaintext.length > MAX_PLAINTEXT) throw new RangeError('push payload too large');
  const ecdh = crypto.createECDH('prime256v1');
  if (fixed.asPrivate) ecdh.setPrivateKey(fixed.asPrivate);
  else ecdh.generateKeys();
  const asPublic = ecdh.getPublicKey();
  const ecdhSecret = ecdh.computeSecret(uaPublic);
  const salt = fixed.salt ?? crypto.randomBytes(16);

  const prkKey = hmac(authSecret, ecdhSecret);
  const keyInfo = Buffer.concat([Buffer.from('WebPush: info\0'), uaPublic, asPublic]);
  const ikm = hmac(prkKey, Buffer.concat([keyInfo, Buffer.from([1])]));
  const prk = hmac(salt, ikm);
  const cek = hmac(prk, Buffer.from('Content-Encoding: aes128gcm\0\x01')).subarray(0, 16);
  const nonce = hmac(prk, Buffer.from('Content-Encoding: nonce\0\x01')).subarray(0, 12);

  const cipher = crypto.createCipheriv('aes-128-gcm', cek, nonce);
  const body = Buffer.concat([cipher.update(Buffer.concat([plaintext, Buffer.from([2])])), cipher.final()]);
  const header = Buffer.alloc(21);
  salt.copy(header, 0);
  header.writeUInt32BE(RECORD_SIZE, 16);
  header[20] = asPublic.length;
  return Buffer.concat([header, asPublic, body, cipher.getAuthTag()]);
}

/**
 * The Authorization header for one push service (RFC 8292): a JWT for the endpoint's origin, signed with
 * ES256, good for 12 hours at most (push services refuse more than 24).
 */
export function vapidAuthorization(endpoint: string, keys: VapidKeys, subject: string, now = Date.now()): string {
  const { x, y } = {
    x: b64url(fromB64url(keys.publicKey).subarray(1, 33)),
    y: b64url(fromB64url(keys.publicKey).subarray(33, 65))
  };
  const key = crypto.createPrivateKey({ key: { kty: 'EC', crv: 'P-256', x, y, d: keys.privateKey }, format: 'jwk' });
  const header = b64url(Buffer.from(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const claims = b64url(
    Buffer.from(
      JSON.stringify({ aud: new URL(endpoint).origin, exp: Math.floor(now / 1000) + 12 * 3600, sub: subject })
    )
  );
  const signature = crypto.sign('sha256', Buffer.from(`${header}.${claims}`), { key, dsaEncoding: 'ieee-p1363' });
  return `vapid t=${header}.${claims}.${b64url(signature)}, k=${keys.publicKey}`;
}

/** How long one signed VAPID header is reused for a push service: Apple asks for no new token more than hourly. */
export const VAPID_REUSE_MS = 55 * 60 * 1000;
const vapidCache = new Map<string, { header: string; at: number }>();

/**
 * vapidAuthorization, reused for VAPID_REUSE_MS per push service, subject and key. Apple's push service asks
 * servers not to refresh the JWT more often than once an hour; a fresh one per message is what we sent before.
 * The header carries 12 hours of validity, so a reused one is always well inside it.
 */
export function cachedVapidAuthorization(endpoint: string, keys: VapidKeys, subject: string, now = Date.now()): string {
  const key = `${new URL(endpoint).origin} ${subject} ${keys.publicKey}`;
  const hit = vapidCache.get(key);
  if (hit && now - hit.at >= 0 && now - hit.at < VAPID_REUSE_MS) return hit.header;
  const header = vapidAuthorization(endpoint, keys, subject, now);
  if (vapidCache.size > 64) vapidCache.clear();
  vapidCache.set(key, { header, at: now });
  return header;
}
