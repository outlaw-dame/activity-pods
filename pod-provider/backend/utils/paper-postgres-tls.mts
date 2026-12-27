// One CA validation boundary for hosted PostgreSQL clients. A certificate
// must match the offline-authorized DER fingerprint, not merely a local path.
import crypto from 'node:crypto';

/** node-postgres `ssl` options pinned to one CA. */
export interface PinnedPostgresTls {
  readonly ca: string;
  readonly rejectUnauthorized: true;
}

export function pinnedPostgresTls(pem: unknown, digest: unknown, now: number = Date.now()): PinnedPostgresTls {
  const refuse: () => never = () => { throw new Error('Hosted PostgreSQL trust anchor refused'); };
  try {
    if (typeof pem !== 'string' || Buffer.byteLength(pem, 'utf8') > 4096 ||
        typeof digest !== 'string' || !/^[a-f0-9]{64}$/.test(digest) ||
        !Number.isSafeInteger(now)) refuse();
    const cert = new crypto.X509Certificate(pem as string);
    if (!cert.ca || crypto.createHash('sha256').update(cert.raw).digest('hex') !== digest ||
        (pem as string).trim() !== cert.toString().trim() ||
        now < Date.parse(cert.validFrom) || now >= Date.parse(cert.validTo)) refuse();
    // Node's default TLS hostname validation remains active. Do not supply
    // a checkServerIdentity override or permit URL-derived SSL parameters.
    return Object.freeze({ ca: cert.toString(), rejectUnauthorized: true as const });
  } catch { refuse(); }
}

// The candidate proofs import this module whole (import tls from ...), as they did the CommonJS module.
export default { pinnedPostgresTls };
