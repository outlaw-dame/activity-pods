'use strict';

// One CA validation boundary for hosted PostgreSQL clients. A certificate
// must match the offline-authorized DER fingerprint, not merely a local path.
const crypto = require('node:crypto');

function pinnedPostgresTls(pem, digest, now = Date.now()) {
  const refuse = () => { throw new Error('Hosted PostgreSQL trust anchor refused'); };
  try {
    if (typeof pem !== 'string' || Buffer.byteLength(pem, 'utf8') > 4096 ||
        typeof digest !== 'string' || !/^[a-f0-9]{64}$/.test(digest) ||
        !Number.isSafeInteger(now)) refuse();
    const cert = new crypto.X509Certificate(pem);
    if (!cert.ca || crypto.createHash('sha256').update(cert.raw).digest('hex') !== digest ||
        pem.trim() !== cert.toString().trim() ||
        now < Date.parse(cert.validFrom) || now >= Date.parse(cert.validTo)) refuse();
    // Node's default TLS hostname validation remains active. Do not supply
    // a checkServerIdentity override or permit URL-derived SSL parameters.
    return Object.freeze({ ca: cert.toString(), rejectUnauthorized: true });
  } catch { refuse(); }
}

module.exports = { pinnedPostgresTls };
