/**
 * An account's ATProto KEM key: the P-256 key the DID document names as #atproto_kem, for permissioned spaces (the
 * reference PDS publishes one from 0.6.0). Here only the public did:key encoding; the key store keeps the key itself.
 */
import crypto from 'crypto';

// The p256-pub multicodec (0x1200) as a varint.
const P256_MULTICODEC_PREFIX = Buffer.from([0x80, 0x24]);
const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function toBase58(buffer: Buffer): string {
  let value = BigInt(`0x${buffer.toString('hex') || '0'}`);
  let out = '';
  while (value > 0n) {
    out = BASE58_ALPHABET[Number(value % 58n)] + out;
    value /= 58n;
  }
  for (const byte of buffer) {
    if (byte !== 0) break;
    out = `1${out}`;
  }
  return out;
}

/** The compressed point of an EC public key (SPKI PEM) on the given curve. Throws for any other key. */
export function compressedEcPublicKey(publicKeyPem: string, curve: 'prime256v1' | 'secp256k1'): Buffer {
  const publicKey = crypto.createPublicKey(publicKeyPem);
  if (publicKey.asymmetricKeyType !== 'ec' || publicKey.asymmetricKeyDetails?.namedCurve !== curve) {
    throw new Error(`Expected a ${curve} public key`);
  }
  const jwk = publicKey.export({ format: 'jwk' });
  const x = Buffer.from(jwk.x as string, 'base64url');
  const y = Buffer.from(jwk.y as string, 'base64url');
  if (x.length !== 32 || y.length !== 32) throw new Error(`Invalid ${curve} public key encoding`);
  return Buffer.concat([Buffer.from([(y[31]! & 1) === 0 ? 0x02 : 0x03]), x]);
}

/** The base58btc multibase (z...) of a P-256 public key, as did:key and the DID document's #atproto_kem carry it. */
export function p256PublicPemToMultibase(publicKeyPem: string): string {
  return `z${toBase58(Buffer.concat([P256_MULTICODEC_PREFIX, compressedEcPublicKey(publicKeyPem, 'prime256v1')]))}`;
}
