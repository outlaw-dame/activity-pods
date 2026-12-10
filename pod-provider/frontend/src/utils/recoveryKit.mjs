// The user's did:plc recovery key, made in the browser.
//
// The key is a P-256 key from the browser's own WebCrypto, so the private key never leaves this device: only the
// public did:key is sent to the provider. ATProto accepts P-256 did:keys as rotation keys. The private key is shown
// once, as a recovery kit, in the multibase form standard ATProto tools such as goat read (base58btc, prefixed with
// the p256-priv multicodec).

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
// Unsigned-varint multicodec prefixes: p256-pub 0x1200 and p256-priv 0x1306.
const P256_PUBLIC_PREFIX = [0x80, 0x24];
const P256_PRIVATE_PREFIX = [0x86, 0x26];

export function base58btc(bytes) {
  const input = Array.from(bytes);
  let zeros = 0;
  while (zeros < input.length && input[zeros] === 0) zeros += 1;
  let value = 0n;
  for (const byte of input) value = value * 256n + BigInt(byte);
  let out = '';
  while (value > 0n) {
    out = BASE58_ALPHABET[Number(value % 58n)] + out;
    value /= 58n;
  }
  return '1'.repeat(zeros) + out;
}

function base64UrlToBytes(value) {
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/');
  const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);
  if (typeof atob !== 'function') return Uint8Array.from(globalThis.Buffer.from(padded, 'base64'));
  const binary = atob(padded);
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}

function leftPad32(bytes) {
  if (bytes.length > 32) throw new Error('P-256 coordinate is longer than 32 bytes');
  const out = new Uint8Array(32);
  out.set(bytes, 32 - bytes.length);
  return out;
}

/** did:key of a P-256 public key given as JWK coordinates (compressed point, as did:key requires). */
export function p256DidKeyFromJwk({ x, y }) {
  const xBytes = leftPad32(base64UrlToBytes(x));
  const yBytes = leftPad32(base64UrlToBytes(y));
  // eslint-disable-next-line no-bitwise
  const prefix = (yBytes[31] & 1) === 1 ? 0x03 : 0x02;
  return `did:key:z${base58btc([...P256_PUBLIC_PREFIX, prefix, ...xBytes])}`;
}

/** The private scalar of a P-256 JWK, in multibase with the p256-priv multicodec. */
export function p256PrivateMultibaseFromJwk({ d }) {
  return `z${base58btc([...P256_PRIVATE_PREFIX, ...leftPad32(base64UrlToBytes(d))])}`;
}

/**
 * Make a new recovery key. Returns the public did:key (the only part sent to the provider) and the private key in
 * multibase, for the recovery kit. The private key exists only in this page's memory until the user saves the kit.
 */
export async function generateRecoveryKey(subtle = globalThis.crypto?.subtle) {
  if (!subtle) throw new Error('This browser has no WebCrypto: a recovery key cannot be made here.');
  const pair = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const jwk = await subtle.exportKey('jwk', pair.privateKey);
  return {
    didKey: p256DidKeyFromJwk(jwk),
    privateKeyMultibase: p256PrivateMultibaseFromJwk(jwk),
    createdAt: new Date().toISOString()
  };
}

/** Which characters of the private key the user must type back to show they saved it (positions counted from 1). */
export function confirmationPositions(privateKeyMultibase, count = 6) {
  // The last characters: the start is the multicodec prefix and the same for every key.
  const length = privateKeyMultibase.length;
  return { start: length - count + 1, end: length, expected: privateKeyMultibase.slice(length - count) };
}

/** The plain-text recovery kit (the download and the printed page say the same). */
export function recoveryKitText({
  did,
  didKey,
  privateKeyMultibase,
  createdAt,
  plcDirectory = 'https://plc.directory'
}) {
  return [
    'ATPROTO IDENTITY RECOVERY KIT',
    '',
    `Identity (DID):        ${did}`,
    `Recovery public key:   ${didKey}`,
    `Recovery private key:  ${privateKeyMultibase}`,
    `Created:               ${createdAt}`,
    `PLC directory:         ${plcDirectory}`,
    '',
    'What this is',
    'This private key ranks above your provider in your identity. With it you alone can move your identity',
    'to another provider, change its keys, or undo, within 72 hours, any change your provider makes.',
    'Anyone who has it can do the same, so keep it secret: print it or store it offline.',
    '',
    'If you lose it while your provider is running, your provider can put a new recovery key in place after',
    'you sign in again. If you lose it AND your provider is gone, nobody can change your identity any more:',
    'it stays stuck where it is, even though your exported data still exists.',
    '',
    'Using it with standard tools (goat, https://github.com/bluesky-social/goat)',
    `  See the identity's history:   goat plc history ${did}`,
    `  Prepare a change (example: move to a new host):`,
    `    goat plc update ${did} --pds https://new-host.example --atproto-key <new host signing did:key> > op.json`,
    '  Sign it with this key:',
    '    PLC_SIGNING_KEY=<recovery private key above> goat plc sign op.json > signed.json',
    '  Send it to the directory:',
    `    goat plc submit --did ${did} signed.json`,
    '  To undo a change made by your provider (within 72 hours), add --prev <CID of the last operation you',
    '  want to keep> to goat plc update; goat plc history lists the CIDs.',
    ''
  ].join('\n');
}
