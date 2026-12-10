/**
 * What the internal ATProto signing API may sign with a Pod's keys.
 *
 * The signing API holds the commit and rotation private keys. Before these
 * checks it signed any bytes it was given once the caller named the bound DID,
 * so whoever holds the internal token could get anything signed with a user's
 * keys. Now:
 *  - a commit is signed only when its bytes are an unsigned ATProto v3 commit
 *    (DAG-CBOR, or the JSON skeleton of the sidecar's non-production mock
 *    builder) for the bound DID and the revision the caller names;
 *  - a PLC operation is signed only when its bytes are exactly the canonical
 *    genesis operation of the pending binding: its own rotation and commit
 *    keys, and the handle and PDS endpoint the binding was given. No other PLC
 *    operation (rotation, update) is signed.
 *
 * Ported from the signing policy of PR #107, adapted to the commits master
 * signs (real DAG-CBOR v3 commits from the signed repository store).
 */
import moleculer from 'moleculer';
import { allowMockAtprotoIdentity } from '../utils/atproto-plc-directory-policy.mts';

const { MoleculerError } = moleculer.Errors;

const MAX_SIGNED_BYTES_BASE64 = 2 * 1024 * 1024;
const MAX_CBOR_DEPTH = 8;
const MAJOR_UINT = 0;
const MAJOR_BYTES = 2;
const MAJOR_TEXT = 3;
const MAJOR_ARRAY = 4;
const MAJOR_MAP = 5;
const MAJOR_TAG = 6;
const MAJOR_SIMPLE = 7;
const NULL_BYTE = 0xf6;
const CID_TAG = 42;
const COMMIT_KEYS = ['did', 'version', 'data', 'rev', 'prev'];
const PLC_GENESIS_KEYS = ['type', 'rotationKeys', 'verificationMethods', 'alsoKnownAs', 'services', 'prev'];
const BASE58BTC_MULTIBASE = /^z[1-9A-HJ-NP-Za-km-z]+$/;

/** A DAG-CBOR link (tag 42): the CID bytes without the leading 0x00. */
export class CidLink {
  bytes: Buffer;
  constructor(bytes: Buffer) {
    this.bytes = bytes;
  }
}

export type CborValue = string | number | null | CidLink | CborValue[] | { [key: string]: CborValue };

/** The parts of an identity binding the checks read. */
export interface SigningBinding {
  status?: string | null;
  atprotoHandle?: string | null;
  atprotoPdsUrl?: string | null;
}

function fail(message: string, type = 'INVALID_INPUT', code = 400): never {
  throw new MoleculerError(message, code, type);
}

/** Decode a bounded, canonical (padded, no whitespace) base64 string. */
export function decodeCanonicalBase64(value: unknown, fieldName: string): Buffer {
  if (typeof value !== 'string' || value.length === 0 || value.length > MAX_SIGNED_BYTES_BASE64) {
    fail(`${fieldName} must be a bounded canonical base64 string`);
  }
  const bytes = Buffer.from(value, 'base64');
  if (bytes.length === 0 || bytes.toString('base64') !== value) {
    fail(`${fieldName} is not canonical base64`);
  }
  return bytes;
}

// ============================================================================
// Canonical DAG-CBOR (string | null | array | map), as the PLC builder writes
// ============================================================================

function encodeHead(major: number, len: number): Buffer {
  const head = major << 5;
  if (len < 24) return Buffer.from([head | len]);
  if (len < 256) return Buffer.from([head | 24, len]);
  if (len < 65536) {
    const out = Buffer.alloc(3);
    out[0] = head | 25;
    out.writeUInt16BE(len, 1);
    return out;
  }
  const out = Buffer.alloc(5);
  out[0] = head | 26;
  out.writeUInt32BE(len, 1);
  return out;
}

function compareCanonicalKeys(left: Buffer, right: Buffer): number {
  if (left.length !== right.length) return left.length - right.length;
  return Buffer.compare(left, right);
}

export function encodeCanonicalCbor(value: CborValue): Buffer {
  if (value === null) return Buffer.from([NULL_BYTE]);
  if (typeof value === 'string') {
    const bytes = Buffer.from(value, 'utf8');
    return Buffer.concat([encodeHead(MAJOR_TEXT, bytes.length), bytes]);
  }
  if (Array.isArray(value)) {
    return Buffer.concat([encodeHead(MAJOR_ARRAY, value.length), ...value.map(encodeCanonicalCbor)]);
  }
  if (typeof value === 'object' && !(value instanceof CidLink)) {
    const entries = Object.entries(value).map(([key, item]) => ({ keyBytes: Buffer.from(key, 'utf8'), item }));
    entries.sort((left, right) => compareCanonicalKeys(left.keyBytes, right.keyBytes));
    const parts = [encodeHead(MAJOR_MAP, entries.length)];
    for (const { keyBytes, item } of entries) {
      parts.push(encodeHead(MAJOR_TEXT, keyBytes.length), keyBytes, encodeCanonicalCbor(item));
    }
    return Buffer.concat(parts);
  }
  return fail('CBOR value outside the PLC operation shape', 'CBOR_ENCODE_UNSUPPORTED', 500);
}

/**
 * Strict DAG-CBOR decoder for the values a commit or a PLC operation holds:
 * unsigned integers, text, null, arrays, maps with text keys and CID links.
 * It refuses anything else and any non-canonical encoding (non-minimal
 * lengths, unsorted or repeated map keys, trailing bytes).
 */
export function decodeStrictDagCbor(bytes: Buffer): CborValue {
  let offset = 0;

  const readLength = (info: number): number => {
    if (info < 24) return info;
    const width = info === 24 ? 1 : info === 25 ? 2 : info === 26 ? 4 : 0;
    if (width === 0 || offset + width > bytes.length) fail('Unsupported or truncated CBOR length');
    const value = bytes.readUIntBE(offset, width);
    offset += width;
    const minimum = width === 1 ? 24 : width === 2 ? 256 : 65536;
    if (value < minimum) fail('CBOR length is not minimally encoded');
    return value;
  };

  const take = (length: number): Buffer => {
    if (offset + length > bytes.length) fail('Truncated CBOR value');
    const out = bytes.subarray(offset, offset + length);
    offset += length;
    return out;
  };

  const readText = (length: number): string => {
    const raw = take(length);
    const text = raw.toString('utf8');
    if (!Buffer.from(text, 'utf8').equals(raw)) fail('CBOR text is not valid UTF-8');
    return text;
  };

  const readValue = (depth: number): CborValue => {
    if (depth > MAX_CBOR_DEPTH) fail('CBOR value is nested too deeply');
    if (offset >= bytes.length) fail('Truncated CBOR value');
    const initial = bytes[offset++] as number;
    const major = initial >> 5;
    const info = initial & 0x1f;
    if (major === MAJOR_SIMPLE) {
      if (initial !== NULL_BYTE) fail('Unsupported CBOR simple value');
      return null;
    }
    const length = readLength(info);
    switch (major) {
      case MAJOR_UINT:
        return length;
      case MAJOR_TEXT:
        return readText(length);
      case MAJOR_ARRAY: {
        const items: CborValue[] = [];
        for (let i = 0; i < length; i++) items.push(readValue(depth + 1));
        return items;
      }
      case MAJOR_MAP: {
        const map: Record<string, CborValue> = Object.create(null);
        let previousKey: Buffer | null = null;
        for (let i = 0; i < length; i++) {
          const keyInitial = offset < bytes.length ? (bytes[offset++] as number) : fail('Truncated CBOR map');
          if (keyInitial >> 5 !== MAJOR_TEXT) fail('CBOR map keys must be text');
          const keyLength = readLength(keyInitial & 0x1f);
          const keyStart = offset;
          const key = readText(keyLength);
          const keyBytes = bytes.subarray(keyStart, offset);
          if (previousKey && compareCanonicalKeys(previousKey, keyBytes) >= 0) {
            fail('CBOR map keys are not in canonical order');
          }
          previousKey = Buffer.from(keyBytes);
          map[key] = readValue(depth + 1);
        }
        return map;
      }
      case MAJOR_TAG: {
        if (length !== CID_TAG) fail('Unsupported CBOR tag');
        const inner = offset < bytes.length ? (bytes[offset++] as number) : fail('Truncated CBOR link');
        if (inner >> 5 !== MAJOR_BYTES) fail('CBOR link must hold bytes');
        const link = take(readLength(inner & 0x1f));
        if (link.length < 2 || link[0] !== 0x00) fail('CBOR link is not a CID');
        return new CidLink(Buffer.from(link.subarray(1)));
      }
      default:
        return fail('Unsupported CBOR major type');
    }
  };

  const value = readValue(0);
  if (offset !== bytes.length) fail('Trailing bytes after CBOR value');
  return value;
}

function isPlainMap(value: unknown): value is Record<string, CborValue> {
  return typeof value === 'object' && value !== null && !Array.isArray(value) && !(value instanceof CidLink);
}

function hasExactKeys(value: Record<string, unknown>, keys: string[]): boolean {
  const own = Object.keys(value);
  return own.length === keys.length && keys.every(key => Object.hasOwn(value, key));
}

// ============================================================================
// Commits
// ============================================================================

function decodeLegacyJsonCommit(bytes: Buffer): Record<string, unknown> {
  let commit: unknown;
  try {
    commit = JSON.parse(bytes.toString('utf8'));
  } catch {
    return fail('Commit bytes are neither a DAG-CBOR nor a JSON commit');
  }
  if (!isPlainMap(commit) || !hasExactKeys(commit, COMMIT_KEYS)) fail('Commit contains an unsupported field set');
  const { data, prev } = commit;
  if (typeof data !== 'string' || data.length === 0 || data.length > 512) fail('Commit data is invalid');
  if (prev !== null && (typeof prev !== 'string' || prev.length === 0 || prev.length > 512)) {
    fail('Commit prev is invalid');
  }
  // Only the exact serialisation the mock builder writes is accepted.
  const canonical = Buffer.from(
    JSON.stringify({ did: commit.did, version: commit.version, data, rev: commit.rev, prev }),
    'utf8'
  );
  if (!canonical.equals(bytes)) fail('Commit bytes are not in the canonical JSON commit representation');
  return commit;
}

/**
 * Throws unless the bytes are an unsigned v3 commit for this DID and revision.
 */
export function assertCommitForBinding({ bytes, did, rev }: { bytes: Buffer; did: string; rev: string }): void {
  let commit: Record<string, unknown>;
  if (bytes[0] === 0x7b /* '{' */) {
    // The sidecar's mock JSON commit exists only for non-production test identities.
    if (!allowMockAtprotoIdentity()) fail('JSON commits are only accepted for mock identities outside production');
    commit = decodeLegacyJsonCommit(bytes);
  } else {
    const decoded = decodeStrictDagCbor(bytes);
    if (!isPlainMap(decoded) || !hasExactKeys(decoded, COMMIT_KEYS)) {
      fail('Commit must be an unsigned commit with exactly did, version, data, rev and prev');
    }
    if (!(decoded.data instanceof CidLink)) fail('Commit data must be a CID link');
    if (decoded.prev !== null && !(decoded.prev instanceof CidLink)) fail('Commit prev must be null or a CID link');
    commit = decoded;
  }
  if (commit.version !== 3) fail('Commit version must be 3');
  if (commit.did !== did) fail('Commit DID does not match the bound DID');
  if (typeof commit.rev !== 'string' || commit.rev.length === 0 || commit.rev !== rev) {
    fail('Commit revision does not match the requested revision');
  }
}

// ============================================================================
// PLC genesis
// ============================================================================

/** The origin of an HTTP(S) URL with no credentials, path, query or fragment; null otherwise. */
export function normalizeOriginUrl(value: unknown): string | null {
  if (typeof value !== 'string' || !value) return null;
  try {
    const parsed = new URL(value);
    if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) return null;
    if (parsed.pathname !== '/' || parsed.search || parsed.hash) return null;
    return `${parsed.protocol}//${parsed.host}`;
  } catch {
    return null;
  }
}

function notAuthorized(message: string, code = 403): never {
  return fail(message, 'PLC_TRANSITION_NOT_AUTHORIZED', code);
}

/**
 * Handle and PDS endpoint of the genesis operation. They come from the
 * pending binding; a binding with no status (not one the identity binding
 * store writes: provisioning writes status pending-plc with both) gets them
 * from the operation, which must still name exactly its own keys.
 */
function genesisHandleAndEndpoint(binding: SigningBinding, op: CborValue): { handle: string; endpoint: string } {
  const handle = binding.atprotoHandle;
  const endpoint = normalizeOriginUrl(binding.atprotoPdsUrl);
  if (handle && endpoint) return { handle, endpoint };
  if (binding.status) {
    return notAuthorized('Pending PLC binding is missing its handle or PDS endpoint', 409);
  }
  const alsoKnownAs = isPlainMap(op) ? op.alsoKnownAs : undefined;
  const services = isPlainMap(op) ? op.services : undefined;
  const pds = isPlainMap(services) ? services.atproto_pds : undefined;
  const opHandle =
    Array.isArray(alsoKnownAs) && typeof alsoKnownAs[0] === 'string' && alsoKnownAs[0].startsWith('at://')
      ? alsoKnownAs[0].slice('at://'.length)
      : '';
  const opEndpoint = isPlainMap(pds) ? normalizeOriginUrl(pds.endpoint) : null;
  return { handle: handle || opHandle, endpoint: endpoint || opEndpoint || '' };
}

/**
 * Throws unless the bytes are exactly the canonical genesis operation of this
 * pending binding with these keys.
 */
export function assertAuthorizedPlcGenesis({
  bytes,
  binding,
  rotationKeyMultibase,
  verificationKeyMultibase
}: {
  bytes: Buffer;
  binding: SigningBinding;
  rotationKeyMultibase: string;
  verificationKeyMultibase: string;
}): void {
  if (!BASE58BTC_MULTIBASE.test(rotationKeyMultibase) || !BASE58BTC_MULTIBASE.test(verificationKeyMultibase)) {
    fail('Pending PLC public keys are not valid base58btc multibase values', 'KEY_UNAVAILABLE', 500);
  }
  let op: CborValue;
  try {
    op = decodeStrictDagCbor(bytes);
  } catch {
    notAuthorized('PLC operation is not a canonical DAG-CBOR operation');
  }
  if (!isPlainMap(op) || !hasExactKeys(op, PLC_GENESIS_KEYS)) {
    notAuthorized('PLC operation is not an unsigned genesis operation');
  }
  const { handle, endpoint } = genesisHandleAndEndpoint(binding, op);
  if (!handle || !endpoint) notAuthorized('PLC operation names no handle or no origin-only PDS endpoint');

  const expected = encodeCanonicalCbor({
    type: 'plc_operation',
    rotationKeys: [`did:key:${rotationKeyMultibase}`],
    verificationMethods: { atproto: `did:key:${verificationKeyMultibase}` },
    alsoKnownAs: [`at://${handle}`],
    services: { atproto_pds: { type: 'AtprotoPersonalDataServer', endpoint } },
    prev: null
  });
  if (!expected.equals(bytes)) {
    notAuthorized('PLC operation does not exactly match the authorized pending genesis operation');
  }
}
