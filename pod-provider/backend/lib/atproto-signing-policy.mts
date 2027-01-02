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
 *  - a PLC genesis operation is signed only when its bytes are exactly the
 *    canonical genesis operation of the pending binding: its own rotation and
 *    commit keys, and the handle and PDS endpoint the binding was given;
 *  - a PLC update operation is signed only when its bytes are exactly the
 *    operation one allowlisted transition makes from the DID's current state,
 *    read by the signer itself from the PLC directory's audit log
 *    (assertAuthorizedPlcUpdate): add a key of the user's at index 0, or
 *    directly after ours, replace a key of the user's after a fresh
 *    re-authentication, rotate one of our own keys, move the PDS at the user's
 *    request, or change the handle. Anything else (a tombstone, a removed key,
 *    a changed service, a stale prev) is refused;
 *  - a PLC tombstone is never a transition of that allowlist and is never
 *    produced from a user's request (plcTransitionForRequest). The only
 *    tombstone signed is exactly { type: 'plc_tombstone', prev: <latest CID> }
 *    for the operator's staging DID retirement (assertAuthorizedPlcTombstone),
 *    which the signer admits only on the verified hosted-staging provider and
 *    only from a direct operator call.
 *
 * Ported from the signing policy of PR #107, adapted to the commits master
 * signs (real DAG-CBOR v3 commits from the signed repository store).
 */
import moleculer from 'moleculer';
import { formatDidKey, parseDidKey } from '@atproto/crypto';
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

// ============================================================================
// PLC updates
// ============================================================================

/** did:plc limits (https://web.plc.directory/spec/v0.1/did-plc). */
export const PLC_MAX_OPERATION_BYTES = 7500;
export const PLC_MAX_ROTATION_KEYS = 5;
export const PLC_MAX_VERIFICATION_METHODS = 10;
/** How fresh a user re-authentication must be for a transition that needs one. */
export const PLC_REAUTH_MAX_AGE_MS = 10 * 60 * 1000;
/** A secp256k1 signature is 64 bytes: 86 base64url characters, unpadded. */
const PLC_SIG_LENGTH = 86;
const HANDLE_RE = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$/;
const MAX_ALSO_KNOWN_AS = 10;
const MAX_URI_LENGTH = 512;

/** The service entry of a PLC operation. */
export interface PlcService {
  type: string;
  endpoint: string;
}
/** An unsigned did:plc operation (type plc_operation). */
export interface PlcUnsignedOperation {
  type: 'plc_operation';
  rotationKeys: string[];
  verificationMethods: Record<string, string>;
  alsoKnownAs: string[];
  services: Record<string, PlcService>;
  prev: string | null;
}
/** A signed did:plc operation. */
export interface PlcSignedOperation extends PlcUnsignedOperation {
  sig: string;
}
/** The DID's current state: its latest valid operation and that operation's CID. */
export interface PlcCurrentState {
  operation: PlcSignedOperation;
  cid: string;
}

/**
 * The transitions a provider-signed PLC update may make. A key of the user's is never held by the provider: the user
 * makes it on their own machine (goat, plc-touch) and it is only named here, by its public did:key.
 *
 *  - add-recovery-key: the user's key at rotationKeys index 0, above ours (goat account plc add-rotation-key --first);
 *  - append-user-key: the user's key directly after ours, ours being the last key (add-rotation-key without --first,
 *    which appends to the list);
 *  - replace-recovery-key: one key of the user's replaced by another in the same place (replacedKey; when omitted, the
 *    single key above ours);
 *  - rotate-provider-key, move-pds (optionally with the new host's handle), update-handle;
 *  - publish-kem-key: the provider's own KEM key (P-256) as the #atproto_kem method, for permissioned spaces, added
 *    where the DID names none. A move away drops it, or takes the new host's.
 */
export type PlcUpdateTransition =
  | { kind: 'add-recovery-key'; recoveryKey: string }
  | { kind: 'append-user-key'; key: string }
  | { kind: 'replace-recovery-key'; recoveryKey: string; replacedKey?: string; userReauthenticatedAt: string }
  | { kind: 'rotate-provider-key'; purpose: 'commit' | 'rotation'; newKey: string }
  | {
      kind: 'move-pds';
      endpoint: string;
      signingKey: string;
      rotationKey?: string;
      /**
       * The whole list as the new host recommends it, where it is more than its key in the place of ours: Bluesky's own
       * servers name two, and standard tools replace the list, a key the user added included.
       */
      rotationKeys?: string[];
      handle?: string;
      /** The new host's KEM key; null drops ours. Left out, a KEM key of ours is dropped too. */
      kemKey?: string | null;
      userRequested: boolean;
      userReauthenticatedAt: string;
    }
  | { kind: 'update-handle'; handle: string; userRequested: boolean }
  | { kind: 'publish-kem-key'; kemKey: string };

export const PLC_UPDATE_TRANSITIONS = [
  'add-recovery-key',
  'append-user-key',
  'replace-recovery-key',
  'rotate-provider-key',
  'move-pds',
  'update-handle',
  'publish-kem-key'
] as const;

/** The DID document's verification method id of an account's KEM key (com.atproto.space). */
export const KEM_VERIFICATION_METHOD = 'atproto_kem';

/** The canonical did:key of a P-256 key, or null: KEM keys are P-256 only. */
export function canonicalKemDidKey(value: unknown): string | null {
  const key = canonicalDidKey(value, { rotation: false });
  if (!key) return null;
  try {
    return parseDidKey(key).jwtAlg === 'ES256' ? key : null;
  } catch {
    return null;
  }
}

/** The provider's own keys for the DID, as did:key strings. */
export interface PlcProviderKeys {
  rotationKey: string;
  commitKey: string;
  /** The account's KEM key, when it has one. */
  kemKey?: string;
}

/**
 * The canonical did:key form of a key, or null. Rotation keys must be secp256k1 or P-256 (the only curves the
 * directory accepts for them); a verification method may be any did:key the atproto crypto library parses.
 */
export function canonicalDidKey(value: unknown, { rotation }: { rotation: boolean }): string | null {
  if (typeof value !== 'string' || !value.startsWith('did:key:z') || value.length > 256) return null;
  try {
    const parsed = parseDidKey(value);
    if (rotation && parsed.jwtAlg !== 'ES256K' && parsed.jwtAlg !== 'ES256') return null;
    const formatted = formatDidKey(parsed.jwtAlg, parsed.keyBytes);
    return formatted === value ? formatted : null;
  } catch {
    return null;
  }
}

function isStringMap(value: unknown): value is Record<string, string> {
  return isPlainMap(value) && Object.values(value).every(item => typeof item === 'string');
}

/** Throws unless the value is a signed plc_operation with exactly the spec's fields. */
export function assertPlcSignedOperationShape(value: unknown): asserts value is PlcSignedOperation {
  if (!isPlainMap(value) || !hasExactKeys(value, [...PLC_GENESIS_KEYS, 'sig'])) {
    notAuthorized('Current PLC state is not a plc_operation');
  }
  const op = value as Record<string, unknown>;
  const services = op.services;
  if (
    op.type !== 'plc_operation' ||
    !Array.isArray(op.rotationKeys) ||
    !op.rotationKeys.every(key => typeof key === 'string') ||
    !isStringMap(op.verificationMethods) ||
    !Array.isArray(op.alsoKnownAs) ||
    !op.alsoKnownAs.every(uri => typeof uri === 'string') ||
    !isPlainMap(services) ||
    !Object.values(services).every(
      service =>
        isPlainMap(service) &&
        hasExactKeys(service, ['type', 'endpoint']) &&
        typeof service.type === 'string' &&
        typeof service.endpoint === 'string'
    ) ||
    (op.prev !== null && typeof op.prev !== 'string') ||
    typeof op.sig !== 'string' ||
    op.sig.length === 0
  ) {
    notAuthorized('Current PLC state is not a well-formed plc_operation');
  }
}

/** Throws unless an operation stays within the did:plc limits on keys, methods and aliases. */
export function assertPlcOperationLimits(op: PlcUnsignedOperation): void {
  const { rotationKeys, verificationMethods, alsoKnownAs } = op;
  if (rotationKeys.length < 1 || rotationKeys.length > PLC_MAX_ROTATION_KEYS) {
    notAuthorized(`PLC rotationKeys must hold 1 to ${PLC_MAX_ROTATION_KEYS} keys`);
  }
  if (new Set(rotationKeys).size !== rotationKeys.length) notAuthorized('PLC rotationKeys must not repeat a key');
  for (const key of rotationKeys) {
    if (canonicalDidKey(key, { rotation: true }) === null) {
      notAuthorized('PLC rotation keys must be secp256k1 or P-256 did:key values');
    }
  }
  const methods = Object.values(verificationMethods);
  if (methods.length > PLC_MAX_VERIFICATION_METHODS) {
    notAuthorized(`A DID may have at most ${PLC_MAX_VERIFICATION_METHODS} verification methods`);
  }
  if (!methods.every(key => canonicalDidKey(key, { rotation: false }) !== null)) {
    notAuthorized('PLC verification methods must be did:key values');
  }
  if (alsoKnownAs.length > MAX_ALSO_KNOWN_AS || alsoKnownAs.some(uri => !uri || uri.length > MAX_URI_LENGTH)) {
    notAuthorized('PLC alsoKnownAs is out of bounds');
  }
}

/** The DAG-CBOR size of the operation once signed (a secp256k1 or P-256 signature: 86 base64url characters). */
export function plcSignedOperationSize(op: PlcUnsignedOperation): number {
  return encodeCanonicalCbor({ ...op, sig: 'A'.repeat(PLC_SIG_LENGTH) } as unknown as CborValue).length;
}

function requireFreshReauth(value: unknown, now: number): void {
  const at = typeof value === 'string' ? Date.parse(value) : NaN;
  if (!Number.isFinite(at) || at > now + 60_000 || now - at > PLC_REAUTH_MAX_AGE_MS) {
    notAuthorized('This PLC change needs a fresh re-authentication of the user', 401);
  }
}

function requireRotationKey(value: unknown, label: string): string {
  const key = canonicalDidKey(value, { rotation: true });
  if (!key) notAuthorized(`${label} must be a secp256k1 or P-256 did:key`, 400);
  return key;
}

/** Sets the handle: the first at:// alias is replaced, or one is put first. */
function setHandle(op: PlcUnsignedOperation, handle: unknown): void {
  if (typeof handle !== 'string' || handle.length > 253 || !HANDLE_RE.test(handle)) {
    notAuthorized('The new handle is not a valid ATProto handle', 400);
  }
  const uri = `at://${handle}`;
  const index = op.alsoKnownAs.findIndex(item => item.startsWith('at://'));
  if (index < 0) op.alsoKnownAs.unshift(uri);
  else op.alsoKnownAs[index] = uri;
}

/**
 * The exact operation one allowlisted transition makes from the DID's current state. Throws for any transition
 * outside the allowlist or whose preconditions do not hold. Both the caller that builds the operation and the signer
 * that checks it use this function; the signer reads the current state itself.
 */
export function buildPlcUpdateOperation({
  current,
  transition,
  provider,
  now = Date.now(),
  production = process.env.NODE_ENV === 'production'
}: {
  current: PlcCurrentState;
  transition: PlcUpdateTransition;
  provider: PlcProviderKeys;
  now?: number;
  production?: boolean;
}): PlcUnsignedOperation {
  assertPlcSignedOperationShape(current.operation);
  if (typeof current.cid !== 'string' || !/^bafyrei[a-z2-7]{52}$/.test(current.cid)) {
    notAuthorized('Current PLC operation CID is not a dag-cbor sha-256 CIDv1');
  }
  const cur = current.operation;
  const ourIndex = cur.rotationKeys.indexOf(provider.rotationKey);
  if (ourIndex < 0) notAuthorized('The provider rotation key no longer has authority over this DID', 409);
  const base: PlcUnsignedOperation = {
    type: 'plc_operation',
    rotationKeys: [...cur.rotationKeys],
    verificationMethods: { ...cur.verificationMethods },
    alsoKnownAs: [...cur.alsoKnownAs],
    services: Object.fromEntries(Object.entries(cur.services).map(([id, svc]) => [id, { ...svc }])),
    prev: current.cid
  };
  const ownKeys = new Set([provider.rotationKey, provider.commitKey]);

  switch (transition?.kind) {
    case 'add-recovery-key': {
      const recoveryKey = requireRotationKey(transition.recoveryKey, 'The recovery key');
      if (cur.rotationKeys.length !== 1 || ourIndex !== 0) {
        notAuthorized('This DID already has a key above the provider; replace it instead', 409);
      }
      if (ownKeys.has(recoveryKey)) notAuthorized('The recovery key must not be one of the provider keys', 400);
      base.rotationKeys = [recoveryKey, provider.rotationKey];
      break;
    }
    case 'append-user-key': {
      const key = requireRotationKey(transition.key, 'The added key');
      if (ourIndex !== cur.rotationKeys.length - 1) {
        notAuthorized('A key can only be added directly after the provider key when the provider key is last', 409);
      }
      if (ownKeys.has(key) || cur.rotationKeys.includes(key)) {
        notAuthorized('The added key must be new and not one of the provider keys', 400);
      }
      base.rotationKeys = [...cur.rotationKeys, key];
      break;
    }
    case 'replace-recovery-key': {
      requireFreshReauth(transition.userReauthenticatedAt, now);
      const recoveryKey = requireRotationKey(transition.recoveryKey, 'The recovery key');
      const replaced =
        transition.replacedKey ?? (cur.rotationKeys.length === 2 && ourIndex === 1 ? cur.rotationKeys[0] : undefined);
      const index = typeof replaced === 'string' ? cur.rotationKeys.indexOf(replaced) : -1;
      if (index < 0 || replaced === provider.rotationKey) {
        notAuthorized('This DID has no such user key to replace', 409);
      }
      if (ownKeys.has(recoveryKey) || cur.rotationKeys.includes(recoveryKey)) {
        notAuthorized('The new key must differ from the current keys and from the provider keys', 400);
      }
      base.rotationKeys[index] = recoveryKey;
      break;
    }
    case 'rotate-provider-key': {
      if (transition.purpose === 'commit') {
        const newKey = canonicalDidKey(transition.newKey, { rotation: false });
        if (!newKey || newKey === cur.verificationMethods.atproto || ownKeys.has(newKey)) {
          notAuthorized('A commit key rotation needs a new did:key', 400);
        }
        if (cur.verificationMethods.atproto !== provider.commitKey) {
          notAuthorized('The DID does not name the provider commit key; refusing to rotate it', 409);
        }
        base.verificationMethods.atproto = newKey;
      } else if (transition.purpose === 'rotation') {
        const newKey = requireRotationKey(transition.newKey, 'The new provider rotation key');
        if (cur.rotationKeys.includes(newKey) || ownKeys.has(newKey)) {
          notAuthorized('The new provider rotation key is already present', 400);
        }
        base.rotationKeys[ourIndex] = newKey;
      } else {
        notAuthorized('Unknown provider key purpose', 400);
      }
      break;
    }
    case 'move-pds': {
      if (transition.userRequested !== true) notAuthorized('A PDS move must be requested by the user');
      requireFreshReauth(transition.userReauthenticatedAt, now);
      const endpoint = normalizeOriginUrl(transition.endpoint);
      if (!endpoint || (production && !endpoint.startsWith('https://'))) {
        notAuthorized('The new PDS endpoint must be an origin-only HTTPS URL', 400);
      }
      const signingKey = canonicalDidKey(transition.signingKey, { rotation: false });
      if (!signingKey) notAuthorized('The new signing key must be a did:key', 400);
      base.services.atproto_pds = { type: 'AtprotoPersonalDataServer', endpoint };
      base.verificationMethods.atproto = signingKey;
      if (transition.rotationKey !== undefined) {
        // The new host's rotation key takes the provider's place; every key ranked above it (the user's) stays.
        const rotationKey = requireRotationKey(transition.rotationKey, 'The new host rotation key');
        if (cur.rotationKeys.includes(rotationKey) || ownKeys.has(rotationKey)) {
          notAuthorized('The new host rotation key must be a new key', 400);
        }
        base.rotationKeys[ourIndex] = rotationKey;
      } else if (transition.rotationKeys !== undefined) {
        const keys = Array.isArray(transition.rotationKeys)
          ? transition.rotationKeys.map(key => requireRotationKey(key, 'Each rotation key of the move'))
          : [];
        if (new Set(keys).size !== keys.length || keys.includes(provider.commitKey)) {
          notAuthorized("The move's rotation keys must be distinct and none of them this host's signing key", 400);
        }
        // Someone must hold the identity at the new host: a list of old keys alone would be a removed key, not a move.
        if (!keys.some(key => !cur.rotationKeys.includes(key))) {
          notAuthorized("The move's rotation keys must name a key of the new host", 400);
        }
        base.rotationKeys = keys;
      }
      // A move usually comes with the new host's handle (its getRecommendedDidCredentials).
      if (transition.handle !== undefined) setHandle(base, transition.handle);
      // Our KEM key stays here: the DID takes the new host's, or none. Another host's key already named stays only
      // when the move names it again.
      if (typeof transition.kemKey === 'string') {
        const kemKey = canonicalKemDidKey(transition.kemKey);
        if (!kemKey || (provider.kemKey && kemKey === provider.kemKey)) {
          notAuthorized("The new host's KEM key must be a new P-256 did:key", 400);
        }
        base.verificationMethods[KEM_VERIFICATION_METHOD] = kemKey;
      } else if (
        transition.kemKey === null ||
        (provider.kemKey !== undefined && base.verificationMethods[KEM_VERIFICATION_METHOD] === provider.kemKey)
      ) {
        delete base.verificationMethods[KEM_VERIFICATION_METHOD];
      }
      break;
    }
    case 'publish-kem-key': {
      const kemKey = canonicalKemDidKey(transition.kemKey);
      if (!kemKey || !provider.kemKey || kemKey !== provider.kemKey) {
        notAuthorized("Only this account's own KEM key can be published", 400);
      }
      if (cur.verificationMethods.atproto !== provider.commitKey) {
        notAuthorized('The DID does not name the provider commit key; it is not hosted here', 409);
      }
      const existing = cur.verificationMethods[KEM_VERIFICATION_METHOD];
      if (existing !== undefined && existing !== kemKey) {
        notAuthorized('The DID already names another KEM key; refusing to replace it', 409);
      }
      base.verificationMethods[KEM_VERIFICATION_METHOD] = kemKey;
      break;
    }
    case 'update-handle': {
      if (transition.userRequested !== true) notAuthorized('A handle change must be requested by the user');
      setHandle(base, transition.handle);
      break;
    }
    default:
      notAuthorized('PLC transition is not on the allowlist');
  }

  const content = (op: PlcUnsignedOperation) =>
    encodeCanonicalCbor({
      type: op.type,
      rotationKeys: op.rotationKeys,
      verificationMethods: op.verificationMethods,
      alsoKnownAs: op.alsoKnownAs,
      services: op.services
    } as unknown as CborValue);
  if (content(cur).equals(content(base))) {
    notAuthorized('The PLC transition changes nothing', 409);
  }
  assertPlcOperationLimits(base);
  if (plcSignedOperationSize(base) > PLC_MAX_OPERATION_BYTES) {
    notAuthorized(`A PLC operation must stay under ${PLC_MAX_OPERATION_BYTES} bytes`, 400);
  }
  return base;
}

/**
 * Throws unless the bytes are exactly the canonical DAG-CBOR of the operation the transition makes from the current
 * state (so its prev is the CID of the latest operation the directory holds). Returns that operation.
 */
export function assertAuthorizedPlcUpdate({
  bytes,
  current,
  transition,
  provider,
  now,
  production
}: {
  bytes: Buffer;
  current: PlcCurrentState;
  transition: PlcUpdateTransition;
  provider: PlcProviderKeys;
  now?: number;
  production?: boolean;
}): PlcUnsignedOperation {
  let decoded: CborValue;
  try {
    decoded = decodeStrictDagCbor(bytes);
  } catch {
    notAuthorized('PLC operation is not a canonical DAG-CBOR operation');
  }
  if (!isPlainMap(decoded) || !hasExactKeys(decoded, PLC_GENESIS_KEYS)) {
    notAuthorized('PLC operation is not an unsigned plc_operation');
  }
  if (decoded.prev !== current.cid) notAuthorized('PLC operation prev is not the latest operation of the DID', 409);
  const expected = buildPlcUpdateOperation({ current, transition, provider, now, production });
  if (!encodeCanonicalCbor(expected as unknown as CborValue).equals(bytes)) {
    notAuthorized('PLC operation does not exactly match the authorized transition');
  }
  return expected;
}

// ============================================================================
// PLC tombstones (operator-only staging DID retirement)
// ============================================================================

/**
 * An unsigned did:plc tombstone, as the PLC specification defines it (https://web.plc.directory/spec/v0.1/did-plc):
 * the DID's last operation. Signed like any operation: the signature is over the DAG-CBOR of these two fields, and
 * the signed form adds sig.
 */
export interface PlcUnsignedTombstone {
  type: 'plc_tombstone';
  prev: string;
}
const PLC_TOMBSTONE_KEYS = ['type', 'prev'];

/**
 * The tombstone the provider's rotation key may sign from the DID's current state: exactly
 * { type: 'plc_tombstone', prev: <CID of the latest valid operation> }. Refused when the provider rotation key is no
 * longer a rotation key of that operation (for instance after a key of the user's moved the DID): the directory
 * would refuse its signature. Refused too when the DID's current PDS is not this provider's (pdsEndpoint): a user
 * can move their DID to another host and keep the provider key (move-pds without a new rotation key), and a
 * tombstone would then destroy an identity that lives elsewhere. This is not a PLC_UPDATE_TRANSITIONS member and
 * plcTransitionForRequest never makes it; the signer admits it only for the operator's retirement of staging DIDs.
 */
export function buildPlcTombstoneOperation({
  current,
  provider,
  pdsEndpoint
}: {
  current: PlcCurrentState;
  provider: Pick<PlcProviderKeys, 'rotationKey'>;
  pdsEndpoint: string;
}): PlcUnsignedTombstone {
  assertPlcSignedOperationShape(current.operation);
  if (typeof current.cid !== 'string' || !/^bafyrei[a-z2-7]{52}$/.test(current.cid)) {
    notAuthorized('Current PLC operation CID is not a dag-cbor sha-256 CIDv1');
  }
  if (!current.operation.rotationKeys.includes(provider.rotationKey)) {
    notAuthorized('The provider rotation key no longer has authority over this DID', 409);
  }
  const hosted = normalizeOriginUrl(pdsEndpoint);
  const pds = current.operation.services.atproto_pds;
  if (!hosted || pds?.type !== 'AtprotoPersonalDataServer' || normalizeOriginUrl(pds.endpoint) !== hosted) {
    notAuthorized('The DID is no longer hosted on this provider', 409);
  }
  return { type: 'plc_tombstone', prev: current.cid };
}

/**
 * Throws unless the bytes are exactly the canonical DAG-CBOR of the tombstone the provider may sign from the DID's
 * current state (buildPlcTombstoneOperation). Returns that tombstone.
 */
export function assertAuthorizedPlcTombstone({
  bytes,
  current,
  provider,
  pdsEndpoint
}: {
  bytes: Buffer;
  current: PlcCurrentState;
  provider: Pick<PlcProviderKeys, 'rotationKey'>;
  pdsEndpoint: string;
}): PlcUnsignedTombstone {
  let decoded: CborValue;
  try {
    decoded = decodeStrictDagCbor(bytes);
  } catch {
    notAuthorized('PLC tombstone is not a canonical DAG-CBOR operation');
  }
  if (!isPlainMap(decoded) || !hasExactKeys(decoded, PLC_TOMBSTONE_KEYS) || decoded.type !== 'plc_tombstone') {
    notAuthorized('PLC operation is not an unsigned plc_tombstone');
  }
  if (decoded.prev !== current.cid) notAuthorized('PLC tombstone prev is not the latest operation of the DID', 409);
  const expected = buildPlcTombstoneOperation({ current, provider, pdsEndpoint });
  if (!encodeCanonicalCbor(expected as unknown as CborValue).equals(bytes)) {
    notAuthorized('PLC tombstone does not exactly match the authorized tombstone');
  }
  return expected;
}

// ============================================================================
// com.atproto.identity.signPlcOperation requests
// ============================================================================

/**
 * The body of com.atproto.identity.signPlcOperation, as goat and the reference PDS send it: each field, when given,
 * replaces that field of the DID's current state (the token is checked by the caller).
 */
export interface PlcRequestedUpdate {
  rotationKeys?: unknown;
  alsoKnownAs?: unknown;
  verificationMethods?: unknown;
  services?: unknown;
}

function invalidRequest(message: string): never {
  return fail(message, 'InvalidRequest', 400);
}

function sameJson(left: unknown, right: unknown): boolean {
  return encodeCanonicalCbor(left as CborValue).equals(encodeCanonicalCbor(right as CborValue));
}

function requestedStringArray(value: unknown, field: string): string[] | undefined {
  if (value === undefined || value === null) return undefined;
  if (
    !Array.isArray(value) ||
    value.length > 20 ||
    !value.every(item => typeof item === 'string' && item.length <= 512)
  ) {
    invalidRequest(`${field} must be an array of strings`);
  }
  return [...value];
}

function requestedServices(value: unknown): Record<string, PlcService> | undefined {
  if (value === undefined || value === null) return undefined;
  if (!isPlainMap(value) || Object.keys(value).length > 20) invalidRequest('services must be an object');
  const services: Record<string, PlcService> = {};
  for (const [id, service] of Object.entries(value as Record<string, unknown>)) {
    if (
      !isPlainMap(service) ||
      !hasExactKeys(service, ['type', 'endpoint']) ||
      typeof service.type !== 'string' ||
      typeof service.endpoint !== 'string'
    ) {
      invalidRequest('Each service must be exactly { type, endpoint }');
    }
    services[id] = { type: service.type, endpoint: service.endpoint };
  }
  return services;
}

function requestedMethods(value: unknown): Record<string, string> | undefined {
  if (value === undefined || value === null) return undefined;
  if (!isStringMap(value) || Object.keys(value).length > 20) {
    invalidRequest('verificationMethods must be an object of did:key strings');
  }
  return { ...value };
}

/**
 * Reads a signPlcOperation request as one allowlisted transition from the DID's current state, and returns it with
 * the exact operation it makes. The request is the document the user wants (each given field replaces the current
 * one, as the reference PDS does); this host signs it only when one allowlisted transition makes exactly that
 * document:
 *  - only rotationKeys change: a key added at index 0 above ours (add-recovery-key), appended directly after ours
 *    (append-user-key), or one key of the user's replaced in place (replace-recovery-key);
 *  - only alsoKnownAs changes: a new handle (update-handle);
 *  - services change: a PDS move with its signing key, and optionally the new host's rotation key in place of ours, or
 *    the whole list it recommends, and the new host's handle (move-pds).
 * Anything else (a removed key, a new verification method without a move, a tombstone) is refused. Every one of
 * these is the user's own request, made with a full-access session and the emailed token, which counts as the
 * re-authentication the transitions need.
 */
export function plcTransitionForRequest({
  current,
  requested,
  provider,
  now = Date.now(),
  production
}: {
  current: PlcCurrentState;
  requested: PlcRequestedUpdate;
  provider: PlcProviderKeys;
  now?: number;
  production?: boolean;
}): { transition: PlcUpdateTransition; operation: PlcUnsignedOperation } {
  assertPlcSignedOperationShape(current.operation);
  const cur = current.operation;
  const target = {
    type: 'plc_operation',
    rotationKeys: requestedStringArray(requested.rotationKeys, 'rotationKeys') ?? [...cur.rotationKeys],
    verificationMethods: requestedMethods(requested.verificationMethods) ?? { ...cur.verificationMethods },
    alsoKnownAs: requestedStringArray(requested.alsoKnownAs, 'alsoKnownAs') ?? [...cur.alsoKnownAs],
    services: requestedServices(requested.services) ?? cur.services
  };
  const rotationChanged = !sameJson(target.rotationKeys, cur.rotationKeys);
  const handleChanged = !sameJson(target.alsoKnownAs, cur.alsoKnownAs);
  const methodsChanged = !sameJson(target.verificationMethods, cur.verificationMethods);
  const servicesChanged = !sameJson(target.services, cur.services);
  const reauthenticatedAt = new Date(now).toISOString();
  const handleOf = (aliases: string[]) => aliases.find(item => item.startsWith('at://'))?.slice('at://'.length);

  let transition: PlcUpdateTransition | null = null;
  if (servicesChanged) {
    const added = target.rotationKeys.filter(key => !cur.rotationKeys.includes(key));
    // The usual case: the new host's one key in the place of ours, every other key where it was.
    const inOurPlace =
      added.length === 1 &&
      sameJson(
        target.rotationKeys,
        cur.rotationKeys.map(key => (key === provider.rotationKey ? added[0]! : key))
      );
    const targetKem = target.verificationMethods[KEM_VERIFICATION_METHOD];
    const currentKem = cur.verificationMethods[KEM_VERIFICATION_METHOD];
    transition = {
      kind: 'move-pds',
      endpoint: target.services.atproto_pds?.endpoint ?? '',
      signingKey: target.verificationMethods.atproto ?? '',
      ...(!rotationChanged ? {} : inOurPlace ? { rotationKey: added[0] } : { rotationKeys: target.rotationKeys }),
      ...(handleChanged ? { handle: handleOf(target.alsoKnownAs) ?? '' } : {}),
      ...(targetKem !== undefined && targetKem !== currentKem
        ? { kemKey: targetKem }
        : targetKem === undefined && currentKem !== undefined
          ? { kemKey: null }
          : {}),
      userRequested: true,
      userReauthenticatedAt: reauthenticatedAt
    };
  } else if (methodsChanged) {
    transition = null;
  } else if (handleChanged && !rotationChanged) {
    transition = { kind: 'update-handle', handle: handleOf(target.alsoKnownAs) ?? '', userRequested: true };
  } else if (rotationChanged && !handleChanged) {
    const from = cur.rotationKeys;
    const to = target.rotationKeys;
    if (to.length === from.length + 1 && sameJson(to.slice(1), from)) {
      transition = { kind: 'add-recovery-key', recoveryKey: to[0] as string };
    } else if (to.length === from.length + 1 && sameJson(to.slice(0, -1), from)) {
      transition = { kind: 'append-user-key', key: to[to.length - 1] as string };
    } else if (to.length === from.length) {
      const changed = to.flatMap((key, index) => (key === from[index] ? [] : [index]));
      if (changed.length === 1) {
        const index = changed[0] as number;
        transition = {
          kind: 'replace-recovery-key',
          recoveryKey: to[index] as string,
          replacedKey: from[index] as string,
          userReauthenticatedAt: reauthenticatedAt
        };
      }
    }
  }
  if (!rotationChanged && !handleChanged && !methodsChanged && !servicesChanged) {
    notAuthorized('The requested operation changes nothing', 409);
  }
  if (!transition) {
    notAuthorized(
      'This host signs only these changes: a key of yours added first or directly after its own, one key of yours replaced, a new handle, or a move to another PDS with its signing key'
    );
  }
  const operation = buildPlcUpdateOperation({ current, transition, provider, now, production });
  const contentOf = (op: {
    rotationKeys: string[];
    verificationMethods: object;
    alsoKnownAs: string[];
    services: object;
  }) => ({
    rotationKeys: op.rotationKeys,
    verificationMethods: op.verificationMethods,
    alsoKnownAs: op.alsoKnownAs,
    services: op.services
  });
  if (!sameJson(contentOf(operation), contentOf(target))) {
    notAuthorized(`The requested operation is not exactly the allowlisted ${transition.kind} change`);
  }
  return { transition, operation };
}

// ---------------------------------------------------------------------------
// Inter-service auth tokens (the PDS's atproto-proxy)
// ---------------------------------------------------------------------------

/**
 * Services a Pod's ATProto key may sign an inter-service token for, by bare DID.
 * By default Bluesky's chat service and Bluesky's AppView: our PDS passes chat.bsky.*
 * calls to the first and the Bluesky app's app.bsky.* reads to the second, with a
 * token for the caller, the way the reference PDS does.
 * ATPROTO_SERVICE_AUTH_AUDIENCES (comma-separated DIDs) replaces the list.
 */
export const SERVICE_AUTH_CHAT_AUDIENCE = 'did:web:api.bsky.chat';
export const SERVICE_AUTH_APPVIEW_AUDIENCE = 'did:web:api.bsky.app';
export const SERVICE_AUTH_DEFAULT_AUDIENCES: readonly string[] = [
  SERVICE_AUTH_CHAT_AUDIENCE,
  SERVICE_AUTH_APPVIEW_AUDIENCE
];

/** How long a token lives, as the reference PDS sets it (createServiceJwt). */
export const SERVICE_AUTH_TTL_SECONDS = 60;

/** A chat.bsky or app.bsky method NSID: <ns>.bsky.<group>.<method>. */
const SERVICE_AUTH_LXM_RE = /^(chat|app)\.bsky\.[a-z][a-zA-Z0-9]{0,62}\.[a-z][a-zA-Z0-9]{0,62}$/;

/**
 * Whether a token for this audience may name this method: Bluesky's chat service only chat.bsky.*, Bluesky's
 * AppView only app.bsky.*, and another allowlisted service (an operator's own) either.
 */
export function serviceAuthMethodAllowed(aud: string, lxm: string): boolean {
  if (!SERVICE_AUTH_LXM_RE.test(lxm)) return false;
  if (aud === SERVICE_AUTH_CHAT_AUDIENCE) return lxm.startsWith('chat.bsky.');
  if (aud === SERVICE_AUTH_APPVIEW_AUDIENCE) return lxm.startsWith('app.bsky.');
  return true;
}

/** A bare did:web (host only) or did:plc. A fragment, path or port is refused. */
const SERVICE_AUTH_AUD_RE = /^(did:web:[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?|did:plc:[a-z2-7]{24})$/;

/**
 * Permissioned spaces: after a member writes to its repo in a space, its PDS tells the space host with
 * com.atproto.space.notifyRepoUpdate, under a service token whose audience is the space authority's PDS
 * (`<authority DID>#atproto_pds`, @atproto/space spaceHostAud), as the reference PDS does. The authority can be any
 * account, so this one method is signed for any such audience; the token only says "my repo in your space changed",
 * which the space host checks against the repo itself.
 */
export const SPACE_NOTIFY_LXM = 'com.atproto.space.notifyRepoUpdate';
const SPACE_HOST_AUD_RE = /^(did:web:[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?|did:plc:[a-z2-7]{24})#atproto_pds$/;
/**
 * com.atproto.managedspace.checkAccess: a space authority asks the managing app of one of its managed spaces whether
 * an account may read or write. Signed for a `did#serviceId` reference, the space's managingApp.
 */
export const MANAGEDSPACE_CHECK_LXM = 'com.atproto.managedspace.checkAccess';
const SERVICE_REF_AUD_RE =
  /^(did:web:[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?|did:plc:[a-z2-7]{24})#[a-zA-Z][a-zA-Z0-9_-]{0,63}$/;

/**
 * app.bsky.feed.getFeedSkeleton: a custom feed that picks posts for its reader ("Mutuals", "For You") is told who
 * reads by a token addressed to the feed's own server, which the AppView hands on (reference PDS: getFeed). Anyone may
 * run a feed, so this method is signed for any bare DID. All such a token can do is ask that server for a feed.
 *
 * app.bsky.feed.sendInteractions goes to the same servers: what a reader tells a feed about its posts, such as "show
 * less like this". All such a token can do is tell that server so.
 */
export const FEED_SKELETON_LXM = 'app.bsky.feed.getFeedSkeleton';
export const FEED_INTERACTIONS_LXM = 'app.bsky.feed.sendInteractions';

/**
 * com.atproto.moderation.createReport: a report the account makes, addressed to the moderation service (labeler) it is
 * for. Anyone may run one, so this method is signed for any bare DID. All such a token can do is report as the account.
 */
export const CREATE_REPORT_LXM = 'com.atproto.moderation.createReport';

/**
 * com.atproto.server.createAccount: the account's owner moves to another server, which takes the account in only with
 * this proof. The new server can be anyone's, so this method is signed for any bare DID. It changes nothing about the
 * identity: that takes the code mailed to the owner. People paste such a token by hand in some tools, so it may live as
 * long as they ask, up to an hour (the reference PDS's limit).
 */
export const CREATE_ACCOUNT_LXM = 'com.atproto.server.createAccount';
export const CREATE_ACCOUNT_MAX_TTL_SECONDS = 60 * 60;

export function serviceAuthAudiences(env: Record<string, string | undefined> = process.env): string[] {
  const raw = env.ATPROTO_SERVICE_AUTH_AUDIENCES;
  if (raw === undefined || raw.trim() === '') return [...SERVICE_AUTH_DEFAULT_AUDIENCES];
  return [
    ...new Set(
      raw
        .split(',')
        .map(entry => entry.trim())
        .filter(entry => SERVICE_AUTH_AUD_RE.test(entry))
    )
  ];
}

/**
 * The exact bytes to sign for an inter-service token: the signer builds them
 * itself from an allowlisted audience and a chat.bsky or app.bsky method (or one of the exceptions above), so the internal
 * API never signs a caller's bytes with a Pod's key. Same header and claims as
 * the reference PDS: { typ: JWT, alg: ES256K } and iat, iss, aud, exp, lxm, jti.
 */
export function buildServiceAuthSigningInput({
  iss,
  aud,
  lxm,
  nowSeconds,
  jti,
  audiences,
  requestedExp
}: {
  iss: string;
  aud: unknown;
  lxm: unknown;
  nowSeconds: number;
  jti: string;
  audiences: readonly string[];
  /** When the caller wants the token to end; only for com.atproto.server.createAccount. */
  requestedExp?: number;
}): { signingInput: string; exp: number } {
  const spaceNotify = lxm === SPACE_NOTIFY_LXM;
  if (spaceNotify) {
    if (typeof aud !== 'string' || !SPACE_HOST_AUD_RE.test(aud) || aud.length > 300) {
      fail('A space notification token is signed only for a space host', 'SERVICE_NOT_ALLOWED', 403);
    }
  } else if (lxm === MANAGEDSPACE_CHECK_LXM) {
    if (typeof aud !== 'string' || !SERVICE_REF_AUD_RE.test(aud) || aud.length > 400) {
      fail('A managed space access check is signed only for a did#serviceId service', 'SERVICE_NOT_ALLOWED', 403);
    }
  } else if (lxm === CREATE_REPORT_LXM) {
    if (typeof aud !== 'string' || !SERVICE_AUTH_AUD_RE.test(aud)) {
      fail('A report token is signed only for the DID of a moderation service', 'SERVICE_NOT_ALLOWED', 403);
    }
  } else if (lxm === CREATE_ACCOUNT_LXM) {
    if (typeof aud !== 'string' || !SERVICE_AUTH_AUD_RE.test(aud)) {
      fail('A token to move an account is signed only for the DID of a server', 'SERVICE_NOT_ALLOWED', 403);
    }
  } else if (lxm === FEED_SKELETON_LXM || (lxm === FEED_INTERACTIONS_LXM && !audiences.includes(aud as string))) {
    if (typeof aud !== 'string' || !SERVICE_AUTH_AUD_RE.test(aud) || aud === SERVICE_AUTH_CHAT_AUDIENCE) {
      fail('A feed token is signed only for the DID of a feed server', 'SERVICE_NOT_ALLOWED', 403);
    }
  } else {
    if (typeof aud !== 'string' || !audiences.includes(aud)) {
      fail('This host signs service tokens only for its allowlisted services', 'SERVICE_NOT_ALLOWED', 403);
    }
    if (typeof lxm !== 'string' || !serviceAuthMethodAllowed(aud, lxm)) {
      fail('A service token is signed only for one method this service serves', 'METHOD_NOT_ALLOWED', 403);
    }
  }
  if (!/^[0-9a-f]{32}$/.test(jti)) fail('Invalid token id');
  if (!Number.isSafeInteger(nowSeconds) || nowSeconds <= 0) fail('Invalid clock');
  let exp = nowSeconds + SERVICE_AUTH_TTL_SECONDS;
  if (requestedExp !== undefined) {
    if (
      lxm !== CREATE_ACCOUNT_LXM ||
      !Number.isSafeInteger(requestedExp) ||
      requestedExp <= nowSeconds ||
      requestedExp > nowSeconds + CREATE_ACCOUNT_MAX_TTL_SECONDS
    ) {
      fail('This token cannot end at the requested time', 'INVALID_INPUT', 400);
    }
    exp = requestedExp;
  }
  const header = { typ: 'JWT', alg: 'ES256K' };
  const payload = { iat: nowSeconds, iss, aud, exp, lxm, jti };
  const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url');
  return { signingInput: `${encode(header)}.${encode(payload)}`, exp };
}

// ---------------------------------------------------------------------------
// Permissioned spaces: delegation tokens
// ---------------------------------------------------------------------------

/** A delegation token's type and lifetime, as @atproto/space createDelegationToken sets them. */
export const SPACE_DELEGATION_TYP = 'atproto-space-delegation+jwt';
export const SPACE_DELEGATION_TTL_SECONDS = 60;
const SPACE_REF_RE =
  /^at:space\/(did:web:[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?|did:plc:[a-z2-7]{24})\/[a-zA-Z0-9.-]{1,317}\/[A-Za-z0-9._:~-]{1,512}$/;

/**
 * The exact bytes to sign for a space delegation token (com.atproto.space.getDelegationToken): the account's leave
 * for an app or sync service to ask the space host for a read credential on its behalf. Built here from the space
 * alone, as @atproto/space createDelegationToken builds it: header { alg: ES256K, typ, kid: #atproto }, claims
 * iss (the account), sub (the space), aud (the authority's PDS, spaceHostAud), iat, exp (60 s) and jti; single use
 * at the space host.
 */
export function buildSpaceDelegationSigningInput({
  iss,
  space,
  nowSeconds,
  jti
}: {
  iss: string;
  space: unknown;
  nowSeconds: number;
  jti: string;
}): { signingInput: string; exp: number } {
  if (typeof space !== 'string' || space.length > 2048 || !SPACE_REF_RE.test(space)) {
    fail('A delegation token is signed only for a space', 'INVALID_INPUT', 400);
  }
  if (!/^[0-9a-f]{32}$/.test(jti)) fail('Invalid token id');
  if (!Number.isSafeInteger(nowSeconds) || nowSeconds <= 0) fail('Invalid clock');
  const authority = space.split('/')[1] as string;
  const exp = nowSeconds + SPACE_DELEGATION_TTL_SECONDS;
  const header = { alg: 'ES256K', typ: SPACE_DELEGATION_TYP, kid: '#atproto' };
  const payload = { iss, sub: space, aud: `${authority}#atproto_pds`, iat: nowSeconds, exp, jti };
  const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url');
  return { signingInput: `${encode(header)}.${encode(payload)}`, exp };
}

export const SPACE_CREDENTIAL_TYP = 'atproto-space-credential+jwt';
export const SPACE_CREDENTIAL_TTL_SECONDS = 600;
// A P-256 did:key (multicodec 0x1200 under base58btc: zDn…), the only kind a space credential is bound to.
const P256_DID_KEY_RE = /^did:key:zDn[1-9A-HJ-NP-Za-km-z]{44,46}$/;

/**
 * The exact bytes to sign for a space credential (com.atproto.space.authorizeSpaceSync): the space authority's grant
 * to read one of its own spaces, bound to the holder's P-256 key. Built as @atproto/space createSpaceCredential builds
 * it: header { alg: ES256K, typ, kid: #atproto }, claims iss (the authority), sub (the space), cnf.kid (the holder's
 * did:key), iat, exp (600 s) and jti. Refused for a space the signing account is not the authority of.
 */
export function buildSpaceCredentialSigningInput({
  iss,
  space,
  keyId,
  nowSeconds,
  jti
}: {
  iss: string;
  space: unknown;
  keyId: unknown;
  nowSeconds: number;
  jti: string;
}): { signingInput: string; exp: number } {
  if (typeof space !== 'string' || space.length > 2048 || !SPACE_REF_RE.test(space)) {
    fail('A space credential is signed only for a space', 'INVALID_INPUT', 400);
  }
  if (space.split('/')[1] !== iss) fail('A space credential is signed only by its authority', 'INVALID_INPUT', 400);
  if (typeof keyId !== 'string' || !P256_DID_KEY_RE.test(keyId)) {
    fail('credentialKey must be a P-256 did:key', 'INVALID_INPUT', 400);
  }
  if (!/^[0-9a-f]{32}$/.test(jti)) fail('Invalid token id');
  if (!Number.isSafeInteger(nowSeconds) || nowSeconds <= 0) fail('Invalid clock');
  const exp = nowSeconds + SPACE_CREDENTIAL_TTL_SECONDS;
  const header = { alg: 'ES256K', typ: SPACE_CREDENTIAL_TYP, kid: '#atproto' };
  const payload = { iss, sub: space, cnf: { kid: keyId }, iat: nowSeconds, exp, jti };
  const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url');
  return { signingInput: `${encode(header)}.${encode(payload)}`, exp };
}
