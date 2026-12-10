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
 *    (assertAuthorizedPlcUpdate): insert the user's recovery key at index 0,
 *    replace it after a fresh re-authentication, rotate one of our own keys,
 *    move the PDS at the user's request, or change the handle. Anything else
 *    (a tombstone, an extra key, a changed service, a stale prev) is refused.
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
 * The transitions a provider-signed PLC update may make. The user's recovery key is never held by the provider: it
 * is only named, by its public did:key.
 */
export type PlcUpdateTransition =
  | { kind: 'add-recovery-key'; recoveryKey: string }
  | { kind: 'replace-recovery-key'; recoveryKey: string; userReauthenticatedAt: string }
  | { kind: 'rotate-provider-key'; purpose: 'commit' | 'rotation'; newKey: string }
  | {
      kind: 'move-pds';
      endpoint: string;
      signingKey: string;
      rotationKey?: string;
      userRequested: boolean;
      userReauthenticatedAt: string;
    }
  | { kind: 'update-handle'; handle: string; userRequested: boolean };

export const PLC_UPDATE_TRANSITIONS = [
  'add-recovery-key',
  'replace-recovery-key',
  'rotate-provider-key',
  'move-pds',
  'update-handle'
] as const;

/** The provider's own keys for the DID, as did:key strings. */
export interface PlcProviderKeys {
  rotationKey: string;
  commitKey: string;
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
    case 'replace-recovery-key': {
      requireFreshReauth(transition.userReauthenticatedAt, now);
      const recoveryKey = requireRotationKey(transition.recoveryKey, 'The recovery key');
      if (cur.rotationKeys.length !== 2 || ourIndex !== 1) {
        notAuthorized('This DID has no single user recovery key above the provider to replace', 409);
      }
      if (ownKeys.has(recoveryKey) || recoveryKey === cur.rotationKeys[0]) {
        notAuthorized('The new recovery key must differ from the current one and from the provider keys', 400);
      }
      base.rotationKeys = [recoveryKey, provider.rotationKey];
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
      }
      break;
    }
    case 'update-handle': {
      if (transition.userRequested !== true) notAuthorized('A handle change must be requested by the user');
      const handle = transition.handle;
      if (typeof handle !== 'string' || handle.length > 253 || !HANDLE_RE.test(handle)) {
        notAuthorized('The new handle is not a valid ATProto handle', 400);
      }
      const uri = `at://${handle}`;
      const index = base.alsoKnownAs.findIndex(item => item.startsWith('at://'));
      if (index < 0) base.alsoKnownAs.unshift(uri);
      else base.alsoKnownAs[index] = uri;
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
