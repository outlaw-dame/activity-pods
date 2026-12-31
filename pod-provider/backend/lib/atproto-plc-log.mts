/**
 * Reading a did:plc audit log the way the directory itself checks it (https://web.plc.directory/spec/v0.1/did-plc).
 *
 * The PLC signer must know the DID's current state before it signs an update: the update's prev must be the CID of
 * the latest valid operation, and the transition is judged against that operation. It reads the state from the
 * directory's audit log and checks the log rather than trusting it: every entry's CID is recomputed from its
 * operation, the genesis operation must hash to the DID, every later valid operation must point at the one before
 * and be signed by one of its rotation keys. The CID and signing code is the same canonical DAG-CBOR the genesis
 * builder and the signing policy use.
 */
import crypto from 'node:crypto';
import moleculer from 'moleculer';
import { verifySignature } from '@atproto/crypto';
import {
  assertPlcSignedOperationShape,
  encodeCanonicalCbor,
  type CborValue,
  type PlcSignedOperation
} from './atproto-signing-policy.mts';

const { MoleculerError } = moleculer.Errors;

const BASE32_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';
/** CIDv1 header for dag-cbor (0x71) with a sha2-256 (0x12, 32 bytes) multihash. */
const DAG_CBOR_SHA256_CID_PREFIX = Buffer.from([0x01, 0x71, 0x12, 0x20]);
const DID_PLC = /^did:plc:[a-z2-7]{24}$/;
export const MAX_AUDIT_LOG_ENTRIES = 1000;

/** One entry of GET /:did/log/audit. */
export interface PlcAuditEntry {
  did: string;
  operation: Record<string, unknown>;
  cid: string;
  nullified: boolean;
  createdAt: string;
}
/** A valid operation of the log, with the rotation key that signed it (null for the genesis operation's own key). */
export interface PlcValidOperation {
  operation: PlcSignedOperation;
  cid: string;
  createdAt: string;
  signedBy: string;
}
/** The checked log: the current state and the history it came from. */
export interface PlcLogState {
  did: string;
  operation: PlcSignedOperation;
  cid: string;
  createdAt: string;
  valid: PlcValidOperation[];
  nullified: PlcAuditEntry[];
}

function invalid(message: string): never {
  throw new MoleculerError(message, 502, 'PLC_AUDIT_LOG_INVALID', { retryable: false });
}

/* eslint-disable no-bitwise */
export function base32LowerEncode(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += BASE32_ALPHABET[(value >>> bits) & 0x1f];
    }
  }
  if (bits > 0) out += BASE32_ALPHABET[(value << (5 - bits)) & 0x1f];
  return out;
}
/* eslint-enable no-bitwise */

/** The canonical DAG-CBOR of a PLC operation (signed or not). */
export function plcOperationBytes(op: object): Buffer {
  return encodeCanonicalCbor(op as unknown as CborValue);
}

/** The CID of a PLC operation, as the directory writes it in prev and in the audit log. */
export function plcOperationCid(op: object): string {
  const digest = crypto.createHash('sha256').update(plcOperationBytes(op)).digest();
  return `b${base32LowerEncode(Buffer.concat([DAG_CBOR_SHA256_CID_PREFIX, digest]))}`;
}

/** The did:plc a genesis operation creates. */
export function didForGenesisOperation(op: object): string {
  const digest = crypto.createHash('sha256').update(plcOperationBytes(op)).digest();
  return `did:plc:${base32LowerEncode(digest).slice(0, 24)}`;
}

/** The rotation key (of those given) whose signature the operation carries, or null. */
export async function plcOperationSigner(op: PlcSignedOperation | Record<string, unknown>, keys: string[]) {
  const { sig, ...unsigned } = op as Record<string, unknown>;
  if (typeof sig !== 'string' || sig.length === 0 || sig.endsWith('=')) return null;
  const sigBytes = Buffer.from(sig, 'base64url');
  if (sigBytes.toString('base64url') !== sig) return null;
  let data: Buffer;
  try {
    data = plcOperationBytes(unsigned);
  } catch {
    return null;
  }
  for (const key of keys) {
    try {
      // Strict: compact, low-S signatures only, as the directory requires.
      if (await verifySignature(key, data, sigBytes)) return key;
    } catch {
      // A key the crypto library cannot parse signs nothing.
    }
  }
  return null;
}

const LEGACY_GENESIS_KEYS = ['handle', 'prev', 'recoveryKey', 'service', 'sig', 'signingKey', 'type'];

/**
 * A `create` operation (the genesis format before `plc_operation`) as the directory reads it: its recovery key and its
 * signing key are the rotation keys, in that order. Null when `op` is not one. Its CID, its signature and the DID are
 * those of the operation as it was written, not of this reading of it.
 */
function legacyGenesisOperation(op: Record<string, unknown>): PlcSignedOperation | null {
  if (op.type !== 'create') return null;
  const { signingKey, recoveryKey, handle, service, prev, sig } = op;
  if (
    Object.keys(op).sort().join() !== LEGACY_GENESIS_KEYS.join() ||
    typeof signingKey !== 'string' ||
    typeof recoveryKey !== 'string' ||
    typeof handle !== 'string' ||
    typeof service !== 'string' ||
    typeof sig !== 'string' ||
    prev !== null
  ) {
    invalid('PLC audit log holds a malformed create operation');
  }
  return {
    type: 'plc_operation',
    rotationKeys: [recoveryKey, signingKey],
    verificationMethods: { atproto: signingKey },
    alsoKnownAs: [handle.startsWith('at://') ? handle : `at://${handle.replace(/^https?:\/\//, '')}`],
    services: {
      atproto_pds: {
        type: 'AtprotoPersonalDataServer',
        endpoint: /^https?:\/\//.test(service) ? service : `https://${service}`
      }
    },
    prev,
    sig
  };
}

/** Checks an audit log and returns the DID's current state. Throws PLC_AUDIT_LOG_INVALID or PLC_DID_TOMBSTONED. */
export async function validatePlcAuditLog(did: string, entries: unknown): Promise<PlcLogState> {
  if (!DID_PLC.test(did)) invalid('Not a did:plc');
  if (!Array.isArray(entries) || entries.length === 0 || entries.length > MAX_AUDIT_LOG_ENTRIES) {
    invalid('PLC audit log is empty or too long');
  }
  const checked: PlcAuditEntry[] = [];
  for (const raw of entries) {
    const entry = raw as Partial<PlcAuditEntry> | null;
    if (
      !entry ||
      entry.did !== did ||
      typeof entry.cid !== 'string' ||
      typeof entry.nullified !== 'boolean' ||
      typeof entry.createdAt !== 'string' ||
      !Number.isFinite(Date.parse(entry.createdAt)) ||
      !entry.operation ||
      typeof entry.operation !== 'object'
    ) {
      invalid('PLC audit log entry is malformed');
    }
    let cid: string;
    try {
      cid = plcOperationCid(entry.operation);
    } catch {
      invalid('PLC audit log holds an operation outside the plc_operation shape');
    }
    if (cid !== entry.cid) invalid('PLC audit log entry CID does not match its operation');
    checked.push(entry as PlcAuditEntry);
  }

  const validEntries = checked.filter(entry => !entry.nullified);
  const valid: PlcValidOperation[] = [];
  let previous: PlcValidOperation | null = null;
  for (const [index, entry] of validEntries.entries()) {
    const op = entry.operation;
    if (op.type === 'plc_tombstone') {
      if (index !== validEntries.length - 1 || !previous) invalid('PLC tombstone is not the last operation');
      if (op.prev !== previous.cid || !(await plcOperationSigner(op, previous.operation.rotationKeys))) {
        invalid('PLC tombstone is not signed by a rotation key of the operation before it');
      }
      throw new MoleculerError('This DID has been tombstoned', 409, 'PLC_DID_TOMBSTONED', { retryable: false });
    }
    // Accounts from Bluesky's first months start with the older `create` operation.
    const legacy: PlcSignedOperation | null = previous ? null : legacyGenesisOperation(op);
    if (!legacy) {
      try {
        assertPlcSignedOperationShape(op);
      } catch {
        invalid('PLC audit log holds an operation this provider does not handle (only plc_operation)');
      }
    }
    const signed: PlcSignedOperation = legacy ?? (op as unknown as PlcSignedOperation);
    let signedBy: string | null;
    if (!previous) {
      if (signed.prev !== null) invalid('The first valid PLC operation is not a genesis operation');
      if (didForGenesisOperation(op) !== did) invalid('The PLC genesis operation does not hash to the DID');
      signedBy = await plcOperationSigner(op, signed.rotationKeys);
    } else {
      if (signed.prev !== previous.cid) invalid('A PLC operation does not point at the valid operation before it');
      signedBy = await plcOperationSigner(signed, previous.operation.rotationKeys);
    }
    if (!signedBy) invalid('A PLC operation is not signed by an authorised rotation key');
    previous = { operation: signed, cid: entry.cid, createdAt: entry.createdAt, signedBy };
    valid.push(previous);
  }
  if (!previous) invalid('PLC audit log has no valid operation');
  return {
    did,
    operation: previous.operation,
    cid: previous.cid,
    createdAt: previous.createdAt,
    valid,
    nullified: checked.filter(entry => entry.nullified)
  };
}

/** A difference between the DID document the directory holds and what this provider's binding expects. */
export interface PlcDrift {
  code:
    | 'provider-rotation-key-missing'
    | 'unexpected-rotation-keys'
    | 'commit-key-mismatch'
    | 'kem-key-mismatch'
    | 'extra-verification-methods'
    | 'pds-endpoint-mismatch'
    | 'handle-mismatch'
    | 'last-operation-not-signed-by-provider'
    | 'operations-nullified';
  /** Public values only (did:keys, endpoints, handles), never key material. */
  expected?: unknown;
  actual?: unknown;
}

/**
 * Compare the directory's current state of a hosted DID with the identity binding: the provider's rotation key must
 * still have authority, with at most one key of the user's above it (keys after it are fine); the DID must name the
 * provider's commit key, the binding's PDS endpoint and handle. An operation not signed by the provider (a user-signed
 * move, say) and nullified operations are flagged too, since the user should know about both.
 */
export function comparePlcStateWithBinding({
  state,
  binding,
  provider
}: {
  state: PlcLogState;
  binding: { atprotoHandle?: string | null; atprotoPdsUrl?: string | null };
  provider: { rotationKey: string; commitKey: string; kemKey?: string };
}): PlcDrift[] {
  const drift: PlcDrift[] = [];
  const op = state.operation;
  const ourIndex = op.rotationKeys.indexOf(provider.rotationKey);
  if (ourIndex < 0) {
    drift.push({ code: 'provider-rotation-key-missing', expected: provider.rotationKey, actual: op.rotationKeys });
  } else if (ourIndex > 1) {
    drift.push({ code: 'unexpected-rotation-keys', actual: op.rotationKeys });
  }
  if (op.verificationMethods.atproto !== provider.commitKey) {
    drift.push({
      code: 'commit-key-mismatch',
      expected: provider.commitKey,
      actual: op.verificationMethods.atproto ?? null
    });
  }
  // The KEM key (#atproto_kem, for permissioned spaces) may be named, and then only as the account's own key.
  const kem = op.verificationMethods.atproto_kem;
  if (kem !== undefined && kem !== provider.kemKey) {
    drift.push({ code: 'kem-key-mismatch', expected: provider.kemKey ?? null, actual: kem });
  }
  const extraMethods = Object.keys(op.verificationMethods).filter(id => id !== 'atproto' && id !== 'atproto_kem');
  if (extraMethods.length > 0) drift.push({ code: 'extra-verification-methods', actual: extraMethods });
  const endpoint = op.services.atproto_pds?.endpoint ?? null;
  if (binding.atprotoPdsUrl && endpoint !== binding.atprotoPdsUrl) {
    drift.push({ code: 'pds-endpoint-mismatch', expected: binding.atprotoPdsUrl, actual: endpoint });
  }
  const handleUri = op.alsoKnownAs.find(uri => uri.startsWith('at://')) ?? null;
  if (binding.atprotoHandle && handleUri !== `at://${binding.atprotoHandle}`) {
    drift.push({ code: 'handle-mismatch', expected: `at://${binding.atprotoHandle}`, actual: handleUri });
  }
  const last = state.valid[state.valid.length - 1];
  if (last && last.signedBy !== provider.rotationKey) {
    drift.push({ code: 'last-operation-not-signed-by-provider', actual: { cid: last.cid, signedBy: last.signedBy } });
  }
  if (state.nullified.length > 0) {
    drift.push({ code: 'operations-nullified', actual: state.nullified.map(entry => entry.cid) });
  }
  return drift;
}
