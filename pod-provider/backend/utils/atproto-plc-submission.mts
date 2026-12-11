import { isDeepStrictEqual } from 'node:util';
import { PLC_MAX_OPERATION_BYTES } from '../lib/atproto-signing-policy.mts';
import { plcOperationBytes, plcOperationCid } from '../lib/atproto-plc-log.mts';

const MAX_OPERATION_BYTES = 16384;
const MAX_AUDIT_LOG_BYTES = 1024 * 1024;
const DID = /^did:plc:[a-z2-7]{24}$/u;

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface PlcGenesisSubmission {
  directory: string;
  did: unknown;
  signedOp: unknown;
  timeoutMs: number;
  fetchImpl?: FetchLike;
}

export type PlcSubmissionResult =
  | { kind: 'confirmed' }
  | { kind: 'failed' | 'retry'; error: string };

async function cancel(response: Response | null | undefined): Promise<void> {
  try { await response?.body?.cancel(); } catch { /* Already consumed or disconnected. */ }
}

async function readOperation(response: Response, maxBytes = MAX_OPERATION_BYTES): Promise<unknown> {
  const reader = response.body?.getReader();
  if (!reader) throw new Error('PLC_OPERATION_BODY_MISSING');
  const chunks: Buffer[] = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maxBytes) throw new Error('PLC_OPERATION_TOO_LARGE');
      chunks.push(Buffer.from(value));
    }
    return JSON.parse(Buffer.concat(chunks, size).toString('utf8'));
  } finally {
    await reader.cancel().catch(() => { /* Already released or disconnected. */ });
    reader.releaseLock();
  }
}

/** One bounded attempt. The durable submitter owns scheduling and retry limits. */
export async function submitPlcGenesis(
  { directory, did, signedOp, timeoutMs, fetchImpl = globalThis.fetch }: PlcGenesisSubmission
): Promise<PlcSubmissionResult> {
  const op = signedOp as { type?: unknown; prev?: unknown; sig?: unknown } | null | undefined;
  if (!DID.test((did || '') as string) || op?.type !== 'plc_operation' || op.prev !== null ||
      typeof op.sig !== 'string' || op.sig.length === 0) {
    return { kind: 'failed', error: 'PLC_GENESIS_INVALID' };
  }
  const raw = JSON.stringify(signedOp);
  if (Buffer.byteLength(raw) > MAX_OPERATION_BYTES) return { kind: 'failed', error: 'PLC_GENESIS_TOO_LARGE' };
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref?.();
  const url = `${directory}/${did as string}`;
  try {
    const response = await fetchImpl(url, {
      method: 'POST', redirect: 'error', signal: controller.signal,
      headers: { 'content-type': 'application/json', accept: 'application/json' }, body: raw
    });
    const status = response.status;
    await cancel(response);
    // The reference directory also uses 400 for an already-existing genesis.
    // Neither 400 nor 409 is accepted without exact current-operation readback.
    if (!((status >= 200 && status < 300) || status === 400 || status === 409)) {
      return { kind: status === 429 || status >= 500 ? 'retry' : 'failed', error: `PLC_SUBMIT_HTTP_${status}` };
    }
    // A success or conflict is not evidence that this exact genesis was stored.
    // Check the current operation, including signature, against the durable local
    // operation. Rotation/tombstone/different genesis requires reconciliation.
    const readback = await fetchImpl(`${url}/log/last`, {
      method: 'GET', redirect: 'error', signal: controller.signal,
      headers: { accept: 'application/json' }
    });
    if (readback.status !== 200) {
      const readStatus = readback.status;
      await cancel(readback);
      return { kind: status === 400 && readStatus === 404 ? 'failed' : 'retry', error: `PLC_READBACK_HTTP_${readStatus}` };
    }
    const operation = await readOperation(readback);
    return isDeepStrictEqual(operation, signedOp)
      ? { kind: 'confirmed' }
      : { kind: 'failed', error: 'PLC_GENESIS_READBACK_MISMATCH' };
  } catch {
    // The POST may already have committed. Retain the same operation for bounded
    // retry; never surface a remote body, signature, URL or underlying error.
    return { kind: 'retry', error: controller.signal.aborted ? 'PLC_REQUEST_TIMEOUT' : 'PLC_READBACK_UNAVAILABLE' };
  } finally {
    clearTimeout(timer);
  }
}

/** Why a read of the audit log failed: the DID is unknown (404), or the directory could not answer now. */
export class PlcAuditLogUnavailable extends Error {
  status: number | null;
  constructor(message: string, status: number | null) {
    super(message);
    this.name = 'PlcAuditLogUnavailable';
    this.status = status;
  }
}

/** GET /:did/log/audit, bounded in time and size. The caller checks the log (validatePlcAuditLog). */
export async function fetchPlcAuditLog({
  directory,
  did,
  timeoutMs,
  fetchImpl = globalThis.fetch
}: {
  directory: string;
  did: string;
  timeoutMs: number;
  fetchImpl?: FetchLike;
}): Promise<unknown> {
  if (!DID.test(did)) throw new PlcAuditLogUnavailable('PLC_DID_INVALID', null);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref?.();
  try {
    const response = await fetchImpl(`${directory}/${did}/log/audit`, {
      method: 'GET', redirect: 'error', signal: controller.signal, headers: { accept: 'application/json' }
    });
    if (response.status !== 200) {
      const status = response.status;
      await cancel(response);
      throw new PlcAuditLogUnavailable(`PLC_AUDIT_HTTP_${status}`, status);
    }
    return await readOperation(response, MAX_AUDIT_LOG_BYTES);
  } catch (error) {
    if (error instanceof PlcAuditLogUnavailable) throw error;
    // Never surface a remote body, URL or underlying error.
    throw new PlcAuditLogUnavailable(controller.signal.aborted ? 'PLC_REQUEST_TIMEOUT' : 'PLC_AUDIT_UNAVAILABLE', null);
  } finally {
    clearTimeout(timer);
  }
}

export interface PlcUpdateSubmission {
  directory: string;
  did: unknown;
  signedOp: unknown;
  timeoutMs: number;
  fetchImpl?: FetchLike;
}

/**
 * One bounded attempt to submit a signed PLC update (prev set) and confirm it. A success or a 400/409 answer is not
 * taken on trust: the audit log must hold this exact operation (by CID), not nullified. A nullified copy means a
 * higher-authority key (a key of the user's) overrode it inside the 72-hour window.
 */
export async function submitPlcUpdate(
  { directory, did, signedOp, timeoutMs, fetchImpl = globalThis.fetch }: PlcUpdateSubmission
): Promise<PlcSubmissionResult> {
  const op = signedOp as { type?: unknown; prev?: unknown; sig?: unknown } | null | undefined;
  // An update operation, or a tombstone: exactly type, prev and sig (https://web.plc.directory/spec/v0.1/did-plc).
  const tombstone = op?.type === 'plc_tombstone' && Object.keys(op).length === 3;
  if (!DID.test((did || '') as string) || (op?.type !== 'plc_operation' && !tombstone) || typeof op?.prev !== 'string' ||
      !op.prev || typeof op.sig !== 'string' || op.sig.length === 0) {
    return { kind: 'failed', error: 'PLC_UPDATE_INVALID' };
  }
  let opCid: string;
  try {
    if (plcOperationBytes(op).length > PLC_MAX_OPERATION_BYTES) return { kind: 'failed', error: 'PLC_UPDATE_TOO_LARGE' };
    opCid = plcOperationCid(op);
  } catch {
    return { kind: 'failed', error: 'PLC_UPDATE_INVALID' };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref?.();
  let status: number;
  try {
    const response = await fetchImpl(`${directory}/${did as string}`, {
      method: 'POST', redirect: 'error', signal: controller.signal,
      headers: { 'content-type': 'application/json', accept: 'application/json' }, body: JSON.stringify(signedOp)
    });
    status = response.status;
    await cancel(response);
  } catch {
    // The POST may already have committed: retry with the same operation, which the readback will then find.
    return { kind: 'retry', error: controller.signal.aborted ? 'PLC_REQUEST_TIMEOUT' : 'PLC_SUBMIT_UNAVAILABLE' };
  } finally {
    clearTimeout(timer);
  }
  if (!((status >= 200 && status < 300) || status === 400 || status === 409)) {
    return { kind: status === 429 || status >= 500 ? 'retry' : 'failed', error: `PLC_SUBMIT_HTTP_${status}` };
  }
  let log: unknown;
  try {
    log = await fetchPlcAuditLog({ directory, did: did as string, timeoutMs, fetchImpl });
  } catch (error) {
    return { kind: 'retry', error: (error as Error).message || 'PLC_READBACK_UNAVAILABLE' };
  }
  const entry = Array.isArray(log)
    ? (log as { cid?: unknown; nullified?: unknown; operation?: unknown }[]).find(item => item?.cid === opCid)
    : undefined;
  if (entry && isDeepStrictEqual(entry.operation, signedOp)) {
    return entry.nullified === false
      ? { kind: 'confirmed' }
      : { kind: 'failed', error: 'PLC_UPDATE_NULLIFIED' };
  }
  // Accepted but not yet readable: read again later. Refused (stale prev, bad signature): a definitive failure.
  return status >= 200 && status < 300
    ? { kind: 'retry', error: 'PLC_READBACK_PENDING' }
    : { kind: 'failed', error: `PLC_UPDATE_REJECTED_HTTP_${status}` };
}

/**
 * Whether the directory holds `signedOp` for `did`: 'confirmed' (in the audit log, not nullified), 'nullified',
 * 'absent', or 'unknown' when the log could not be read. Used before an update is given up, since a POST whose answer
 * was lost may still have committed.
 */
export async function readPlcUpdateState({
  directory,
  did,
  signedOp,
  timeoutMs,
  fetchImpl = globalThis.fetch
}: PlcUpdateSubmission): Promise<'confirmed' | 'nullified' | 'absent' | 'unknown'> {
  let opCid: string;
  try {
    opCid = plcOperationCid(signedOp as Parameters<typeof plcOperationCid>[0]);
  } catch {
    return 'absent';
  }
  let log: unknown;
  try {
    log = await fetchPlcAuditLog({ directory, did: did as string, timeoutMs, fetchImpl });
  } catch {
    return 'unknown';
  }
  const entry = Array.isArray(log)
    ? (log as { cid?: unknown; nullified?: unknown; operation?: unknown }[]).find(item => item?.cid === opCid)
    : undefined;
  if (!entry || !isDeepStrictEqual(entry.operation, signedOp)) return 'absent';
  return entry.nullified === false ? 'confirmed' : 'nullified';
}
