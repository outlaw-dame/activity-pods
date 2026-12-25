// A local did:plc directory for tests: an HTTP server that keeps operations in memory and accepts or refuses each
// one with the reference implementation's own rules (@did-plc/lib's assureValidNextOp: signatures, prev, the
// 72-hour rotation-key priority window) plus the directory's limits (7,500 bytes of DAG-CBOR, 1 to 5 rotation keys
// without repeats, at most 10 verification methods). The reference server itself (@did-plc/server) needs PostgreSQL.
//
// Routes, as the reference directory serves them: POST /:did, GET /:did, /:did/data, /:did/log, /:did/log/last,
// /:did/log/audit. Test-only routes: POST /_test/clock {now} sets the directory's clock, POST /_test/fail-next
// {status, count} answers the next POSTs with that status.
//
// Usage: node plc-directory-stand-in.mjs  (prints PLC_STAND_IN_PORT=<port> once listening on 127.0.0.1)
import http from 'node:http';
import * as cbor from '@ipld/dag-cbor';
import { CID } from 'multiformats/cid';
import { sha256 } from 'multiformats/hashes/sha2';
import { assureValidNextOp, def, formatDidDoc, opToData } from '@did-plc/lib';

const MAX_OP_BYTES = 7500;
const MAX_ROTATION_KEYS = 5;
const MAX_VERIFICATION_METHODS = 10;

/** did -> [{ did, operation, cid (CID), nullified, createdAt (Date) }] in arrival order */
const logs = new Map();
let clockOffsetMs = 0;
let failNext = { status: 0, count: 0, afterCommit: false };
const now = () => new Date(Date.now() + clockOffsetMs);

async function cidFor(op) {
  return CID.createV1(0x71, await sha256.digest(cbor.encode(op)));
}

function send(res, status, body) {
  const text = body === undefined ? '' : JSON.stringify(body);
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(text);
}

async function readBody(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 64 * 1024) throw new Error('body too large');
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8') || 'null');
}

function exported(entry) {
  return {
    did: entry.did,
    operation: entry.operation,
    cid: entry.cid.toString(),
    nullified: entry.nullified,
    createdAt: entry.createdAt.toISOString()
  };
}

async function submit(did, op) {
  if (!/^did:plc:[a-z2-7]{24}$/.test(did)) throw new Error('invalid DID');
  const parsed = def.compatibleOpOrTombstone.safeParse(op);
  if (!parsed.success) throw new Error('operation does not match the operation schema');
  if (cbor.encode(op).length > MAX_OP_BYTES) throw new Error(`operation is larger than ${MAX_OP_BYTES} bytes`);
  if (op.type === 'plc_operation') {
    if (op.rotationKeys.length < 1 || op.rotationKeys.length > MAX_ROTATION_KEYS)
      throw new Error('rotationKeys out of bounds');
    if (new Set(op.rotationKeys).size !== op.rotationKeys.length) throw new Error('duplicate rotation key');
    if (Object.keys(op.verificationMethods).length > MAX_VERIFICATION_METHODS)
      throw new Error('too many verification methods');
  }
  const log = logs.get(did) || [];
  const valid = log.filter(entry => !entry.nullified);
  const createdAt = now();
  const { nullified } = await assureValidNextOp(did, valid, op, createdAt);
  const cid = await cidFor(op);
  if (log.some(entry => entry.cid.equals(cid))) throw new Error('operation already exists');
  for (const entry of log) {
    if (nullified.some(item => item.equals(entry.cid))) entry.nullified = true;
  }
  log.push({ did, operation: op, cid, nullified: false, createdAt });
  logs.set(did, log);
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://127.0.0.1');
    const parts = url.pathname.split('/').filter(Boolean);
    if (parts[0] === '_test' && req.method === 'POST') {
      const body = await readBody(req);
      if (parts[1] === 'clock') clockOffsetMs = Date.parse(body.now) - Date.now();
      else if (parts[1] === 'fail-next') failNext = { status: body.status, count: body.count, afterCommit: !!body.afterCommit };
      else return send(res, 404, { message: 'not found' });
      return send(res, 200, { ok: true });
    }
    const did = decodeURIComponent(parts[0] || '');
    if (req.method === 'POST' && parts.length === 1) {
      if (failNext.count > 0 && !failNext.afterCommit) {
        failNext.count -= 1;
        return send(res, failNext.status, { message: 'injected failure' });
      }
      const op = await readBody(req);
      try {
        await submit(did, op);
      } catch (error) {
        return send(res, 400, { message: error.message || String(error) });
      }
      // The directory committed the operation, but the answer is lost (a timeout or a proxy error on the way back).
      if (failNext.count > 0) {
        failNext.count -= 1;
        return send(res, failNext.status, { message: 'injected failure after commit' });
      }
      return send(res, 200);
    }
    if (req.method !== 'GET') return send(res, 405, { message: 'method not allowed' });
    const log = logs.get(did);
    if (!log) return send(res, 404, { message: `DID not registered: ${did}` });
    const valid = log.filter(entry => !entry.nullified);
    const last = valid[valid.length - 1];
    const rest = parts.slice(1).join('/');
    if (rest === 'log/audit') return send(res, 200, log.map(exported));
    if (rest === 'log')
      return send(
        res,
        200,
        valid.map(entry => entry.operation)
      );
    if (rest === 'log/last') return send(res, 200, last.operation);
    const data = opToData(did, last.operation);
    if (!data) return send(res, 410, { message: 'DID tombstoned' });
    if (rest === 'data') return send(res, 200, data);
    if (rest === '') return send(res, 200, formatDidDoc(data));
    return send(res, 404, { message: 'not found' });
  } catch (error) {
    send(res, 500, { message: error.message || String(error) });
  }
});

server.listen(0, '127.0.0.1', () => {
  process.stdout.write(`PLC_STAND_IN_PORT=${server.address().port}\n`);
});
process.on('SIGTERM', () => server.close(() => process.exit(0)));
