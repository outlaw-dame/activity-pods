/**
 * The repository shard's internal HTTP endpoint, for the federation sidecar (Phase 1b), which cannot open the Pod
 * files: they are on this shard's volume.
 *
 * Listens only when ATPROTO_REPO_HTTP_PORT is set, on ATPROTO_REPO_HTTP_HOST (default 127.0.0.1; set `::` on a
 * private network). Every request needs `Authorization: Bearer <ACTIVITYPODS_TOKEN>`, the sidecar-to-ActivityPods
 * token the other internal routes use; with no token configured every request is refused. Each shard serves only the
 * DIDs of its own vshards (503 WrongShard otherwise); the sidecar picks the shard from ATPROTO_REPO_SHARDS.
 *
 *   POST /internal/atproto/repo/applyWrites   JSON {did, writes, swapCommit?, idempotencyKey?, internal?}
 *   GET  /internal/atproto/repo/getHead       ?did
 *   GET  /internal/atproto/repo/getRecord     ?did&collection&rkey[&cid]
 *   GET  /internal/atproto/repo/listRecords   ?did&collection[&limit&cursor&reverse=true]
 *   GET  /internal/atproto/repo/describeRepo  ?did
 *   An account that moves in from another server (repo-import.mts):
 *   POST /internal/atproto/repo/importRepo      ?did[&signingKey]   body application/vnd.ipld.car, streamed   {did, cid, rev, records}
 *   GET  /internal/atproto/repo/getImportState  ?did   the repository's part of checkAccountStatus
 *   GET  /internal/atproto/repo/listRecordBlobs ?did[&limit&cursor]   {blobs: [{cid, recordUris}], cursor?}
 *   Permissioned spaces, member side (space-repo.mts; read methods take &acceptSignature and answer macHeaders):
 *   POST /internal/atproto/repo/spaceApplyWrites   JSON {did, space, writes, allowBlobs?}   {commit, results}
 *   POST /internal/atproto/repo/spaceClearRecords  JSON {did, space, keep?}    {commit} (commit null: nothing deleted)
 *   GET  /internal/atproto/repo/spaceGetRecord       ?did&space&collection&rkey[&cid]
 *   GET  /internal/atproto/repo/spaceListRecords     ?did&space[&collection&limit&cursor&excludeValues=true]
 *   GET  /internal/atproto/repo/spaceGetLatestCommit ?did&space
 *   GET  /internal/atproto/repo/spaceListRepoOps     ?did&space[&since&cursor&limit&excludeValues=true]
 *   GET  /internal/atproto/repo/spaceListSpaces      ?did[&limit&cursor&spaceType&spaceDid]
 *   GET  /internal/atproto/repo/spaceHasBlob         ?did&space&cid        {referenced}
 *   GET  /internal/atproto/repo/spaceListBlobs       ?did&space[&limit&cursor]   {cids, cursor?}
 *   (writes, clearRecords, deleteSpace and importRepo answer blobs {held, released} when blobs changed)
 *   GET  /internal/atproto/repo/spaceGetRepo         ?did&space   application/vnd.dasl.star, MAC in X-Space-Mac-Headers
 *   POST /internal/atproto/repo/spaceImportRepo      ?did   body application/vnd.dasl.star (the account's repo in a space)
 *                                                    {space, commit}
 *   Permissioned spaces, authority side (space-authority.mts):
 *   POST /internal/atproto/repo/spaceCreate              JSON {did, spaceType, skey?, policy}   {space, commit}
 *   POST /internal/atproto/repo/spaceUpdate              JSON {did, space, policy}               {commit}
 *   POST /internal/atproto/repo/spaceDelete              JSON {did, space}                       {deleted, registrations}
 *   POST /internal/atproto/repo/spacePutMembers          JSON {did, space, members}              {commit, removedWriters}
 *   POST /internal/atproto/repo/spaceRemoveMembers       JSON {did, space, dids}                 {commit, removedWriters}
 *   POST /internal/atproto/repo/spaceRecordWriter        JSON {did, space, repo, repoRev, data}  {entry}
 *   POST /internal/atproto/repo/spaceRemoveWriter        JSON {did, space, repo}                 {entry}
 *   POST /internal/atproto/repo/spacePutNotifyRegistration JSON {did, space, endpoint, token, expiresAt?, remove?}
 *   POST /internal/atproto/repo/spaceClaimNotifyTargets  JSON {did, space}                       {active, lapsed}
 *   POST /internal/atproto/repo/spaceSetHidden           JSON {did, space, hidden}              {space, hidden, changed}
 *                                                    (the provider's moderators hide a space; getSpace answers hidden)
 *   GET  /internal/atproto/repo/spaceGet           ?did&space
 *   GET  /internal/atproto/repo/spaceListMembers   ?did&space[&limit&cursor]
 *   GET  /internal/atproto/repo/spaceGetMember     ?did&space&member
 *   GET  /internal/atproto/repo/spaceListWriters   ?did&space[&limit&cursor]
 *   GET  /internal/atproto/repo/spaceSyncState     ?did&space[&endpoint&token]
 *   GET  /internal/atproto/repo/spaceExportMeta    ?did&space   application/vnd.dasl.star (atproto-space-meta)
 *   POST /internal/atproto/repo/spaceImportMeta    ?did   body application/vnd.dasl.star (atproto-space-meta)   {space}
 *   GET  /internal/atproto/repo/getRepo       ?did[&since]   streamed application/vnd.ipld.car, header Atproto-Repo-Rev
 *   GET  /internal/atproto/repo/listRepos     [?limit<=1000&cursor=<did>]  {repos: [{did, head, rev, active, status?}], cursor?}
 *   GET  /internal/atproto/repo/getRepoStatus ?did   {did, active, status?, rev?}; 404 RepoNotFound
 *   GET  /internal/atproto/repo/getRecordProof ?did&collection&rkey   application/vnd.ipld.car (the signed commit as
 *        root, the MST nodes on the record's path and the record block, or the proof of its absence), Atproto-Repo-Rev
 *   GET  /internal/atproto/repo/events        [?cursor=<seq>&limit=<n<=1000>&wait=<ms<=25000>]  only on the process that
 *        owns the sequencer (else 503 SequencerUnavailable). Body `application/vnd.atproto.frames`: for each frame with
 *        seq > cursor, in seq order, a 4-byte big-endian length then the frame (the complete WebSocket message). No
 *        cursor: from the newest (no backlog). With nothing newer, waits up to `wait` ms for a frame. Headers
 *        `Atproto-Seq-Head` (latest seq, 0 before any) and `Atproto-Seq-Oldest` (oldest retained, head + 1 when none);
 *        a cursor from before the oldest retained frame (frames were swept) is answered from the oldest with
 *        `Atproto-Outdated-Cursor: true`; a cursor above the head is `400 {"error": "FutureCursor"}`. A response holds
 *        at most `limit` frames (default 500) and about 8 MiB, at least one frame when there is one.
 *
 * Errors are JSON `{error, message}` with the error's HTTP status (XRPC error names where they exist).
 */
import http from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { internalTokenMatches } from '../internal-bearer-token.mts';
import type { RepoWriter } from './repo-writer.mts';
import { MAX_SPACE_META_BYTES, MAX_SPACE_STAR_BYTES } from './repo-writer.mts';
import type { SqliteEventSequencer } from './sequencer.mts';

const PREFIX = '/internal/atproto/repo/';

type SpaceAuthorityPost =
  | 'spaceCreate'
  | 'spaceUpdate'
  | 'spaceDelete'
  | 'spacePutMembers'
  | 'spaceRemoveMembers'
  | 'spaceRecordWriter'
  | 'spaceRemoveWriter'
  | 'spacePutNotifyRegistration'
  | 'spaceClaimNotifyTargets'
  | 'spaceSetHidden';
const SPACE_AUTHORITY_POSTS: ReadonlySet<string> = new Set<SpaceAuthorityPost>([
  'spaceCreate',
  'spaceUpdate',
  'spaceDelete',
  'spacePutMembers',
  'spaceRemoveMembers',
  'spaceRecordWriter',
  'spaceRemoveWriter',
  'spacePutNotifyRegistration',
  'spaceClaimNotifyTargets',
  'spaceSetHidden'
]);
export const MAX_HTTP_BODY_BYTES = 4 * 1024 * 1024;

export const FRAMES_CONTENT_TYPE = 'application/vnd.atproto.frames';
export const MAX_EVENTS_LIMIT = 1000;
export const MAX_EVENTS_WAIT_MS = 25_000;

export interface RepoHttpOptions {
  writer: RepoWriter;
  token: string;
  /** The sequencer, on the process that owns it (serves `events`). */
  sequencer?: SqliteEventSequencer | null;
  maxBodyBytes?: number;
  logger?: { warn: (message: string) => void };
}

class HttpError extends Error {
  readonly status: number;
  readonly type: string;
  constructor(status: number, type: string, message: string) {
    super(message);
    this.status = status;
    this.type = type;
  }
}

function sendJson(res: ServerResponse, status: number, body: unknown) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
    'Cache-Control': 'no-store'
  });
  res.end(payload);
}

function sendError(res: ServerResponse, error: unknown) {
  const err = error as { code?: unknown; status?: unknown; type?: unknown; message?: unknown };
  const statusValue = typeof err.status === 'number' ? err.status : err.code;
  const status = typeof statusValue === 'number' && statusValue >= 400 && statusValue < 600 ? statusValue : 500;
  const type = typeof err.type === 'string' ? err.type : 'InternalServerError';
  // Internal errors keep their detail in the logs, not in the response.
  const message = status >= 500 && type === 'InternalServerError' ? 'Internal error' : String(err.message || type);
  if (res.headersSent) {
    res.destroy();
    return;
  }
  sendJson(res, status, { error: type, message });
}

/** A STAR archive body (application/vnd.dasl.star), read whole up to maxBytes. */
async function readStarBody(req: IncomingMessage, maxBytes: number): Promise<Buffer> {
  const type = String(req.headers['content-type'] || '');
  if (!type.toLowerCase().startsWith('application/vnd.dasl.star')) {
    throw new HttpError(415, 'InvalidRequest', 'Content-Type must be application/vnd.dasl.star');
  }
  const declared = Number(req.headers['content-length']);
  if (Number.isFinite(declared) && declared > maxBytes) throw new HttpError(413, 'PayloadTooLarge', 'Body too large');
  const parts: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > maxBytes) throw new HttpError(413, 'PayloadTooLarge', 'Body too large');
    parts.push(chunk as Buffer);
  }
  return Buffer.concat(parts);
}

async function readJsonBody(req: IncomingMessage, maxBytes: number): Promise<Record<string, unknown>> {
  const type = String(req.headers['content-type'] || '');
  if (!type.toLowerCase().startsWith('application/json')) {
    throw new HttpError(415, 'InvalidRequest', 'Content-Type must be application/json');
  }
  const declared = Number(req.headers['content-length']);
  if (Number.isFinite(declared) && declared > maxBytes) throw new HttpError(413, 'PayloadTooLarge', 'Body too large');
  const parts: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > maxBytes) throw new HttpError(413, 'PayloadTooLarge', 'Body too large');
    parts.push(chunk as Buffer);
  }
  let body: unknown;
  try {
    body = JSON.parse(Buffer.concat(parts).toString('utf8'));
  } catch {
    throw new HttpError(400, 'InvalidRequest', 'Body is not JSON');
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new HttpError(400, 'InvalidRequest', 'Body must be a JSON object');
  }
  return body as Record<string, unknown>;
}

function query(url: URL, name: string, required = true): string | undefined {
  const value = url.searchParams.get(name);
  if (value === null || value === '') {
    if (required) throw new HttpError(400, 'InvalidRequest', `Missing ${name}`);
    return undefined;
  }
  return value;
}

/** A non-negative integer query parameter within `max`, or the fallback when absent. */
function intParam(url: URL, name: string, fallback: number | undefined, max: number): number | undefined {
  const raw = url.searchParams.get(name);
  if (raw === null || raw === '') return fallback;
  if (!/^[0-9]{1,16}$/.test(raw)) throw new HttpError(400, 'InvalidRequest', `${name} must be a non-negative integer`);
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value > max) {
    throw new HttpError(400, 'InvalidRequest', `${name} must be at most ${max}`);
  }
  return value;
}

/** The `events` endpoint (see the module comment). */
async function serveEvents(sequencer: SqliteEventSequencer | null | undefined, url: URL, res: ServerResponse) {
  if (!sequencer) throw new HttpError(503, 'SequencerUnavailable', 'This process does not own the firehose sequencer');
  const cursor = intParam(url, 'cursor', undefined, Number.MAX_SAFE_INTEGER);
  const limit = Math.max(1, intParam(url, 'limit', 500, MAX_EVENTS_LIMIT) as number);
  const wait = intParam(url, 'wait', 0, MAX_EVENTS_WAIT_MS) as number;
  const start = sequencer.range();
  if (cursor !== undefined && cursor > start.head) {
    throw new HttpError(400, 'FutureCursor', 'Cursor is ahead of the latest event');
  }
  const after = cursor ?? start.head;
  let frames = sequencer.read({ after, limit });
  if (frames.length === 0 && wait > 0) {
    const abort = new AbortController();
    const onClose = () => abort.abort();
    res.on('close', onClose);
    try {
      await sequencer.waitForNewer(after, wait, abort.signal);
    } finally {
      res.off('close', onClose);
    }
    if (res.destroyed) return;
    frames = sequencer.read({ after, limit });
  }
  const range = sequencer.range();
  const headers: Record<string, string | number> = {
    'Content-Type': FRAMES_CONTENT_TYPE,
    'Cache-Control': 'no-store',
    'Atproto-Seq-Head': String(range.head),
    'Atproto-Seq-Oldest': String(range.oldest)
  };
  // Outdated when frames after the cursor were swept: the first retained one is later than cursor + 1.
  if (cursor !== undefined && cursor + 1 < range.oldest) headers['Atproto-Outdated-Cursor'] = 'true';
  const parts: Buffer[] = [];
  for (const { frame } of frames) {
    const length = Buffer.alloc(4);
    length.writeUInt32BE(frame.length, 0);
    parts.push(length, Buffer.from(frame.buffer, frame.byteOffset, frame.byteLength));
  }
  const body = Buffer.concat(parts);
  headers['Content-Length'] = body.length;
  res.writeHead(200, headers);
  res.end(body);
}

/** Wait until the response can take more data or is gone; leaves no listener behind. */
function drained(res: ServerResponse): Promise<void> {
  if (res.destroyed) return Promise.resolve();
  return new Promise<void>(resolve => {
    const done = () => {
      res.off('drain', done);
      res.off('close', done);
      resolve();
    };
    res.on('drain', done);
    res.on('close', done);
  });
}

/** The request handler (exported for tests); `createRepoHttpServer` wraps it in a server. */
export function repoHttpHandler(options: RepoHttpOptions) {
  const { writer, token } = options;
  const maxBodyBytes = options.maxBodyBytes ?? MAX_HTTP_BODY_BYTES;
  return async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const auth = String(req.headers.authorization || '');
      if (!token) throw new HttpError(503, 'ServiceUnavailable', 'Internal token is not configured');
      if (!auth.startsWith('Bearer ') || !internalTokenMatches(auth.slice(7), token)) {
        throw new HttpError(401, 'AuthRequired', 'Unauthorized');
      }
      const url = new URL(req.url || '/', 'http://localhost');
      if (!url.pathname.startsWith(PREFIX)) throw new HttpError(404, 'NotFound', 'Not found');
      const method = url.pathname.slice(PREFIX.length);
      if (req.method === 'POST' && method === 'applyWrites') {
        const body = await readJsonBody(req, maxBodyBytes);
        sendJson(res, 200, await writer.applyWrites(body as never));
        return;
      }
      if (req.method === 'POST' && method === 'spaceApplyWrites') {
        const body = await readJsonBody(req, maxBodyBytes);
        sendJson(res, 200, await writer.spaceApplyWrites(body as never));
        return;
      }
      if (req.method === 'POST' && SPACE_AUTHORITY_POSTS.has(method)) {
        const body = await readJsonBody(req, maxBodyBytes);
        const handler = writer[method as SpaceAuthorityPost] as (input: never) => Promise<unknown>;
        sendJson(res, 200, await handler.call(writer, body as never));
        return;
      }
      if (req.method === 'POST' && (method === 'spaceImportMeta' || method === 'spaceImportRepo')) {
        const did = query(url, 'did') as string;
        const limit = method === 'spaceImportMeta' ? MAX_SPACE_META_BYTES : MAX_SPACE_STAR_BYTES;
        const star = await readStarBody(req, limit);
        sendJson(
          res,
          200,
          method === 'spaceImportMeta'
            ? await writer.spaceImportMeta({ did, star })
            : await writer.spaceImportRepo({ did, star })
        );
        return;
      }
      if (req.method === 'POST' && method === 'importRepo') {
        const did = query(url, 'did') as string;
        if (!/^application\/vnd\.ipld\.car\b/i.test(String(req.headers['content-type'] || ''))) {
          throw new HttpError(415, 'InvalidRequest', 'Content-Type must be application/vnd.ipld.car');
        }
        sendJson(res, 200, await writer.importRepo({ did, car: req, signingKey: query(url, 'signingKey', false) }));
        return;
      }
      if (req.method === 'POST' && method === 'spaceClearRecords') {
        const body = await readJsonBody(req, maxBodyBytes);
        sendJson(res, 200, (await writer.spaceClearRecords(body as never)) ?? { commit: null });
        return;
      }
      if (req.method !== 'GET') throw new HttpError(405, 'MethodNotAllowed', 'Method not allowed');
      if (method === 'events') {
        await serveEvents(options.sequencer, url, res);
        return;
      }
      if (method === 'listRepos') {
        const limit = intParam(url, 'limit', undefined, 1000);
        sendJson(res, 200, await writer.listRepos({ limit, cursor: query(url, 'cursor', false) }));
        return;
      }
      const did = query(url, 'did') as string;
      switch (method) {
        case 'getImportState':
          sendJson(res, 200, await writer.getImportState({ did }));
          return;
        case 'listRecordBlobs':
          sendJson(
            res,
            200,
            await writer.listRecordBlobs({
              did,
              limit: intParam(url, 'limit', undefined, 1000),
              cursor: query(url, 'cursor', false)
            })
          );
          return;
        case 'getRepoStatus':
          sendJson(res, 200, await writer.getRepoStatus({ did }));
          return;
        case 'getRecordProof': {
          const proof = await writer.getRecordProof({
            did,
            collection: query(url, 'collection') as string,
            rkey: query(url, 'rkey') as string
          });
          res.writeHead(200, {
            'Content-Type': 'application/vnd.ipld.car',
            'Content-Length': proof.car.length,
            'Cache-Control': 'no-store',
            'Atproto-Repo-Rev': proof.rev
          });
          res.end(proof.car);
          return;
        }
        case 'getHead':
          sendJson(res, 200, await writer.getHead({ did }));
          return;
        case 'getRecord':
          sendJson(
            res,
            200,
            await writer.getRecord({
              did,
              collection: query(url, 'collection') as string,
              rkey: query(url, 'rkey') as string,
              cid: query(url, 'cid', false)
            })
          );
          return;
        case 'listRecords': {
          const limit = query(url, 'limit', false);
          sendJson(
            res,
            200,
            await writer.listRecords({
              did,
              collection: query(url, 'collection') as string,
              limit: limit === undefined ? undefined : Number(limit),
              cursor: query(url, 'cursor', false),
              reverse: url.searchParams.get('reverse') === 'true'
            })
          );
          return;
        }
        case 'describeRepo':
          sendJson(res, 200, await writer.describeRepo({ did }));
          return;
        // Permissioned spaces, member side. The sidecar passes the reader's Accept-Signature on as acceptSignature;
        // a MAC comes back as macHeaders, for the sidecar to answer as response headers.
        case 'spaceGetRecord':
          sendJson(
            res,
            200,
            await writer.spaceGetRecord({
              did,
              space: query(url, 'space') as string,
              collection: query(url, 'collection') as string,
              rkey: query(url, 'rkey') as string,
              cid: query(url, 'cid', false),
              acceptSignature: query(url, 'acceptSignature', false)
            })
          );
          return;
        case 'spaceListRecords': {
          const limit = query(url, 'limit', false);
          sendJson(
            res,
            200,
            await writer.spaceListRecords({
              did,
              space: query(url, 'space') as string,
              collection: query(url, 'collection', false),
              limit: limit === undefined ? undefined : Number(limit),
              cursor: query(url, 'cursor', false),
              excludeValues: url.searchParams.get('excludeValues') === 'true'
            })
          );
          return;
        }
        case 'spaceGetLatestCommit':
          sendJson(
            res,
            200,
            await writer.spaceGetLatestCommit({
              did,
              space: query(url, 'space') as string,
              acceptSignature: query(url, 'acceptSignature', false)
            })
          );
          return;
        case 'spaceListRepoOps': {
          const limit = query(url, 'limit', false);
          sendJson(
            res,
            200,
            await writer.spaceListRepoOps({
              did,
              space: query(url, 'space') as string,
              since: query(url, 'since', false),
              cursor: query(url, 'cursor', false),
              limit: limit === undefined ? undefined : Number(limit),
              excludeValues: url.searchParams.get('excludeValues') === 'true',
              acceptSignature: query(url, 'acceptSignature', false)
            })
          );
          return;
        }
        case 'spaceHasBlob':
          sendJson(
            res,
            200,
            await writer.spaceHasBlob({ did, space: query(url, 'space') as string, cid: query(url, 'cid') as string })
          );
          return;
        case 'spaceListBlobs': {
          const limit = query(url, 'limit', false);
          sendJson(
            res,
            200,
            await writer.spaceListBlobs({
              did,
              space: query(url, 'space') as string,
              limit: limit === undefined ? undefined : Number(limit),
              cursor: query(url, 'cursor', false)
            })
          );
          return;
        }
        case 'spaceListSpaces': {
          const limit = query(url, 'limit', false);
          sendJson(
            res,
            200,
            await writer.spaceListSpaces({
              did,
              limit: limit === undefined ? undefined : Number(limit),
              cursor: query(url, 'cursor', false),
              spaceType: query(url, 'spaceType', false),
              spaceDid: query(url, 'spaceDid', false)
            })
          );
          return;
        }
        case 'spaceGet':
          sendJson(
            res,
            200,
            await writer.spaceGet({ did: query(url, 'did') as string, space: query(url, 'space') as string })
          );
          return;
        case 'spaceListMembers':
        case 'spaceListWriters': {
          const limit = query(url, 'limit', false);
          sendJson(
            res,
            200,
            await writer[method]({
              did: query(url, 'did') as string,
              space: query(url, 'space') as string,
              ...(limit !== undefined ? { limit: Number(limit) } : {}),
              ...(query(url, 'cursor', false) !== undefined ? { cursor: query(url, 'cursor', false) } : {})
            })
          );
          return;
        }
        case 'spaceGetMember':
          sendJson(
            res,
            200,
            await writer.spaceGetMember({
              did: query(url, 'did') as string,
              space: query(url, 'space') as string,
              member: query(url, 'member') as string
            })
          );
          return;
        case 'spaceSyncState':
          sendJson(
            res,
            200,
            await writer.spaceSyncState({
              did: query(url, 'did') as string,
              space: query(url, 'space') as string,
              endpoint: query(url, 'endpoint', false),
              token: query(url, 'token', false)
            })
          );
          return;
        case 'spaceExportMeta': {
          const star = await writer.spaceExportMeta({ did, space: query(url, 'space') as string });
          res.writeHead(200, {
            'Content-Type': 'application/vnd.dasl.star',
            'Content-Length': star.length,
            'Cache-Control': 'no-store'
          });
          res.end(star);
          return;
        }
        case 'spaceGetRepo': {
          const exported = await writer.spaceGetRepo({
            did,
            space: query(url, 'space') as string,
            acceptSignature: query(url, 'acceptSignature', false)
          });
          // The MAC headers travel as one JSON header; the sidecar answers them as the response's own.
          res.writeHead(200, {
            'Content-Type': 'application/vnd.dasl.star',
            'Content-Length': exported.star.length,
            'Cache-Control': 'no-store',
            'Atproto-Space-Rev': exported.commit.rev,
            ...(exported.macHeaders ? { 'X-Space-Mac-Headers': JSON.stringify(exported.macHeaders) } : {})
          });
          res.end(exported.star);
          return;
        }
        case 'getRepo': {
          const stream = await writer.openCarStream({ did, since: query(url, 'since', false) });
          // Gone while the export was being opened: its 'close' has already fired, and no 'drain' would ever come.
          if (res.destroyed) {
            await stream.chunks.return(undefined);
            return;
          }
          res.writeHead(200, {
            'Content-Type': 'application/vnd.ipld.car',
            'Cache-Control': 'no-store',
            'Atproto-Repo-Rev': stream.rev
          });
          // Abandoned by the client: stop reading and release the snapshot.
          res.on('close', () => {
            if (!res.writableFinished) void stream.chunks.return(undefined);
          });
          try {
            for await (const chunk of stream.chunks) {
              if (res.destroyed) break;
              if (!res.write(chunk)) await drained(res);
              if (res.destroyed) break;
            }
            if (!res.destroyed) res.end();
          } catch (error) {
            options.logger?.warn(`[atproto-repo] getRepo stream failed: ${(error as Error).message}`);
            res.destroy();
          }
          return;
        }
        default:
          throw new HttpError(404, 'NotFound', 'Not found');
      }
    } catch (error) {
      sendError(res, error);
    }
  };
}

export function createRepoHttpServer(options: RepoHttpOptions): http.Server {
  const handler = repoHttpHandler(options);
  const server = http.createServer((req, res) => {
    void handler(req, res);
  });
  server.requestTimeout = 15 * 60 * 1000;
  server.headersTimeout = 30 * 1000;
  return server;
}
