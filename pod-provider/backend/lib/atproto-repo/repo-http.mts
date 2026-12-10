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
 *   GET  /internal/atproto/repo/getRepo       ?did[&since]   streamed application/vnd.ipld.car, header Atproto-Repo-Rev
 *
 * Errors are JSON `{error, message}` with the error's HTTP status (XRPC error names where they exist).
 */
import http from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { internalTokenMatches } from '../internal-bearer-token.mts';
import type { RepoWriter } from './repo-writer.mts';

const PREFIX = '/internal/atproto/repo/';
export const MAX_HTTP_BODY_BYTES = 4 * 1024 * 1024;

export interface RepoHttpOptions {
  writer: RepoWriter;
  token: string;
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
      if (req.method !== 'GET') throw new HttpError(405, 'MethodNotAllowed', 'Method not allowed');
      const did = query(url, 'did') as string;
      switch (method) {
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
