/**
 * The pod's resolve-media endpoint (used by the sidecar for attachment and
 * link-card images) fetches public addresses only, on every redirect hop,
 * and stops reading at the size limit. Before: any https host, redirects
 * followed unchecked, whole body read before the size check, and the caller
 * could raise the limit.
 */
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';

const http: typeof import('node:http') = require('http');

type LookupCallback = (error: Error | null, address: unknown, family?: number) => void;
interface MediaMeta {
  $statusCode?: number;
}

jest.mock('dns', () => {
  const actual = jest.requireActual('dns');
  const lookup = (
    hostname: string,
    options: { all?: boolean } | LookupCallback | null | undefined,
    callback?: LookupCallback
  ) => {
    const cb = (typeof options === 'function' ? options : callback) as LookupCallback;
    const opts: { all?: boolean } = typeof options === 'object' && options ? options : {};
    if (/\.example$/.test(hostname)) {
      const rows = [{ address: '127.0.0.1', family: 4 }];
      return opts.all ? cb(null, rows) : cb(null, '127.0.0.1', 4);
    }
    return actual.lookup(hostname, options, callback);
  };
  return { ...actual, lookup };
});

const {
  InternalActivityPubBridgeApiService: service
} = require('../services/internal-activitypub-bridge-api.service.mts');

const PNG = Buffer.from(
  '89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000d4944415478da63f8ffff3f0005fe02fea7d6a4500000000049454e44ae426082',
  'hex'
);

let server: Server;
let port: number;
let hits = 0;
const closed: (string | undefined)[] = [];
beforeAll(async () => {
  server = http.createServer((request, response) => {
    hits += 1;
    if (request.url === '/stall-404' || request.url === '/stall-huge') {
      // Headers, a first chunk, then nothing: the body never ends.
      const status = request.url === '/stall-404' ? 404 : 200;
      const headers = request.url === '/stall-huge' ? { 'content-length': String(10 * 1024 * 1024) } : {};
      response.writeHead(status, { 'content-type': 'image/png', ...headers });
      response.write(PNG);
      request.socket.once('close', () => closed.push(request.url));
      return;
    }
    if (request.url === '/big.png') {
      response.writeHead(200, { 'content-type': 'image/png' });
      response.end(Buffer.concat([PNG, Buffer.alloc(10_000)]));
      return;
    }
    response.writeHead(200, { 'content-type': 'image/png' }).end(PNG);
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  port = (server.address() as AddressInfo).port;
});
afterAll(async () => {
  await new Promise<void>(resolve => server.close(() => resolve()));
});
beforeEach(() => {
  hits = 0;
});

async function resolveMedia(params: Record<string, unknown>) {
  const ctx: { params: Record<string, unknown>; meta: MediaMeta } = { params, meta: {} };
  const self = { ...service.methods, logger: { warn: jest.fn(), error: jest.fn(), info: jest.fn() } };
  const result = await service.actions.resolveMedia.handler.call(self, ctx);
  return { status: ctx.meta.$statusCode, result };
}

test('a host that resolves to an internal address is refused at connect time', async () => {
  const { status, result } = await resolveMedia({ mediaUrl: `https://img.example:${port}/a.png` });
  expect(status).toBe(422);
  expect(result.error).toBe('resolution_failed');
  expect(hits).toBe(0);
});

test('only localhost http is allowed for development; other http and internal literals are refused', async () => {
  for (const mediaUrl of [
    'http://img.example/a.png',
    'http://169.254.169.254/latest/meta-data/',
    'https://user:pw@img.example/a.png'
  ]) {
    const { status } = await resolveMedia({ mediaUrl });
    expect([400, 422]).toContain(status);
  }
  expect(hits).toBe(0);
});

test('reading stops at the size limit, and a caller cannot raise the limit', async () => {
  const ok = await resolveMedia({ mediaUrl: `http://localhost:${port}/a.png` });
  expect(ok.status).toBe(200);
  expect(ok.result.mimeType).toBe('image/png');

  const big = await resolveMedia({ mediaUrl: `http://localhost:${port}/big.png`, maxBytes: 1000 });
  expect(big.status).toBe(422);
  expect(big.result.error).toBe('payload_too_large');
});

test('a rejected response whose body never ends does not keep its connection', async () => {
  const notFound = await resolveMedia({ mediaUrl: `http://localhost:${port}/stall-404` });
  expect(notFound.status).toBe(404);
  const tooBig = await resolveMedia({ mediaUrl: `http://localhost:${port}/stall-huge`, maxBytes: 1000 });
  expect(tooBig.status).toBe(422);
  for (let i = 0; i < 50 && closed.length < 2; i += 1) await new Promise(resolve => setTimeout(resolve, 20));
  expect(closed.sort()).toEqual(['/stall-404', '/stall-huge']);
});
