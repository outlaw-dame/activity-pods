/**
 * Answer ATProto XRPC calls at this provider's own origin by forwarding them to the sidecar.
 *
 * Every managed did:plc lists this backend's origin as its #atproto_pds endpoint (see
 * atproto-provisioning.mts, _resolveLocalPdsUrl), and the OAuth protected-resource metadata lives here too.
 * The XRPC server itself is the sidecar's (Fastify, registerAtXrpcRoutes). Without this route, /xrpc/... fell into
 * the LDP catch-all as a Pod named "xrpc" and answered 500.
 *
 * - Only /xrpc/<NSID> is forwarded, never another sidecar path, and the query string goes unchanged.
 * - Request and response bodies stream both ways; nothing is buffered, so a large repo CAR costs no memory here.
 * - The caller's Host and scheme go to the sidecar as X-Forwarded-Host/-Proto, so DPoP proofs and service-auth
 *   audiences are checked against the URL the client actually used.
 * - CORS stays the gateway's: the sidecar's own Access-Control-* headers are dropped, so a browser never sees two.
 * - com.atproto.sync.subscribeRepos is bridged as a WebSocket. A reader that falls more than
 *   ATPROTO_XRPC_FORWARD_WS_MAX_BUFFER_BYTES behind is closed, as a PDS closes a slow consumer.
 *
 * Upstream: ATPROTO_XRPC_UPSTREAM_URL, else the same sidecar default as the other sidecar URLs.
 * Off switch: ATPROTO_XRPC_FORWARD=false.
 */
import http from 'node:http';
import https from 'node:https';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Duplex } from 'node:stream';
import WebSocket from 'ws';

const DEFAULT_UPSTREAM = 'http://fedify-sidecar:8080';
const DEFAULT_RESPONSE_HEADER_TIMEOUT_MS = 30_000;
const DEFAULT_WS_MAX_BUFFER_BYTES = 16 * 1024 * 1024;

// An NSID: reversed domain authority plus a name (https://atproto.com/specs/nsid). This also rules out '/' and '..'.
const NSID_RE = /^[a-zA-Z](?:[a-zA-Z0-9-]{0,62})(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,62}))+$/;
const FORWARDED_METHODS = new Set(['GET', 'HEAD', 'POST']);
const STREAMED_NSIDS = new Set(['com.atproto.sync.subscribeRepos']);

// Hop-by-hop headers (RFC 9110 7.6.1) and headers this route sets itself.
const DROPPED_REQUEST_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'host',
  'forwarded',
  'x-forwarded-host',
  'x-forwarded-proto',
  'x-forwarded-port'
]);
const DROPPED_RESPONSE_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade'
]);

export interface ForwardSettings {
  enabled: boolean;
  upstream: URL;
  responseHeaderTimeoutMs: number;
  wsMaxBufferBytes: number;
}

export function forwardSettingsFromEnv(env: NodeJS.ProcessEnv = process.env): ForwardSettings {
  const upstream = new URL(env.ATPROTO_XRPC_UPSTREAM_URL || DEFAULT_UPSTREAM);
  if (upstream.protocol !== 'http:' && upstream.protocol !== 'https:')
    throw new Error('ATPROTO_XRPC_UPSTREAM_URL must be an http(s) origin');
  if (upstream.username || upstream.password || upstream.search || upstream.hash)
    throw new Error('ATPROTO_XRPC_UPSTREAM_URL must be a bare origin');
  return {
    enabled: env.ATPROTO_XRPC_FORWARD !== 'false',
    upstream,
    responseHeaderTimeoutMs:
      Number(env.ATPROTO_XRPC_FORWARD_HEADER_TIMEOUT_MS) || DEFAULT_RESPONSE_HEADER_TIMEOUT_MS,
    wsMaxBufferBytes: Number(env.ATPROTO_XRPC_FORWARD_WS_MAX_BUFFER_BYTES) || DEFAULT_WS_MAX_BUFFER_BYTES
  };
}

/** The NSID of a forwarded call, or null when the path is not exactly /xrpc/<NSID>. */
export function nsidFromUrl(rawUrl: string | undefined): string | null {
  const pathname = String(rawUrl || '').split('?')[0] || '';
  const match = /^\/xrpc\/([^/]+)$/.exec(pathname);
  const nsid = match?.[1];
  return nsid && NSID_RE.test(nsid) ? nsid : null;
}

function queryOf(rawUrl: string | undefined): string {
  const url = String(rawUrl || '');
  const index = url.indexOf('?');
  return index === -1 ? '' : url.slice(index);
}

function firstHeader(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value[0] : value;
}

/** Headers to send upstream: the caller's, minus hop-by-hop ones, plus where the call really came in. */
export function upstreamRequestHeaders(req: IncomingMessage): http.OutgoingHttpHeaders {
  const headers: http.OutgoingHttpHeaders = {};
  for (const [name, value] of Object.entries(req.headers)) {
    if (value === undefined || DROPPED_REQUEST_HEADERS.has(name)) continue;
    headers[name] = value;
  }
  const proto = firstHeader(req.headers['x-forwarded-proto'])?.split(',')[0]?.trim() || 'http';
  const host = firstHeader(req.headers['x-forwarded-host'])?.split(',')[0]?.trim() || req.headers.host;
  if (host) headers['x-forwarded-host'] = host;
  headers['x-forwarded-proto'] = proto === 'https' ? 'https' : 'http';
  const priorFor = firstHeader(req.headers['x-forwarded-for']);
  const peer = req.socket?.remoteAddress;
  if (peer) headers['x-forwarded-for'] = priorFor ? `${priorFor}, ${peer}` : peer;
  return headers;
}

function sendXrpcError(res: ServerResponse, status: number, error: string, message: string): void {
  if (res.headersSent) {
    res.destroy();
    return;
  }
  const body = JSON.stringify({ error, message });
  res.statusCode = status;
  res.setHeader('content-type', 'application/json; charset=utf-8');
  res.setHeader('content-length', Buffer.byteLength(body));
  res.end(body);
}

/** Stream one HTTP XRPC call to the sidecar and its answer back. */
export function forwardHttp(
  req: IncomingMessage,
  res: ServerResponse,
  nsid: string,
  settings: ForwardSettings,
  logger?: { warn(...args: unknown[]): void }
): void {
  const method = (req.method || 'GET').toUpperCase();
  if (!FORWARDED_METHODS.has(method)) {
    res.setHeader('allow', 'GET, HEAD, POST');
    sendXrpcError(res, 405, 'InvalidRequest', 'Method not allowed');
    return;
  }
  const target = new URL(`/xrpc/${nsid}${queryOf(req.url)}`, settings.upstream);
  const client = target.protocol === 'https:' ? https : http;
  let answered = false;
  const upstream = client.request(target, { method, headers: upstreamRequestHeaders(req) }, upstreamRes => {
    answered = true;
    upstream.setTimeout(0);
    res.statusCode = upstreamRes.statusCode || 502;
    for (const [name, value] of Object.entries(upstreamRes.headers)) {
      if (value === undefined || DROPPED_RESPONSE_HEADERS.has(name) || name.startsWith('access-control-')) continue;
      res.setHeader(name, value);
    }
    upstreamRes.pipe(res);
    upstreamRes.on('error', () => res.destroy());
  });
  upstream.setTimeout(settings.responseHeaderTimeoutMs, () => {
    upstream.destroy(new Error('upstream timed out'));
  });
  upstream.on('error', error => {
    if (answered) {
      res.destroy();
      return;
    }
    logger?.warn('[xrpc-forward] upstream unavailable', nsid, error.message);
    sendXrpcError(res, 502, 'UpstreamFailure', 'The ATProto service is unavailable');
  });
  // The caller hung up: stop the upstream call too.
  res.on('close', () => {
    if (!res.writableFinished) upstream.destroy();
  });
  if (method === 'GET' || method === 'HEAD') upstream.end();
  else req.pipe(upstream);
}

interface UpgradeableRequest extends IncomingMessage {
  webSocketRequestHandler?: () => Promise<WebSocket>;
}

/** Bridge one subscribeRepos WebSocket: frames flow from the sidecar to the reader, closes flow both ways. */
export function forwardWebSocket(
  req: UpgradeableRequest,
  res: ServerResponse,
  nsid: string,
  settings: ForwardSettings,
  logger?: { warn(...args: unknown[]): void }
): void {
  const accept = req.webSocketRequestHandler;
  if (!accept) {
    sendXrpcError(res, 400, 'InvalidRequest', 'This method needs a WebSocket upgrade');
    return;
  }
  const wsUrl = new URL(`/xrpc/${nsid}${queryOf(req.url)}`, settings.upstream);
  wsUrl.protocol = wsUrl.protocol === 'https:' ? 'wss:' : 'ws:';
  const headers = upstreamRequestHeaders(req);
  for (const name of Object.keys(headers)) if (name.startsWith('sec-websocket-')) delete headers[name];
  const upstream = new WebSocket(wsUrl, { headers: headers as Record<string, string>, handshakeTimeout: settings.responseHeaderTimeoutMs });
  let reader: WebSocket | null = null;
  const pending: Array<{ data: WebSocket.RawData; isBinary: boolean }> = [];

  const closeBoth = (code: number, reason: string) => {
    if (reader && reader.readyState === WebSocket.OPEN) reader.close(code, reason);
    if (upstream.readyState === WebSocket.OPEN || upstream.readyState === WebSocket.CONNECTING) upstream.terminate();
  };

  upstream.on('message', (data, isBinary) => {
    if (!reader) {
      pending.push({ data, isBinary });
      return;
    }
    if (reader.bufferedAmount > settings.wsMaxBufferBytes) {
      closeBoth(1008, 'ConsumerTooSlow');
      return;
    }
    reader.send(data, { binary: isBinary });
  });
  upstream.on('unexpected-response', (_request, response) => {
    // The sidecar refused the subscription with an HTTP answer: pass it on as one.
    if (reader) return closeBoth(1011, 'UpstreamFailure');
    res.statusCode = response.statusCode || 502;
    const type = response.headers['content-type'];
    if (type) res.setHeader('content-type', type);
    response.pipe(res);
  });
  upstream.on('error', error => {
    logger?.warn('[xrpc-forward] stream upstream error', error.message);
    if (reader) closeBoth(1011, 'UpstreamFailure');
    else if (!res.headersSent) sendXrpcError(res, 502, 'UpstreamFailure', 'The ATProto service is unavailable');
  });
  upstream.on('close', (code, reason) => {
    // 1005 (no code) and 1006 (dropped) can't be sent on; pass a normal end or an error instead.
    const sendable = code === 1005 ? 1000 : code === 1006 || code < 1000 || code === 1004 ? 1011 : code;
    if (reader && reader.readyState === WebSocket.OPEN) reader.close(sendable, sendable === code ? reason : undefined);
  });
  upstream.on('open', () => {
    accept()
      .then(ws => {
        reader = ws;
        for (const frame of pending.splice(0)) ws.send(frame.data, { binary: frame.isBinary });
        ws.on('close', () => upstream.close());
        ws.on('error', () => upstream.terminate());
        // Readers only listen on subscribeRepos; anything they send is ignored, as a PDS does.
      })
      .catch(() => upstream.terminate());
  });
}

function isUpgrade(req: IncomingMessage): boolean {
  return String(req.headers.upgrade || '').toLowerCase() === 'websocket';
}

export function makeXrpcForwardHandler(settings: ForwardSettings, logger?: { warn(...args: unknown[]): void }) {
  return function xrpcForward(req: IncomingMessage, res: ServerResponse): void {
    // moleculer-web rewrites req.url relative to the route; originalUrl keeps the full path.
    const fullUrl = (req as IncomingMessage & { originalUrl?: string }).originalUrl || req.url;
    const nsid = nsidFromUrl(fullUrl);
    if (!nsid) {
      sendXrpcError(res, 400, 'InvalidRequest', 'Not an XRPC method');
      return;
    }
    const withQuery = Object.assign(req, { url: `/xrpc/${nsid}${queryOf(fullUrl)}` });
    if (isUpgrade(req) || STREAMED_NSIDS.has(nsid)) {
      if (STREAMED_NSIDS.has(nsid) && isUpgrade(req)) forwardWebSocket(withQuery, res, nsid, settings, logger);
      else sendXrpcError(res, 400, 'InvalidRequest', 'Only subscribeRepos is a WebSocket method here');
      return;
    }
    forwardHttp(withQuery, res, nsid, settings, logger);
  };
}

export const AtprotoXrpcForwardService = {
  name: 'atproto-xrpc-forward',
  dependencies: ['api'],
  async started(this: {
    broker: { call(action: string, params: unknown): Promise<unknown> };
    logger: { info(...args: unknown[]): void; warn(...args: unknown[]): void };
  }) {
    const settings = forwardSettingsFromEnv();
    if (!settings.enabled) {
      this.logger.info('[xrpc-forward] off (ATPROTO_XRPC_FORWARD=false)');
      return;
    }
    const handler = makeXrpcForwardHandler(settings, this.logger);
    await this.broker.call('api.addRoute', {
      route: {
        name: 'atproto-xrpc-forward',
        path: '/xrpc',
        authorization: false,
        authentication: false,
        bodyParsers: false,
        // The handler streams its own answer; aliases (not `use`) so it is matched before the LDP catch-all.
        aliases: {
          'GET /:nsid': handler,
          'HEAD /:nsid': handler,
          'POST /:nsid': handler
        }
      },
      toBottom: false
    });
    this.logger.info(`[xrpc-forward] forwarding /xrpc/* to ${settings.upstream.origin}`);
  }
};

export default AtprotoXrpcForwardService;
