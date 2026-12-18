const http = require('node:http');
const { ServiceBroker } = require('moleculer');
const ApiGateway = require('moleculer-web');
const WebSocket = require('ws');
const { WebSocketMixin } = require('../mixins/websocket.mts');
const { optimizeApiRouteOrder, prioritizeExplicitAliases } = require('../utils/api-route-ordering.mts');
const {
  AtprotoXrpcForwardService,
  nsidFromUrl,
  forwardSettingsFromEnv,
  upstreamRequestHeaders
} = require('../services/core/atproto-xrpc-forward.service.mts');

const listen = server =>
  new Promise(resolve => server.listen(0, '127.0.0.1', () => resolve(`http://127.0.0.1:${server.address().port}`)));

function request(base, path, { method = 'GET', headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(new URL(path, base), { method, headers }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString() }));
    });
    req.on('error', reject);
    req.end(body);
  });
}

describe('ATProto XRPC forward', () => {
  let upstream;
  let upstreamUrl;
  let upstreamWss;
  let seen;
  let broker;
  let gateway;

  beforeAll(async () => {
    seen = [];
    upstream = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', c => chunks.push(c));
      req.on('end', () => {
        seen.push({ method: req.method, url: req.url, headers: req.headers, body: Buffer.concat(chunks).toString() });
        if (req.url.startsWith('/xrpc/com.atproto.sync.getRepo')) {
          res.writeHead(200, { 'content-type': 'application/vnd.ipld.car' });
          // Streamed in pieces, as a CAR export is.
          for (let i = 0; i < 64; i++) res.write(Buffer.alloc(1024, i));
          res.end();
          return;
        }
        res.writeHead(200, {
          'content-type': 'application/json',
          'access-control-allow-origin': 'https://sidecar.invalid',
          'ratelimit-limit': '3000'
        });
        res.end(JSON.stringify({ ok: true, method: req.method }));
      });
    });
    upstreamWss = new WebSocket.Server({ server: upstream });
    upstreamWss.on('connection', (ws, req) => {
      ws.send(Buffer.from(`frame-1 ${req.url}`));
      ws.send(Buffer.from('frame-2'));
    });
    upstreamUrl = await listen(upstream);

    process.env.ATPROTO_XRPC_UPSTREAM_URL = upstreamUrl;
    broker = new ServiceBroker({ logger: false });
    broker.createService({
      name: 'ldp',
      actions: { get: () => ({ ldp: true }) }
    });
    broker.createService({
      name: 'api',
      mixins: [ApiGateway, WebSocketMixin],
      settings: {
        port: 0,
        ip: '127.0.0.1',
        baseUrl: 'http://127.0.0.1',
        cors: { origin: '*', methods: ['GET', 'POST', 'OPTIONS'], exposedHeaders: '*' },
        routes: []
      },
      methods: {
        optimizeAliasesOrder() {
          ApiGateway.methods.optimizeAliasesOrder.call(this);
          prioritizeExplicitAliases(this);
        },
        optimizeRouteOrder() {
          optimizeApiRouteOrder(this);
        }
      },
      async started() {
        // The two LDP routes that used to swallow /xrpc/...: Pods, then the catch-all.
        await this.actions.addRoute({
          route: {
            name: 'pods',
            path: '/:username([^/.][^/]+)',
            aliases: { 'GET /': 'ldp.get', 'GET /:collection': 'ldp.get' }
          }
        });
        await this.actions.addRoute({
          route: {
            name: 'ldp',
            path: '/:username([^/.][^/]+)/:slugParts*',
            aliases: { 'GET /': 'ldp.get', 'POST /': 'ldp.get' },
            catchAll: true
          }
        });
      }
    });
    broker.createService(AtprotoXrpcForwardService);
    await broker.start();
    gateway = `http://127.0.0.1:${broker.getLocalService('api').server.address().port}`;
  });

  afterAll(async () => {
    await broker.stop();
    upstreamWss.close();
    upstream.close();
    delete process.env.ATPROTO_XRPC_UPSTREAM_URL;
  });

  beforeEach(() => {
    seen.length = 0;
  });

  test('forwards a GET with its query, and says where the call really came in', async () => {
    const res = await request(gateway, '/xrpc/com.atproto.repo.describeRepo?repo=did:plc:abc&x=1', {
      headers: {
        host: 'pds.example',
        'x-forwarded-proto': 'https',
        authorization: 'DPoP token',
        dpop: 'proof',
        origin: 'https://app.example'
      }
    });
    expect(res.status).toBe(200);
    expect(JSON.parse(res.body)).toEqual({ ok: true, method: 'GET' });
    expect(seen[0].url).toBe('/xrpc/com.atproto.repo.describeRepo?repo=did:plc:abc&x=1');
    expect(seen[0].headers).toMatchObject({
      'x-forwarded-host': 'pds.example',
      'x-forwarded-proto': 'https',
      authorization: 'DPoP token',
      dpop: 'proof'
    });
    // CORS is the gateway's alone; the sidecar's header never reaches the browser.
    expect(res.headers['access-control-allow-origin']).toBe('*');
    expect(res.headers['ratelimit-limit']).toBe('3000');
  });

  test('streams a POST body through unchanged', async () => {
    const body = JSON.stringify({ repo: 'did:plc:abc', collection: 'app.bsky.feed.post', record: { text: 'hi' } });
    const res = await request(gateway, '/xrpc/com.atproto.repo.createRecord', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) },
      body
    });
    expect(res.status).toBe(200);
    expect(seen[0]).toMatchObject({ method: 'POST', body });
  });

  test('streams a large binary answer', async () => {
    const res = await new Promise(resolve => {
      http.get(new URL('/xrpc/com.atproto.sync.getRepo?did=did:plc:abc', gateway), r => {
        const chunks = [];
        r.on('data', c => chunks.push(c));
        r.on('end', () => resolve({ status: r.statusCode, type: r.headers['content-type'], size: Buffer.concat(chunks).length }));
      });
    });
    expect(res).toEqual({ status: 200, type: 'application/vnd.ipld.car', size: 64 * 1024 });
  });

  test('leaves every other path to the LDP routes', async () => {
    const res = await request(gateway, '/alice/notes');
    expect(JSON.parse(res.body)).toEqual({ ldp: true });
    expect(seen).toHaveLength(0);
  });

  test('refuses what is not an NSID instead of forwarding it', async () => {
    for (const path of ['/xrpc/..%2Fready', '/xrpc/ready', '/xrpc/com.atproto..x']) {
      const res = await request(gateway, path);
      expect(res.status).toBe(400);
    }
    expect(seen).toHaveLength(0);
  });

  test('bridges subscribeRepos frames over a WebSocket', async () => {
    const wsUrl = gateway.replace('http:', 'ws:') + '/xrpc/com.atproto.sync.subscribeRepos?cursor=5';
    const frames = await new Promise((resolve, reject) => {
      const ws = new WebSocket(wsUrl);
      const got = [];
      ws.on('message', data => {
        got.push(data.toString());
        if (got.length === 2) {
          ws.close();
          resolve(got);
        }
      });
      ws.on('error', reject);
    });
    expect(frames).toEqual(['frame-1 /xrpc/com.atproto.sync.subscribeRepos?cursor=5', 'frame-2']);
  });

  test('answers an XRPC error when the sidecar is down', async () => {
    const saved = process.env.ATPROTO_XRPC_UPSTREAM_URL;
    const { makeXrpcForwardHandler } = require('../services/core/atproto-xrpc-forward.service.mts');
    const dead = http.createServer(
      makeXrpcForwardHandler(forwardSettingsFromEnv({ ATPROTO_XRPC_UPSTREAM_URL: 'http://127.0.0.1:1' }))
    );
    const base = await listen(dead);
    const res = await request(base, '/xrpc/com.atproto.server.describeServer');
    dead.close();
    process.env.ATPROTO_XRPC_UPSTREAM_URL = saved;
    expect(res.status).toBe(502);
    expect(JSON.parse(res.body)).toEqual({ error: 'UpstreamFailure', message: 'The ATProto service is unavailable' });
  });
});

describe('ATProto XRPC forward helpers', () => {
  test('nsidFromUrl accepts only /xrpc/<NSID>', () => {
    expect(nsidFromUrl('/xrpc/com.atproto.server.describeServer?x=1')).toBe('com.atproto.server.describeServer');
    expect(nsidFromUrl('/xrpc/app.bsky.feed.getTimeline')).toBe('app.bsky.feed.getTimeline');
    expect(nsidFromUrl('/xrpc/com.atproto/../ready')).toBeNull();
    expect(nsidFromUrl('/xrpc/ready')).toBeNull();
    expect(nsidFromUrl('/other/com.atproto.x')).toBeNull();
  });

  test('settings default to the sidecar, refuse a non-origin upstream, and have an off switch', () => {
    expect(forwardSettingsFromEnv({}).upstream.origin).toBe('http://fedify-sidecar:8080');
    expect(forwardSettingsFromEnv({ ATPROTO_XRPC_FORWARD: 'false' }).enabled).toBe(false);
    expect(() => forwardSettingsFromEnv({ ATPROTO_XRPC_UPSTREAM_URL: 'ftp://x' })).toThrow();
    expect(() => forwardSettingsFromEnv({ ATPROTO_XRPC_UPSTREAM_URL: 'http://u:p@x' })).toThrow();
  });

  test('hop-by-hop headers and spoofed forwarding headers are not passed on', () => {
    const headers = upstreamRequestHeaders({
      headers: {
        host: 'pds.example',
        connection: 'keep-alive',
        'x-forwarded-host': 'pds.example',
        'x-forwarded-proto': 'https',
        forwarded: 'host=evil.example',
        accept: 'application/json'
      },
      socket: { remoteAddress: '10.0.0.1' }
    });
    expect(headers).toEqual({
      accept: 'application/json',
      'x-forwarded-host': 'pds.example',
      'x-forwarded-proto': 'https',
      'x-forwarded-for': '10.0.0.1'
    });
  });
});
