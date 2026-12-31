'use strict';

const http: typeof import('node:http') = require('node:http');
const fs: typeof import('node:fs') = require('node:fs');
const path: typeof import('node:path') = require('node:path');
const {
  APP_PAGES,
  applyContentIsolationHeaders,
  classifyAppShellRequest,
  createAppShellProxy
} = require('../utils/app-shell.mts');
import type { IncomingHttpHeaders, IncomingMessage, OutgoingHttpHeaders, Server, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';

interface RequestOptions {
  method?: string;
  host?: string;
  accept?: string;
  upgrade?: string;
}

/** What get answers: the response's status, headers and whole body. */
interface GetResult {
  status: number | undefined;
  headers: IncomingHttpHeaders;
  body: string;
}

type RequestHandler = (request: IncomingMessage, response: ServerResponse) => void;

const BASE_HOST = 'pods.example';

function req(url: string, { method = 'GET', host = BASE_HOST, accept = 'text/html', upgrade }: RequestOptions = {}) {
  const headers: Record<string, string> = { host };
  if (accept) headers.accept = accept;
  if (upgrade) headers.upgrade = upgrade;
  return { method, url, headers };
}

describe('classifyAppShellRequest', () => {
  test('serves the root and the pages of the app to a navigating browser', () => {
    expect(classifyAppShellRequest(req('/'), BASE_HOST)).toBe('page');
    expect(classifyAppShellRequest(req('/', { accept: 'application/ld+json' }), BASE_HOST)).toBe('page');
    expect(classifyAppShellRequest(req('/network'), BASE_HOST)).toBe('page');
    expect(classifyAppShellRequest(req('/settings/profiles/public?x=1'), BASE_HOST)).toBe('page');
    expect(classifyAppShellRequest(req('/Profile'), BASE_HOST)).toBe('page');
    expect(classifyAppShellRequest(req('/u/abc'), BASE_HOST)).toBe('page');
    expect(classifyAppShellRequest(req('/login?redirect=%2Fnetwork'), BASE_HOST)).toBe('page');
  });

  test('leaves a page path to the backend when no browser navigates there', () => {
    expect(classifyAppShellRequest(req('/network', { accept: 'application/ld+json' }), BASE_HOST)).toBeNull();
    expect(classifyAppShellRequest(req('/data', { accept: '' }), BASE_HOST)).toBeNull();
  });

  test('serves the files of the build whatever the request accepts', () => {
    expect(classifyAppShellRequest(req('/static/js/main.abc123.js', { accept: '*/*' }), BASE_HOST)).toBe('file');
    expect(classifyAppShellRequest(req('/fonts/fonts.css', { accept: 'text/css' }), BASE_HOST)).toBe('file');
    expect(classifyAppShellRequest(req('/manifest.json', { accept: '*/*' }), BASE_HOST)).toBe('file');
  });

  test('never takes a Pod, a backend route, a write or another host', () => {
    expect(classifyAppShellRequest(req('/alice'), BASE_HOST)).toBeNull();
    expect(classifyAppShellRequest(req('/alice/data/photo.svg'), BASE_HOST)).toBeNull();
    expect(classifyAppShellRequest(req('/.well-known/config.js'), BASE_HOST)).toBeNull();
    expect(classifyAppShellRequest(req('/favicon.ico'), BASE_HOST)).toBeNull();
    expect(classifyAppShellRequest(req('/static'), BASE_HOST)).toBeNull();
    expect(classifyAppShellRequest(req('/network', { method: 'POST' }), BASE_HOST)).toBeNull();
    expect(classifyAppShellRequest(req('/network', { host: 'alice.pods.example' }), BASE_HOST)).toBeNull();
    expect(classifyAppShellRequest(req('/', { upgrade: 'websocket' }), BASE_HOST)).toBeNull();
    expect(classifyAppShellRequest(req('/network', { host: `${BASE_HOST}:443` }), BASE_HOST)).toBe('page');
  });

  test('refuses paths that try to leave a folder', () => {
    expect(classifyAppShellRequest(req('/static/../index.html'), BASE_HOST)).toBeNull();
    expect(classifyAppShellRequest(req('/static/%2e%2e/secret'), BASE_HOST)).toBeNull();
    expect(classifyAppShellRequest(req('/static/a%2fb'), BASE_HOST)).toBeNull();
    expect(classifyAppShellRequest(req('/manifest.json/%2e%2e'), BASE_HOST)).toBeNull();
  });

  test('opens a page whose path carries an encoded resource URI', () => {
    expect(classifyAppShellRequest(req('/data/https%3A%2F%2Fpods.example%2Falice%2Fdata'), BASE_HOST)).toBe('page');
  });

  test("opens the screens of the app's resources", () => {
    expect(classifyAppShellRequest(req('/Tag'), BASE_HOST)).toBe('page');
    expect(classifyAppShellRequest(req('/Tag/create'), BASE_HOST)).toBe('page');
    expect(classifyAppShellRequest(req('/Location/abc'), BASE_HOST)).toBe('page');
    expect(classifyAppShellRequest(req('/Actor/abc/show'), BASE_HOST)).toBe('page');
  });

  test('every page the frontend has a route for is served', () => {
    const app = fs.readFileSync(path.join(__dirname, '../../frontend/src/App.tsx'), 'utf8');
    const pages = [...app.matchAll(/<Route path="\/([^"/]+)/gu)].map(match => match[1]!.toLowerCase());
    expect(pages).toContain('move-in');
    expect(pages.filter(page => !APP_PAGES.has(page))).toEqual([]);
  });

  test('every page of the app longer than two letters is a reserved username', () => {
    const reserved = JSON.parse(
      fs.readFileSync(path.join(__dirname, '../config/moderation/reserved-names.json'), 'utf8')
    ).reserved;
    for (const page of APP_PAGES) {
      if (page.length > 2) expect(reserved).toContain(page);
    }
    expect(reserved).toEqual(expect.arrayContaining(['static', 'fonts']));
  });
});

function listen(server: Server) {
  return new Promise<string>(resolve => {
    // Listening on a TCP port, so the address is an AddressInfo.
    server.listen(0, '127.0.0.1', () => resolve(`http://127.0.0.1:${(server.address() as AddressInfo).port}`));
  });
}

function get(url: string, headers: OutgoingHttpHeaders = {}) {
  return new Promise<GetResult>((resolve, reject) => {
    http
      .get(url, { headers }, res => {
        let body = '';
        res.setEncoding('utf8');
        res.on('data', chunk => {
          body += chunk;
        });
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
      })
      .on('error', reject);
  });
}

describe('createAppShellProxy', () => {
  let upstream: Server;
  let upstreamUrl: string;
  let seen: { url: string | undefined; headers: IncomingHttpHeaders }[];
  let gateway: Server;
  let gatewayUrl: string;
  let fellThrough: (string | undefined)[];

  beforeEach(async () => {
    seen = [];
    fellThrough = [];
    upstream = http.createServer((request, response) => {
      seen.push({ url: request.url, headers: request.headers });
      if (request.url === '/') {
        response.writeHead(200, { 'Content-Type': 'text/html', Connection: 'keep-alive' });
        response.end('<html>app</html>');
      } else if (request.url === '/static/js/main.abc.js') {
        response.writeHead(200, { 'Content-Type': 'text/javascript' });
        response.end('console.log(1)');
      } else {
        response.writeHead(404);
        response.end();
      }
    });
    upstreamUrl = await listen(upstream);
    const proxy = createAppShellProxy({ baseUrl: 'http://127.0.0.1/', upstreamUrl });
    gateway = http.createServer((request, response) => {
      if (proxy(request, response)) return;
      fellThrough.push(request.url);
      response.writeHead(200, { 'Content-Type': 'application/ld+json' });
      response.end('{}');
    });
    gatewayUrl = await listen(gateway);
  });

  afterEach(async () => {
    await new Promise(resolve => gateway.close(resolve));
    await new Promise(resolve => upstream.close(resolve));
  });

  test('answers every page with the app and asks the browser to check for a newer one', async () => {
    const res = await get(`${gatewayUrl}/settings/profiles?tab=1`, {
      accept: 'text/html',
      authorization: 'Bearer secret',
      cookie: 'a=b'
    });
    expect(res.status).toBe(200);
    expect(res.body).toBe('<html>app</html>');
    expect(res.headers['cache-control']).toBe('no-cache');
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(seen[0]!.url).toBe('/');
    // The user's credentials never reach the frontend.
    expect(seen[0]!.headers.authorization).toBeUndefined();
    expect(seen[0]!.headers.cookie).toBeUndefined();
  });

  test('lets browsers keep hashed build files for a year', async () => {
    const res = await get(`${gatewayUrl}/static/js/main.abc.js`);
    expect(res.status).toBe(200);
    expect(res.body).toBe('console.log(1)');
    expect(res.headers['cache-control']).toBe('public, max-age=31536000, immutable');
    expect(seen[0]!.url).toBe('/static/js/main.abc.js');
  });

  test('does not cache a missing build file for a year', async () => {
    const res = await get(`${gatewayUrl}/static/js/missing.js`);
    expect(res.status).toBe(404);
    expect(res.headers['cache-control']).toBeUndefined();
  });

  test('passes everything else on to the backend', async () => {
    const res = await get(`${gatewayUrl}/alice`, { accept: 'text/html' });
    expect(res.body).toBe('{}');
    expect(fellThrough).toEqual(['/alice']);
    expect(seen).toEqual([]);
  });

  test('answers 502 when the frontend cannot be reached', async () => {
    const proxy = createAppShellProxy({ baseUrl: 'http://127.0.0.1/', upstreamUrl: 'http://127.0.0.1:1' });
    const down = http.createServer((request, response) => proxy(request, response));
    const downUrl = await listen(down);
    const res = await get(`${downUrl}/network`, { accept: 'text/html' });
    expect(res.status).toBe(502);
    await new Promise(resolve => down.close(resolve));
  });

  test("closes the browser's response when the frontend's answer breaks off", async () => {
    const broken = http.createServer((request, response) => {
      response.writeHead(200, { 'Content-Type': 'text/html', 'Content-Length': '1000' });
      response.write('<html>part');
      setTimeout(() => response.socket!.destroy(), 20);
    });
    const brokenUrl = await listen(broken);
    const proxy = createAppShellProxy({ baseUrl: 'http://127.0.0.1/', upstreamUrl: brokenUrl });
    const front = http.createServer((request, response) => proxy(request, response));
    const frontUrl = await listen(front);
    const outcome = await new Promise(resolve => {
      http
        .get(`${frontUrl}/network`, { headers: { accept: 'text/html' } }, res => {
          res.on('data', () => {});
          res.on('aborted', () => resolve('aborted'));
          res.on('error', () => resolve('aborted'));
          res.on('end', () => resolve('ended'));
        })
        .on('error', () => resolve('aborted'));
      setTimeout(() => resolve('hung'), 3000);
    });
    expect(outcome).toBe('aborted');
    await new Promise(resolve => front.close(resolve));
    await new Promise(resolve => broken.close(resolve));
  });

  test('is off unless a usable frontend URL is configured', () => {
    expect(createAppShellProxy({ baseUrl: 'http://pods.example/', upstreamUrl: '' })).toBeNull();
    expect(createAppShellProxy({ baseUrl: 'http://pods.example/', upstreamUrl: 'not a url' })).toBeNull();
    expect(createAppShellProxy({ baseUrl: 'http://pods.example/', upstreamUrl: 'ftp://frontend' })).toBeNull();
    expect(createAppShellProxy({ baseUrl: 'http://pods.example/', upstreamUrl: 'http://u:p@frontend' })).toBeNull();
  });
});

describe('applyContentIsolationHeaders', () => {
  let server: Server;
  let url: string;
  let handler: RequestHandler;

  beforeEach(async () => {
    server = http.createServer((request, response) => {
      applyContentIsolationHeaders(request, response);
      handler(request, response);
    });
    url = await listen(server);
  });

  afterEach(async () => {
    await new Promise(resolve => server.close(resolve));
  });

  test.each([['text/html; charset=utf-8'], ['image/svg+xml'], ['application/xhtml+xml'], ['application/rdf+xml']])(
    'sandboxes a stored %s file',
    async type => {
      handler = (request, response) => {
        response.setHeader('Content-Type', type);
        response.end('<x/>');
      };
      const res = await get(`${url}/alice/data/file`);
      expect(res.headers['content-security-policy']).toBe('sandbox');
      expect(res.headers['x-content-type-options']).toBe('nosniff');
    }
  );

  test('sandboxes a type given to writeHead', async () => {
    handler = (request, response) => {
      response.writeHead(200, { 'Content-Type': 'text/html' });
      response.end('<p>hi</p>');
    };
    const res = await get(`${url}/alice/page`);
    expect(res.headers['content-security-policy']).toBe('sandbox');
  });

  test('leaves data, images and scripts unsandboxed but nosniff', async () => {
    handler = (request, response) => {
      response.setHeader('Content-Type', 'application/ld+json');
      response.end('{}');
    };
    const res = await get(`${url}/alice`);
    expect(res.headers['content-security-policy']).toBeUndefined();
    expect(res.headers['x-content-type-options']).toBe('nosniff');
  });

  test("keeps a page's own policy", async () => {
    handler = (request, response) => {
      response.setHeader('Content-Type', 'text/html');
      response.setHeader('Content-Security-Policy', "default-src 'none'");
      response.end('<p>share</p>');
    };
    const res = await get(`${url}/alice/share`);
    expect(res.headers['content-security-policy']).toBe("default-src 'none'");
  });

  test.each([['/.oidc/auth/interaction/abc'], ['/oauth/authorize'], ['/.well-known/x']])(
    "leaves the backend's own sign-in pages alone (%s)",
    async pathname => {
      handler = (request, response) => {
        response.setHeader('Content-Type', 'text/html');
        response.end('<form></form>');
      };
      const res = await get(`${url}${pathname}`);
      expect(res.headers['content-security-policy']).toBeUndefined();
      expect(res.headers['x-content-type-options']).toBe('nosniff');
    }
  );
});
