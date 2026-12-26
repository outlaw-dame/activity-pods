'use strict';

import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';

const http: typeof import('node:http') = require('http');
const { installOutboundUserAgent, resolveUserAgent, withUserAgent } = require('../utils/outbound-user-agent.mts');

describe('outbound User-Agent', () => {
  let server: Server;
  let origin: string;
  let seen: (string | undefined)[];

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      seen.push(req.headers['user-agent']);
      res.end('{}');
    });
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });
  afterAll(() => new Promise(resolve => server.close(resolve)));
  beforeEach(() => {
    seen = [];
  });

  test('names the provider the way Mastodon does, by default', () => {
    expect(resolveUserAgent({ SEMAPPS_HOME_URL: 'https://pods.example/some/path' })).toMatch(
      /^ActivityPods\/[\w.-]+ \(\+https:\/\/pods\.example\/\)$/u
    );
    expect(resolveUserAgent({})).toMatch(/^ActivityPods\/[\w.-]+$/u);
  });

  test('can be turned off or replaced, and a value that could split a request is ignored', () => {
    expect(resolveUserAgent({ ACTIVITYPODS_OUTBOUND_USER_AGENT: 'off' })).toBeNull();
    expect(resolveUserAgent({ ACTIVITYPODS_OUTBOUND_USER_AGENT: 'Custom/1.0' })).toBe('Custom/1.0');
    expect(resolveUserAgent({ ACTIVITYPODS_OUTBOUND_USER_AGENT: 'Bad\r\nX-Injected: 1' })).toMatch(/^ActivityPods\//u);
  });

  test('is sent on a fetch that sets none, and keeps every other header', async () => {
    const fetchUA = withUserAgent(globalThis.fetch.bind(globalThis), 'ActivityPods/test (+https://pods.example/)');
    await fetchUA(`${origin}/a`, { headers: { Accept: 'application/activity+json' } });
    await fetchUA(`${origin}/b`);
    await fetchUA(new Request(`${origin}/c`, { headers: { Accept: 'application/json' } }));
    expect(seen).toEqual(Array(3).fill('ActivityPods/test (+https://pods.example/)'));
  });

  test('leaves a User-Agent the caller set, in any case', async () => {
    const fetchUA = withUserAgent(globalThis.fetch.bind(globalThis), 'ActivityPods/test');
    await fetchUA(`${origin}/a`, { headers: { 'user-agent': 'Own/1' } });
    await fetchUA(`${origin}/b`, { headers: new Headers({ 'User-Agent': 'Own/2' }) });
    expect(seen).toEqual(['Own/1', 'Own/2']);
  });

  test('installs once, and not at all when turned off', () => {
    const target = { fetch: async () => 'ok' };
    expect(installOutboundUserAgent({}, target)).toBe(true);
    const first = target.fetch;
    expect(installOutboundUserAgent({}, target)).toBe(false);
    expect(target.fetch).toBe(first);
    const off = { fetch: async () => 'ok' };
    const original = off.fetch;
    expect(installOutboundUserAgent({ ACTIVITYPODS_OUTBOUND_USER_AGENT: 'off' }, off)).toBe(false);
    expect(off.fetch).toBe(original);
  });
});
