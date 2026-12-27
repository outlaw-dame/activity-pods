/**
 * Link cards on our own posts skip pages Google lists (malware, phishing,
 * unwanted software). The pod asks the federation sidecar, which checks by
 * hash prefix only. Before: the pod built and pinned a card for any link.
 */
import type { AddressInfo } from 'node:net';

const { createLinkSafety } = require('../utils/link-safety.mts');

interface SidecarRequestInit {
  headers: Record<string, string>;
  body: string;
}

interface RecordedCall {
  url: string;
  init: SidecarRequestInit;
  body: unknown;
}

const settings = {
  baseUrl: 'http://sidecar:8080',
  token: 't',
  timeoutMs: 1000,
  failClosed: false,
  enabled: true
};

const answering = (status: number, result: unknown) => {
  const calls: RecordedCall[] = [];
  const fetchImpl = async (url: string, init: SidecarRequestInit) => {
    calls.push({ url, init, body: JSON.parse(init.body) });
    return { ok: status === 200, status, json: async () => ({ results: [result] }), body: { on: () => {} } };
  };
  return { calls, fetchImpl };
};

test('asks the sidecar and treats only "unsafe" as listed', async () => {
  const unsafe = answering(200, { verdict: 'unsafe', threats: ['MALWARE'] });
  expect(await createLinkSafety({ settings, fetchImpl: unsafe.fetchImpl }).isListed('https://evil.example/x')).toBe(
    true
  );
  expect(unsafe.calls[0]!.url).toBe('http://sidecar:8080/internal/link-safety/check');
  expect(unsafe.calls[0]!.init.headers.authorization).toBe('Bearer t');
  expect(unsafe.calls[0]!.body).toEqual({ urls: ['https://evil.example/x'] });

  const safe = answering(200, { verdict: 'safe', threats: [] });
  expect(await createLinkSafety({ settings, fetchImpl: safe.fetchImpl }).isListed('https://good.example/')).toBe(false);
  const noKey = answering(200, { verdict: 'unknown', reason: 'no-key' });
  expect(
    await createLinkSafety({ settings: { ...settings, failClosed: true }, fetchImpl: noKey.fetchImpl }).isListed(
      'https://a.example/'
    )
  ).toBe(false);
});

test('an unanswered link passes unless fail-closed is set', async () => {
  const down = answering(503, null);
  expect(await createLinkSafety({ settings, fetchImpl: down.fetchImpl }).isListed('https://a.example/')).toBe(false);
  expect(
    await createLinkSafety({ settings: { ...settings, failClosed: true }, fetchImpl: down.fetchImpl }).isListed(
      'https://a.example/'
    )
  ).toBe(true);
  const googleDown = answering(200, { verdict: 'unknown', reason: 'provider-error' });
  expect(
    await createLinkSafety({ settings: { ...settings, failClosed: true }, fetchImpl: googleDown.fetchImpl }).isListed(
      'https://a.example/'
    )
  ).toBe(true);
});

test('without a token, or switched off, nobody is asked', async () => {
  const calls: number[] = [];
  const fetchImpl = async () => calls.push(1);
  expect(
    await createLinkSafety({ settings: { ...settings, token: '' }, fetchImpl }).isListed('https://a.example/')
  ).toBe(false);
  expect(
    await createLinkSafety({ settings: { ...settings, enabled: false }, fetchImpl }).isListed('https://a.example/')
  ).toBe(false);
  expect(calls).toHaveLength(0);
});

describe('link previews', () => {
  beforeEach(() => jest.resetModules());
  afterEach(() => {
    delete process.env.ALLOW_PRIVATE_PREVIEW_FETCHES;
    jest.dontMock('node-fetch');
    jest.dontMock('../utils/link-safety.mts');
  });

  test('a redirect to a listed page is never requested, even mid-chain', async () => {
    const http: typeof import('node:http') = require('http');
    const requested: (string | undefined)[] = [];
    const server = http.createServer((req, res) => {
      requested.push(req.url);
      if (req.url === '/start') {
        res.writeHead(302, { location: '/listed' });
        return res.end();
      }
      if (req.url === '/listed') {
        res.writeHead(302, { location: '/clean' });
        return res.end();
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      return res.end('<html><head><meta property="og:title" content="Clean"></head></html>');
    });
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    process.env.ALLOW_PRIVATE_PREVIEW_FETCHES = '1';
    const asked: string[] = [];
    jest.doMock('../utils/link-safety.mts', () => ({
      linkSafety: () => ({
        isListed: async (url: string) => {
          asked.push(url);
          return url.endsWith('/listed');
        }
      })
    }));
    try {
      const { fetchOpenGraph } = require('../utils/opengraph.mts');
      expect(await fetchOpenGraph(`${base}/start`)).toBeNull();
      expect(requested).toEqual(['/start']);
      expect(asked).toEqual([`${base}/start`, `${base}/listed`]);

      // A clean chain is followed to the end, each hop checked first.
      requested.length = 0;
      asked.length = 0;
      const card = await fetchOpenGraph(`${base}/clean`);
      expect(card?.title).toBe('Clean');
      expect(asked).toEqual([`${base}/clean`]);
    } finally {
      server.close();
    }
  });

  test('slow safety lookups do not use up the page fetch budget', async () => {
    const http: typeof import('node:http') = require('http');
    const server = http.createServer((req, res) => {
      if (req.url === '/start') {
        res.writeHead(302, { location: '/clean' });
        return res.end();
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      return res.end('<html><head><meta property="og:title" content="Clean"></head></html>');
    });
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    process.env.ALLOW_PRIVATE_PREVIEW_FETCHES = '1';
    // Two lookups that each take most of the lookup timeout, then fail open:
    // 5 s in all, more than the 4 s page budget.
    jest.doMock('../utils/link-safety.mts', () => ({
      linkSafety: () => ({ isListed: () => new Promise(resolve => setTimeout(() => resolve(false), 2_500)) })
    }));
    try {
      const { fetchOpenGraph } = require('../utils/opengraph.mts');
      const card = await fetchOpenGraph(`${base}/start`);
      expect(card?.title).toBe('Clean');
    } finally {
      server.close();
    }
  }, 15_000);

  test('a listed link gets no card, and its page is never fetched', async () => {
    const pageFetch = jest.fn();
    jest.doMock('node-fetch', () => pageFetch);
    jest.doMock('../utils/link-safety.mts', () => ({ linkSafety: () => ({ isListed: async () => true }) }));
    const { fetchOpenGraph } = require('../utils/opengraph.mts');
    expect(await fetchOpenGraph('https://evil.example/login')).toBeNull();
    expect(pageFetch).not.toHaveBeenCalled();
  });
});
