/**
 * Link cards on our own posts skip pages Google lists (malware, phishing,
 * unwanted software). The pod asks the federation sidecar, which checks by
 * hash prefix only. Before: the pod built and pinned a card for any link.
 */
const { createLinkSafety } = require('../utils/link-safety');

const settings = {
  baseUrl: 'http://sidecar:8080',
  token: 't',
  timeoutMs: 1000,
  failClosed: false,
  enabled: true
};

const answering = (status, result) => {
  const calls = [];
  const fetchImpl = async (url, init) => {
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
  expect(unsafe.calls[0].url).toBe('http://sidecar:8080/internal/link-safety/check');
  expect(unsafe.calls[0].init.headers.authorization).toBe('Bearer t');
  expect(unsafe.calls[0].body).toEqual({ urls: ['https://evil.example/x'] });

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
  const calls = [];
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

  test('a listed link gets no card, and its page is never fetched', async () => {
    const pageFetch = jest.fn();
    jest.doMock('node-fetch', () => pageFetch);
    jest.doMock('../utils/link-safety', () => ({ linkSafety: () => ({ isListed: async () => true }) }));
    const { fetchOpenGraph } = require('../utils/opengraph');
    expect(await fetchOpenGraph('https://evil.example/login')).toBeNull();
    expect(pageFetch).not.toHaveBeenCalled();
  });
});
