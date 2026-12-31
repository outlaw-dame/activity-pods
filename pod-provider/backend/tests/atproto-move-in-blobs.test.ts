'use strict';

// Fetching pictures from the old server of an account that moves here (services/core/atproto-move-in.service.mts).

jest.mock('../config/config.js', () => ({ BASE_URL: 'https://pod.example/', FRONTEND_URL: 'https://pod.example/' }));
const mockFetch = jest.fn();
jest.mock(
  'node-fetch',
  () =>
    (...args: unknown[]) =>
      mockFetch(...args)
);

const {
  AtprotoMoveInService
}: typeof import('../services/core/atproto-move-in.service.mts') = require('../services/core/atproto-move-in.service.mts');
const { guardedAgent }: typeof import('../utils/oauth-http.mts') = require('../utils/oauth-http.mts');

type OldServer = import('../lib/atproto-move-in-runner.mts').OldServer;

const DID = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa';

test("follows Bluesky's servers to the public copy of a picture, with every address checked, and nothing else", async () => {
  mockFetch.mockImplementation(async () => ({
    ok: true,
    status: 200,
    headers: { get: () => 'image/jpeg' },
    body: 'the bytes',
    json: async () => ({ rev: 'rev-1' })
  }));
  const old = (AtprotoMoveInService.methods.oldServer as (this: unknown, state: unknown) => OldServer).call(
    {},
    { did: DID, oldPdsUrl: 'https://old.example', canonicalAccountId: 'acct-1' }
  );
  expect(await old.blob('cid-1')).toEqual({ body: 'the bytes', mimeType: 'image/jpeg' });
  expect(await old.latestRev()).toBe('rev-1');
  const [picture, commit] = mockFetch.mock.calls;
  expect(picture[0]).toBe(
    `https://old.example/xrpc/com.atproto.sync.getBlob?${new URLSearchParams({ did: DID, cid: 'cid-1' })}`
  );
  expect(picture[1]).toMatchObject({ redirect: 'follow', follow: 3, agent: guardedAgent });
  expect(commit[1]).toMatchObject({ redirect: 'error', agent: guardedAgent });
  // node-fetch asks the agent again for every address on the way.
  expect(() => guardedAgent(new URL('http://cdn.example/a'))).toThrow();
  expect(() => guardedAgent(new URL('https://127.0.0.1/a'))).toThrow();
});

test('waits when the old server says it was asked too often, and then gets the picture', async () => {
  jest.useFakeTimers();
  try {
    const answers = [429, 200];
    mockFetch.mockReset();
    mockFetch.mockImplementation(async () => {
      const status = answers.shift();
      return {
        ok: status === 200,
        status,
        headers: { get: (name: string) => (name === 'retry-after' ? '60' : 'image/jpeg') },
        body: 'the bytes',
        json: async () => ({})
      };
    });
    const old = (AtprotoMoveInService.methods.oldServer as (this: unknown, state: unknown) => OldServer).call(
      {},
      { did: DID, oldPdsUrl: 'https://busy.example', canonicalAccountId: 'acct-1' }
    );
    const picture = old.blob('cid-1');
    await jest.advanceTimersByTimeAsync(55_000);
    expect(mockFetch).toHaveBeenCalledTimes(1);
    await jest.advanceTimersByTimeAsync(10_000);
    expect(await picture).toEqual({ body: 'the bytes', mimeType: 'image/jpeg' });
    expect(mockFetch).toHaveBeenCalledTimes(2);
  } finally {
    jest.useRealTimers();
  }
});
