'use strict';

// Files of old posts: only media, of a bounded size, from public addresses.

jest.mock('node-fetch', () => jest.fn());
const mockUnsafe = new Set<string>();
jest.mock('../utils/oauth-http.mts', () => ({
  guardedAgent: () => undefined,
  assertSafeTarget: async (url: string) => {
    if (mockUnsafe.has(url)) throw Object.assign(new Error('unsafe'), { code: 'UNSAFE_TARGET' });
  }
}));
const fetchMock: jest.Mock = require('node-fetch');
const { fetchOldMedia }: typeof import('../lib/old-post-media.mts') = require('../lib/old-post-media.mts');

const answer = (type: string, { status = 200, headers = {} as Record<string, string>, body = 'bytes' } = {}) => ({
  ok: status < 300,
  status,
  headers: { get: (name: string) => ({ 'content-type': type, ...headers })[name] ?? null },
  buffer: async () => Buffer.from(body)
});
const ADDRESS = 'https://cdn.example/a.png';

beforeEach(() => {
  fetchMock.mockReset();
  mockUnsafe.clear();
});

test('takes a picture, also after a redirect', async () => {
  fetchMock
    .mockResolvedValueOnce(answer('', { status: 302, headers: { location: 'https://files.example/a' } }))
    .mockResolvedValueOnce(answer('image/PNG; charset=binary'));
  expect(await fetchOldMedia(ADDRESS)).toEqual({
    bytes: Buffer.from('bytes'),
    mimeType: 'image/png',
    fileName: expect.stringMatching(/^[0-9a-f-]{36}\.png$/)
  });
  expect(fetchMock.mock.calls[1]![0]).toBe('https://files.example/a');
});

test('takes nothing else', async () => {
  for (const other of [
    answer('text/html'),
    answer('image/svg+xml'),
    answer('image/png', { status: 404 }),
    answer('image/png', { body: '' }),
    answer('video/mp4', { headers: { 'content-length': String(41 * 1024 * 1024) } }),
    answer('', { status: 302, headers: { location: 'http://files.example/a' } })
  ]) {
    fetchMock.mockReset().mockResolvedValue(other);
    expect(await fetchOldMedia(ADDRESS)).toBeNull();
    expect(fetchMock).toHaveBeenCalledTimes(1);
  }
});

test('lets go of an answer it does not read', async () => {
  const destroy = jest.fn();
  fetchMock
    .mockResolvedValueOnce({
      ...answer('', { status: 302, headers: { location: 'https://files.example/a' } }),
      body: { destroy }
    })
    .mockResolvedValueOnce({ ...answer('text/html'), body: { destroy } });
  expect(await fetchOldMedia(ADDRESS)).toBeNull();
  expect(destroy).toHaveBeenCalledTimes(2);
});

test('asks no address inside the network', async () => {
  mockUnsafe.add('https://inside.example/');
  fetchMock.mockResolvedValue(answer('', { status: 302, headers: { location: 'https://inside.example/' } }));
  expect(await fetchOldMedia(ADDRESS)).toBeNull();
  expect(fetchMock).toHaveBeenCalledTimes(1);
});

test('asks one only on a development machine that allows it', async () => {
  mockUnsafe.add(ADDRESS);
  fetchMock.mockResolvedValue(answer('image/png'));
  process.env.FEDIVERSE_MOVE_ALLOW_INSECURE_TARGETS = 'true';
  try {
    expect(await fetchOldMedia(ADDRESS)).not.toBeNull();
  } finally {
    delete process.env.FEDIVERSE_MOVE_ALLOW_INSECURE_TARGETS;
  }
  expect(await fetchOldMedia(ADDRESS)).toBeNull();
});
