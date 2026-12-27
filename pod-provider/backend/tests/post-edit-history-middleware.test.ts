'use strict';

import type { PostVersion } from '../middlewares/post-edit-history.mts';

const {
  PostEditHistoryMiddleware,
  EDIT_HISTORY,
  MAX_VERSIONS,
  MAX_HISTORY_BYTES,
  appendVersion,
  isVisibleEdit,
  readHistory,
  withEditHistory
} = require('../middlewares/post-edit-history.mts');

const BASE = 'https://pods.example/';
const POST = 'https://pods.example/alice/data/notes/1';
const NOW = new Date('2026-12-18T17:00:00.000Z');

const stored = (extra = {}) => ({
  '@context': 'https://www.w3.org/ns/activitystreams',
  id: POST,
  type: 'Note',
  attributedTo: 'https://pods.example/alice',
  content: '<p>first</p>',
  published: '2026-12-18T10:00:00.000Z',
  to: 'https://www.w3.org/ns/activitystreams#Public',
  ...extra
});

function run(
  storedPost: Record<string, unknown> | null,
  sent: Record<string, unknown>,
  { enabled = true, name = 'ldp.resource.put' }: { enabled?: boolean; name?: string } = {}
) {
  const next = jest.fn(async ctx => ctx.params.resource);
  const handler = PostEditHistoryMiddleware({ baseUrl: BASE, enabled, now: () => NOW }).localAction(next, { name });
  const ctx = {
    params: { resource: sent, contentType: 'application/ld+json', webId: 'https://pods.example/alice' },
    meta: { dataset: 'alice' },
    call: jest.fn(async action => {
      if (action === 'ldp.resource.exist') return storedPost !== null;
      if (action === 'ldp.resource.get') return storedPost;
      throw new Error(`unexpected ${action}`);
    })
  };
  return { result: handler(ctx), next, ctx };
}

describe('an edited post', () => {
  test('keeps its publish time, gets the edit time and keeps the earlier version', async () => {
    const { result } = run(stored(), { ...stored(), content: '<p>second</p>', published: '2030-01-01T00:00:00Z' });
    const saved = await result;
    expect(saved.content).toBe('<p>second</p>');
    expect(saved.published).toBe('2026-12-18T10:00:00.000Z');
    expect(saved.updated).toBe(NOW.toISOString());
    expect(readHistory(saved)).toEqual([{ at: '2026-12-18T10:00:00.000Z', content: '<p>first</p>' }]);
  });

  test('a second edit adds the first edit, dated by its edit time', async () => {
    const once = withEditHistory(stored(), { ...stored(), content: '<p>second</p>' }, new Date('2026-12-18T11:00:00Z'));
    const twice = withEditHistory(once, { ...once, content: '<p>third</p>', [EDIT_HISTORY]: '[]' }, NOW);
    expect(readHistory(twice)).toEqual([
      { at: '2026-12-18T10:00:00.000Z', content: '<p>first</p>' },
      { at: '2026-12-18T11:00:00.000Z', content: '<p>second</p>' }
    ]);
    expect(twice.updated).toBe(NOW.toISOString());
  });

  test('a client cannot rewrite the history it sends back', async () => {
    const once = withEditHistory(stored(), { ...stored(), content: '<p>second</p>' }, NOW);
    const forged = JSON.stringify([{ at: null, content: '<p>never said</p>' }]);
    const resent = withEditHistory(once, { ...once, [EDIT_HISTORY]: forged }, NOW);
    expect(readHistory(resent)).toEqual(readHistory(once));
  });

  test('a put that changes nothing readers see keeps the stored edit time and history', async () => {
    const once = withEditHistory(stored(), { ...stored(), content: '<p>second</p>' }, new Date('2026-12-18T11:00:00Z'));
    // eslint-disable-next-line @typescript-eslint/no-unused-vars -- taken out only to leave them off the resent post
    const { [EDIT_HISTORY]: _dropped, updated: _u, ...sentWithout } = once;
    const again = withEditHistory(once, { ...sentWithout, replies: `${POST}/replies` }, NOW);
    expect(again.updated).toBe('2026-12-18T11:00:00.000Z');
    expect(again[EDIT_HISTORY]).toBe(once[EDIT_HISTORY]);
    expect(again.replies).toBe(`${POST}/replies`);
  });

  test('a single value and a one-item list are the same, not an edit', () => {
    expect(
      isVisibleEdit(
        stored({ tag: { type: 'Hashtag', name: '#a' } }),
        stored({ tag: [{ name: '#a', type: 'Hashtag' }] })
      )
    ).toBe(false);
    expect(isVisibleEdit(stored(), stored({ sensitive: true }))).toBe(true);
    expect(isVisibleEdit(stored(), stored({ summary: 'cw' }))).toBe(true);
  });

  test('history is bounded by count and size, oldest dropped first', () => {
    let history: PostVersion[] = [];
    for (let i = 0; i < MAX_VERSIONS + 5; i += 1) history = appendVersion(history, { at: `v${i}`, content: 'x' });
    expect(history).toHaveLength(MAX_VERSIONS);
    expect(history[0]!.at).toBe('v5');
    const big = 'y'.repeat(MAX_HISTORY_BYTES / 3);
    history = [];
    for (let i = 0; i < 5; i += 1) history = appendVersion(history, { at: `b${i}`, content: big });
    expect(Buffer.byteLength(JSON.stringify(history))).toBeLessThanOrEqual(MAX_HISTORY_BYTES);
    expect(history[history.length - 1]!.at).toBe('b4');
    expect(appendVersion([], { at: 'huge', content: 'z'.repeat(MAX_HISTORY_BYTES) })).toEqual([]);
  });
});

describe('what the middleware leaves alone', () => {
  test('a new post (nothing stored yet) is stored as sent', async () => {
    const sent = stored();
    const { result } = run(null, sent);
    expect(await result).toBe(sent);
  });

  test('a remote post, a non-post and other actions', async () => {
    const remote = { ...stored(), id: 'https://remote.example/notes/1', content: '<p>x</p>' };
    expect(await run(stored(), remote).result).toBe(remote);
    const profile = { ...stored(), type: 'Person', content: '<p>x</p>' };
    expect(await run(stored(), profile).result).toBe(profile);
    const next = jest.fn();
    expect(PostEditHistoryMiddleware({ baseUrl: BASE }).localAction(next, { name: 'ldp.resource.patch' })).toBe(next);
  });

  test('the off switch stores puts as sent', async () => {
    const sent = { ...stored(), content: '<p>second</p>' };
    const { result, ctx } = run(stored(), sent, { enabled: false });
    expect(await result).toBe(sent);
    expect(ctx.call).not.toHaveBeenCalled();
  });

  test('a failed read stores the post as sent', async () => {
    const next = jest.fn(async ctx => ctx.params.resource);
    const handler = PostEditHistoryMiddleware({ baseUrl: BASE, now: () => NOW }).localAction(next, {
      name: 'ldp.resource.put'
    });
    const sent = { ...stored(), content: '<p>second</p>' };
    const ctx = {
      params: { resource: sent },
      meta: {},
      call: jest.fn(async () => {
        throw new Error('down');
      })
    };
    expect(await handler(ctx)).toBe(sent);
  });
});
