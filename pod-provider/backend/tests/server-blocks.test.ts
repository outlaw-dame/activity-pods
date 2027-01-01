/**
 * One blocked server, one limited server and one refused activity at every place where a Pod meets other servers
 * without the sidecar in between. A new such place belongs here too.
 */
import type { ServerBlocks as Blocks } from '../utils/server-blocks.mts';

const { ServerBlocks, setServerBlocks, standingOf } = require('../utils/server-blocks.mts');
const { ServerBlocksMiddleware } = require('../middlewares/server-blocks.mts');
const { isExcluded } = require('../utils/notifications-store.mts');

const BASE = 'https://pod.example';
const ALICE = `${BASE}/alice`;
const BLOCKED = 'https://blocked.social/users/a';
const LIMITED = 'https://limited.social/users/a';
const OPEN = 'https://friend.social/users/b';
const LISTS = {
  domains: ['blocked.social', 'ruled.social'],
  servers: {
    rejected: ['ruled.social', 'threads.net'],
    suspended: [{ domain: 'blocked.social' }, { domain: 'hosting.dev', exact: true }, { domain: 'parent.social' }],
    limited: [{ domain: 'limited.social' }],
    allowed: ['fine.parent.social', 'threads.net']
  }
};

type Params = Record<string, unknown>;

function sidecar({ lists = LISTS as unknown, screen = { accepted: true } as unknown, screenStatus = 200 } = {}) {
  const state = { down: false, now: 1_000_000, lists };
  const asked: { path: string; body: unknown }[] = [];
  const logger = { warn: jest.fn(), error: jest.fn() };
  const fetchImpl = jest.fn(async (url: string, init: RequestInit) => {
    if (state.down) throw new Error('connect ECONNREFUSED');
    const { pathname } = new URL(url);
    asked.push({ path: pathname, body: init.body ? JSON.parse(String(init.body)) : null });
    expect((init.headers as Record<string, string>).authorization).toBe('Bearer token');
    if (pathname === '/internal/moderation/domain-blocks') return new Response(JSON.stringify(state.lists));
    return new Response(JSON.stringify(screen), { status: screenStatus });
  });
  const blocks: Blocks = new ServerBlocks({ baseUrl: 'http://sidecar', token: 'token', fetchImpl, now: () => state.now, logger });
  setServerBlocks(blocks);
  return { blocks, state, asked, logger, fetchImpl };
}

function run(action: string, params: Params, { meta = {}, next = jest.fn(async () => 'went on'), digest = true } = {}) {
  const ctx = {
    params,
    meta: meta as Params,
    broker: { call: jest.fn(async () => digest), logger: { info: jest.fn() } }
  };
  const handler = ServerBlocksMiddleware({ baseUrl: BASE }).localAction(next, { name: action });
  return { ctx, next, result: Promise.resolve().then(() => handler(ctx)) };
}

const delivery = (actor: string) => ({
  params: { collectionUri: `${ALICE}/inbox`, type: 'Create', id: `${actor}/1`, actor, object: { type: 'Note', content: 'x' } },
  meta: { webId: actor, rawBody: '{}', originalHeaders: { digest: 'x' } }
});

afterEach(() => {
  setServerBlocks(null);
  delete process.env.POD_SERVER_BLOCKS;
});

describe('the servers this provider blocks', () => {
  it('match as the sidecar matches them', () => {
    const of = (host: string) => standingOf(host, LISTS.servers);
    expect(of('blocked.social')).toBe('suspended');
    expect(of('files.blocked.social')).toBe('suspended');
    expect(of('notblocked.social')).toBeNull();
    expect(of('limited.social')).toBe('limited');
    expect(of('hosting.dev')).toBe('suspended');
    expect(of('someone.hosting.dev')).toBeNull();
    expect(of('other.parent.social')).toBe('suspended');
    expect(of('fine.parent.social')).toBeNull();
    // A rule of this server's own wins over the allow list, which only corrects the block lists.
    expect(of('threads.net')).toBe('suspended');
  });

  it('are read once a minute, and kept while the sidecar is away', async () => {
    const { blocks, state, fetchImpl, logger } = sidecar();
    expect(await blocks.isSuspended(BLOCKED)).toBe(true);
    expect(await blocks.isSuspended(OPEN)).toBe(false);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    state.down = true;
    state.now += 61_000;
    expect(await blocks.isSuspended(BLOCKED)).toBe(true);
    await new Promise(resolve => setImmediate(resolve));
    expect(logger.error).toHaveBeenCalledTimes(1);
    state.down = false;
    state.now += 61_000;
    state.lists = { domains: [], servers: { rejected: [], suspended: [], limited: [], allowed: [] } };
    await blocks.isSuspended(BLOCKED);
    await new Promise(resolve => setImmediate(resolve));
    expect(await blocks.isSuspended(BLOCKED)).toBe(false);
  });

  it('come from an older sidecar too, and from none without a token or when switched off', async () => {
    const { blocks } = sidecar({ lists: { domains: ['blocked.social'] } });
    expect(await blocks.isSuspended(BLOCKED)).toBe(true);
    process.env.POD_SERVER_BLOCKS = 'false';
    expect(await blocks.isSuspended(BLOCKED)).toBe(false);
    delete process.env.POD_SERVER_BLOCKS;
    const fetchImpl = jest.fn();
    const none: Blocks = new ServerBlocks({ baseUrl: 'http://sidecar', token: '', fetchImpl });
    expect(await none.isSuspended(BLOCKED)).toBe(false);
    expect(await none.screen({}, BLOCKED)).toEqual({ accepted: true });
    expect(fetchImpl).not.toHaveBeenCalled();
  });
});

describe('an activity delivered straight to a Pod', () => {
  it('comes in when the sidecar takes it, and is dropped without a word when it does not', async () => {
    const { asked } = sidecar();
    const taken = run('activitypub.inbox.post', delivery(OPEN).params, { meta: delivery(OPEN).meta });
    expect(await taken.result).toBe('went on');
    expect(asked.at(-1)).toMatchObject({ path: '/internal/mrf/screen', body: { actorUri: OPEN, activity: { type: 'Create' } } });

    sidecar({ screen: { accepted: false, by: 'spam' } });
    const refused = run('activitypub.inbox.post', delivery(OPEN).params, { meta: delivery(OPEN).meta });
    await refused.result;
    expect(refused.next).not.toHaveBeenCalled();
    expect(refused.ctx.meta.$statusCode).toBe(202);
  });

  it('is refused from a blocked server without asking, and taken from a limited one', async () => {
    const { asked } = sidecar();
    const blocked = run('activitypub.inbox.post', delivery(BLOCKED).params, { meta: delivery(BLOCKED).meta });
    await blocked.result;
    expect(blocked.next).not.toHaveBeenCalled();
    expect(asked.map(({ path }) => path)).toEqual(['/internal/moderation/domain-blocks']);
    expect(await run('activitypub.inbox.post', delivery(LIMITED).params, { meta: delivery(LIMITED).meta }).result).toBe('went on');
  });

  it('the blocks are asked for again within seconds until there is a first answer', async () => {
    const { blocks, state } = sidecar();
    state.down = true;
    expect(await blocks.isSuspended(BLOCKED)).toBe(false);
    state.down = false;
    expect(await blocks.isSuspended(BLOCKED)).toBe(false);
    state.now += 5_000;
    expect(await blocks.isSuspended(BLOCKED)).toBe(true);
    expect(await blocks.suspendedServers()).toMatchObject({ allowed: ['fine.parent.social', 'threads.net'] });
  });

  it('is sent again later when nobody can say', async () => {
    const { state } = sidecar();
    state.down = true;
    const held = run('activitypub.inbox.post', delivery(OPEN).params, { meta: delivery(OPEN).meta });
    await expect(held.result).rejects.toMatchObject({ code: 503, type: 'MODERATION_UNAVAILABLE' });
    sidecar({ screenStatus: 503 });
    await expect(run('activitypub.inbox.post', delivery(OPEN).params, { meta: delivery(OPEN).meta }).result).rejects.toMatchObject({ code: 503 });
    // A sidecar without the check: as before it was there.
    sidecar({ screenStatus: 404 });
    expect(await run('activitypub.inbox.post', delivery(OPEN).params, { meta: delivery(OPEN).meta }).result).toBe('went on');
  });

  it('is not checked twice, nor before its sender and body are known, nor from this provider', async () => {
    const { asked } = sidecar({ screen: { accepted: false, by: 'spam' } });
    const { params, meta } = delivery(OPEN);
    for (const [other, digest] of [
      [{ ...meta, skipSignatureValidation: true }, true],
      [{ ...meta, webId: 'anon' }, true],
      [{ webId: OPEN }, true],
      [meta, false]
    ] as [Params, boolean][]) {
      expect(await run('activitypub.inbox.post', params, { meta: other, digest }).result).toBe('went on');
    }
    expect(await run('activitypub.inbox.post', { ...params, actor: ALICE }, { meta: { ...meta, webId: ALICE } }).result).toBe('went on');
    expect(asked).toEqual([]);
  });
});

describe('everything else between a Pod and another server', () => {
  beforeEach(() => void sidecar());

  it('following: refused on a blocked server, allowed on a limited one', async () => {
    const follow = (object: unknown, to?: unknown) => run('activitypub.outbox.post', { type: 'Follow', actor: ALICE, object, to }).result;
    await expect(follow(BLOCKED, BLOCKED)).rejects.toMatchObject({ code: 403, type: 'SERVER_BLOCKED' });
    await expect(follow({ type: 'Person', id: BLOCKED })).rejects.toMatchObject({ code: 403 });
    await expect(follow('https://friend.social/list', BLOCKED)).rejects.toMatchObject({ code: 403 });
    for (const activity of [
      { type: 'as:Follow', object: BLOCKED },
      { '@type': ['https://www.w3.org/ns/activitystreams#Follow'], 'as:object': { '@id': BLOCKED } }
    ]) {
      await expect(run('activitypub.outbox.post', { ...activity, actor: ALICE }).result).rejects.toMatchObject({ code: 403 });
    }
    expect(await follow(LIMITED, LIMITED)).toBe('went on');
    // Leaving an account on a server blocked since still works here.
    expect(await run('activitypub.outbox.post', { type: 'Undo', actor: ALICE, object: { type: 'Follow', object: BLOCKED }, to: BLOCKED }).result).toBe('went on');
  });

  it('sending: a blocked server gets nothing, everyone else does', async () => {
    const next = jest.fn(async () => [OPEN, BLOCKED, LIMITED, ALICE]) as never;
    expect(await run('activitypub.activity.getRecipients', { activity: {} }, { next }).result).toEqual([OPEN, LIMITED, ALICE]);
  });

  it('reading: nothing from a blocked server, and no key for its signature', async () => {
    const proxied = run('signature.proxy.query', { url: BLOCKED });
    expect(await proxied.result).toMatchObject({ ok: false, status: 403 });
    expect(proxied.next).not.toHaveBeenCalled();
    await expect(run('ldp.remote.getNetwork', { resourceUri: BLOCKED }).result).rejects.toMatchObject({ code: 403 });
    const signed = (keyId: string) => run('signature.verifyHttpSignature', { headers: { signature: `keyId="${keyId}#main-key",signature="x"` } });
    const fromBlocked = signed(BLOCKED);
    expect(await fromBlocked.result).toEqual({ isValid: false });
    expect(fromBlocked.next).not.toHaveBeenCalled();
    // A header with two keys: the one it was verified with counts.
    const next = jest.fn(async () => ({ isValid: true, actorUri: BLOCKED })) as never;
    const headers = { signature: `keyId="${OPEN}#main-key",keyId="${BLOCKED}#main-key",signature="x"` };
    expect(await run('signature.verifyHttpSignature', { headers }, { next }).result).toEqual({ isValid: false });
    for (const uri of [OPEN, LIMITED, ALICE]) {
      expect(await run('signature.proxy.query', { url: uri }).result).toBe('went on');
      expect(await run('ldp.remote.getNetwork', { resourceUri: uri }).result).toBe('went on');
      expect(await signed(uri).result).toBe('went on');
    }
  });

  it('notifications from a server blocked since are left out', () => {
    const servers = { rejected: [], suspended: [{ domain: 'blocked.social', exact: false }], allowed: [] };
    const exclude = { actorUris: [OPEN], dids: ['did:plc:x'], servers };
    expect(isExcluded(exclude, BLOCKED, null)).toBe(true);
    expect(isExcluded(exclude, 'https://sub.blocked.social/u', null)).toBe(true);
    expect(isExcluded(exclude, OPEN, null)).toBe(true);
    expect(isExcluded(exclude, null, 'did:plc:x')).toBe(true);
    expect(isExcluded(exclude, 'https://notblocked.social/u', null)).toBe(false);
    expect(isExcluded(exclude, null, null)).toBe(false);
  });
});
