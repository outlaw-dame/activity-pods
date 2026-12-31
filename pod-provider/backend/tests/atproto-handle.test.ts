'use strict';

// A handle on a domain of the person's own: when a domain counts as theirs, and changing to it and back.

const dns: typeof import('node:dns') = require('node:dns');

jest.mock('node-fetch', () => ({ __esModule: true, default: jest.fn() }));
const fetchMock = (require('node-fetch') as { default: jest.Mock }).default;
const {
  isPublicHandle,
  lookUpHandle,
  ownHandleProblem,
  tidyOwnHandle
}: typeof import('../lib/atproto-own-handle.mts') = require('../lib/atproto-own-handle.mts');
const {
  AtprotoHandleService
}: typeof import('../services/core/atproto-handle.service.mts') = require('../services/core/atproto-handle.service.mts');

const DID = 'did:plc:abcdefghijklmnopqrstuvwx';
const OTHER = 'did:plc:zyxwvutsrqponmlkjihgfedc';
const WEB_ID = 'https://pod.example/alice';
const HERE = 'alice.pods.example.com';

const failing = (code: string) => Object.assign(new Error(code), { code });
let txt: jest.SpiedFunction<typeof dns.promises.resolveTxt>;
const web = (body: string, ok = true) => fetchMock.mockResolvedValue({ ok, text: async () => body });

beforeEach(() => {
  txt = jest.spyOn(dns.promises, 'resolveTxt').mockRejectedValue(failing('ENOTFOUND'));
  fetchMock.mockReset().mockRejectedValue(new Error('no site'));
});
afterEach(() => jest.restoreAllMocks());

describe('whose domain it is', () => {
  test('reads the DNS record, and the web file when there is none', async () => {
    txt.mockResolvedValue([['v=spf1 -all'], ['did=', DID]]);
    expect(await lookUpHandle('alice.com')).toEqual({ did: DID, problem: null });
    expect(txt).toHaveBeenCalledWith('_atproto.alice.com');
    expect(fetchMock).not.toHaveBeenCalled();
    txt.mockRejectedValue(failing('ENODATA'));
    web(`${DID}\n`);
    expect(await lookUpHandle('alice.com')).toEqual({ did: DID, problem: null });
    expect(fetchMock.mock.calls[0]).toEqual([
      'https://alice.com/.well-known/atproto-did',
      expect.objectContaining({ redirect: 'error', agent: expect.anything() })
    ]);
  });

  test('says what is wrong', async () => {
    expect(await ownHandleProblem('alice.com', DID)).toBe('not-found');
    web('<html>', true);
    expect(await ownHandleProblem('alice.com', DID)).toBe('not-found');
    web(DID, false);
    expect(await ownHandleProblem('alice.com', DID)).toBe('not-found');
    txt.mockRejectedValue(failing('ETIMEOUT'));
    expect(await ownHandleProblem('alice.com', DID)).toBe('unreachable');
    txt.mockResolvedValue([[`did=${OTHER}`]]);
    expect(await ownHandleProblem('alice.com', DID)).toBe('another-account');
    txt.mockResolvedValue([[`did=${OTHER}`], [`did=${DID}`]]);
    expect(await ownHandleProblem('alice.com', DID)).toBe('several-records');
    txt.mockResolvedValue([[`did=${DID}`], [`did=${DID}`]]);
    expect(await ownHandleProblem('alice.com', DID)).toBeNull();
  });

  test('takes a domain as people type it, and refuses what is none', () => {
    expect(tidyOwnHandle(' @Alice.COM ')).toBe('alice.com');
    expect(tidyOwnHandle('https://alice.com/')).toBe('alice.com');
    expect(isPublicHandle('blog.alice.co.uk')).toBe(true);
    for (const name of [
      'alice',
      'alice.test',
      'alice.onion',
      '10.0.0.1',
      'a_b.com',
      'alice.com/x',
      '',
      `${'a.'.repeat(130)}com`
    ]) {
      expect(isPublicHandle(name)).toBe(false);
    }
  });
});

function service({ binding = {}, holder = null as object | null, status = 'confirmed', limited = false } = {}) {
  const calls: [string, Record<string, unknown>][] = [];
  const call = jest.fn(async (action: string, params: Record<string, unknown> = {}): Promise<unknown> => {
    calls.push([action, params]);
    switch (action) {
      case 'auth.jwt.verifyServerSignedToken':
        if (params.token !== 'owner') throw new Error('bad token');
        return { webId: WEB_ID };
      case 'identitybindings.getByCanonicalAccountId':
        return { webId: WEB_ID, atprotoDid: DID, atprotoHandle: HERE, status: 'active', ...binding };
      case 'identitybindings.getByHandle':
        return holder;
      case 'rate-limiter.check':
        return { allowed: !limited };
      case 'atproto-provisioning.serverHandle':
        return HERE;
      case 'atproto-plc-identity.submitTransition':
        return { status };
      case 'atproto-plc-identity.announceHandle':
        return { did: DID };
      default:
        throw new Error(`unexpected ${action}`);
    }
  });
  const self = {
    ...AtprotoHandleService.methods,
    settings: { handleDomain: 'pods.example.com' },
    logger: { info: jest.fn(), warn: jest.fn() }
  };
  const actions = AtprotoHandleService.actions as unknown as Record<
    string,
    ((ctx: unknown) => Promise<unknown>) | { handler: (ctx: unknown) => Promise<unknown> }
  >;
  const run = (action: string, params: Record<string, unknown> = {}, token = 'owner') => {
    const found = actions[action]!;
    const handler = typeof found === 'function' ? found : found.handler;
    return handler.call(self, { params, meta: { $headers: { authorization: `Bearer ${token}` } }, call });
  };
  const changes = () =>
    calls.filter(([name]) => name === 'atproto-plc-identity.submitTransition').map(([, params]) => params);
  return { run, changes, calls };
}

describe('changing the handle', () => {
  test('shows what to add, then uses the domain once it names the account', async () => {
    const { run, changes } = service();
    expect(await run('get')).toEqual({ did: DID, handle: HERE, serverHandle: HERE });
    expect(await run('check', { handle: '@Alice.com' })).toEqual({
      handle: 'alice.com',
      problem: 'not-found',
      dns: { name: '_atproto.alice.com', type: 'TXT', value: `did=${DID}` },
      web: { url: 'https://alice.com/.well-known/atproto-did', body: DID }
    });
    await expect(run('change', { handle: 'alice.com' })).rejects.toMatchObject({ data: { problem: 'not-found' } });
    expect(changes()).toEqual([]);
    txt.mockResolvedValue([[`did=${DID}`]]);
    expect(await run('change', { handle: 'alice.com' })).toEqual({ handle: 'alice.com', status: 'confirmed' });
    expect(changes()).toEqual([
      { canonicalAccountId: WEB_ID, transition: { kind: 'update-handle', handle: 'alice.com', userRequested: true } }
    ]);
  });

  test("goes back to this server's name without a look at any domain", async () => {
    const { run, changes } = service({ binding: { atprotoHandle: 'alice.com' } });
    expect(await run('change', { handle: HERE })).toMatchObject({ handle: HERE });
    expect(changes()).toHaveLength(1);
    expect(txt).not.toHaveBeenCalled();
  });

  test("refuses other names of this server's, names in use, and accounts that can't change", async () => {
    txt.mockResolvedValue([[`did=${DID}`]]);
    for (const handle of ['bob.pods.example.com', 'pods.example.com', 'a.b.pods.example.com']) {
      await expect(service().run('change', { handle })).rejects.toMatchObject({ data: { problem: 'invalid' } });
      expect(await service().run('check', { handle })).toEqual({ handle, problem: 'invalid' });
    }
    const taken = service({ holder: { webId: 'https://pod.example/bob' } });
    await expect(taken.run('change', { handle: 'alice.com' })).rejects.toMatchObject({ type: 'ATPROTO_HANDLE_TAKEN' });
    const moving = service({ binding: { status: 'moving-in' } });
    await expect(moving.run('change', { handle: 'alice.com' })).rejects.toMatchObject({ code: 409 });
    const elsewhere = service({ binding: { atprotoSource: 'external' } });
    await expect(elsewhere.run('change', { handle: 'alice.com' })).rejects.toMatchObject({ code: 404 });
    const often = service({ limited: true });
    await expect(often.run('change', { handle: 'alice.com' })).rejects.toMatchObject({ code: 429 });
    const refused = service({ status: 'failed' });
    await expect(refused.run('change', { handle: 'alice.com' })).rejects.toMatchObject({ code: 400 });
    for (const { changes } of [taken, moving, elsewhere, often]) expect(changes()).toEqual([]);
  });

  test('needs the owner, signed in here', async () => {
    const { run, changes } = service();
    for (const action of ['get', 'check', 'change']) {
      await expect(run(action, { handle: 'alice.com' }, 'an-app')).rejects.toMatchObject({ code: 401 });
    }
    expect(changes()).toEqual([]);
  });

  test('asked again for the same handle, has others look it up anew', async () => {
    txt.mockResolvedValue([[`did=${DID}`]]);
    const { run, changes, calls } = service({ binding: { atprotoHandle: 'alice.com' } });
    expect(await run('change', { handle: 'alice.com' })).toEqual({ handle: 'alice.com', status: 'confirmed' });
    expect(changes()).toEqual([]);
    expect(calls.map(([name]) => name)).toContain('atproto-plc-identity.announceHandle');
  });

  test("for the sidecar: only the session's own account", async () => {
    txt.mockResolvedValue([[`did=${OTHER}`]]);
    const { run, changes } = service();
    const params = { canonicalAccountId: WEB_ID, handle: 'alice.com' };
    await expect(run('updateForSidecar', { ...params, did: OTHER })).rejects.toMatchObject({ type: 'InvalidRequest' });
    await expect(run('updateForSidecar', { ...params, did: DID })).rejects.toMatchObject({
      code: 400,
      message: 'External handle did not resolve to DID'
    });
    expect(changes()).toEqual([]);
  });
});
