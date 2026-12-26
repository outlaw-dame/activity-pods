/**
 * Disabling a Pod keeps its owner and their apps out on both networks, and lifting it lets them back in; and each
 * accepted sign-in or token notes that the Pod was used.
 */
const { PodAccessMiddleware } = require('../middlewares/pod-access.mts');
const { createActivityRecorder, readLastActivity, POD_ACTIVITY_KEY } = require('../utils/pod-activity.mts');

const ALICE = 'https://pods.example.org/alice';
const BOB = 'https://pods.example.org/bob';
const APP = 'https://app.example/app';

interface TestContext {
  params?: Record<string, unknown>;
  meta?: { webId?: string };
}
type Handler = (ctx: TestContext) => unknown;

function setup() {
  let clock = 1_800_000_000_000;
  const disabled = new Set<string>();
  const used: string[] = [];
  const state = { queries: 0, down: false, gate: null as Promise<void> | null };
  const broker = {
    async call(action: string, params: { dataset?: string; appUri?: string }) {
      if (action === 'app-registrations.getForApp') return params.appUri === APP ? { id: 'registration' } : undefined;
      if (action !== 'triplestore.query' || params.dataset !== 'settings') throw new Error(`unexpected ${action}`);
      state.queries += 1;
      if (state.down) throw new Error('refused');
      const rows = [...disabled].map(webId => ({ webId: { value: webId }, disabledAt: { value: '2026-12-26T00:00:00.000Z' } }));
      if (state.gate) await state.gate;
      return rows;
    }
  };
  const middleware = PodAccessMiddleware({ now: () => clock, recordActivity: (webId: string) => used.push(webId) });
  const wrap = (name: string, handler: Handler, service?: object) => {
    const wrapped = middleware.localAction(handler, { name, service });
    return async (ctx: TestContext = {}) => wrapped({ ...ctx, broker });
  };
  const change = wrap('user-settings-api.providerDisablePod', async ctx => {
    disabled.add(ctx.params!.webId as string);
  });
  return {
    wrap, disabled, used, state,
    disable: (webId: string) => change({ params: { webId } }),
    advance: (ms: number) => { clock += ms; }
  };
}

// What each way in answers for an enabled Pod, and for a disabled one.
const GUARDED: [string, TestContext, unknown, unknown][] = [
  ['auth.jwt.verifyServerSignedToken', {}, { webId: ALICE }, false],
  ['jwk.verifyToken', {}, { webid: ALICE, azp: 'https://app.example' }, undefined],
  ['jwk.verifyToken', {}, { sub: ALICE }, undefined],
  ['app-passwords-api.matchForWebId', { params: { webId: ALICE } }, { id: 'x' }, null],
  ['oauth-session-registry.verify', { params: { webId: ALICE } }, true, false],
  ['oauth-token.introspectAccessToken', {}, { active: true, canonical_account_id: ALICE }, { active: false }],
  ['app-registrations.isRegistered', { params: { podOwner: ALICE } }, true, false]
];

describe('PodAccessMiddleware', () => {
  test.each(GUARDED)('%s accepts an enabled Pod and refuses a disabled one', async (name, ctx, accepted, refused) => {
    const t = setup();
    const action = t.wrap(name, () => accepted);
    await expect(action(ctx)).resolves.toEqual(accepted);
    await t.disable(BOB);
    await expect(action(ctx)).resolves.toEqual(accepted);
    await t.disable(ALICE);
    await expect(action(ctx)).resolves.toEqual(refused);
  });

  test('a password or passkey sign-in to a disabled Pod says why, but only once the password is right', async () => {
    const t = setup();
    await t.disable(ALICE);
    const verify = t.wrap('auth.account.verify', () => ({ webId: ALICE }));
    await expect(verify()).rejects.toMatchObject({ code: 403, type: 'POD_DISABLED' });
    const wrong = t.wrap('auth.account.verify', () => { throw new Error('account.not-found'); });
    await expect(wrong()).rejects.toThrow('account.not-found');
    let minted = false;
    const mint = t.wrap('auth.jwt.generateServerSignedToken', () => { minted = true; });
    await expect(mint({ params: { payload: { webId: ALICE } } })).rejects.toMatchObject({ type: 'POD_DISABLED' });
    expect(minted).toBe(false);
    await mint({ params: { payload: { webId: BOB } } });
    expect(minted).toBe(true);
  });

  test("an app that signs with its own key can't write in a disabled Pod", async () => {
    const t = setup();
    const service = { getUriFromSlugParts: (_parts: unknown, username: string) => `https://pods.example.org/${username}` };
    const post = t.wrap('ldp.api.post', () => 'written', service);
    const ctx = { params: { username: 'alice' }, meta: { webId: 'https://app.example/app' } };
    await expect(post(ctx)).resolves.toBe('written');
    await t.disable(ALICE);
    await expect(post(ctx)).rejects.toMatchObject({ code: 403, type: 'POD_DISABLED' });
    await expect(post({ ...ctx, params: { username: 'bob' } })).resolves.toBe('written');
    await expect(post({ ...ctx, meta: { webId: 'system' } })).resolves.toBe('written');
  });

  test("such an app reads a disabled Pod as anyone would, and other readers are unaffected", async () => {
    const t = setup();
    const service = { getUriFromSlugParts: (_parts: unknown, username: string) => `https://pods.example.org/${username}` };
    const get = t.wrap('ldp.api.get', ctx => ctx.meta!.webId, service);
    const as = (webId: string) => get({ params: { username: 'alice' }, meta: { webId } });
    await expect(as(APP)).resolves.toBe(APP);
    await t.disable(ALICE);
    await expect(as(APP)).resolves.toBe('anon');
    await expect(as('https://remote.example/users/carol')).resolves.toBe('https://remote.example/users/carol');
    await expect(as('system')).resolves.toBe('system');
  });

  test('a sign-in sees a Pod disabled through another instance at once', async () => {
    const t = setup();
    await t.wrap('auth.jwt.verifyServerSignedToken', () => ({ webId: ALICE }))();
    t.disabled.add(ALICE);
    await expect(t.wrap('auth.account.verify', () => ({ webId: ALICE }))()).rejects.toMatchObject({ type: 'POD_DISABLED' });
    await expect(t.wrap('app-passwords-api.matchForWebId', () => ({ id: 'x' }))({ params: { webId: ALICE } }))
      .resolves.toBeNull();
  });

  test('leaves a refused token refused, and other actions alone', async () => {
    const t = setup();
    await expect(t.wrap('auth.jwt.verifyServerSignedToken', () => false)()).resolves.toBe(false);
    expect(t.state.queries).toBe(0);
    const inbox: Handler = () => 'delivered';
    expect(PodAccessMiddleware().localAction(inbox, { name: 'activitypub.inbox.post' })).toBe(inbox);
  });

  test('reads the list once every 15 seconds, however many requests come in', async () => {
    const t = setup();
    const verify = t.wrap('auth.jwt.verifyServerSignedToken', () => ({ webId: ALICE }));
    await Promise.all(Array.from({ length: 20 }, () => verify()));
    await verify();
    expect(t.state.queries).toBe(1);
    // Disabled through another instance: seen when the list is read again.
    t.disabled.add(ALICE);
    t.advance(15_000);
    await expect(verify()).resolves.toBe(false);
    expect(t.state.queries).toBe(2);
  });

  test('a read that a change overtook is not kept', async () => {
    const t = setup();
    const verify = t.wrap('auth.jwt.verifyServerSignedToken', () => ({ webId: ALICE }));
    let open = () => {};
    t.state.gate = new Promise(resolve => { open = resolve; });
    const early = verify();
    await new Promise(resolve => setImmediate(resolve));
    t.state.gate = null;
    await t.disable(ALICE);
    open();
    await early;
    await expect(verify()).resolves.toBe(false);
  });

  test('with the store down it uses a recent list, and refuses once that is old', async () => {
    const t = setup();
    const verify = t.wrap('auth.jwt.verifyServerSignedToken', () => ({ webId: ALICE }));
    await verify();
    t.state.down = true;
    t.advance(60_000);
    await expect(verify()).resolves.toEqual({ webId: ALICE });
    t.advance(5 * 60_000);
    await expect(verify()).resolves.toBe(false);
    await expect(t.wrap('auth.account.verify', () => ({ webId: ALICE }))())
      .rejects.toMatchObject({ code: 503, type: 'POD_STATUS_UNAVAILABLE' });
  });

  test('notes accepted use on both networks, and nothing refused or merely delivered', async () => {
    const t = setup();
    await t.wrap('auth.jwt.verifyServerSignedToken', () => ({ webId: ALICE }))();
    await t.wrap('signing.signAtprotoCommit', () => ({ ok: true }))({ params: { canonicalAccountId: BOB } });
    expect(t.used).toEqual([ALICE, BOB]);
    await t.wrap('app-registrations.isRegistered', () => true)({ params: { podOwner: ALICE } });
    await t.wrap('auth.jwt.verifyServerSignedToken', () => false)();
    await t.disable(ALICE);
    await t.wrap('auth.jwt.verifyServerSignedToken', () => ({ webId: ALICE }))();
    expect(t.used).toEqual([ALICE, BOB]);
  });
});

describe('Pod activity', () => {
  test('writes a Pod at most once every five minutes, and reads the dates back', async () => {
    let clock = Date.parse('2026-12-26T12:00:00.000Z');
    const hash = new Map<string, string>();
    let writes = 0;
    const redis = async () => ({
      hset: async (key: string, field: string, value: string) => {
        expect(key).toBe(POD_ACTIVITY_KEY);
        writes += 1;
        hash.set(field, value);
      },
      hmget: async (_key: string, ...fields: string[]) => fields.map(field => hash.get(field) ?? null)
    });
    const record = createActivityRecorder({ redis, now: () => clock });
    record(ALICE);
    record(ALICE);
    clock += 4 * 60_000;
    record(ALICE);
    await new Promise(resolve => setImmediate(resolve));
    expect(writes).toBe(1);
    clock += 60_000;
    record(ALICE);
    await new Promise(resolve => setImmediate(resolve));
    expect(writes).toBe(2);
    await expect(readLastActivity([ALICE, BOB], redis)).resolves.toEqual(new Map([[ALICE, '2026-12-26T12:05:00.000Z']]));
  });

  test('a Redis that is down never reaches the request', async () => {
    const record = createActivityRecorder({ redis: async () => { throw new Error('down'); } });
    expect(() => record(ALICE)).not.toThrow();
    await new Promise(resolve => setImmediate(resolve));
  });
});
