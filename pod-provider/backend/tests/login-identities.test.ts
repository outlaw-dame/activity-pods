'use strict';

// Several identities under one sign-in: who may open which Pod, and what ends it.

jest.mock('../config/config', () => ({ BASE_URL: 'https://pod.example/' }));
const {
  LoginIdentitiesService,
  mostIdentities
}: typeof import('../services/login-identities.service.mts') = require('../services/login-identities.service.mts');
const {
  LoginIdentitiesStore
}: typeof import('../utils/login-identities-store.mts') = require('../utils/login-identities-store.mts');
const {
  mailboxOf,
  podsOfSignIn
}: typeof import('../utils/login-of-identity.mts') = require('../utils/login-of-identity.mts');
const {
  SessionLifetimeMiddleware
}: typeof import('../middlewares/session-lifetime.mts') = require('../middlewares/session-lifetime.mts');

const MAIN = 'https://pod.example/alice';
const STUDIO = 'https://pod.example/studio';
const BOB = 'https://pod.example/bob';
const now = () => Math.floor(Date.now() / 1000);

interface Row {
  identity: string;
  login: string;
  state: string;
  own_sign_in: boolean;
  request?: string | null;
  over?: boolean;
}

/** The store over an array, with the same answers as the SQL. */
function memoryStore() {
  const rows: Row[] = [];
  const ready = (row: Row) => row.state === 'ready';
  return {
    rows,
    ensureSchema: async () => undefined,
    ofLogin: async (login: string) => rows.filter(row => ready(row) && row.login === login),
    find: async (identity: string) => rows.find(row => ready(row) && row.identity === identity) ?? null,
    add: async (
      login: string,
      identity: string,
      most: number,
      row: { state: string; ownSignIn: boolean; request?: string }
    ) => {
      const near = rows.filter(
        one => [login, identity].includes(one.identity) || [login, identity].includes(one.login)
      );
      if (near.some(one => one.identity === login || one.identity === identity || one.login === identity))
        return 'taken';
      if (near.length + 1 >= most) return 'full';
      rows.push({ identity, login, state: row.state, own_sign_in: row.ownSignIn, request: row.request ?? null });
      return 'added';
    },
    // Every one counts as old enough to look at.
    unfinished: async (login: string | null) =>
      rows.filter(row => !ready(row) && (login === null || row.login === login)).map(row => ({ over: false, ...row })),
    ready: async (_login: string, identity: string) => {
      const row = rows.find(one => one.identity === identity);
      if (row) row.state = 'ready';
      return Boolean(row);
    },
    remove: async (_login: string, identity: string) => {
      const at = rows.findIndex(one => one.identity === identity);
      if (at >= 0) rows.splice(at, 1);
    },
    forget: async (account: string) => {
      for (let at = rows.length - 1; at >= 0; at -= 1) {
        if ([rows[at]!.identity, rows[at]!.login].includes(account)) rows.splice(at, 1);
      }
    }
  };
}

/** The service with the real session middleware over a signer that only keeps what it signed. */
function setUp({ most = 5, signup }: { most?: number; signup?: (params: any) => Promise<any> } = {}) {
  const store = memoryStore();
  const accounts = new Map<string, any>(
    [
      { webId: MAIN, username: 'alice', email: 'alice@example.org', hashedPassword: 'one' },
      { webId: BOB, username: 'bob', email: 'bob@example.org', hashedPassword: 'two' }
    ].map(account => [account.webId, { '@id': `urn:${account.username}`, ...account }])
  );
  const signed = new Map<string, any>();
  const passkeys = new Set<string>();
  const calls: [string, any][] = [];
  /** Actions that fail. */
  const down = new Set<string>();
  const middleware = SessionLifetimeMiddleware({ cacheMs: 0 }) as any;
  const plain: Record<string, (ctx: any) => unknown> = {
    'auth.jwt.generateServerSignedToken': ctx => {
      const token = `token-${signed.size + 1}`;
      signed.set(token, { iat: now(), ...ctx.params.payload });
      return token;
    },
    'auth.jwt.verifyServerSignedToken': ctx => signed.get(ctx.params.token) ?? false,
    'auth.account.findByWebId': ctx => accounts.get(ctx.params.webId) ?? null,
    'auth.account.findByEmail': ctx => [...accounts.values()].find(one => one.email === ctx.params.email) ?? null,
    'auth.account.usernameExists': ctx => [...accounts.values()].some(one => one.username === ctx.params.username),
    'auth.account.setPassword': ctx => {
      accounts.get(ctx.params.webId).hashedPassword = `hash of ${ctx.params.password}`;
    },
    'auth.account.update': ctx => {
      Object.assign(
        [...accounts.values()].find(one => one['@id'] === ctx.params['@id']),
        ctx.params
      );
    },
    'passkeys-api.isCredentialActive': ctx => passkeys.has(`${ctx.params.webId} ${ctx.params.cid}`),
    'rate-limiter.check': () => ({ allowed: true }),
    'auth.signupIdentity': ctx =>
      signup
        ? signup(ctx.params)
        : (() => {
            const webId = `https://pod.example/${ctx.params.username}`;
            accounts.set(webId, {
              '@id': `urn:${ctx.params.username}`,
              webId,
              username: ctx.params.username,
              hashedPassword: 'random',
              identityRequest: ctx.params.request
            });
            return { webId };
          })()
  };
  const service: any = {
    settings: { pgUrl: 'x', most },
    store,
    broker: { call: (name: string, params: any) => call(name, params) },
    tables: null,
    logger: { info() {}, warn() {}, error() {} },
    ...LoginIdentitiesService.methods
  };
  const actions = LoginIdentitiesService.actions as Record<string, any>;
  const call = async (name: string, params: any = {}, opts: any = {}): Promise<any> => {
    calls.push([name, params]);
    if (down.has(name)) throw new Error('down');
    const [, own] = name.match(/^login-identities\.(.+)$/) ?? [];
    const handler = own ? (ctx: any) => (actions[own].handler ?? actions[own]).call(service, ctx) : plain[name];
    if (!handler) return undefined;
    const ctx = { params, meta: opts.meta ?? {}, call, broker: { call } };
    return middleware.localAction(handler, { name })(ctx);
  };
  const as =
    (token: string) =>
    (name: string, params: any = {}) =>
      call(`login-identities.${name}`, params, { meta: { $headers: { authorization: `Bearer ${token}` } } });
  const signIn = (webId: string, more = {}) =>
    call('auth.jwt.generateServerSignedToken', { payload: { webId, ...more } });
  const open = (token: string) => call('auth.jwt.verifyServerSignedToken', { token });
  return { store, accounts, signed, passkeys, calls, down, call, as, signIn, open };
}

describe('adding and switching', () => {
  test('a new identity is a Pod of its own, opened by the main one', async () => {
    const { as, signIn, open, signed } = setUp();
    const main = await signIn(MAIN);
    expect(await as(main)('create', { username: ' Studio ' })).toEqual({ webId: STUDIO, username: 'studio' });
    expect((await as(main)('list')).identities.map((one: any) => [one.username, one.main])).toEqual([
      ['alice', true],
      ['studio', false]
    ]);

    const { token } = await as(main)('switch', { webId: STUDIO });
    expect(await open(token)).toMatchObject({ webId: STUDIO, iat: signed.get(main).iat, exp: signed.get(main).exp });
    // Nothing in it says whose it is, and nothing is told to it.
    expect(JSON.stringify(signed.get(token))).not.toContain('alice');
    expect(JSON.stringify(await as(token)('list'))).not.toContain('alice');
  });

  test('a session of another identity opens nothing else', async () => {
    const { as, signIn } = setUp();
    const main = await signIn(MAIN);
    await as(main)('create', { username: 'studio' });
    await as(main)('create', { username: 'third' });
    const { token } = await as(main)('switch', { webId: STUDIO });
    for (const [name, params] of [
      ['switch', { webId: 'https://pod.example/third' }],
      ['switch', { webId: MAIN }],
      ['create', { username: 'fourth' }],
      ['separate', { webId: 'https://pod.example/third', email: 'x@example.org', password: 'longenough' }]
    ] as const) {
      await expect(as(token)(name, params)).rejects.toMatchObject({ type: 'IDENTITY_NOT_MAIN' });
    }
    await expect(as(await signIn(BOB))('switch', { webId: STUDIO })).rejects.toMatchObject({
      type: 'IDENTITY_NOT_FOUND'
    });
    await expect(as(main)('switch', { webId: BOB })).rejects.toMatchObject({ type: 'IDENTITY_NOT_FOUND' });
  });

  test('no caller can name a sign-in that is not the one', async () => {
    const { signIn, as, open, signed } = setUp();
    await expect(signIn(MAIN, { login: BOB })).rejects.toMatchObject({ type: 'SESSION_ACCOUNT_MISSING' });
    await as(await signIn(MAIN))('create', { username: 'studio' });
    await expect(signIn(STUDIO, { login: BOB })).rejects.toBeDefined();
    expect(signed.get(await signIn(MAIN, { lsv: 'A'.repeat(22) })).lsv).toBeUndefined();
    expect(await open('token-unknown')).toBe(false);
  });

  test('needs a recent sign-in, room, and a name that is free', async () => {
    const { as, signIn } = setUp({ most: 2 });
    const old = await signIn(MAIN, { iat: now() - 3600 });
    await expect(as(old)('create', { username: 'studio' })).rejects.toMatchObject({ type: 'RECENT_SIGN_IN_REQUIRED' });
    const main = await signIn(MAIN);
    await expect(as(main)('create', { username: 'bob' })).rejects.toMatchObject({ type: 'IDENTITY_NAME_TAKEN' });
    await expect(as(main)('create', { username: '../x' })).rejects.toMatchObject({ type: 'IDENTITY_NAME_INVALID' });
    await as(main)('create', { username: 'studio' });
    await expect(as(main)('create', { username: 'third' })).rejects.toMatchObject({ type: 'IDENTITIES_FULL' });
    // Switching is not a new sign-in.
    const { token } = await as(old)('switch', { webId: STUDIO });
    await expect(as(token)('list')).resolves.toMatchObject({ main: false, ownSignIn: false });
  });

  test.each([
    ['gone', false, 0],
    ['there all the same', true, 1]
  ])('when making the Pod fails and it is %s', async (_what, accountLeft, kept) => {
    const { as, signIn, store } = setUp({
      signup: async () => {
        throw Object.assign(new Error('no'), { data: { accountLeft } });
      }
    });
    await expect(as(await signIn(MAIN))('create', { username: 'studio' })).rejects.toThrow('no');
    expect(await store.ofLogin(MAIN)).toHaveLength(kept);
    expect(store.rows).toHaveLength(kept);
  });
});

describe('when the server stopped while a Pod was being made', () => {
  const half = (request: string, over = false) => ({
    identity: STUDIO,
    login: MAIN,
    state: 'making',
    own_sign_in: false,
    request,
    over
  });

  test('a Pod that is there is put on the list', async () => {
    const { as, signIn, store, accounts } = setUp();
    store.rows.push(half('mark'));
    accounts.set(STUDIO, { '@id': 'urn:studio', webId: STUDIO, username: 'studio', identityRequest: 'mark' });
    expect((await as(await signIn(MAIN))('list')).identities).toHaveLength(2);
  });

  test("someone else's Pod of that name is not", async () => {
    const { as, signIn, store, accounts } = setUp();
    store.rows.push(half('mark'));
    accounts.set(STUDIO, { '@id': 'urn:studio', webId: STUDIO, username: 'studio', email: 's@example.org' });
    expect((await as(await signIn(MAIN))('list')).identities).toHaveLength(1);
    expect(store.rows).toHaveLength(0);
  });

  test('one that never came to be is forgotten only when nothing can still be making it', async () => {
    const { as, signIn, store } = setUp();
    const main = await signIn(MAIN);
    store.rows.push(half('mark'));
    await as(main)('list');
    expect(store.rows).toHaveLength(1);
    store.rows[0]!.over = true;
    await as(main)('create', { username: 'studio' });
    expect(await store.find(STUDIO)).toBeTruthy();
  });
});

describe('what ends a switched session', () => {
  const switched = async (more = {}) => {
    const all = setUp();
    const main = await all.signIn(MAIN, more);
    await all.as(main)('create', { username: 'studio' });
    const { token } = await all.as(main)('switch', { webId: STUDIO });
    return { ...all, main, token };
  };

  test('a new password of the main one', async () => {
    const { accounts, open, token } = await switched();
    expect(await open(token)).toBeTruthy();
    accounts.get(MAIN).hashedPassword = 'changed';
    expect(await open(token)).toBe(false);
  });

  test('the passkey it began with', async () => {
    const cid = 'a'.repeat(64);
    const all = setUp();
    all.passkeys.add(`${MAIN} ${cid}`);
    const main = await all.signIn(MAIN, { cid });
    await all.as(main)('create', { username: 'studio' });
    const { token } = await all.as(main)('switch', { webId: STUDIO });
    expect(await all.open(token)).toBeTruthy();
    all.passkeys.clear();
    expect(await all.open(token)).toBe(false);
  });

  test('a sign-in of its own, which then opens it', async () => {
    const { as, main, token, open, accounts, signIn } = await switched();
    await expect(
      as(main)('separate', { webId: STUDIO, email: 'BOB@example.org', password: 'longenough' })
    ).rejects.toMatchObject({ type: 'IDENTITY_EMAIL_TAKEN' });
    await expect(
      as(main)('separate', { webId: STUDIO, email: 'studio@example.org', password: 'short' })
    ).rejects.toMatchObject({ type: 'IDENTITY_PASSWORD_WEAK' });
    expect(await open(token)).toBeTruthy();
    await as(main)('separate', { webId: STUDIO, email: 'Studio@example.org', password: 'longenough' });
    expect(accounts.get(STUDIO)).toMatchObject({ email: 'studio@example.org', hashedPassword: 'hash of longenough' });
    expect(await open(token)).toBe(false);
    await expect(as(main)('switch', { webId: STUDIO })).rejects.toMatchObject({ type: 'IDENTITY_NOT_FOUND' });
    expect(await as(await signIn(STUDIO))('list')).toMatchObject({ main: true });
  });
});

describe('bringing in a Pod that exists', () => {
  test('takes a recent sign-in to it, and it keeps its own', async () => {
    const { as, signIn, accounts, open, calls, down } = setUp();
    const main = await signIn(MAIN);
    await expect(as(main)('bring', { token: 'nothing' })).rejects.toMatchObject({ type: 'IDENTITY_NOT_PROVEN' });
    await expect(as(main)('bring', { token: main })).rejects.toMatchObject({ type: 'IDENTITY_NOT_PROVEN' });
    await expect(as(main)('bring', { token: await signIn(BOB, { iat: now() - 3600 }) })).rejects.toMatchObject({
      type: 'RECENT_SIGN_IN_REQUIRED'
    });
    await as(main)('bring', { token: await signIn(BOB) });
    const { token } = await as(main)('switch', { webId: BOB });
    expect(await open(token)).toBeTruthy();
    // Its own sign-in opens it alone.
    await expect(as(await signIn(BOB))('switch', { webId: MAIN })).rejects.toMatchObject({ type: 'IDENTITY_NOT_MAIN' });
    down.add('app-passwords-api.revokeAtprotoSessions');
    await expect(as(main)('separate', { webId: BOB })).rejects.toMatchObject({ type: 'IDENTITY_APPS_SIGNED_IN' });
    expect(await open(token)).toBeTruthy();
    down.clear();
    calls.length = 0;
    await as(main)('separate', { webId: BOB });
    // Apps opened with the shared sign-in end too.
    expect(calls.filter(([name]) => /^(triplestore|app-passwords)/.test(name)).map(([name]) => name)).toEqual([
      'triplestore.update',
      'app-passwords-api.revokeAtprotoSessions'
    ]);
    expect(await open(token)).toBe(false);
    expect(accounts.get(BOB)).toMatchObject({ email: 'bob@example.org', hashedPassword: 'two' });
  });

  test('not one that opens others, nor one under another sign-in', async () => {
    const { as, signIn } = setUp();
    const [main, bob] = [await signIn(MAIN), await signIn(BOB)];
    await as(bob)('create', { username: 'studio' });
    await expect(as(main)('bring', { token: bob })).rejects.toMatchObject({ type: 'IDENTITY_TAKEN' });
    const { token } = await as(bob)('switch', { webId: STUDIO });
    await expect(as(main)('bring', { token })).rejects.toMatchObject({ type: 'IDENTITY_NOT_PROVEN' });
  });
});

describe('for the rest of the server', () => {
  test('a reset covers every Pod of the sign-in, and mail goes to its mailbox', async () => {
    const { as, signIn, call, accounts } = setUp();
    await as(await signIn(MAIN))('create', { username: 'studio' });
    const ctx = { call };
    expect(await podsOfSignIn(ctx, MAIN)).toEqual([MAIN, STUDIO]);
    expect(await podsOfSignIn(ctx, STUDIO)).toEqual([STUDIO]);
    expect(await mailboxOf(ctx, STUDIO, accounts.get(STUDIO))).toEqual({ to: 'alice@example.org', about: 'studio' });
    expect(await mailboxOf(ctx, MAIN, accounts.get(MAIN))).toEqual({ to: 'alice@example.org', about: null });
    await expect(call('login-identities.refuseWhileOpeningOthers', { webId: MAIN })).rejects.toMatchObject({
      type: 'ACCOUNT_HAS_IDENTITIES'
    });
    await call('login-identities.forgetAccount', { webId: STUDIO });
    await call('login-identities.refuseWhileOpeningOthers', { webId: MAIN });
    expect(await podsOfSignIn(ctx, MAIN)).toEqual([MAIN]);
  });

  test('the limit', () => {
    expect([undefined, '', '1', '12', '0', 'many', '1000'].map(mostIdentities)).toEqual([5, 5, 1, 12, 5, 5, 5]);
  });

  test('the store looks again inside its lock before it adds', async () => {
    const answers = [
      [],
      [{ identity: STUDIO, login: BOB }],
      Array.from({ length: 4 }, (_, n) => ({ identity: `i${n}`, login: MAIN }))
    ];
    const given: unknown[] = [];
    for (const rows of answers) {
      const asked: string[] = [];
      const client = {
        query: async (sql: string) => {
          asked.push(sql.trim().split(/\s+/)[0]!);
          return { rows: /^SELECT identity/.test(sql) ? rows : [], rowCount: 0 };
        },
        release() {}
      };
      const store = new LoginIdentitiesStore({ connect: async () => client, query: client.query } as never);
      given.push(await store.add(MAIN, STUDIO, 5, { state: 'ready', ownSignIn: false }), asked.join(' '));
    }
    expect(given).toEqual([
      'added',
      'BEGIN SELECT SELECT INSERT COMMIT',
      'taken',
      'BEGIN SELECT SELECT COMMIT',
      'full',
      'BEGIN SELECT SELECT COMMIT'
    ]);
  });
});
