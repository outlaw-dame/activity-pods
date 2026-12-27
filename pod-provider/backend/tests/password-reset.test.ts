/**
 * Password reset by email. Before: SemApps' handler set a new password for any address when the request left
 * the token out (the account had no stored token, so undefined matched undefined), links never expired, and
 * an unknown address got a different answer. These tests fail on that behaviour.
 */
const { createHash } = require('crypto');
const {
  requestPasswordReset,
  completePasswordReset,
  resetMarker,
  REQUEST_LIMIT,
  RESET_TTL_SECONDS
} = require('../utils/password-reset.mts');

const TOKEN = 'a'.repeat(64);
const OTHER_TOKEN = 'b'.repeat(64);
const WEBID = 'https://pods.example.org/alice';
const ACCOUNT = { webId: WEBID, email: 'alice@mail.provider.net', hashedPassword: '$2b$10$old' };
const sha = (v: string) => createHash('sha256').update(v).digest('hex');

/** A small in-memory stand-in for the three Lua scripts. */
function fakeRedis() {
  const store = new Map();
  const ttl = new Map();
  return {
    store,
    ttl,
    async eval(script: string, numKeys: number, key: string, ...args: unknown[]) {
      if (script.includes('INCR')) {
        const count = (store.get(key) || 0) + 1;
        store.set(key, count);
        if (count === 1) ttl.set(key, Number(args[0]));
        return count > Number(args[1]) ? 0 : 1;
      }
      if (script.includes("'SET'")) {
        store.set(key, args[0]);
        ttl.set(key, Number(args[1]));
        return 1;
      }
      if (script.includes("'GET'")) {
        const value = store.has(key) ? store.get(key) : null;
        store.delete(key);
        return value;
      }
      throw new Error('unexpected script');
    }
  };
}

function requestDeps(overrides = {}) {
  const redis = fakeRedis();
  const sent: { account: typeof ACCOUNT; token: string }[] = [];
  const deps = {
    redis: async () => redis,
    findAccount: async (email: string) => (email === 'alice@mail.provider.net' ? ACCOUNT : null),
    issueToken: async () => TOKEN,
    sendEmail: async (account: typeof ACCOUNT, token: string) => sent.push({ account, token }),
    logger: { info: () => {}, warn: () => {} },
    ...overrides
  };
  return { deps, redis, sent };
}

function completeDeps({ stored = TOKEN, marker = resetMarker(ACCOUNT), account = ACCOUNT, overrides = {} } = {}) {
  const redis = fakeRedis();
  if (marker) redis.store.set(`apods:password-reset:token:${sha(TOKEN)}`, marker);
  const calls: unknown[] = [];
  const deps = {
    redis: async () => redis,
    findAccount: async (email: string) =>
      email === 'alice@mail.provider.net' ? { ...account, resetPasswordToken: stored } : null,
    setNewPassword: async (params: unknown) => calls.push(params),
    minPasswordLength: 8,
    ...overrides
  };
  return { deps, redis, calls };
}

describe('requestPasswordReset', () => {
  test('sends a link for a known address and remembers its token for an hour', async () => {
    const { deps, redis, sent } = requestDeps();
    await expect(requestPasswordReset(' alice@mail.provider.net ', deps)).resolves.toEqual({ ok: true });
    expect(sent).toHaveLength(1);
    expect(sent[0]!.token).toBe(TOKEN);
    const key = `apods:password-reset:token:${sha(TOKEN)}`;
    expect(redis.store.get(key)).toBe(resetMarker(ACCOUNT));
    expect(redis.ttl.get(key)).toBe(RESET_TTL_SECONDS);
  });

  test('gives an unknown address the same answer and sends nothing', async () => {
    const { deps, sent } = requestDeps();
    await expect(requestPasswordReset('nobody@mail.provider.net', deps)).resolves.toEqual({ ok: true });
    await expect(requestPasswordReset('not an email', deps)).resolves.toEqual({ ok: true });
    await expect(requestPasswordReset(undefined, deps)).resolves.toEqual({ ok: true });
    expect(sent).toHaveLength(0);
  });

  test('sends nothing to a reserved test address, with the same answer', async () => {
    const { deps, sent } = requestDeps({ findAccount: async () => ({ webId: WEBID }) });
    await expect(requestPasswordReset('oxload1@example.invalid', deps)).resolves.toEqual({ ok: true });
    expect(sent).toHaveLength(0);
  });

  test('gives the same answer when a step fails, such as a fenced account or mail being down', async () => {
    const { deps, sent } = requestDeps({
      issueToken: async () => {
        const error: Error & { type?: string } = new Error('not released');
        error.type = 'ACCOUNT_ENROLLMENT_MUTATION_NOT_RELEASED';
        throw error;
      }
    });
    await expect(requestPasswordReset('alice@mail.provider.net', deps)).resolves.toEqual({ ok: true });
    expect(sent).toHaveLength(0);
  });

  test(`sends at most ${REQUEST_LIMIT} emails per account per hour`, async () => {
    const { deps, sent } = requestDeps();
    for (let i = 0; i < REQUEST_LIMIT + 2; i += 1) await requestPasswordReset('alice@mail.provider.net', deps);
    expect(sent).toHaveLength(REQUEST_LIMIT);
  });
});

describe('completePasswordReset', () => {
  const valid = { email: 'alice@mail.provider.net', token: TOKEN, password: 'correct horse battery' };

  test('sets the new password with the stored token, once', async () => {
    const { deps, calls } = completeDeps();
    await expect(completePasswordReset(valid, deps)).resolves.toEqual({ ok: true });
    expect(calls).toEqual([{ webId: WEBID, token: TOKEN, password: valid.password }]);
    await expect(completePasswordReset(valid, deps)).rejects.toMatchObject({ type: 'PASSWORD_RESET_INVALID' });
    expect(calls).toHaveLength(1);
  });

  test('refuses a request without a token when the account never asked for a reset', async () => {
    const { deps, calls } = completeDeps({ stored: undefined, marker: null });
    await expect(completePasswordReset({ email: valid.email, password: valid.password }, deps)).rejects.toMatchObject({
      type: 'PASSWORD_RESET_INVALID',
      code: 400
    });
    expect(calls).toHaveLength(0);
  });

  test('refuses a token that is not the stored one', async () => {
    const { deps, calls } = completeDeps();
    await expect(completePasswordReset({ ...valid, token: OTHER_TOKEN }, deps)).rejects.toMatchObject({
      type: 'PASSWORD_RESET_INVALID'
    });
    expect(calls).toHaveLength(0);
  });

  test('refuses an expired link (its marker is gone)', async () => {
    const { deps, calls } = completeDeps({ marker: null });
    await expect(completePasswordReset(valid, deps)).rejects.toMatchObject({ type: 'PASSWORD_RESET_INVALID' });
    expect(calls).toHaveLength(0);
  });

  test('refuses a marker issued for another account', async () => {
    const { deps, calls } = completeDeps({
      marker: resetMarker({ ...ACCOUNT, webId: 'https://pods.example.org/mallory' })
    });
    await expect(completePasswordReset(valid, deps)).rejects.toMatchObject({ type: 'PASSWORD_RESET_INVALID' });
    expect(calls).toHaveLength(0);
  });

  test.each([
    ['password', { hashedPassword: '$2b$10$changed' }],
    ['email address', { email: 'alice-old@mail.provider.net' }]
  ])('refuses a link issued before the %s changed', async (_what, then) => {
    const { deps, calls } = completeDeps({ marker: resetMarker({ ...ACCOUNT, ...then }) });
    await expect(completePasswordReset(valid, deps)).rejects.toMatchObject({ type: 'PASSWORD_RESET_INVALID' });
    expect(calls).toHaveLength(0);
  });

  test('gives an unknown address the same refusal as a wrong token', async () => {
    const { deps } = completeDeps();
    await expect(completePasswordReset({ ...valid, email: 'nobody@mail.provider.net' }, deps)).rejects.toMatchObject({
      type: 'PASSWORD_RESET_INVALID'
    });
  });

  test('refuses a short password before looking anything up', async () => {
    let looked = false;
    const { deps } = completeDeps({
      overrides: {
        findAccount: async () => {
          looked = true;
          return null;
        }
      }
    });
    await expect(completePasswordReset({ ...valid, password: 'short' }, deps)).rejects.toMatchObject({
      type: 'PASSWORD_RESET_WEAK_PASSWORD'
    });
    expect(looked).toBe(false);
  });

  test('fails closed when Redis is down', async () => {
    const { deps, calls } = completeDeps({
      overrides: {
        redis: async () => {
          throw new Error('down');
        }
      }
    });
    await expect(completePasswordReset(valid, deps)).rejects.toMatchObject({
      type: 'PASSWORD_RESET_UNAVAILABLE',
      code: 503
    });
    expect(calls).toHaveLength(0);
  });
});
