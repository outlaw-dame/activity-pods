/**
 * Guards on the account routes SemApps provides. Before: unlimited password guessing on /auth/login,
 * /auth/logout redirecting to any site, /auth/account taking a 1-character password or an unchecked,
 * mixed-case email (and comparing `undefined` when it was left out), and email lookups that missed
 * addresses typed with capitals.
 */
process.env.SEMAPPS_AVAILABLE_LOCALES ||= 'en';
process.env.SEMAPPS_AUTH_RESERVED_USER_NAMES ||= '';
const { AccountRouteGuardsMiddleware, isOwnRedirect } = require('../middlewares/account-route-guards.mts');

const OWN = ['https://app.example.org', 'https://pods.example.org'];

// A ctx.call the middleware made; p holds the call's params, whatever the middleware sends.
interface RecordedCall {
  action: string;
  p: any;
}
type CallImpl = (action: string, params: any) => unknown;
type ActionParams = Record<string, unknown>;

function wrap(actionName: string, { calls = [], callImpl }: { calls?: RecordedCall[]; callImpl?: CallImpl } = {}) {
  const mw = AccountRouteGuardsMiddleware({ ownUrls: OWN, logger: { warn: () => {} } });
  const seen: ActionParams[] = [];
  const handler = mw.localAction(
    (ctx: { params: ActionParams }) => {
      seen.push(ctx.params);
      return 'ran';
    },
    { name: actionName }
  );
  const ctx = (params: ActionParams) => ({
    params,
    meta: { webId: 'https://pods.example.org/alice' },
    call: async (action: string, p: unknown) => {
      calls.push({ action, p });
      return callImpl ? callImpl(action, p) : null;
    }
  });
  return { handler, seen, ctx, calls };
}

describe('isOwnRedirect', () => {
  test('keeps our own origins and refuses every other target', () => {
    expect(isOwnRedirect('https://app.example.org/login?x=1', OWN)).toBe(true);
    expect(isOwnRedirect('https://evil.example.com/', OWN)).toBe(false);
    expect(isOwnRedirect('https://app.example.org.evil.com/', OWN)).toBe(false);
    expect(isOwnRedirect('//evil.example.com', OWN)).toBe(false);
    expect(isOwnRedirect('javascript:alert(1)', OWN)).toBe(false);
    expect(isOwnRedirect(undefined, OWN)).toBe(false);
  });
});

describe('auth.logout', () => {
  test('drops a redirect to another site and keeps our own', async () => {
    const { handler, seen, ctx } = wrap('auth.logout');
    await handler(ctx({ redirectUrl: 'https://evil.example.com/phish' }));
    await handler(ctx({ redirectUrl: 'https://app.example.org/bye' }));
    expect(seen[0]).toEqual({});
    expect(seen[1]).toEqual({ redirectUrl: 'https://app.example.org/bye' });
  });
});

describe('auth.login', () => {
  test('counts each attempt against the lowercased identifier', async () => {
    const calls: RecordedCall[] = [];
    const { handler, ctx } = wrap('auth.login', { calls, callImpl: () => ({ allowed: true }) });
    await handler(ctx({ username: ' Alice@Example.org ', password: 'x' }));
    expect(calls).toHaveLength(1);
    expect(calls[0]!.action).toBe('rate-limiter.check');
    expect(calls[0]!.p.bucket).toBe('login_identifier');
    const again: RecordedCall[] = [];
    const second = wrap('auth.login', { calls: again, callImpl: () => ({ allowed: true }) });
    await second.handler(second.ctx({ username: 'alice@example.org', password: 'x' }));
    expect(again[0]!.p.identifier).toBe(calls[0]!.p.identifier);
  });

  test('refuses with 429 once the limit is reached, before checking the password', async () => {
    const { handler, seen, ctx } = wrap('auth.login', {
      callImpl: () => ({ allowed: false, resetAt: Date.now() + 1000 })
    });
    await expect(handler(ctx({ username: 'alice', password: 'x' }))).rejects.toMatchObject({
      code: 429,
      type: 'RATE_LIMITED'
    });
    expect(seen).toHaveLength(0);
  });

  test('lets the login through when the limiter cannot be reached', async () => {
    const { handler, seen, ctx } = wrap('auth.login', {
      callImpl: () => {
        throw new Error('down');
      }
    });
    await expect(handler(ctx({ username: 'alice', password: 'x' }))).resolves.toBe('ran');
    expect(seen).toHaveLength(1);
  });
});

describe('auth.account.updateAccountSettings', () => {
  test('refuses a new password shorter than 8 characters', async () => {
    const { handler, seen, ctx } = wrap('auth.account.updateAccountSettings');
    await expect(
      handler(ctx({ currentPassword: 'old', newPassword: 'a', email: 'a@example.org' }))
    ).rejects.toMatchObject({ code: 400, type: 'ACCOUNT_SETTINGS_WEAK_PASSWORD' });
    expect(seen).toHaveLength(0);
  });

  test('lowercases and checks the email address', async () => {
    const { handler, seen, ctx } = wrap('auth.account.updateAccountSettings');
    await handler(ctx({ currentPassword: 'old', email: ' Alice@Example.ORG ' }));
    expect(seen[0]!.email).toBe('alice@example.org');
    await expect(handler(ctx({ currentPassword: 'old', email: 'not-an-address' }))).rejects.toMatchObject({
      type: 'ACCOUNT_SETTINGS_INVALID_EMAIL'
    });
  });

  test('keeps the current email when none is sent', async () => {
    const { handler, seen, ctx } = wrap('auth.account.updateAccountSettings', {
      callImpl: (action: string) => (action === 'auth.account.findByWebId' ? { email: 'alice@example.org' } : null)
    });
    await handler(ctx({ currentPassword: 'old', newPassword: 'long enough password' }));
    expect(seen[0]).toEqual({
      currentPassword: 'old',
      newPassword: 'long enough password',
      email: 'alice@example.org'
    });
  });

  const WEBID = 'https://pods.example.org/alice';
  const change = { currentPassword: 'old', newPassword: 'long enough password', email: 'a@example.org' };
  const stored = { webId: WEBID, username: 'alice' };
  function withPassword(outcomes: Record<string, string> = {}): CallImpl {
    return (action, params) => {
      if (outcomes[action]) throw new Error(outcomes[action]);
      if (action === 'auth.account.findByWebId') return stored;
      if (action === 'auth.account.verify') {
        if (params.password !== 'old') throw new Error('account.not-found');
        return stored;
      }
      return null;
    };
  }
  const signOuts = (calls: RecordedCall[]) =>
    calls
      .map(call => call.action)
      .filter(action => !action.startsWith('auth.account.') && action !== 'login-identities.ofLogin');

  test('a new password signs out Solid-OIDC apps before and after, and ATProto apps, and keeps app passwords', async () => {
    const { handler, calls, ctx } = wrap('auth.account.updateAccountSettings', { callImpl: withPassword() });
    await handler(ctx(change));
    expect(signOuts(calls)).toEqual([
      'triplestore.update',
      'triplestore.update',
      'app-passwords-api.revokeAtprotoSessions'
    ]);
    const { query } = calls.find(call => call.action === 'triplestore.update')!.p;
    expect(query).toContain('/_sign-in-fence/');
    expect(query).not.toContain('/_credential-fence/');
  });

  test('a new password signs out the other Pods that the sign-in opens too', async () => {
    const plain = withPassword();
    const { handler, calls, ctx } = wrap('auth.account.updateAccountSettings', {
      callImpl: (action, params) =>
        action === 'login-identities.ofLogin' ? [`${WEBID}-studio`] : plain(action, params)
    });
    await handler(ctx(change));
    const revoked = calls.filter(call => call.action === 'app-passwords-api.revokeAtprotoSessions');
    expect(revoked.map(call => call.p.webId)).toEqual([WEBID, `${WEBID}-studio`]);
    expect(calls.filter(call => call.action === 'triplestore.update')).toHaveLength(4);
  });

  test('keeps the old password when the Pods of the sign-in are not known', async () => {
    const { handler, seen, ctx } = wrap('auth.account.updateAccountSettings', {
      callImpl: withPassword({ 'login-identities.ofLogin': 'down' })
    });
    await expect(handler(ctx(change))).rejects.toMatchObject({ code: 503, type: 'ACCOUNT_SETTINGS_UNAVAILABLE' });
    expect(seen).toHaveLength(0);
  });

  test('keeps the old password when Solid-OIDC apps cannot be signed out', async () => {
    const { handler, seen, ctx } = wrap('auth.account.updateAccountSettings', {
      callImpl: withPassword({ 'triplestore.update': 'refused' })
    });
    await expect(handler(ctx(change))).rejects.toMatchObject({ code: 503, type: 'ACCOUNT_SETTINGS_UNAVAILABLE' });
    expect(seen).toHaveLength(0);
  });

  test('never answers with the password hash or the reset token', async () => {
    const mw = AccountRouteGuardsMiddleware({ ownUrls: OWN });
    const handler = mw.localAction(
      async () => ({ email: 'a@example.org', hashedPassword: '$2b$', resetPasswordToken: 'a' }),
      { name: 'auth.account.updateAccountSettings' }
    );
    const { ctx } = wrap('auth.account.updateAccountSettings');
    await expect(handler(ctx({ currentPassword: 'old', email: 'a@example.org' }))).resolves.toEqual({
      email: 'a@example.org'
    });
  });

  test('logs through the broker when no logger is given', async () => {
    const warn = jest.fn();
    const mw = AccountRouteGuardsMiddleware({ ownUrls: OWN });
    mw.created({ logger: { warn } });
    const handler = mw.localAction(async () => 'ran', { name: 'auth.account.updateAccountSettings' });
    const { ctx } = wrap('auth.account.updateAccountSettings', {
      callImpl: withPassword({ 'app-passwords-api.revokeAtprotoSessions': 'sidecar down' })
    });
    await handler(ctx(change));
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('sidecar down'));
  });

  test('signs nothing out when only the email changes, or the current password is wrong', async () => {
    const { handler, calls, ctx } = wrap('auth.account.updateAccountSettings', { callImpl: withPassword() });
    await handler(ctx({ currentPassword: 'old', email: 'a@example.org' }));
    const refused = AccountRouteGuardsMiddleware({ ownUrls: OWN }).localAction(
      async () => {
        throw new Error('auth.account.invalid_password');
      },
      { name: 'auth.account.updateAccountSettings' }
    );
    await expect(refused(ctx({ ...change, currentPassword: 'no' }))).rejects.toThrow('auth.account.invalid_password');
    expect(signOuts(calls)).toEqual([]);
  });
});

describe('email lookups', () => {
  test.each(['auth.account.findByEmail', 'auth.account.emailExists', 'auth.resetPassword', 'auth.setNewPassword'])(
    '%s gets the address trimmed and lowercased',
    async name => {
      const { handler, seen, ctx } = wrap(name);
      await handler(ctx({ email: ' Alice@Example.org ' }));
      expect(seen[0]!.email).toBe('alice@example.org');
    }
  );
});

describe('auth.account.verify timing', () => {
  const failing = () => {
    throw new Error('account.not-found');
  };
  function verifyWith(exists: boolean, inner: () => unknown = failing) {
    const calls: RecordedCall[] = [];
    const mw = AccountRouteGuardsMiddleware({ ownUrls: OWN, logger: { warn: () => {} } });
    const handler = mw.localAction(inner, { name: 'auth.account.verify' });
    const ctx = (params: ActionParams) => ({
      params,
      meta: {},
      call: async (action: string, p: unknown) => {
        calls.push({ action, p });
        return exists;
      }
    });
    return { handler, ctx, calls };
  }
  // The handlers under test throw Error objects.
  async function timed(fn: () => Promise<unknown>): Promise<{ error: Error | null; ms: number }> {
    const start = process.hrtime.bigint();
    try {
      await fn();
    } catch (error) {
      return { error: error as Error, ms: Number(process.hrtime.bigint() - start) / 1e6 };
    }
    return { error: null, ms: Number(process.hrtime.bigint() - start) / 1e6 };
  }

  test('an unknown username pays a decoy bcrypt comparison and still fails the same way', async () => {
    const { handler, ctx, calls } = verifyWith(false);
    await timed(() => handler(ctx({ username: 'warmup', password: 'x' }))); // the decoy hash is built once
    const { error, ms } = await timed(() => handler(ctx({ username: 'nobody', password: 'guess' })));
    expect(error!.message).toBe('account.not-found');
    expect(calls.at(-1)).toEqual({ action: 'auth.account.usernameExists', p: { username: 'nobody' } });
    expect(ms).toBeGreaterThan(10);
  });

  test('a wrong password for an existing account (bcrypt already ran) adds no second comparison', async () => {
    const { handler, ctx } = verifyWith(true);
    const { error, ms } = await timed(() => handler(ctx({ username: 'alice', password: 'wrong' })));
    expect(error!.message).toBe('account.not-found');
    expect(ms).toBeLessThan(10);
  });

  test('an email login checks the email, and a successful login adds no lookup', async () => {
    const miss = verifyWith(false);
    await timed(() => miss.handler(miss.ctx({ username: 'nobody@example.org', password: 'x' })));
    expect(miss.calls.at(-1)).toEqual({ action: 'auth.account.emailExists', p: { email: 'nobody@example.org' } });
    const ok = verifyWith(true, () => ({ webId: 'https://pods.example.org/alice' }));
    await expect(ok.handler(ok.ctx({ username: 'alice', password: 'right' }))).resolves.toEqual({
      webId: 'https://pods.example.org/alice'
    });
    expect(ok.calls).toHaveLength(0);
  });

  test('other verify errors pass through without a decoy', async () => {
    const { handler, ctx, calls } = verifyWith(false, () => {
      throw new Error('triplestore down');
    });
    await expect(handler(ctx({ username: 'alice', password: 'x' }))).rejects.toThrow('triplestore down');
    expect(calls).toHaveLength(0);
  });
});
