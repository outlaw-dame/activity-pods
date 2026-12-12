/**
 * Guards on the account routes SemApps provides. Before: unlimited password guessing on /auth/login,
 * /auth/logout redirecting to any site, /auth/account taking a 1-character password or an unchecked,
 * mixed-case email (and comparing `undefined` when it was left out), and email lookups that missed
 * addresses typed with capitals.
 */
const { AccountRouteGuardsMiddleware, isOwnRedirect } = require('../middlewares/account-route-guards.mts');

const OWN = ['https://app.example.org', 'https://pods.example.org'];

function wrap(actionName, { calls = [], callImpl } = {}) {
  const mw = AccountRouteGuardsMiddleware({ ownUrls: OWN, logger: { warn: () => {} } });
  const seen = [];
  const handler = mw.localAction(ctx => {
    seen.push(ctx.params);
    return 'ran';
  }, { name: actionName });
  const ctx = params => ({
    params,
    meta: { webId: 'https://pods.example.org/alice' },
    call: async (action, p) => {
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
    const calls = [];
    const { handler, ctx } = wrap('auth.login', { calls, callImpl: () => ({ allowed: true }) });
    await handler(ctx({ username: ' Alice@Example.org ', password: 'x' }));
    expect(calls).toHaveLength(1);
    expect(calls[0].action).toBe('rate-limiter.check');
    expect(calls[0].p.bucket).toBe('login_identifier');
    const again = [];
    const second = wrap('auth.login', { calls: again, callImpl: () => ({ allowed: true }) });
    await second.handler(second.ctx({ username: 'alice@example.org', password: 'x' }));
    expect(again[0].p.identifier).toBe(calls[0].p.identifier);
  });

  test('refuses with 429 once the limit is reached, before checking the password', async () => {
    const { handler, seen, ctx } = wrap('auth.login', { callImpl: () => ({ allowed: false, resetAt: Date.now() + 1000 }) });
    await expect(handler(ctx({ username: 'alice', password: 'x' }))).rejects.toMatchObject({ code: 429, type: 'RATE_LIMITED' });
    expect(seen).toHaveLength(0);
  });

  test('lets the login through when the limiter cannot be reached', async () => {
    const { handler, seen, ctx } = wrap('auth.login', { callImpl: () => { throw new Error('down'); } });
    await expect(handler(ctx({ username: 'alice', password: 'x' }))).resolves.toBe('ran');
    expect(seen).toHaveLength(1);
  });
});

describe('auth.account.updateAccountSettings', () => {
  test('refuses a new password shorter than 8 characters', async () => {
    const { handler, seen, ctx } = wrap('auth.account.updateAccountSettings');
    await expect(handler(ctx({ currentPassword: 'old', newPassword: 'a', email: 'a@example.org' })))
      .rejects.toMatchObject({ code: 400, type: 'ACCOUNT_SETTINGS_WEAK_PASSWORD' });
    expect(seen).toHaveLength(0);
  });

  test('lowercases and checks the email address', async () => {
    const { handler, seen, ctx } = wrap('auth.account.updateAccountSettings');
    await handler(ctx({ currentPassword: 'old', email: ' Alice@Example.ORG ' }));
    expect(seen[0].email).toBe('alice@example.org');
    await expect(handler(ctx({ currentPassword: 'old', email: 'not-an-address' })))
      .rejects.toMatchObject({ type: 'ACCOUNT_SETTINGS_INVALID_EMAIL' });
  });

  test('keeps the current email when none is sent', async () => {
    const { handler, seen, ctx } = wrap('auth.account.updateAccountSettings', {
      callImpl: action => (action === 'auth.account.findByWebId' ? { email: 'alice@example.org' } : null)
    });
    await handler(ctx({ currentPassword: 'old', newPassword: 'long enough password' }));
    expect(seen[0]).toEqual({ currentPassword: 'old', newPassword: 'long enough password', email: 'alice@example.org' });
  });
});

describe('email lookups', () => {
  test.each(['auth.account.findByEmail', 'auth.account.emailExists', 'auth.resetPassword', 'auth.setNewPassword'])(
    '%s gets the address trimmed and lowercased',
    async name => {
      const { handler, seen, ctx } = wrap(name);
      await handler(ctx({ email: ' Alice@Example.org ' }));
      expect(seen[0].email).toBe('alice@example.org');
    }
  );
});
