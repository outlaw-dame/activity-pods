/**
 * A password reset or change ends the owner's Solid-OIDC sign-ins. Before: the provider's browser session, refresh
 * tokens and year-long ID tokens all kept working, so whoever signed in to an app with a stolen password kept
 * access after the owner reset or changed it. Removing a passkey likewise ends the app sign-ins made with it.
 */
process.env.SEMAPPS_AVAILABLE_LOCALES ||= 'en';
process.env.SEMAPPS_AUTH_RESERVED_USER_NAMES ||= '';
process.env.SEMAPPS_COOKIE_SECRET = 'test-only-oidc-passkey-method-secret';
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { OidcTokenFenceMiddleware } = require('../middlewares/oidc-token-fence.mts');
const { amrForPasskey, passkeyOfAmr } = require('../utils/oidc-credential-fence.mts');

jest.setTimeout(60000);

test('a reset ends browser sessions, codes and refresh tokens, and a new login works', () => {
  const script = path.join(__dirname, 'support', 'oidc-credential-fence-run.mjs');
  const result = spawnSync(process.execPath, [script], {
    env: { ...process.env },
    encoding: 'utf8',
    timeout: 45000
  });
  if (result.status !== 0) throw new Error(`run failed:\n${result.stderr}`);
  const out = JSON.parse(result.stdout.trim().split('\n').pop());
  expect(out).toMatchObject({
    firstPrompted: true,
    redeemBefore: 200,
    idTokenAuthTime: 'number',
    refreshBefore: 200,
    rememberedPrompted: false,
    // After the reset.
    refreshAfter: { status: 400, error: 'invalid_grant' },
    codeAfter: { status: 400, error: 'invalid_grant' },
    silentAfter: 'login_required',
    oldSessionRefused: 401,
    // Signed in again with the new password.
    againPrompted: true,
    redeemAgain: 200,
    refreshAgain: 200,
    rememberedAgainPrompted: false,
    // A passkey sign-in, then that passkey removed.
    passkeyAmr: { count: 1, method: 'passkey', differs: true, namesPasskey: false },
    passkeyRemembered: true,
    passkeyRemoved: {
      prompted: 'login_required',
      code: 'invalid_grant',
      refresh: 'invalid_grant',
      passwordBrowserPrompted: false
    },
    passkeyThenPassword: 200,
    // A login completed before a reset and resumed after it.
    heldBackTokens: false
  });
});

describe('OidcTokenFenceMiddleware', () => {
  const WEBID = 'https://pods.example.org/alice';
  const FENCE = Date.parse('2026-12-21T12:00:00.000Z');

  // The verified token jwk.verifyToken hands back (undefined when verification failed).
  interface TokenPayload {
    webid?: string;
    sub?: string;
    iat?: number;
    auth_time?: number;
    amr?: string[];
  }

  // fence: when the account's sign-ins were last ended (0: never), or the error reading it raises.
  function setup({ fence = FENCE, payload }: { fence?: number | Error; payload?: TokenPayload } = {}) {
    const state: { fence: number | Error; now: number; queries: number } = { fence, now: 0, queries: 0 };
    const middleware = OidcTokenFenceMiddleware({ now: () => state.now });
    const broker = {
      call: async () => {
        state.queries += 1;
        if (state.fence instanceof Error) throw state.fence;
        return state.fence ? [{ fencedAt: { value: new Date(state.fence).toISOString() } }] : [];
      }
    };
    const verify = middleware.localAction(async () => payload, { name: 'jwk.verifyToken' });
    const change = (name: string) => middleware.localAction(async () => ({}), { name })({ broker });
    return { state, verify: () => verify({ broker }), change };
  }

  test('refuses a token issued at or before the reset, and one with no issue time', async () => {
    await expect(setup({ payload: { webid: WEBID, iat: FENCE / 1000 - 60 } }).verify()).resolves.toBeUndefined();
    await expect(setup({ payload: { webid: WEBID, iat: FENCE / 1000 } }).verify()).resolves.toBeUndefined();
    await expect(setup({ payload: { webid: WEBID } }).verify()).resolves.toBeUndefined();
  });

  test('judges a token by its sign-in, not by when it was issued', async () => {
    const payload = { webid: WEBID, auth_time: FENCE / 1000 - 60, iat: FENCE / 1000 + 1 };
    await expect(setup({ payload }).verify()).resolves.toBeUndefined();
  });

  test('checks the subject of a token without the webid scope', async () => {
    await expect(setup({ payload: { sub: WEBID, iat: FENCE / 1000 - 60 } }).verify()).resolves.toBeUndefined();
  });

  test('refuses a token from a removed passkey at once, and keeps other tokens', async () => {
    const stored = { active: true };
    const middleware = OidcTokenFenceMiddleware({ now: () => 0 });
    const broker = {
      call: async (action: string, params: unknown) => {
        if (action !== 'passkeys-api.isCredentialActive') return [];
        expect(params).toEqual({ webId: WEBID, cid: 'c'.repeat(64) });
        return stored.active;
      }
    };
    const verify = (amr?: string[]) =>
      middleware.localAction(async () => ({ webid: WEBID, auth_time: 1, ...(amr ? { amr } : {}) }), {
        name: 'jwk.verifyToken'
      })({ broker });
    const amr = amrForPasskey('c'.repeat(64));
    await expect(verify(amr)).resolves.toBeDefined();
    await middleware.localAction(
      async () => {
        stored.active = false;
      },
      { name: 'passkeys-api.deleteCredential' }
    )({ broker });
    await expect(verify(amr)).resolves.toBeUndefined();
    await expect(verify()).resolves.toBeDefined();
  });

  test('refuses a passkey token whose passkey cannot be read', async () => {
    const [sealed] = amrForPasskey('c'.repeat(64));
    const tampered = `${sealed.slice(0, -4)}${sealed.endsWith('AAAA') ? 'BBBB' : 'AAAA'}`;
    for (const method of [tampered, `passkey:${'c'.repeat(64)}`, 'passkey:']) {
      expect(passkeyOfAmr([method])).toBeUndefined();
      await expect(
        setup({ fence: 0, payload: { webid: WEBID, auth_time: 1, amr: [method] } }).verify()
      ).resolves.toBeUndefined();
    }
    const secret = process.env.SEMAPPS_COOKIE_SECRET;
    process.env.SEMAPPS_COOKIE_SECRET = `${secret}-changed`;
    try {
      expect(passkeyOfAmr([sealed])).toBeUndefined();
    } finally {
      process.env.SEMAPPS_COOKIE_SECRET = secret;
    }
    expect(passkeyOfAmr([sealed])).toBe('c'.repeat(64));
  });

  test('does not keep an answer that a password change overtook', async () => {
    const s = setup({ fence: 0, payload: { webid: WEBID, iat: FENCE / 1000 - 60 } });
    const inFlight = s.verify();
    await s.change('auth.account.updateAccountSettings');
    await inFlight;
    s.state.fence = FENCE;
    await expect(s.verify()).resolves.toBeUndefined();
  });

  test('accepts a token issued after the reset, or for an account that never had one', async () => {
    const later = { webid: WEBID, iat: FENCE / 1000 + 1 };
    await expect(setup({ payload: later }).verify()).resolves.toBe(later);
    const old = { webid: WEBID, iat: 1 };
    await expect(setup({ fence: 0, payload: old }).verify()).resolves.toBe(old);
  });

  test('refuses the token when the fence cannot be read', async () => {
    const fence = new Error('malformed answer');
    await expect(setup({ fence, payload: { webid: WEBID, iat: FENCE / 1000 + 1 } }).verify()).resolves.toBeUndefined();
  });

  test.each([
    ['password reset', 'auth.setNewPassword'],
    ['password change', 'auth.account.updateAccountSettings'],
    ['deletion', 'auth.account.setTombstone']
  ])('reads the fence once per few seconds, and again after a %s here', async (_what, action) => {
    const payload = { webid: WEBID, iat: FENCE / 1000 - 60 };
    const s = setup({ fence: 0, payload });
    await s.verify();
    await s.verify();
    expect(s.state.queries).toBe(1);
    s.state.fence = FENCE;
    await s.change(action);
    await expect(s.verify()).resolves.toBeUndefined();
    expect(s.state.queries).toBe(2);
    s.state.now += 15_000;
    await s.verify();
    expect(s.state.queries).toBe(3);
  });

  test('leaves a failed verification and other actions alone', async () => {
    const s = setup({ payload: undefined });
    await expect(s.verify()).resolves.toBeUndefined();
    expect(s.state.queries).toBe(0);
    const next = () => {};
    expect(OidcTokenFenceMiddleware().localAction(next, { name: 'jwk.get' })).toBe(next);
  });
});
