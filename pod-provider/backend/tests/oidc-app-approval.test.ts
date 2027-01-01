/**
 * A Solid-OIDC sign-in with a remembered browser session reaches an app silently only when the person approved that
 * app on their Pod. Before: oidc-provider reused the session and config/oidc.js granted the Solid scopes, so any
 * site that sent the browser to the Pod's authorization endpoint got a code, and from it an ID token naming the
 * person, with nothing shown to them. Now such an app gets the login page, which names it, and needs the person's
 * click; prompt=none gets login_required.
 */
process.env.SEMAPPS_AVAILABLE_LOCALES ||= 'en';
process.env.SEMAPPS_AUTH_RESERVED_USER_NAMES ||= '';
process.env.SEMAPPS_COOKIE_SECRET ||= 'test-only-oidc-app-approval-secret';
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const {
  APP_SIGNIN_FENCE_SECONDS,
  REFRESH_TOKEN_SECONDS,
  SignInCheckUnavailable,
  appNeedsApproval,
  appSignInFenceKey,
  predatesRemoval,
  redirectHost,
  refreshNeedsApproval
} = require('../utils/oidc-app-approval.mts');
const { SolidOidcService } = require('../services/solid/solid-oidc.mts');

jest.setTimeout(60000);

const EXPECTED_SIGN_IN_RUN = {
  first: { prompted: true, appHost: 'paper.example', redeemed: 200 },
  approvedRemembered: { prompted: false, webid: 'https://pod.example/alice' },
  approvedNone: true,
  // Before the fix all three went straight to the app with a code.
  otherNone: 'login_required',
  otherNoClick: { prompted: true, appHost: 'other.example', code: null },
  otherClicked: { prompted: true, redeemed: 200 },
  otherAgain: true,
  otherApproved: false,
  otherRemoved: 'login_required',
  // Renewals. Before: grant_types and offline_access were dropped and the grant lived 30 seconds, so no app could
  // renew a sign-in; prompt=consent was refused outright.
  plainRefreshToken: false,
  // An app that can't renew keeps a year-long ID token; one that renews gets an hour.
  plainIdTokenSeconds: 31536000,
  // A refresh token only for a code exchange with a DPoP proof, and bound to that key.
  consentNoDpopRefreshToken: false,
  consent: { prompted: true, refreshToken: true },
  offlineGrantSeconds: 31536000,
  // Two weeks, replaced with a fresh two weeks once a tenth has passed. Before: a day, replaced only after 70% of it,
  // so a token renewed early expired unreplaced.
  refreshTokenSeconds: 1209600,
  renewed: 200,
  idTokenSeconds: { signIn: 3600, renewed: 3600 },
  renewedKeepsFreshToken: true,
  retriedRenewal: 200,
  renewedLaterReplaces: true,
  renewedTokenSeconds: 1209600,
  renewedAgain: 200,
  renewedWithoutKey: 'invalid_grant',
  renewedWithOtherKey: 'invalid_grant',
  renewedByOtherApp: 'invalid_grant',
  // An outage is refused as one to retry, not as an ended sign-in. Before: invalid_grant, so apps dropped the token.
  renewedDuringOutage: { status: 503, error: 'temporarily_unavailable' },
  renewedAfterOutage: 200,
  spentTokenReused: 'invalid_grant',
  newestAfterReuse: 'invalid_grant',
  // Removed, then registered again: the old sign-ins renew no more; a new one does.
  renewedAfterRemoval: 'invalid_grant',
  renewedAfterReapproval: 'invalid_grant',
  oldCodeAfterReapproval: 400,
  newSignInRenews: 200,
  // Two identities of one person in the same app and browser: signing in to the second leaves the first one renewing.
  identities: {
    signedIn: ['https://pod.example/alice', 'https://pod.example/second'],
    renewed: [200, 200]
  },
  // A replacement that can't be saved: a 500 to retry, and the retry renews. Before: the retry ended the sign-in.
  failedReplacement: { status: 500, error: 'server_error' },
  retryAfterFailedReplacement: 200,
  registryDown: true,
  askedFor: [
    'https://pod.example/alice https://other.example/app',
    'https://pod.example/alice https://paper.example/app',
    'https://pod.example/second https://paper.example/app'
  ]
};

function signInRun(env: Record<string, string | undefined> = {}) {
  const script = path.join(__dirname, 'support', 'oidc-app-approval-run.mts');
  const result = spawnSync(process.execPath, [script], {
    env: { ...process.env, ...env },
    encoding: 'utf8',
    timeout: 45000
  });
  if (result.status !== 0) throw new Error(`run failed:\n${result.stderr}`);
  return JSON.parse(result.stdout.trim().split('\n').pop());
}

// The real Redis store (config/oidc-adapter.js), as on the server, when the run has one; CI's Redis step requires it.
const OIDC_TEST_REDIS_URL = process.env.OIDC_TEST_REDIS_URL;
const testWithRedis = OIDC_TEST_REDIS_URL || process.env.OIDC_TEST_REDIS_REQUIRED === 'true' ? test : test.skip;

testWithRedis('on the Pod\'s own Redis store, sign-ins and renewals end the same', () => {
  if (!OIDC_TEST_REDIS_URL) throw new Error('OIDC_TEST_REDIS_URL is required');
  // Before: a two-week refresh token was refused by the store's one-day limit, and every sign-in or renewal that
  // saved one ended in a bare 500.
  expect(signInRun({ OIDC_RUN_REDIS_URL: OIDC_TEST_REDIS_URL })).toEqual(EXPECTED_SIGN_IN_RUN);
});

test('only approved apps sign in silently; any other app needs the person to continue', () => {
  expect(signInRun({ OIDC_RUN_REDIS_URL: undefined })).toEqual(EXPECTED_SIGN_IN_RUN);
});


describe('appNeedsApproval', () => {
  const WEBID = 'https://pods.example.org/alice';
  const APP = 'https://app.example/app';
  const ctx = (oidc: Record<string, unknown>) => ({ oidc });
  const yes = jest.fn(async () => true);

  beforeEach(() => yes.mockClear());

  test('no session: left to the login check, the registry is not read', async () => {
    expect(await appNeedsApproval(ctx({ session: {}, client: { clientId: APP } }), yes)).toBe(false);
    expect(yes).not.toHaveBeenCalled();
  });

  test('the person just finished the login page for this request', async () => {
    const resumed = ctx({
      session: { accountId: WEBID },
      client: { clientId: APP },
      result: { login: { accountId: WEBID } }
    });
    expect(await appNeedsApproval(resumed, async () => false)).toBe(false);
  });

  test('a remembered session asks unless the app is approved for that account', async () => {
    const remembered = ctx({ session: { accountId: WEBID }, client: { clientId: APP } });
    expect(await appNeedsApproval(remembered, yes)).toBe(false);
    expect(yes).toHaveBeenCalledWith(WEBID, APP);
    expect(await appNeedsApproval(remembered, async () => false)).toBe(true);
    // Only a real true counts.
    expect(await appNeedsApproval(remembered, async () => 'true')).toBe(true);
    expect(await appNeedsApproval(remembered, async () => undefined)).toBe(true);
  });

  test('fails closed', async () => {
    const remembered = ctx({ session: { accountId: WEBID }, client: { clientId: APP } });
    expect(
      await appNeedsApproval(remembered, async () => {
        throw new Error('down');
      })
    ).toBe(true);
    expect(await appNeedsApproval(ctx({ session: { accountId: WEBID } }), yes)).toBe(true);
    expect(await appNeedsApproval(ctx({ session: { accountId: WEBID }, client: { clientId: 7 } }), yes)).toBe(true);
    expect(yes).not.toHaveBeenCalled();
  });
});

describe('refreshNeedsApproval', () => {
  const WEBID = 'https://pods.example.org/alice';
  const APP = 'https://app.example/app';
  const refreshCtx = { oidc: { params: { grant_type: 'refresh_token' }, client: { clientId: APP } } };

  test('only renewals are checked', async () => {
    const no = jest.fn(async () => false);
    const codeCtx = { oidc: { params: { grant_type: 'authorization_code' }, client: { clientId: APP } } };
    expect(await refreshNeedsApproval(codeCtx, WEBID, { clientId: APP }, no)).toBe(false);
    expect(no).not.toHaveBeenCalled();
  });

  test('a sign-in made before the app was last removed renews no more', async () => {
    const yes = async () => true;
    const at = (iat: unknown) => ({ oidc: { ...refreshCtx.oidc, entities: { Grant: { iat } } } });
    const removed = Date.parse('2026-12-27T05:00:00Z');
    const fence = async () => removed;
    expect(await refreshNeedsApproval(at(removed / 1000 - 60), WEBID, { clientId: APP }, yes, fence)).toBe(true);
    expect(await refreshNeedsApproval(at(removed / 1000 + 60), WEBID, { clientId: APP }, yes, fence)).toBe(false);
    // No grant time: refused. Never removed: renews.
    expect(await refreshNeedsApproval(at(undefined), WEBID, { clientId: APP }, yes, fence)).toBe(true);
    expect(await refreshNeedsApproval(at(0), WEBID, { clientId: APP }, yes, async () => undefined)).toBe(false);
    // The fence can't be read: refused, as a request to retry.
    const down = async () => {
      throw new Error('down');
    };
    await expect(refreshNeedsApproval(at(removed / 1000 + 60), WEBID, { clientId: APP }, yes, down)).rejects.toThrow(
      SignInCheckUnavailable
    );
  });

  test('a code exchange during an outage is refused outright: the code is already used up', async () => {
    const codeCtx = {
      oidc: { params: { grant_type: 'authorization_code' }, client: { clientId: APP }, entities: { Grant: { iat: 1 } } }
    };
    const down = async () => {
      throw new Error('down');
    };
    expect(await refreshNeedsApproval(codeCtx, WEBID, { clientId: APP }, async () => true, down)).toBe(true);
  });

  test('a renewal needs the app still approved; an unreadable registry refuses it as one to retry', async () => {
    expect(await refreshNeedsApproval(refreshCtx, WEBID, { clientId: APP }, async () => true)).toBe(false);
    expect(await refreshNeedsApproval(refreshCtx, WEBID, { clientId: APP }, async () => false)).toBe(true);
    const refused = refreshNeedsApproval(refreshCtx, WEBID, { clientId: APP }, async () => {
      throw new Error('down');
    });
    await expect(refused).rejects.toThrow(SignInCheckUnavailable);
    await expect(refused).rejects.toMatchObject({
      status: 503,
      statusCode: 503,
      expose: true,
      error: 'temporarily_unavailable'
    });
    expect(await refreshNeedsApproval(refreshCtx, undefined, { clientId: APP }, async () => true)).toBe(true);
  });
});

describe("an app's removal", () => {
  const WEBID = 'https://pods.example.org/alice';
  const APP = 'https://app.example/app';
  const removed = Date.parse('2026-12-27T05:00:00Z');

  test('predatesRemoval compares whole seconds against the removal, and fails closed', () => {
    expect(predatesRemoval(removed / 1000 - 1, removed)).toBe(true);
    expect(predatesRemoval(removed / 1000, removed)).toBe(true);
    expect(predatesRemoval(removed / 1000 + 1, removed)).toBe(false);
    expect(predatesRemoval(undefined, removed)).toBe(true);
    expect(predatesRemoval(undefined, undefined)).toBe(false);
  });

  test('a code from before the removal is not exchanged, even once the app is registered again', async () => {
    const ctx = (iat: number) => ({
      oidc: { params: { grant_type: 'authorization_code' }, client: { clientId: APP }, entities: { Grant: { iat } } }
    });
    const notYet = async () => false; // codes are exchanged before the first registration
    expect(
      await refreshNeedsApproval(ctx(removed / 1000 - 5), WEBID, { clientId: APP }, notYet, async () => removed)
    ).toBe(true);
    expect(
      await refreshNeedsApproval(ctx(removed / 1000 + 5), WEBID, { clientId: APP }, notYet, async () => removed)
    ).toBe(false);
    expect(await refreshNeedsApproval(ctx(0), WEBID, { clientId: APP }, notYet, async () => undefined)).toBe(false);
  });

  // The Solid-OIDC service's own store, a stand-in Redis.
  function service() {
    const store = new Map<string, { value: string; ex: number }>();
    const redis = {
      get: async (key: string) => store.get(key)?.value ?? null,
      set: async (key: string, value: string, mode: string, ex: number) => {
        expect(mode).toBe('EX');
        store.set(key, { value, ex });
        return 'OK';
      }
    };
    const self: Record<string, unknown> = { dpopRedis: redis };
    for (const [name, method] of Object.entries(SolidOidcService.methods)) {
      self[name] = (method as (...args: unknown[]) => unknown).bind(self);
    }
    const fence = (params: { podOwner: string; appUri: string }) =>
      SolidOidcService.actions.fenceAppSignIns.handler.call(self, { params });
    interface Methods {
      dpopRedis: unknown;
      appSignInFencedAt: (podOwner: string, appUri: string) => Promise<number | undefined>;
      idTokenPredatesRemoval: (payload: { webid?: string; azp?: string; iat?: number }) => Promise<boolean>;
    }
    return { self: self as unknown as Methods, store, fence };
  }

  test("is recorded, and the app's earlier ID tokens work no more", async () => {
    const { self, store, fence } = service();
    const before = { webid: WEBID, azp: APP, iat: Math.floor(Date.now() / 1000) - 60 };
    expect(await self.idTokenPredatesRemoval(before)).toBe(false);
    await fence({ podOwner: WEBID, appUri: APP });
    const kept = store.get(appSignInFenceKey(WEBID, APP));
    expect(kept?.ex).toBe(31536000 + 1209600);
    expect(await self.appSignInFencedAt(WEBID, APP)).toBe(Number(kept?.value));
    expect(await self.idTokenPredatesRemoval(before)).toBe(true);
    // A sign-in after the removal, and other apps, are unaffected.
    expect(await self.idTokenPredatesRemoval({ ...before, iat: Math.floor(Date.now() / 1000) + 2 })).toBe(false);
    expect(await self.idTokenPredatesRemoval({ ...before, azp: 'https://other.example/app' })).toBe(false);
  });

  test('an unreadable store refuses the request with a 503 to retry, not a 401 that ends the sign-in', async () => {
    const { self, store } = service();
    store.set(appSignInFenceKey(WEBID, APP), { value: 'not a time', ex: 1 });
    await expect(self.appSignInFencedAt(WEBID, APP)).rejects.toThrow();
    await expect(self.idTokenPredatesRemoval({ webid: WEBID, azp: APP, iat: 1 })).rejects.toThrow();
    self.dpopRedis = null;
    await expect(self.idTokenPredatesRemoval({ webid: WEBID, azp: APP, iat: 1 })).rejects.toThrow();
    // Through the gateway's own checks.
    for (const action of ['authenticate', 'authorize'] as const) {
      const meta: Record<string, unknown> = {};
      const ctx = {
        params: { req: { headers: { authorization: 'Bearer token' } } },
        meta,
        call: async () => ({ webid: WEBID, azp: APP, iat: 1 })
      };
      await expect(
        (SolidOidcService.actions[action] as (ctx: unknown) => Promise<unknown>).call(self, ctx)
      ).rejects.toMatchObject({ code: 503 });
      expect(meta.webId).toBe('anon');
    }
  });

  test('renewal tokens live as long as the fence assumes', () => {
    const config = require('../config/oidc.js');
    const { ttl } = config({ baseUrl: 'https://pod.example/', cookieSecret: 'x'.repeat(32) }, { alg: 'ES256' });
    expect(ttl.RefreshToken).toBe(REFRESH_TOKEN_SECONDS);
    // The longest ID token (an app that can't renew) and the grant both last a year.
    expect(APP_SIGNIN_FENCE_SECONDS).toBe(config.ID_TOKEN_SECONDS + REFRESH_TOKEN_SECONDS);
    expect(ttl.IdToken({ oidc: { entities: {} } })).toBeLessThanOrEqual(config.ID_TOKEN_SECONDS);
  });

  test('an app that renews gets a one-hour ID token, one that cannot keeps a year', () => {
    const config = require('../config/oidc.js');
    const { ttl } = config({ baseUrl: 'https://pod.example/', cookieSecret: 'x'.repeat(32) }, { alg: 'ES256' });
    // A refresh token comes with the ID token: the code exchange with offline_access, or a renewal.
    expect(ttl.IdToken({ oidc: { entities: { RefreshToken: {} } } })).toBe(3600);
    // No refresh token: apps made with SemApps' sign-in library keep only the ID token and never renew.
    expect(ttl.IdToken({ oidc: { entities: {} } })).toBe(31536000);
    expect(ttl.IdToken(undefined)).toBe(31536000);
  });
});

test('redirectHost names only an http(s) host', () => {
  expect(redirectHost('https://app.example/callback?x=1')).toBe('app.example');
  expect(redirectHost('http://localhost:3000/cb')).toBe('localhost:3000');
  expect(redirectHost('com.example.app:/callback')).toBeUndefined();
  expect(redirectHost('javascript:alert(1)')).toBeUndefined();
  expect(redirectHost('not a url')).toBeUndefined();
  expect(redirectHost(undefined)).toBeUndefined();
  expect(redirectHost('https://' + 'a'.repeat(2100) + '.example/')).toBeUndefined();
});
