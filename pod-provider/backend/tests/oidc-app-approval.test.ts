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
const { appNeedsApproval, redirectHost, refreshNeedsApproval } = require('../utils/oidc-app-approval.mts');

jest.setTimeout(60000);

test('only approved apps sign in silently; any other app needs the person to continue', () => {
  const script = path.join(__dirname, 'support', 'oidc-app-approval-run.mts');
  const result = spawnSync(process.execPath, [script], {
    env: { ...process.env },
    encoding: 'utf8',
    timeout: 45000
  });
  if (result.status !== 0) throw new Error(`run failed:\n${result.stderr}`);
  const out = JSON.parse(result.stdout.trim().split('\n').pop());
  expect(out).toEqual({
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
    // A refresh token only for a code exchange with a DPoP proof, and bound to that key.
    consentNoDpopRefreshToken: false,
    consent: { prompted: true, refreshToken: true },
    offlineGrantSeconds: 31536000,
    renewed: 200,
    renewedAgain: 200,
    renewedWithoutKey: 'invalid_grant',
    renewedWithOtherKey: 'invalid_grant',
    renewedByOtherApp: 'invalid_grant',
    // Removed, then registered again: the old sign-ins renew no more; a new one does.
    renewedAfterRemoval: 'invalid_grant',
    renewedAfterReapproval: 'invalid_grant',
    newSignInRenews: 200,
    registryDown: true,
    askedFor: [
      'https://pod.example/alice https://other.example/app',
      'https://pod.example/alice https://paper.example/app'
    ]
  });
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
    // The fence can't be read: refused.
    const down = async () => {
      throw new Error('down');
    };
    expect(await refreshNeedsApproval(at(removed / 1000 + 60), WEBID, { clientId: APP }, yes, down)).toBe(true);
  });

  test('a renewal needs the app still approved, and fails closed', async () => {
    expect(await refreshNeedsApproval(refreshCtx, WEBID, { clientId: APP }, async () => true)).toBe(false);
    expect(await refreshNeedsApproval(refreshCtx, WEBID, { clientId: APP }, async () => false)).toBe(true);
    expect(
      await refreshNeedsApproval(refreshCtx, WEBID, { clientId: APP }, async () => {
        throw new Error('down');
      })
    ).toBe(true);
    expect(await refreshNeedsApproval(refreshCtx, undefined, { clientId: APP }, async () => true)).toBe(true);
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
