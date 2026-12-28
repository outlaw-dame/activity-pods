/**
 * Gap 16 of the app permissions review: an ATProto OAuth sign-in through the Pod ends at the owner's password
 * reset or change (utils/oauth-sign-in-fence.mts), and an app can sign itself out the RFC 7009 way.
 */
jest.mock('../config/config', () => ({ BASE_URL: 'https://pods.example' }));
jest.mock('../config/config.js', () => ({ BASE_URL: 'https://pods.example' }));

const { clearSignInFenceCache, oauthSignInEnded } = require('../utils/oauth-sign-in-fence.mts');
const { OauthTokenService } = require('../services/oauth/oauth-token.service.mts');
const { OauthApiService } = require('../services/oauth/oauth-api.service.mts');
const { SignJWT, exportJWK, generateKeyPair } = require('jose');

const WEBID = 'https://pods.example/alice';
const RESET_AT_MS = Date.parse('2026-12-28T12:00:00Z');
const BEFORE = RESET_AT_MS / 1000 - 60;
const AFTER = RESET_AT_MS / 1000 + 60;

type Call = (action: string, params: Record<string, unknown>) => Promise<unknown>;

/** A broker call that answers the fence query and records everything else. */
function broker(fenceAtMs: number | null, extra: Record<string, (params: Record<string, unknown>) => unknown> = {}) {
  const calls: [string, Record<string, unknown>][] = [];
  const call: Call = async (action, params) => {
    calls.push([action, params]);
    if (action === 'triplestore.query') {
      return fenceAtMs === null ? [] : [{ fencedAt: { value: new Date(fenceAtMs).toISOString() } }];
    }
    if (extra[action]) return extra[action](params);
    throw new Error(`unexpected call ${action}`);
  };
  return { call, calls };
}

beforeEach(() => clearSignInFenceCache());

describe('the sign-in fence for ATProto OAuth', () => {
  test('a sign-in at or before the reset has ended; one after it, or with no reset, has not', async () => {
    const { call } = broker(RESET_AT_MS);
    expect(await oauthSignInEnded(call, WEBID, BEFORE)).toBe(true);
    expect(await oauthSignInEnded(call, WEBID, RESET_AT_MS / 1000)).toBe(true);
    expect(await oauthSignInEnded(call, WEBID, AFTER)).toBe(false);
    clearSignInFenceCache();
    expect(await oauthSignInEnded(broker(null).call, WEBID, BEFORE)).toBe(false);
  });

  test('a fresh read ignores a fence cached before the reset', async () => {
    let fenceAtMs = 0;
    const call: Call = async action => {
      if (action !== 'triplestore.query') throw new Error(action);
      return fenceAtMs ? [{ fencedAt: { value: new Date(fenceAtMs).toISOString() } }] : [];
    };
    expect(await oauthSignInEnded(call, WEBID, BEFORE)).toBe(false);
    fenceAtMs = RESET_AT_MS;
    // The cached answer is still the old one for a few seconds; an exchange reads the fence again.
    expect(await oauthSignInEnded(call, WEBID, BEFORE)).toBe(false);
    expect(await oauthSignInEnded(call, WEBID, BEFORE, { fresh: true })).toBe(true);
  });

  test('an unknown sign-in time or account counts as ended; a failed read is thrown', async () => {
    const { call } = broker(RESET_AT_MS);
    expect(await oauthSignInEnded(call, WEBID, undefined)).toBe(true);
    expect(await oauthSignInEnded(call, '', AFTER)).toBe(true);
    clearSignInFenceCache();
    await expect(
      oauthSignInEnded(
        async () => {
          throw new Error('store down');
        },
        WEBID,
        AFTER
      )
    ).rejects.toThrow();
  });
});

type Method = (this: unknown, ...args: unknown[]) => unknown;
const handleRefreshToken = (OauthTokenService.methods as Record<string, Method>).handleRefreshToken as Method;
const introspect = (OauthTokenService.actions.introspectAccessToken as { handler: Method }).handler;

describe('the Pod issuer honours the fence', () => {
  test('a renewal of a sign-in from before the reset is refused and the family revoked', async () => {
    const revoked: unknown[] = [];
    const { call } = broker(RESET_AT_MS, {
      'oauth-refresh-session.rotateRefreshToken': () => ({
        refreshToken: 'next',
        familyId: 'family-1',
        familyCreatedAt: BEFORE,
        did: 'did:plc:alice',
        canonicalAccountId: WEBID,
        clientId: 'https://app.example/c.json',
        scope: 'atproto',
        consentGrantId: 'g'.repeat(32)
      }),
      'oauth-refresh-session.revokeFamily': params => revoked.push(params)
    });
    const service = { issueAccessToken: async () => 'access', settings: { accessTtlSec: 3600 } };
    await expect(
      handleRefreshToken.call(
        service,
        { call },
        { refresh_token: 'old', client_id: 'https://app.example/c.json' },
        'jkt'
      )
    ).rejects.toMatchObject({
      type: 'INVALID_GRANT'
    });
    expect(revoked).toEqual([{ familyId: 'family-1' }]);
  });

  test('a renewal of a sign-in made after the reset goes through', async () => {
    const { call } = broker(RESET_AT_MS, {
      'oauth-refresh-session.rotateRefreshToken': () => ({
        refreshToken: 'next',
        familyId: 'family-2',
        familyCreatedAt: AFTER,
        did: 'did:plc:alice',
        canonicalAccountId: WEBID,
        clientId: 'https://app.example/c.json',
        scope: 'atproto',
        consentGrantId: 'g'.repeat(32)
      })
    });
    const service = { issueAccessToken: async () => 'access', settings: { accessTtlSec: 3600 } };
    await expect(
      handleRefreshToken.call(
        service,
        { call },
        { refresh_token: 'old', client_id: 'https://app.example/c.json' },
        'jkt'
      )
    ).resolves.toMatchObject({
      access_token: 'access',
      refresh_token: 'next'
    });
  });

  test('an access token issued before the reset reads as inactive; one issued after it stays active', async () => {
    const { privateKey, publicKey } = await generateKeyPair('ES256', { extractable: true });
    const publicJwk = { ...(await exportJWK(publicKey)), alg: 'ES256' };
    const issue = (iat: number) =>
      new SignJWT({ scope: 'atproto', client_id: 'c', canonical_account_id: WEBID, consent_grant_id: 'g'.repeat(32) })
        .setProtectedHeader({ alg: 'ES256', typ: 'at+jwt' })
        .setIssuer('https://pods.example')
        .setAudience('https://pods.example')
        .setSubject('did:plc:alice')
        .setIssuedAt(iat)
        .setExpirationTime(iat + 7 * 24 * 3600 * 365)
        .sign(privateKey);
    const { call } = broker(RESET_AT_MS, {
      'jwk.get': () => ({ publicJwk }),
      'oauth-consent.get': () => ({
        revoked: false,
        grantId: 'g'.repeat(32),
        canonicalAccountId: WEBID,
        clientId: 'c',
        scope: 'atproto'
      })
    });
    const service = { settings: { issuer: 'https://pods.example', audience: 'https://pods.example' } };
    expect(await introspect.call(service, { call, params: { token: await issue(BEFORE) } })).toEqual({ active: false });
    expect(await introspect.call(service, { call, params: { token: await issue(AFTER) } })).toMatchObject({
      active: true,
      canonical_account_id: WEBID
    });
  });
});

describe('RFC 7009 sign-out at /oauth/revoke', () => {
  const revoke = OauthApiService.actions.revoke as Method;

  function api(body: Record<string, unknown>, info: { familyId: string; clientId: string } | null) {
    const revokedFamilies: unknown[] = [];
    const ctx = {
      meta: {},
      params: body,
      call: async (action: string, params: Record<string, unknown>) => {
        if (action === 'oauth-refresh-session.introspectRefreshToken') return info;
        if (action === 'oauth-refresh-session.revokeFamily') return revokedFamilies.push(params);
        throw new Error(action);
      }
    };
    const self = {
      noStore: () => undefined,
      body: () => body,
      runSafely: (fn: () => unknown) => fn()
    };
    return { run: () => revoke.call(self, ctx), revokedFamilies };
  }

  test('takes the standard token parameter and ends the family of the app that sent it', async () => {
    const a = api(
      { token: 'r'.repeat(20), client_id: 'https://app.example/c.json' },
      { familyId: 'f1', clientId: 'https://app.example/c.json' }
    );
    await expect(a.run()).resolves.toEqual({ revoked: true });
    expect(a.revokedFamilies).toEqual([{ familyId: 'f1' }]);
  });

  test("ignores another app's token, but still answers the same", async () => {
    const a = api(
      { token: 'r'.repeat(20), client_id: 'https://other.example/c.json' },
      { familyId: 'f1', clientId: 'https://app.example/c.json' }
    );
    await expect(a.run()).resolves.toEqual({ revoked: true });
    expect(a.revokedFamilies).toEqual([]);
  });

  test('still takes refresh_token, and refuses a request with no token', async () => {
    const a = api({ refresh_token: 'r'.repeat(20) }, { familyId: 'f2', clientId: 'x' });
    await a.run();
    expect(a.revokedFamilies).toEqual([{ familyId: 'f2' }]);
    await expect(api({}, null).run()).rejects.toMatchObject({ code: 400 });
  });
});
