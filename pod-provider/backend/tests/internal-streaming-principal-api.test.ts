const crypto = require('crypto');

jest.mock('../config/config.js', () => ({ BASE_URL: 'https://example.com/' }));
const { paperAppAccess } = require('../candidates/local-paper-app-access.js');
jest.mock('../candidates/local-paper-app-access.js', () => ({
  paperAppAccess: jest.fn(async () => true)
}));
const {
  InternalStreamingPrincipalApiService: serviceDefinition
} = require('../services/internal-streaming-principal-api.service.mts');

function createService(overrides = {}) {
  return {
    settings: {
      baseUrl: serviceDefinition.settings.baseUrl,
      auth: {
        bearerToken: 'internal-token',
        oauthSessionCookieName: 'oauth_session',
        oauthSessionSecret: 'oauth-secret',
        cookieResolverAction: '',
        tokenCookieNames: ['access_token', 'token', 'jwt', 'id_token']
      }
    },
    logger: {
      info: jest.fn(),
      warn: jest.fn(),
      error: jest.fn()
    },
    ...serviceDefinition.methods,
    ...overrides
  };
}

function buildOauthSessionCookie(service: ReturnType<typeof createService>, webId: string) {
  const exp = Math.floor(Date.now() / 1000) + 3600;
  const payload = Buffer.from(JSON.stringify({ webId, exp }), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', service.settings.auth.oauthSessionSecret)
    .update(payload, 'utf8')
    .digest('base64url');
  return `oauth_session=${encodeURIComponent(`${payload}.${sig}`)}`;
}

describe('internal-streaming-principal-api', () => {
  const ALICE = 'https://example.com/users/alice';
  const APP = 'https://app.example/app';
  const answering = (answers: Record<string, unknown>) =>
    jest.fn(async (action, params) => {
      const answer = answers[action];
      if (answer instanceof Error) throw answer;
      return typeof answer === 'function' ? answer(params) : answer;
    });

  test('resolves principal from a forwarded session token, verified', async () => {
    const service = createService();
    const ctx = {
      params: { authorization: 'Bearer user-token' },
      meta: {},
      call: answering({
        'auth.jwt.decodeToken': { webId: ALICE },
        'auth.jwt.verifyServerSignedToken': { webId: ALICE }
      })
    };

    const result = await serviceDefinition.actions.resolvePrincipal.call(service, ctx);

    expect(result).toEqual({ principal: ALICE, auth_type: 'bearer' });
    expect(ctx.call).toHaveBeenCalledWith('auth.jwt.verifyServerSignedToken', { token: 'user-token' });
  });

  test('a token that does not verify names nobody, whatever it claims', async () => {
    const service = createService();
    const ctx = {
      params: { authorization: 'Bearer forged' },
      meta: {},
      call: answering({
        'auth.jwt.decodeToken': { webId: ALICE },
        'auth.jwt.verifyServerSignedToken': new Error('invalid signature')
      })
    };
    await expect(serviceDefinition.actions.resolvePrincipal.call(service, ctx)).rejects.toMatchObject({ code: 401 });
  });

  test('a forged token in a cookie names nobody either', async () => {
    const service = createService();
    const ctx = {
      params: { cookie: 'access_token=forged' },
      meta: {},
      call: answering({
        'auth.jwt.decodeToken': { webId: ALICE },
        'auth.jwt.verifyServerSignedToken': new Error('invalid signature')
      })
    };
    await expect(serviceDefinition.actions.resolvePrincipal.call(service, ctx)).rejects.toMatchObject({ code: 401 });
  });

  test('an app token gives the user only while the app is registered and holds apods:ReadInbox', async () => {
    const app = (rights: string[]) =>
      answering({
        'auth.jwt.decodeToken': { azp: APP, webid: ALICE },
        'jwk.verifyToken': { azp: APP, webid: ALICE },
        'app-registrations.isRegistered': true,
        'access-authorizations.getSpecialRights': rights
      });
    const allowed = { params: { authorization: 'Bearer app-token' }, meta: {}, call: app(['apods:ReadInbox']) };
    await expect(serviceDefinition.actions.resolvePrincipal.call(createService(), allowed)).resolves.toEqual({
      principal: ALICE,
      auth_type: 'bearer'
    });
    // The issuer goes to the admission check as solid-oidc gives it, trailing slash kept.
    expect(paperAppAccess).toHaveBeenCalledWith(undefined, ALICE, APP, 'https://example.com/');
    const without = { params: { authorization: 'Bearer app-token' }, meta: {}, call: app([]) };
    await expect(serviceDefinition.actions.resolvePrincipal.call(createService(), without)).rejects.toMatchObject({
      code: 401
    });
    const unverified = {
      params: { authorization: 'Bearer app-token' },
      meta: {},
      call: answering({ 'auth.jwt.decodeToken': { azp: APP, webid: ALICE }, 'jwk.verifyToken': null })
    };
    await expect(serviceDefinition.actions.resolvePrincipal.call(createService(), unverified)).rejects.toMatchObject({
      code: 401
    });
  });

  test('a Pod-signed token that is not an app ID token (scope, client_id or purpose) names nobody', async () => {
    for (const extra of [
      { scope: 'atproto' },
      { scp: ['atproto'] },
      { client_id: APP },
      { purpose: 'owner-session' }
    ]) {
      const ctx = {
        params: { authorization: 'Bearer other-token' },
        meta: {},
        call: answering({
          'auth.jwt.decodeToken': { azp: APP, webid: ALICE, ...extra },
          'jwk.verifyToken': { azp: APP, webid: ALICE, ...extra },
          'app-registrations.isRegistered': true,
          'access-authorizations.getSpecialRights': ['apods:ReadInbox']
        })
      };
      await expect(serviceDefinition.actions.resolvePrincipal.call(createService(), ctx)).rejects.toMatchObject({
        code: 401
      });
    }
  });

  test("an app token bound to a key needs the stream request's forwarded DPoP proof", async () => {
    const JKT = 'A'.repeat(43);
    const checked: Record<string, unknown>[] = [];
    const app = (proofValid: boolean) => {
      const base = answering({
        'auth.jwt.decodeToken': { azp: APP, webid: ALICE },
        'jwk.verifyToken': { azp: APP, webid: ALICE, cnf: { jkt: JKT } },
        'app-registrations.isRegistered': true,
        'access-authorizations.getSpecialRights': ['apods:ReadInbox']
      });
      return async (action: string, params: Record<string, unknown>) => {
        if (action === 'solid-oidc.verifyForwardedDpop') {
          checked.push(params);
          return proofValid;
        }
        return base(action, params);
      };
    };
    const forwarded = {
      authorization: 'DPoP app-token',
      dpop: 'proof',
      method: 'POST',
      url: 'https://sidecar.example/streaming/control'
    };
    const proven = { params: forwarded, meta: {}, call: app(true) };
    await expect(serviceDefinition.actions.resolvePrincipal.call(createService(), proven)).resolves.toEqual({
      principal: ALICE,
      auth_type: 'bearer'
    });
    expect(checked).toEqual([
      { token: 'app-token', proof: 'proof', method: 'POST', url: 'https://sidecar.example/streaming/control' }
    ]);
    // A bad proof, or none forwarded at all, refuses the stream.
    const bad = { params: forwarded, meta: {}, call: app(false) };
    await expect(serviceDefinition.actions.resolvePrincipal.call(createService(), bad)).rejects.toMatchObject({
      code: 401
    });
    const missing = { params: { authorization: 'DPoP app-token' }, meta: {}, call: app(true) };
    await expect(serviceDefinition.actions.resolvePrincipal.call(createService(), missing)).rejects.toMatchObject({
      code: 401
    });
    expect(checked).toHaveLength(2);
  });

  test('resolves principal from the oauth session cookie', async () => {
    const service = createService();
    const ctx = {
      params: {
        cookie: buildOauthSessionCookie(service, 'https://example.com/users/alice')
      },
      meta: {},
      call: jest.fn()
    };

    const result = await serviceDefinition.actions.resolvePrincipal.call(service, ctx);

    expect(result).toEqual({
      principal: 'https://example.com/users/alice',
      auth_type: 'cookie'
    });
    expect(ctx.call).not.toHaveBeenCalled();
  });

  test('rejects when no forwarded auth context can be resolved', async () => {
    const service = createService();
    const ctx = {
      params: {},
      meta: {},
      call: jest.fn()
    };

    await expect(serviceDefinition.actions.resolvePrincipal.call(service, ctx)).rejects.toMatchObject({
      code: 401,
      type: 'LOGIN_REQUIRED'
    });
  });
});
