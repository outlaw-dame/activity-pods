// Proofs where supported (utils/solid-dpop-policy.mts): an app token bound to the app's key (cnf.jkt) works only with
// a valid DPoP proof from that key, in both gateway hooks; an unbound token keeps working as a bearer token, so apps
// made with SemApps' sign-in library, which send no proofs, are not locked out.
jest.mock('../config/config', () => ({
  BASE_URL: 'https://provider.example',
  FRONTEND_URL: 'https://provider.example',
  REDIS_OIDC_PROVIDER_URL: 'redis://127.0.0.1:6379',
  COOKIE_SECRET: 'test-only-solid-oidc-cookie-signing-key'
}));
const { SolidOidcService } = require('../services/solid/solid-oidc.mts');
const { solidDpopMode, solidDpopRequired, isKeyBound } = require('../utils/solid-dpop-policy.mts');

const APP = 'https://memory.example/app';
const JKT = 'A'.repeat(43);
const bound = { webid: 'https://pods.example/alice', azp: APP, cnf: { jkt: JKT } };
const unbound = { webid: 'https://pods.example/alice', azp: APP };

afterEach(() => {
  delete process.env.APODS_SOLID_OIDC_DPOP_ENFORCE_ENABLED;
  delete process.env.APODS_SOLID_OIDC_DPOP_BOUND_ENFORCE;
});

describe('policy', () => {
  test('bound tokens need a proof by default; every token with the old switch; none with the escape hatch', () => {
    expect(solidDpopMode({})).toBe('bound');
    expect(solidDpopRequired(bound, {})).toBe(true);
    expect(solidDpopRequired(unbound, {})).toBe(false);
    const all = { APODS_SOLID_OIDC_DPOP_ENFORCE_ENABLED: 'true' };
    expect(solidDpopMode(all)).toBe('all');
    expect(solidDpopRequired(unbound, all)).toBe(true);
    const off = { APODS_SOLID_OIDC_DPOP_BOUND_ENFORCE: 'false' };
    expect(solidDpopMode(off)).toBe('off');
    expect(solidDpopRequired(bound, off)).toBe(false);
    // The old switch wins over the escape hatch.
    expect(solidDpopMode({ ...all, ...off })).toBe('all');
  });

  test('a malformed binding still needs a proof, so it cannot be used to skip the check', () => {
    for (const cnf of [{}, { jkt: 'short' }, { jkt: 42 }, 'x', 0, false]) {
      expect(solidDpopRequired({ ...unbound, cnf }, {})).toBe(true);
      expect(isKeyBound({ ...unbound, cnf })).toBe(false);
    }
    expect(isKeyBound(bound)).toBe(true);
    expect(solidDpopRequired({ ...unbound, cnf: null }, {})).toBe(false);
  });
});

function gateway({ verify }: { verify: (payload: unknown) => Promise<void> }) {
  const warned: string[] = [];
  const observed: unknown[] = [];
  const store = new Set<string>();
  const self: Record<string, unknown> = {
    settings: { baseUrl: 'https://provider.example/' },
    broker: {},
    dpopRedis: {
      set: async (key: string) => {
        if (store.has(key)) return null;
        store.add(key);
        return 'OK';
      },
      get: async () => null
    },
    logger: { info: () => undefined, warn: (line: string) => warned.push(line) },
    verifyDpopRequest: async (_req: unknown, _token: string, payload: unknown) => verify(payload),
    observeDpop: async (_req: unknown, _token: string, payload: unknown) => {
      observed.push(payload);
    },
    idTokenPredatesRemoval: async () => false
  };
  self.logDpopRefusal = (...args: unknown[]) => SolidOidcService.methods.logDpopRefusal.apply(self, args);
  const call = (
    hook: 'authenticate' | 'authorize',
    payload: unknown,
    headers: Record<string, string> = { authorization: 'DPoP token', dpop: 'proof' }
  ) => {
    const ctx = {
      params: { route: {}, req: { method: 'GET', originalUrl: '/alice/outbox?page=2', headers }, res: {} },
      meta: {} as Record<string, unknown>,
      call: async (action: string) => {
        if (action === 'jwk.verifyToken') return payload;
        // paperAppAccess: an app the account approved.
        return true;
      }
    };
    return { ctx, result: SolidOidcService.actions[hook].call(self, ctx) };
  };
  return { warned, observed, call };
}

jest.mock('../candidates/local-paper-app-access.js', () => ({
  paperAppAccess: async () => true,
  installPaperOidcAdmission: () => undefined
}));

describe.each(['authenticate', 'authorize'] as const)('%s', hook => {
  test('a bound token with a valid proof works and is marked verified', async () => {
    const { call, observed } = gateway({ verify: async () => undefined });
    const { ctx, result } = call(hook, bound);
    await expect(result).resolves.toMatchObject({ azp: APP });
    expect(ctx.meta.dpopVerified).toBe(true);
    expect(observed).toEqual([]);
  });

  test('a bound token without a proof, or with a bad one, is refused and logged without the token', async () => {
    const { call, warned } = gateway({
      verify: async () => {
        throw new Error('bad proof');
      }
    });
    const missing = call(hook, bound, { authorization: 'DPoP token' });
    await expect(missing.result).rejects.toMatchObject({ code: 401 });
    expect(missing.ctx.meta.webId).toBe('anon');
    await expect(call(hook, bound).result).rejects.toMatchObject({ code: 401 });
    expect(warned).toEqual([
      `[solid-oidc] DPoP proof refused app="${APP}" hook=${hook} reason=missing path="/alice/outbox" mode=bound`,
      `[solid-oidc] DPoP proof refused app="${APP}" hook=${hook} reason=invalid path="/alice/outbox" mode=bound`
    ]);
    expect(warned.join(' ')).not.toMatch(/token\b|proof"|page=/u);
  });

  test('an unbound token keeps working without a proof, and is only observed', async () => {
    const { call, observed } = gateway({
      verify: async () => {
        throw new Error('must not be checked');
      }
    });
    const { ctx, result } = call(hook, unbound, { authorization: 'Bearer token' });
    await expect(result).resolves.toMatchObject({ azp: APP });
    expect(ctx.meta.dpopVerified).toBeUndefined();
    expect(observed).toEqual([unbound]);
  });

  test('with proofs required of every app, an unbound token is refused', async () => {
    process.env.APODS_SOLID_OIDC_DPOP_ENFORCE_ENABLED = 'true';
    const { call } = gateway({
      verify: async () => {
        throw new Error('no binding');
      }
    });
    await expect(call(hook, unbound, { authorization: 'Bearer token' }).result).rejects.toMatchObject({ code: 401 });
  });

  test('with the escape hatch, a bound token works without a proof', async () => {
    process.env.APODS_SOLID_OIDC_DPOP_BOUND_ENFORCE = 'false';
    const { call } = gateway({
      verify: async () => {
        throw new Error('bad proof');
      }
    });
    await expect(call(hook, bound, { authorization: 'DPoP token' }).result).resolves.toMatchObject({ azp: APP });
  });
});

// The Pod's key also signs ATProto OAuth access tokens and owner-session proofs; jwk.verifyToken accepts them,
// so the Solid sign-in takes only the shape of an ID token issued to an app (utils/solid-id-token.mts).
describe.each(['authenticate', 'authorize'] as const)('%s takes only an app ID token', hook => {
  test.each([
    [
      'an ATProto access token',
      { sub: 'did:plc:abc', scope: 'atproto transition:generic', client_id: APP, cnf: { jkt: JKT } }
    ],
    ['a token whose scope claims permissions', { ...unbound, scope: 'openid webid write:moderation' }],
    ['a token with an scp list', { ...unbound, scp: ['read:trust'] }],
    ['an owner-session proof', { webid: 'https://pods.example/alice', purpose: 'owner-session', app_client_id: APP }],
    ['a token naming no app', { webid: 'https://pods.example/alice' }],
    ['a token naming no person', { azp: APP }]
  ])('refuses %s', async (_label, payload) => {
    const { call } = gateway({ verify: async () => undefined });
    const { ctx, result } = call(hook, payload, { authorization: 'Bearer token' });
    await expect(result).rejects.toMatchObject({ code: 401 });
    expect(ctx.meta.webId).toBe('anon');
    expect(ctx.meta.tokenPayload).toBeUndefined();
  });
});
