// Before DPoP is enforced, the Pod logs whether each app's requests carry a valid proof, once an hour for each app and
// outcome, so enforcing can wait until every app that signs in sends one (services/solid/solid-oidc.mts observeDpop).
// The instance config normally injected by ActivityPods; only observeDpop runs here.
jest.mock('../config/config', () => ({
  BASE_URL: 'https://provider.example',
  FRONTEND_URL: 'https://provider.example',
  REDIS_OIDC_PROVIDER_URL: 'redis://127.0.0.1:6379',
  COOKIE_SECRET: 'test-only-solid-oidc-cookie-signing-key'
}));
const { SolidOidcService } = require('../services/solid/solid-oidc.mts');

const APP = 'https://memory.example/app';
const payload = { webid: 'https://pods.example/alice', azp: APP };

function service({ verify }: { verify: () => Promise<void> }) {
  const store = new Set<string>();
  const logged: string[] = [];
  const self: Record<string, unknown> = {
    dpopRedis: {
      set: async (key: string, _value: string, mode: string, ttl: number, nx: string) => {
        expect([mode, nx]).toEqual(['EX', 'NX']);
        expect(ttl).toBe(key.startsWith('solid-oidc:dpop-sample:') ? 60 : 3600);
        if (store.has(key)) return null;
        store.add(key);
        return 'OK';
      }
    },
    logger: { info: (line: string) => logged.push(line) },
    verifyDpopRequest: verify
  };
  const observe = (headers: Record<string, string>, hook: 'authenticate' | 'authorize' = 'authenticate') =>
    SolidOidcService.methods.observeDpop.call(self, { method: 'GET', headers }, 'token', payload, hook);
  // The next minute: the per-app sample window has passed, the hourly log window has not.
  const nextMinute = () => {
    for (const key of [...store]) if (key.startsWith('solid-oidc:dpop-sample:')) store.delete(key);
  };
  return { self, logged, observe, nextMinute };
}

test('checks one request a minute per app and logs each outcome once an hour, without the token or proof', async () => {
  let checks = 0;
  const { logged, observe, nextMinute } = service({
    verify: async () => {
      checks += 1;
    }
  });
  await observe({ dpop: 'proof' });
  await observe({ dpop: 'proof' });
  expect(checks).toBe(1);
  nextMinute();
  await observe({ dpop: 'proof' });
  nextMinute();
  await observe({});
  expect(logged).toEqual([
    `[solid-oidc] DPoP proof (not enforced) app="${APP}" hook=authenticate outcome=valid`,
    `[solid-oidc] DPoP proof (not enforced) app="${APP}" hook=authenticate outcome=missing`
  ]);
  expect(logged.join(' ')).not.toMatch(/token|proof"/u);
});

test('a proof that does not verify is logged as invalid, and never refuses the request', async () => {
  const { logged, observe } = service({
    verify: async () => {
      throw new Error('bad proof');
    }
  });
  await expect(observe({ dpop: 'proof' })).resolves.toBeUndefined();
  expect(logged).toEqual([`[solid-oidc] DPoP proof (not enforced) app="${APP}" hook=authenticate outcome=invalid`]);
});

test('an unreachable store does not fail the request', async () => {
  const { self, logged, observe } = service({ verify: async () => undefined });
  self.dpopRedis = {
    set: async () => {
      throw new Error('down');
    }
  };
  await expect(observe({ dpop: 'proof' })).resolves.toBeUndefined();
  expect(logged).toEqual([]);
});

test('authorization-only routes are sampled and logged on their own', async () => {
  const { logged, observe } = service({ verify: async () => undefined });
  await observe({ dpop: 'proof' }, 'authenticate');
  await observe({}, 'authorize');
  expect(logged).toEqual([
    `[solid-oidc] DPoP proof (not enforced) app="${APP}" hook=authenticate outcome=valid`,
    `[solid-oidc] DPoP proof (not enforced) app="${APP}" hook=authorize outcome=missing`
  ]);
});
