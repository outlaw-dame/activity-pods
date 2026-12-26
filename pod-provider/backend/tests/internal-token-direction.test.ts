'use strict';

// ACTIVITYPODS_TOKEN authenticates the sidecar to ActivityPods. SIDECAR_TOKEN
// authenticates ActivityPods to the sidecar (the opposite direction), and
// INTERNAL_API_TOKEN is a legacy alias. Neither may stand in for
// ACTIVITYPODS_TOKEN on the internal signing API or the ActivityPub bridge.

const path: typeof import('path') = require('path');
const crypto: typeof import('crypto') = require('crypto');

const ENV_KEYS = ['ACTIVITYPODS_TOKEN', 'INTERNAL_API_TOKEN', 'SIDECAR_TOKEN', 'NODE_ENV'];
const freshToken = () => crypto.randomBytes(32).toString('hex');

let saved: Record<string, string | undefined>;
beforeEach(() => {
  saved = Object.fromEntries(ENV_KEYS.map(key => [key, process.env[key]]));
});
afterEach(() => {
  for (const [key, value] of Object.entries(saved)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});

function loadWithEnv(modulePath: string, env: Record<string, string>) {
  for (const key of ENV_KEYS) delete process.env[key];
  Object.assign(process.env, { NODE_ENV: 'test', ...env });
  // The module under test, loaded dynamically per environment.
  let loaded: any;
  jest.isolateModules(() => {
    // dotenv-flow must not refill the variables this test controls.
    jest.doMock('dotenv-flow', () => ({ config: () => ({}) }));
    loaded = require(path.join('..', 'services', modulePath));
  });
  return loaded;
}

interface BridgeRoute {
  onBeforeCall(
    ctx: { meta: Record<string, unknown> },
    route: BridgeRoute,
    req: { headers: Record<string, string> }
  ): void;
}

async function bridgeRouteFor(env: Record<string, string>) {
  const { InternalActivityPubBridgeApiService: bridge } = loadWithEnv(
    'internal-activitypub-bridge-api.service.mts',
    env
  );
  let route: BridgeRoute;
  const service = {
    ...bridge.methods,
    settings: bridge.settings,
    logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn() },
    broker: {
      call: jest.fn(async (action, params) => {
        if (action === 'api.addRoute') route = params.route;
      })
    }
  };
  await bridge.started.call(service);
  const accepts = (token: string) => {
    const ctx = { meta: {} };
    try {
      route.onBeforeCall(ctx, route, { headers: { authorization: `Bearer ${token}` } });
      return true;
    } catch {
      return false;
    }
  };
  return { service, accepts };
}

describe('internal ActivityPub bridge credential direction', () => {
  test.each([['SIDECAR_TOKEN'], ['INTERNAL_API_TOKEN']])('does not accept %s', async name => {
    const token = freshToken();
    const { service, accepts } = await bridgeRouteFor({ [name]: token });
    expect(service.settings.auth.bearerToken).toBe('');
    expect(accepts(token)).toBe(false);
    expect(service.logger.warn).toHaveBeenCalledWith(expect.stringContaining('no longer accepted'));
  });

  test('accepts ACTIVITYPODS_TOKEN only, even when SIDECAR_TOKEN is set too', async () => {
    const token = freshToken();
    const other = freshToken();
    const { accepts } = await bridgeRouteFor({ ACTIVITYPODS_TOKEN: token, SIDECAR_TOKEN: other });
    expect(accepts(token)).toBe(true);
    expect(accepts(other)).toBe(false);
  });
});

describe('internal signing API credential direction', () => {
  function signingAuth(env: Record<string, string>) {
    const { SigningService: schema } = loadWithEnv('signing.service.mts', env);
    const service = { settings: schema.settings, ...schema.methods };
    return (token: string) => {
      try {
        service._auth({ meta: { $headers: { authorization: `Bearer ${token}` } } });
        return true;
      } catch {
        return false;
      }
    };
  }

  test('does not accept SIDECAR_TOKEN', () => {
    const token = freshToken();
    expect(signingAuth({ SIDECAR_TOKEN: token })(token)).toBe(false);
  });

  test('accepts ACTIVITYPODS_TOKEN only, even when SIDECAR_TOKEN is set too', () => {
    const token = freshToken();
    const other = freshToken();
    const accepts = signingAuth({ ACTIVITYPODS_TOKEN: token, SIDECAR_TOKEN: other });
    expect(accepts(token)).toBe(true);
    expect(accepts(other)).toBe(false);
  });
});
