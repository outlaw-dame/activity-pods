// The Pod proxy signs requests as the Pod owner, so the app must only reach, through it, what the owner's
// grants allow: never the owner's own Pod in another spelling, never this provider's own APIs, never a
// look-alike of the app's host, never a private address, and never another person's Pod with this person's token.
jest.mock('@semapps/activitypub', () => ({ FULL_ACTIVITY_TYPES: {}, FULL_ACTOR_TYPES: {} }));
jest.mock('@semapps/ldp', () => ({
  arrayOf: (value: unknown) => (value == null ? [] : ([] as unknown[]).concat(value)),
  hasType: (value: { type?: unknown }, type: string) => value.type === type,
  getParentContainerUri: (uri: string) => uri.slice(0, uri.lastIndexOf('/')),
  getWebIdFromUri: (uri: string) => uri
}));
const { AppControlMiddleware } = require('../middlewares/app-control.mts');
const jsonld = require('jsonld');
const AS_CONTEXT_DOCUMENT = require('../config/context-as.json');
const AS_CONTEXT_URL = 'https://www.w3.org/ns/activitystreams';
// Proxy reads are checked through the real JSON-LD processor (limitProxyRead), with no network in tests.
async function documentLoader(url: string) {
  if (url === AS_CONTEXT_URL) return { contextUrl: null, documentUrl: url, document: AS_CONTEXT_DOCUMENT };
  throw new Error(`No network in tests: ${url}`);
}
const { UnsafeTargetError } = require('../utils/oauth-http.mts');

const baseUrl = 'https://provider.example/';
const owner = baseUrl + 'alice';
const app = 'https://app.example/client';
const type = 'https://shapes.example/Article';
const grant = {
  'interop:scopeOfAuthorization': 'interop:All',
  'interop:accessMode': ['acl:Read', 'acl:Write'],
  'interop:registeredShapeTree': 'https://shapes.example/articles'
};
const ACCOUNTS = new Set(['alice', 'bob']);

type ServiceCall = [name: string, args: any];
interface Options {
  id: unknown;
  method?: string;
  webId?: string;
  impersonatedUser?: string;
  registered?: boolean;
  safe?: (url: string) => Promise<unknown>;
}
function run({ id, method = 'GET', webId = app, impersonatedUser, registered = true, safe }: Options) {
  const next = jest.fn(async () => ({ type }));
  const checked: string[] = [];
  const assertSafeTarget = jest.fn(async (url: string) => {
    checked.push(url);
    return safe ? safe(url) : [];
  });
  const ctx = {
    meta: { webId, ...(impersonatedUser ? { impersonatedUser } : {}) },
    params: { username: 'alice', id, method } as Record<string, unknown>,
    call: jest.fn<Promise<unknown>, ServiceCall>(async (name, args) => {
      if (name === 'app-registrations.isRegistered') return registered;
      if (name === 'auth.account.findByUsername')
        return ACCOUNTS.has(args.username) ? { username: args.username } : null;
      if (name === 'data-authorizations.getForApp') return [grant];
      if (name === 'ldp.remote.get') return { type };
      if (name === 'shape-trees.getShapeUri') return 'https://shapes.example/shape';
      if (name === 'shacl.getTypes') return [type];
      if (name === 'jsonld.parser.expandTypes') return [].concat(args.types);
      if (name === 'jsonld.context.get') return AS_CONTEXT_URL;
      if (name === 'jsonld.parser.expand') return jsonld.expand(args.input, { documentLoader });
      if (name === 'jsonld.parser.compact') return jsonld.compact(args.input, args.context, { documentLoader });
      throw Error('Unexpected service call ' + name);
    })
  };
  const middleware = AppControlMiddleware({ baseUrl, assertSafeTarget });
  const promise = middleware.localAction(next, { name: 'signature.proxy.api_query' })(ctx);
  return { ctx, next, checked, promise };
}
const FORBIDDEN = { code: 403 };
const typeChecked = (ctx: { call: jest.Mock }) =>
  ctx.call.mock.calls.some(c => c[0] === 'data-authorizations.getForApp');

describe("the app's own backend", () => {
  test('is reached signed as the owner, without type checks, at its exact origin', async () => {
    const f = run({ id: 'https://app.example/backend/me' });
    await expect(f.promise).resolves.toEqual({ type });
    expect(f.next).toHaveBeenCalledTimes(1);
    expect(f.ctx.meta.webId).toBe(owner);
    expect(typeChecked(f.ctx)).toBe(false);
  });

  test.each([
    'https://app.example.evil.com/backend/me',
    'https://app.example-evil.com/backend/me',
    'https://app.example:8443/backend/me',
    'http://app.example/backend/me'
  ])('is never matched by a look-alike host: %s', async id => {
    const f = run({ id, method: 'PUT' });
    // Treated as any remote target: the resource type must match a grant (it does here), so the type check ran.
    await f.promise;
    expect(typeChecked(f.ctx)).toBe(true);
  });

  test('needs the app to be registered', async () => {
    const f = run({ id: 'https://app.example/backend/me', registered: false });
    await expect(f.promise).rejects.toMatchObject(FORBIDDEN);
    expect(f.next).not.toHaveBeenCalled();
  });

  test('is not a bypass for an app served from this provider', async () => {
    const f = run({ id: 'https://provider.example/api/dashboard/settings', webId: 'https://provider.example/apps/x' });
    await expect(f.promise).rejects.toMatchObject(FORBIDDEN);
    expect(f.next).not.toHaveBeenCalled();
  });
});

describe('targets on this provider', () => {
  test.each([
    'https://provider.example/alice',
    'https://provider.example/alice/data/private',
    'https://provider.example/Alice/data/private',
    'https://PROVIDER.example/alice/data/private',
    'https://provider.example:443/alice/data/private',
    'https://provider.example//alice/data/private',
    'https://provider.example/bob/../alice/data/private',
    'https://provider.example/bob/%2e%2e/alice/data/private',
    'https://provider.example/%61lice/data/private',
    'https://provider.example/alice%2Fdata/private',
    'https://provider.example/_acl/alice/data/private',
    'https://provider.example/_acl/Alice',
    'https://provider.example/_groups/alice/friends',
    'https://provider.example/_acl',
    'https://provider.example/',
    'https://provider.example/.well-known/openid-configuration',
    'https://provider.example/.auth-agent/register-app',
    'https://provider.example/api/dashboard/settings',
    'https://provider.example/_admin/x'
  ])("refuses the owner's own data and provider paths: %s", async id => {
    const f = run({ id });
    await expect(f.promise).rejects.toMatchObject(FORBIDDEN);
    expect(f.next).not.toHaveBeenCalled();
  });

  test.each(['https://provider.example/bob/data/shared', 'https://provider.example/_acl/bob/data/shared'])(
    "allows another person's Pod, which answers by that person's grants to the owner: %s",
    async id => {
      const f = run({ id });
      await expect(f.promise).resolves.toMatchObject({ type });
      expect(f.next).toHaveBeenCalledTimes(1);
      // A provider target is never DNS-checked: it is this server.
      expect(f.checked).toEqual([]);
    }
  );
});

describe('remote targets', () => {
  test('are checked for a public address, and the checked URL is the one fetched', async () => {
    const f = run({ id: 'https://REMOTE.example:443/a/./b/../article' });
    await expect(f.promise).resolves.toMatchObject({ type });
    expect(f.checked).toEqual(['https://remote.example/a/article']);
    expect(f.ctx.params.id).toBe('https://remote.example/a/article');
  });

  test('that resolve to a private address are refused', async () => {
    const f = run({
      id: 'https://oxigraph.railway.internal/query',
      safe: async () => {
        throw new UnsafeTargetError('target resolves to private network address', 'private_address');
      }
    });
    await expect(f.promise).rejects.toMatchObject(FORBIDDEN);
    expect(f.next).not.toHaveBeenCalled();
  });

  test('that use plain http outside development are refused', async () => {
    const f = run({
      id: 'http://remote.example/article',
      safe: async () => {
        throw new Error('target url must use https');
      }
    });
    await expect(f.promise).rejects.toMatchObject(FORBIDDEN);
  });

  test('whose host cannot be resolved fail as a bad gateway, not as allowed', async () => {
    const f = run({
      id: 'https://nowhere.example/article',
      safe: async () => {
        throw Object.assign(new Error('getaddrinfo ENOTFOUND'), { code: 'ENOTFOUND' });
      }
    });
    await expect(f.promise).rejects.toMatchObject({ code: 502 });
    expect(f.next).not.toHaveBeenCalled();
  });

  test.each([
    'file:///etc/passwd',
    'ftp://remote.example/x',
    'https://user:secret@remote.example/x',
    'not a url',
    undefined
  ])('refuses a target that is not a plain http(s) URL: %s', async id => {
    const f = run({ id });
    await expect(f.promise).rejects.toMatchObject(FORBIDDEN);
    expect(f.next).not.toHaveBeenCalled();
  });
});

describe('who may use the proxy', () => {
  test("refuses an app holding another person's token, even when both registered it", async () => {
    const f = run({ id: 'https://remote.example/article', impersonatedUser: baseUrl + 'bob' });
    await expect(f.promise).rejects.toMatchObject(FORBIDDEN);
    expect(f.next).not.toHaveBeenCalled();
  });

  test("allows an app holding this person's token", async () => {
    const f = run({ id: 'https://remote.example/article', impersonatedUser: owner });
    await expect(f.promise).resolves.toMatchObject({ type });
  });

  test.each(['anon', 'system', 'not-a-uri'])('refuses a caller with no app identity: %s', async webId => {
    const f = run({ id: 'https://remote.example/article', webId });
    await expect(f.promise).rejects.toMatchObject(FORBIDDEN);
    expect(f.next).not.toHaveBeenCalled();
  });

  test('lets the owner use their own proxy unchanged', async () => {
    const f = run({ id: 'https://remote.example/article', webId: owner });
    await expect(f.promise).resolves.toMatchObject({ type });
    expect(f.checked).toEqual([]);
  });
});

describe('ACL groups and the SPARQL endpoint', () => {
  test.each(['webacl.group.api_create', 'webacl.group.api_addMember', 'sparqlEndpoint.query'])(
    "%s refuses an app holding another person's token",
    async name => {
      const next = jest.fn(async () => 'ok');
      const ctx = {
        meta: { webId: app, impersonatedUser: baseUrl + 'bob' },
        params: { username: 'alice' },
        call: jest.fn(async () => true)
      };
      const middleware = AppControlMiddleware({ baseUrl, assertSafeTarget: async () => [] });
      await expect(middleware.localAction(next, { name })(ctx)).rejects.toMatchObject(FORBIDDEN);
      expect(next).not.toHaveBeenCalled();
    }
  );
});
