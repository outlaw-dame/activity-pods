// The Pod proxy signs as the Pod owner, so an activity sent through it would skip the outbox and its
// posting permission. Activities and actors are never written through the proxy, every method is checked
// whatever its case, and the outbox keeps account moves and actor changes away from apps.
const AS = 'https://www.w3.org/ns/activitystreams#';
jest.mock('@semapps/activitypub', () => ({
  FULL_ACTIVITY_TYPES: {
    CREATE: 'https://www.w3.org/ns/activitystreams#Create',
    FOLLOW: 'https://www.w3.org/ns/activitystreams#Follow',
    FLAG: 'https://www.w3.org/ns/activitystreams#Flag',
    MOVE: 'https://www.w3.org/ns/activitystreams#Move',
    UPDATE: 'https://www.w3.org/ns/activitystreams#Update',
    DELETE: 'https://www.w3.org/ns/activitystreams#Delete'
  },
  FULL_ACTOR_TYPES: { PERSON: 'https://www.w3.org/ns/activitystreams#Person' }
}));
jest.mock('@semapps/ldp', () => ({
  arrayOf: (value: unknown) => (value == null ? [] : ([] as unknown[]).concat(value)),
  hasType: (value: { type?: unknown }, type: string) => ([] as unknown[]).concat(value.type).includes(type),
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

const baseUrl = 'https://provider.example/';
const owner = baseUrl + 'alice';
const app = 'https://app.example/client';
const NOTE = AS + 'Note';
const grant = {
  'interop:scopeOfAuthorization': 'interop:All',
  'interop:accessMode': ['acl:Read', 'acl:Write'],
  'interop:registeredShapeTree': 'https://shapes.example/notes'
};
const FORBIDDEN = { code: 403 };

type ServiceCall = [name: string, args: any];
function context(
  params: Record<string, unknown>,
  stored: Record<string, unknown>,
  rights: string[] = ['apods:PostOutbox']
) {
  return {
    meta: { webId: app } as Record<string, unknown>,
    params,
    call: jest.fn<Promise<unknown>, ServiceCall>(async (name, args) => {
      if (name === 'app-registrations.isRegistered') return true;
      if (name === 'access-authorizations.getSpecialRights') return rights;
      if (name === 'data-authorizations.getForApp') return [grant];
      if (name === 'ldp.remote.get' || name === 'ldp.resource.get') {
        if (!(args.resourceUri in stored)) throw Object.assign(new Error('Not found'), { code: 404 });
        return stored[args.resourceUri];
      }
      if (name === 'shape-trees.getShapeUri') return 'https://shapes.example/shape';
      if (name === 'shacl.getTypes') return [NOTE];
      if (name === 'jsonld.parser.expandTypes') return [].concat(args.types ?? []);
      if (name === 'jsonld.context.get') return AS_CONTEXT_URL;
      if (name === 'jsonld.parser.expand') return jsonld.expand(args.input, { documentLoader });
      if (name === 'jsonld.parser.compact') return jsonld.compact(args.input, args.context, { documentLoader });
      throw Error('Unexpected service call ' + name);
    })
  };
}
const middleware = AppControlMiddleware({ baseUrl, assertSafeTarget: async () => [] });

describe('writes through the proxy', () => {
  const remote = 'https://remote.example/notes/1';
  const stored = {
    [remote]: { type: NOTE },
    'https://remote.example/users/bob': { type: AS + 'Person' },
    'https://remote.example/acl/notes': { '@graph': [{ '@type': 'acl:Authorization' }] },
    'https://remote.example/activities/1': { type: AS + 'Follow' },
    'https://remote.example/untyped': {},
    'https://remote.example/container/': {
      type: ['http://www.w3.org/ns/ldp#Container', 'http://www.w3.org/ns/ldp#BasicContainer']
    },
    'https://remote.example/outbox-container/': { type: ['http://www.w3.org/ns/ldp#Container', AS + 'Person'] }
  };
  const proxy = (params: Record<string, unknown>) => {
    const next = jest.fn(async () => ({ ok: true }));
    const ctx = context({ username: 'alice', ...params }, stored);
    return { next, ctx, promise: middleware.localAction(next, { name: 'signature.proxy.api_query' })(ctx) };
  };
  const body = (doc: unknown) => JSON.stringify(doc);

  test.each([
    ['a Follow', { type: AS + 'Follow', object: 'https://remote.example/users/bob' }],
    ['a Flag (report)', { type: AS + 'Flag', object: 'https://remote.example/users/bob' }],
    ['a Create', { type: AS + 'Create', object: { type: NOTE } }],
    ['a Note that also declares itself a Create', { type: [NOTE, AS + 'Create'] }],
    ['an actor', { type: AS + 'Person' }],
    ['an activity inside @graph', { '@graph': [{ type: NOTE }, { type: AS + 'Follow' }] }]
  ])('never posts %s, signed as the owner, to a remote inbox', async (_label, doc) => {
    const f = proxy({ id: 'https://remote.example/users/bob/inbox', method: 'POST', body: body(doc) });
    await expect(f.promise).rejects.toMatchObject(FORBIDDEN);
    expect(f.next).not.toHaveBeenCalled();
  });

  test('still posts a resource of a type the app was granted', async () => {
    const f = proxy({ id: 'https://remote.example/notes', method: 'POST', body: body({ type: NOTE }) });
    await expect(f.promise).resolves.toEqual({ ok: true });
  });

  test.each(['post', 'Post', 'pOsT'])('checks the method whatever its case: %s', async method => {
    const f = proxy({ id: 'https://remote.example/users/bob/inbox', method, body: body({ type: AS + 'Follow' }) });
    await expect(f.promise).rejects.toMatchObject(FORBIDDEN);
    expect(f.next).not.toHaveBeenCalled();
  });

  test('sends the method upper-cased, as it was checked', async () => {
    const f = proxy({ id: remote, method: 'delete' });
    await expect(f.promise).resolves.toEqual({ ok: true });
    expect(f.ctx.params.method).toBe('DELETE');
  });

  test.each(['TRACE', 'CONNECT', 'PROPFIND', 'OPTIONS'])('refuses the %s method', async method => {
    const f = proxy({ id: remote, method });
    await expect(f.promise).rejects.toMatchObject(FORBIDDEN);
    expect(f.next).not.toHaveBeenCalled();
  });

  test.each([
    ['PATCH an actor', 'PATCH', 'https://remote.example/users/bob'],
    ['PATCH an activity', 'PATCH', 'https://remote.example/activities/1'],
    ['PATCH an untyped resource', 'PATCH', 'https://remote.example/untyped'],
    ['DELETE an actor', 'DELETE', 'https://remote.example/users/bob'],
    ['PUT over an activity', 'PUT', 'https://remote.example/activities/1']
  ])('refuses to %s', async (_label, method, id) => {
    const f = proxy({ id, method, body: body({ type: NOTE }) });
    await expect(f.promise).rejects.toMatchObject(FORBIDDEN);
    expect(f.next).not.toHaveBeenCalled();
  });

  test('refuses a PUT that turns a granted resource into an activity', async () => {
    const f = proxy({ id: remote, method: 'PUT', body: body({ type: AS + 'Create', object: { type: NOTE } }) });
    await expect(f.promise).rejects.toMatchObject(FORBIDDEN);
  });

  test('still PATCHes a remote ACL document, whose types are in @graph', async () => {
    const f = proxy({ id: 'https://remote.example/acl/notes', method: 'PATCH', body: '{}' });
    await expect(f.promise).resolves.toEqual({ ok: true });
  });

  test("still PATCHes a remote container's membership (pod-containers attach and detach)", async () => {
    const f = proxy({
      id: 'https://remote.example/container/',
      method: 'PATCH',
      body: 'INSERT DATA { <https://remote.example/container/> <http://www.w3.org/ns/ldp#contains> <x> }'
    });
    await expect(f.promise).resolves.toEqual({ ok: true });
  });

  test.each(['PUT', 'DELETE'])('does not widen %s to plain containers', async method => {
    const f = proxy({ id: 'https://remote.example/container/', method, body: body({ type: NOTE }) });
    await expect(f.promise).rejects.toMatchObject(FORBIDDEN);
  });

  test('still refuses to PATCH a container that is also an actor', async () => {
    const f = proxy({ id: 'https://remote.example/outbox-container/', method: 'PATCH', body: '{}' });
    await expect(f.promise).rejects.toMatchObject(FORBIDDEN);
  });

  test('refuses a POST whose body is not JSON-LD', async () => {
    const f = proxy({ id: 'https://remote.example/notes', method: 'POST', body: '<> a <Note> .' });
    await expect(f.promise).rejects.toMatchObject(FORBIDDEN);
  });

  test('still reads activities and actors', async () => {
    const next = jest.fn(async () => ({ type: AS + 'Follow' }));
    const ctx = context({ username: 'alice', id: 'https://remote.example/activities/1', method: 'get' }, stored);
    await expect(middleware.localAction(next, { name: 'signature.proxy.api_query' })(ctx)).resolves.toMatchObject({
      type: 'Follow'
    });
  });
});

describe('the outbox, for apps with apods:PostOutbox', () => {
  const stored = {
    [owner]: { type: AS + 'Person' },
    [owner + '/data/note']: { type: NOTE },
    'https://provider.example/bob': { type: AS + 'Person' }
  };
  const post = (activity: Record<string, unknown>, rights?: string[], meta: Record<string, unknown> = {}) => {
    const next = jest.fn(async () => 'posted');
    const ctx = context({ collectionUri: owner + '/outbox', ...activity }, stored, rights);
    Object.assign(ctx.meta, meta);
    return { next, ctx, promise: middleware.localAction(next, { name: 'activitypub.outbox.post' })(ctx) };
  };

  test('never moves the account', async () => {
    const f = post({ type: 'Move', object: owner, target: 'https://elsewhere.example/alice' });
    await expect(f.promise).rejects.toMatchObject(FORBIDDEN);
    expect(f.next).not.toHaveBeenCalled();
  });

  test.each([
    ['delete the owner', { type: 'Delete', object: owner }],
    ['create an actor', { type: 'Create', object: { type: AS + 'Person' } }],
    ['create an activity', { type: 'Create', object: { type: AS + 'Follow' } }],
    ['turn a note into an actor', { type: 'Update', object: { id: owner + '/data/note', type: AS + 'Person' } }],
    ['update another actor', { type: 'Update', object: 'https://provider.example/bob' }]
  ])('never lets an app %s', async (_label, activity) => {
    const f = post(activity, ['apods:PostOutbox', 'apods:UpdateWebId']);
    await expect(f.promise).rejects.toMatchObject(FORBIDDEN);
    expect(f.next).not.toHaveBeenCalled();
  });

  test("updates the owner's profile only with apods:UpdateWebId", async () => {
    const without = post({ type: 'Update', object: { id: owner, type: AS + 'Person', name: 'Alice' } });
    await expect(without.promise).rejects.toMatchObject(FORBIDDEN);

    const withRight = post({ type: 'Update', object: { id: owner, type: AS + 'Person', name: 'Alice' } }, [
      'apods:PostOutbox',
      'apods:UpdateWebId'
    ]);
    await expect(withRight.promise).resolves.toBe('posted');
  });

  test('still creates, updates and deletes granted resources', async () => {
    await expect(post({ type: 'Create', object: { type: NOTE } }).promise).resolves.toBe('posted');
    await expect(post({ type: 'Update', object: { id: owner + '/data/note', type: NOTE } }).promise).resolves.toBe(
      'posted'
    );
    await expect(post({ type: 'Delete', object: owner + '/data/note' }).promise).resolves.toBe('posted');
  });

  test("refuses an app holding another person's token", async () => {
    const f = post({ type: 'Create', object: { type: NOTE } }, undefined, { impersonatedUser: baseUrl + 'bob' });
    await expect(f.promise).rejects.toMatchObject(FORBIDDEN);
    expect(f.next).not.toHaveBeenCalled();
  });
});
