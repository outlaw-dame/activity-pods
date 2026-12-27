jest.mock('@semapps/activitypub', () => ({ FULL_ACTIVITY_TYPES: {}, FULL_ACTOR_TYPES: {} }));
jest.mock('@semapps/ldp', () => ({
  arrayOf: (value: unknown) => (value == null ? [] : ([] as unknown[]).concat(value)),
  hasType: (value: { type?: unknown }, type: string) => value.type === type,
  getParentContainerUri: (uri: string) => uri.slice(0, uri.lastIndexOf('/')),
  getWebIdFromUri: (uri: string) => uri
}));
const { AppControlMiddleware } = require('../middlewares/app-control.mts');
const baseUrl = 'https://provider.example/',
  owner = baseUrl + 'alice',
  app = 'https://app.example/client';
const type = 'https://shapes.example/Article';
const legacy = {
  'interop:scopeOfAuthorization': 'interop:All',
  'interop:accessMode': ['acl:Read', 'acl:Write'],
  'interop:registeredShapeTree': 'https://shapes.example/articles'
};
// The remote host here is a fixture, so the public-address check (it resolves DNS) is stubbed.
const middleware = AppControlMiddleware({ baseUrl, assertSafeTarget: async () => [] });
/** The calls the middleware makes (Moleculer params), answered by the fixture. */
type ServiceCall = [name: string, args: any];
interface FixtureCtx {
  meta: { webId: string };
  params: Record<string, unknown>;
  call: jest.Mock<Promise<unknown>, ServiceCall>;
}
function fixture(action: string, grant: Record<string, unknown>) {
  const next = jest.fn(async () => ({ type }));
  const ctx: FixtureCtx = {
    meta: { webId: app },
    params:
      action === 'activitypub.outbox.post'
        ? { collectionUri: owner + '/outbox', type: 'Update', object: { id: owner + '/data/other' } }
        : { username: 'alice', id: 'https://remote.example/article', method: 'PUT' },
    call: jest.fn<Promise<unknown>, ServiceCall>(async (name, args) => {
      if (name === 'app-registrations.isRegistered') return true;
      if (name === 'access-authorizations.getSpecialRights') return ['apods:PostOutbox'];
      if (name === 'data-authorizations.getForApp') return [grant];
      if (name === 'ldp.resource.get' || name === 'ldp.remote.get') return { type };
      if (name === 'shape-trees.getShapeUri') return 'https://shapes.example/shape';
      if (name === 'shacl.getTypes') return [type];
      if (name === 'jsonld.parser.expandTypes') return [].concat(args.types);
      throw Error('Unexpected service call ' + name);
    })
  };
  return { ctx, next, run: () => middleware.localAction(next, { name: action })(ctx) };
}
describe.each(['activitypub.outbox.post', 'signature.proxy.api_query'])('%s type-wide grant boundary', action => {
  test('explicit whole-registration grant keeps existing permitted behavior', async () => {
    const f = fixture(action, legacy);
    await expect(f.run()).resolves.toEqual({ type });
    expect(f.next).toHaveBeenCalledTimes(1);
    expect(f.ctx.call.mock.calls.some(c => c[0] === 'shape-trees.getShapeUri')).toBe(true);
  });
  test.each([
    { 'interop:scopeOfAuthorization': 'interop:SelectedFromRegistry' },
    { 'interop:scopeOfAuthorization': undefined },
    { 'interop:scopeOfAuthorization': ['interop:All', 'interop:SelectedFromRegistry'] },
    { 'interop:hasDataInstance': owner + '/data/selected' },
    { 'http://www.w3.org/ns/solid/interop#scopeOfAuthorization': 'interop:SelectedFromRegistry' }
  ])('never expands selected or contradictory authorization into type-wide access %j', async patch => {
    const f = fixture(action, { ...legacy, ...patch });
    await expect(f.run()).rejects.toThrow();
    expect(f.next).not.toHaveBeenCalled();
    expect(f.ctx.meta.webId).toBe(app);
    expect(f.ctx.call.mock.calls.some(c => c[0] === 'shape-trees.getShapeUri')).toBe(false);
  });
});
// ActivityStreams lets a sender name an activity's object by its URI alone, and a Delete usually does.
describe('an app posting about a stored resource to the outbox', () => {
  const uri = owner + '/data/other';
  test.each([
    ['its URI', uri],
    ['an object with an id', { id: uri }],
    ['an object with an @id', { '@id': uri }]
  ])('checks the type of the resource named by %s', async (_form, object) => {
    const f = fixture('activitypub.outbox.post', legacy);
    f.ctx.params = { collectionUri: owner + '/outbox', type: 'Delete', object };
    await expect(f.run()).resolves.toEqual({ type });
    expect(f.ctx.call).toHaveBeenCalledWith('ldp.resource.get', expect.objectContaining({ resourceUri: uri }));
    expect(f.next).toHaveBeenCalledTimes(1);
  });
  test('refuses a type the app may not write, also when the object is a URI', async () => {
    const f = fixture('activitypub.outbox.post', { ...legacy, 'interop:accessMode': ['acl:Read'] });
    f.ctx.params = { collectionUri: owner + '/outbox', type: 'Delete', object: uri };
    await expect(f.run()).rejects.toThrow();
    expect(f.next).not.toHaveBeenCalled();
  });
  test.each([[undefined], [null], [[uri]], [{}], ['']])(
    'refuses an object that names no single resource: %j',
    async object => {
      const f = fixture('activitypub.outbox.post', legacy);
      f.ctx.params = { collectionUri: owner + '/outbox', type: 'Delete', object };
      const call = f.ctx.call.getMockImplementation()!;
      f.ctx.call.mockImplementation(async (name, args) => {
        if (name === 'ldp.resource.get' && !args.resourceUri) throw Error('Not found');
        return call(name, args);
      });
      await expect(f.run()).rejects.toThrow();
      expect(f.next).not.toHaveBeenCalled();
    }
  );
});
