// An app's data grant covers the classes the owner approved, not whatever the app's shape says later. The app hosts
// its shape trees and shapes, so reading them live let it widen its own access with no new consent.
jest.mock('@semapps/activitypub', () => ({ FULL_ACTIVITY_TYPES: {}, FULL_ACTOR_TYPES: {} }));
jest.mock('@semapps/ldp', () => ({
  arrayOf: (value: unknown) => (value == null ? [] : ([] as unknown[]).concat(value)),
  hasType: (value: { type?: unknown }, type: string) => value.type === type,
  getParentContainerUri: (uri: string) => uri.slice(0, uri.lastIndexOf('/')),
  getWebIdFromUri: (uri: string) => uri,
  ControlledContainerMixin: {}
}));
const { AppControlMiddleware } = require('../middlewares/app-control.mts');
const { DataAuthorizationsService } = require('../services/sai/data-authorizations.mts');

const baseUrl = 'https://provider.example/';
const owner = baseUrl + 'alice';
const app = 'https://app.example/client';
const NOTE = 'https://www.w3.org/ns/activitystreams#Note';
const ARTICLE = 'https://www.w3.org/ns/activitystreams#Article';
const NOTES = `${owner}/data/as/note`;
const grant = (extra: Record<string, unknown> = {}) => ({
  'interop:scopeOfAuthorization': 'interop:All',
  'interop:accessMode': ['acl:Read', 'acl:Write'],
  'interop:registeredShapeTree': 'https://app.example/shapes/notes',
  ...extra
});

type ServiceCall = [name: string, args: any];
/**
 * The app updates a stored resource of `type` through the owner's outbox. Its shape now targets Note and Article (it
 * was Note when the owner approved it); `typeIndex` is what the Pod registered for the grant's data registration.
 */
function update(type: string, dataGrant: Record<string, unknown>, typeIndex: string[] = []) {
  const next = jest.fn(async () => 'posted');
  const middleware = AppControlMiddleware({ baseUrl, assertSafeTarget: async () => [] });
  const ctx = {
    meta: { webId: app },
    params: { collectionUri: owner + '/outbox', type: 'Update', object: { id: owner + '/data/x' } },
    call: jest.fn<Promise<unknown>, ServiceCall>(async (name, args) => {
      if (name === 'app-registrations.isRegistered') return true;
      if (name === 'access-authorizations.getSpecialRights') return ['apods:PostOutbox'];
      if (name === 'data-authorizations.getForApp') return [dataGrant];
      if (name === 'ldp.resource.get') return { type };
      if (name === 'triplestore.query') {
        expect(args).toMatchObject({ dataset: 'alice', webId: 'system' });
        expect(args.query).toContain(`solid:instanceContainer <${NOTES}>`);
        return typeIndex.map(value => ({ class: { value } }));
      }
      if (name === 'shape-trees.getShapeUri') return 'https://app.example/shapes/note-shape';
      if (name === 'shacl.getTypes') return [NOTE, ARTICLE];
      if (name === 'jsonld.parser.expandTypes') return [].concat(args.types);
      throw Error('Unexpected service call ' + name);
    })
  };
  return { ctx, next, run: () => middleware.localAction(next, { name: 'activitypub.outbox.post' })(ctx) };
}
const calls = (f: ReturnType<typeof update>) => f.ctx.call.mock.calls.map(([name]) => name);

describe('the classes a data grant covers', () => {
  test('a grant approved with its classes keeps to them, whatever the shape says now', async () => {
    const note = update(NOTE, grant({ 'apods:grantedTypes': [NOTE], 'interop:hasDataRegistration': NOTES }));
    await expect(note.run()).resolves.toBe('posted');

    const article = update(ARTICLE, grant({ 'apods:grantedTypes': [NOTE], 'interop:hasDataRegistration': NOTES }));
    await expect(article.run()).rejects.toThrow();
    expect(article.next).not.toHaveBeenCalled();
    // Neither the type index nor the app's shape is read
    expect(calls(article)).not.toContain('shacl.getTypes');
    expect(calls(article)).not.toContain('triplestore.query');
  });

  test('the classes may be stored as {@id}, and only IRIs count', async () => {
    const f = update(ARTICLE, grant({ 'apods:grantedTypes': [{ '@id': ARTICLE }, 'not an IRI'] }));
    await expect(f.run()).resolves.toBe('posted');
  });

  test('an older grant goes by what the Pod registered when the owner approved it', async () => {
    const legacy = grant({ 'interop:hasDataRegistration': NOTES });
    await expect(update(NOTE, legacy, [NOTE]).run()).resolves.toBe('posted');

    const article = update(ARTICLE, legacy, [NOTE]);
    await expect(article.run()).rejects.toThrow();
    expect(calls(article)).not.toContain('shacl.getTypes');
  });

  test('an older grant the Pod holds nothing for reads the shape, as before', async () => {
    const f = update(ARTICLE, grant({ 'interop:hasDataRegistration': NOTES }), []);
    await expect(f.run()).resolves.toBe('posted');
    expect(calls(f)).toContain('shacl.getTypes');
  });

  test('a data registration that cannot go into a query as it is is not queried', async () => {
    const f = update(ARTICLE, grant({ 'interop:hasDataRegistration': `${NOTES}> } <x` }));
    await expect(f.run()).resolves.toBe('posted');
    expect(calls(f)).not.toContain('triplestore.query');
  });
});

describe('a new data grant records the classes the owner approves', () => {
  test("it carries the shape's classes as they are at approval", async () => {
    const posted: Record<string, unknown>[] = [];
    const ctx = {
      params: { accessNeedUri: 'https://app.example/needs/notes', podOwner: owner, appUri: app },
      meta: {},
      call: jest.fn(async (name: string, args: any) => {
        if (name === 'ldp.remote.get')
          return {
            'interop:registeredShapeTree': 'https://app.example/shapes/notes',
            'interop:accessMode': 'acl:Read'
          };
        if (name === 'data-registrations.generateFromShapeTree') return NOTES;
        if (name === 'shape-trees.getShapeUri') return 'https://app.example/shapes/note-shape';
        if (name === 'shacl.getTypes') return [NOTE];
        if (name === 'data-authorizations.post') {
          posted.push(args.resource);
          return `${owner}/data/auth`;
        }
        throw Error('Unexpected service call ' + name);
      })
    };
    const service = {
      ...DataAuthorizationsService,
      logger: { info: () => undefined },
      actions: {
        getByAccessNeed: async () => undefined,
        shapeClasses: (params: Record<string, unknown>) =>
          DataAuthorizationsService.actions.shapeClasses.call(service, { ...ctx, params })
      }
    };
    await DataAuthorizationsService.actions.generateFromAccessNeed.call(service, ctx);
    expect(posted).toHaveLength(1);
    expect(posted[0]).toMatchObject({ 'apods:grantedTypes': [NOTE], 'interop:hasDataRegistration': NOTES });
  });

  test('a shape tree without a shape records nothing', async () => {
    const ctx = {
      params: { shapeTreeUri: 'https://app.example/shapes/files' },
      call: jest.fn(async () => undefined)
    };
    await expect(DataAuthorizationsService.actions.shapeClasses(ctx)).resolves.toEqual([]);
  });
});
