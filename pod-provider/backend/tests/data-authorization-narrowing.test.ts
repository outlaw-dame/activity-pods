// When an app's upgrade asks for fewer access modes in an access need the owner already approved, the grant drops the
// modes the app no longer asks for. It never gains modes without a new approval.
jest.mock('@semapps/ldp', () => ({
  arrayOf: (value: unknown) => (value == null ? [] : ([] as unknown[]).concat(value)),
  ControlledContainerMixin: {},
  getWebIdFromUri: (uri: string) => uri
}));
const { DataAuthorizationsService } = require('../services/sai/data-authorizations.mts');
const { AccessAuthorizationsService } = require('../services/sai/access-authorizations.mts');

const owner = 'https://provider.example/alice';
const app = 'https://app.example/client';
const NEED = 'https://app.example/needs/notes';
const NOTE = 'https://www.w3.org/ns/activitystreams#Note';
const existing = {
  id: `${owner}/data/auth-1`,
  'interop:dataOwner': owner,
  'interop:grantee': app,
  'interop:registeredShapeTree': 'https://app.example/shapes/notes',
  'interop:hasDataRegistration': `${owner}/data/as/note`,
  'interop:accessMode': ['acl:Read', 'acl:Write'],
  'interop:scopeOfAuthorization': 'interop:All',
  'interop:satisfiesAccessNeed': NEED,
  'apods:grantedTypes': [NOTE]
};

function run(askedModes: unknown, grant: Record<string, unknown> = existing) {
  const deleted: string[] = [];
  const posted: Record<string, unknown>[] = [];
  const ctx = {
    params: { accessNeedUri: NEED, podOwner: owner, appUri: app },
    meta: {},
    call: jest.fn(async (name: string, args: any) => {
      if (name === 'ldp.remote.get') return { 'interop:accessMode': askedModes };
      if (name === 'data-authorizations.post') {
        posted.push(args.resource);
        return `${owner}/data/auth-2`;
      }
      throw Error('Unexpected service call ' + name);
    })
  };
  const service: any = {
    logger: { info: () => undefined },
    actions: {
      getByAccessNeed: async () => grant,
      delete: async ({ resourceUri }: { resourceUri: string }) => {
        deleted.push(resourceUri);
      },
      narrowToAccessNeed: (params: Record<string, unknown>) =>
        DataAuthorizationsService.actions.narrowToAccessNeed.call(service, { ...ctx, params })
    }
  };
  const result = DataAuthorizationsService.actions.generateFromAccessNeed.call(service, ctx);
  return { result, deleted, posted, ctx };
}

describe('an approved access need the app now asks less of', () => {
  test('the grant is replaced by one with only the modes still asked for', async () => {
    const f = run(['acl:Read']);
    await expect(f.result).resolves.toBe(`${owner}/data/auth-2`);
    expect(f.deleted).toEqual([existing.id]);
    expect(f.posted).toEqual([
      expect.objectContaining({
        'interop:accessMode': ['acl:Read'],
        'interop:hasDataRegistration': existing['interop:hasDataRegistration'],
        'interop:registeredShapeTree': existing['interop:registeredShapeTree'],
        'interop:satisfiesAccessNeed': NEED,
        'apods:grantedTypes': [NOTE]
      })
    ]);
  });

  test('full IRIs and {@id} forms of the modes count the same', async () => {
    const f = run([{ '@id': 'http://www.w3.org/ns/auth/acl#Read' }, 'http://www.w3.org/ns/auth/acl#Write']);
    await expect(f.result).resolves.toBe(existing.id);
    expect(f.deleted).toEqual([]);
  });

  test('a need that asks for more is not applied: the grant keeps the approved modes', async () => {
    const f = run(['acl:Read', 'acl:Write', 'acl:Control']);
    await expect(f.result).resolves.toBe(existing.id);
    expect(f.deleted).toEqual([]);
    expect(f.posted).toEqual([]);
  });

  test('a need that swaps a mode keeps only the one in both', async () => {
    const f = run(['acl:Read', 'acl:Append']);
    await f.result;
    expect(f.posted[0]).toMatchObject({ 'interop:accessMode': ['acl:Read'] });
  });

  test('a need that asks only for modes the owner did not approve removes the grant and grants nothing new', async () => {
    const f = run(['acl:Append']);
    await expect(f.result).resolves.toBeNull();
    expect(f.deleted).toEqual([existing.id]);
    expect(f.posted).toEqual([]);
  });

  test('a need that names no mode at all is left alone', async () => {
    const f = run([]);
    await expect(f.result).resolves.toBe(existing.id);
    expect(f.deleted).toEqual([]);
  });

  test('an older grant without recorded classes is replaced without inventing them', async () => {
    const older: Record<string, unknown> = { ...existing };
    delete older['apods:grantedTypes'];
    const f = run(['acl:Read'], older);
    await f.result;
    expect(f.posted[0]).not.toHaveProperty('apods:grantedTypes');
  });
});

describe('the access authorization of a group whose data grant was removed', () => {
  test('lists no data grant for it, and goes when nothing else in the group was approved', async () => {
    const group = 'https://app.example/groups/main';
    const deleted: string[] = [];
    const posted: Record<string, unknown>[] = [];
    const ctx = {
      params: {
        accessNeedGroups: [group],
        acceptedAccessNeeds: [NEED],
        acceptedSpecialRights: [],
        podOwner: owner,
        appUri: app
      },
      call: jest.fn(async (name: string) => {
        if (name === 'ldp.remote.get') return { 'interop:hasAccessNeed': [NEED] };
        if (name === 'data-authorizations.generateFromAccessNeed') return null;
        throw Error('Unexpected service call ' + name);
      })
    };
    await AccessAuthorizationsService.actions.generateFromAccessNeedGroups.call(
      {
        logger: { info: () => undefined },
        actions: {
          getByAccessNeedGroup: async () => ({
            id: `${owner}/data/access-1`,
            'interop:hasDataAuthorization': [existing.id]
          }),
          delete: async ({ resourceUri }: { resourceUri: string }) => {
            deleted.push(resourceUri);
          },
          post: async ({ resource }: { resource: Record<string, unknown> }) => {
            posted.push(resource);
            return `${owner}/data/access-2`;
          }
        }
      },
      ctx
    );
    expect(posted).toEqual([]);
    expect(deleted).toEqual([`${owner}/data/access-1`]);
  });

  test('two groups sharing a removed need ask for it once, so the second group cannot grant it anew', async () => {
    const groups = ['https://app.example/groups/a', 'https://app.example/groups/b'];
    const generated: string[] = [];
    const posted: Record<string, unknown>[] = [];
    const ctx = {
      params: {
        accessNeedGroups: groups,
        acceptedAccessNeeds: [NEED],
        acceptedSpecialRights: [],
        podOwner: owner,
        appUri: app
      },
      call: jest.fn(async (name: string, args: any) => {
        if (name === 'ldp.remote.get') return { 'interop:hasAccessNeed': [NEED] };
        if (name === 'data-authorizations.generateFromAccessNeed') {
          generated.push(args.accessNeedUri);
          // The first visit removes the grant; a second one would find none and grant the new modes
          return generated.length === 1 ? null : `${owner}/data/auth-new`;
        }
        throw Error('Unexpected service call ' + name);
      })
    };
    await AccessAuthorizationsService.actions.generateFromAccessNeedGroups.call(
      {
        logger: { info: () => undefined },
        actions: {
          getByAccessNeedGroup: async () => undefined,
          delete: async () => undefined,
          post: async ({ resource }: { resource: Record<string, unknown> }) => {
            posted.push(resource);
            return `${owner}/data/access`;
          }
        }
      },
      ctx
    );
    expect(generated).toEqual([NEED]);
    expect(posted).toEqual([]);
  });
});

describe('removing one grant of an app on a data registration', () => {
  function removeGrant(others: Record<string, unknown>[]) {
    const removed: Record<string, any>[] = [];
    const ctx = {
      params: {},
      meta: {},
      call: jest.fn(async (name: string, args: any) => {
        if (name === 'data-registrations.getByShapeTree') return existing['interop:hasDataRegistration'];
        if (name === 'data-authorizations.getForApp') return others;
        if (name === 'webacl.resource.removeRights') {
          removed.push(args.rights);
          return undefined;
        }
        if (name === 'data-grants.getByAccessNeed') return undefined;
        throw Error('Unexpected service call ' + name);
      })
    };
    return { removed, run: () => DataAuthorizationsService.hooks.after.delete(ctx, { oldData: existing }) };
  }

  test("keeps the modes the app's other grant on it still gives", async () => {
    const f = removeGrant([
      {
        ...existing,
        id: `${owner}/data/auth-other`,
        'interop:satisfiesAccessNeed': 'https://app.example/needs/other',
        'interop:accessMode': ['acl:Write']
      }
    ]);
    await f.run();
    expect(f.removed).toHaveLength(1);
    expect(f.removed[0]?.user).toMatchObject({ read: true, write: false });
    expect(f.removed[0]?.default?.user).toMatchObject({ read: true, write: false });
  });

  test('removes nothing when the other grant gives every mode', async () => {
    const f = removeGrant([{ ...existing, id: `${owner}/data/auth-other` }]);
    await f.run();
    expect(f.removed).toEqual([]);
  });

  test("a selected-instance grant on it doesn't keep container-wide modes", async () => {
    const f = removeGrant([
      {
        ...existing,
        id: `${owner}/data/auth-selected`,
        'interop:scopeOfAuthorization': 'interop:SelectedFromRegistry',
        'interop:hasDataInstance': `${owner}/data/as/note/1`
      }
    ]);
    await f.run();
    expect(f.removed[0]?.user).toMatchObject({ read: true, write: true });
  });

  test('removes every mode when it was the only grant', async () => {
    const f = removeGrant([]);
    await f.run();
    expect(f.removed[0]?.user).toMatchObject({ read: true, write: true });
  });
});
