const { DataRegistrationsService: service } = require('../services/sai/data-registrations.mts');
const owner = 'https://provider.example/alice';
const root = owner + '/data';
const resource = root + '/flat-uuid';
const tree = 'https://shapes.example/articles#tree';
const grantee = 'https://app.example/client';
const evidence = {
  owner,
  registryUri: root + '/registry',
  dataRegistrationUri: root + '/articles',
  shapeTreeUri: tree,
  resourceUri: resource
};
interface Authorization {
  grantee: string;
  accessModes: string[];
}
function fixture(authorizations: Authorization[], proof = evidence) {
  const meta: { webId: string; impersonatedUser?: string } = { webId: owner };
  const ctx = {
    params: { shapeTreeUri: tree, resourceUri: resource, authorizations },
    meta,
    // eslint-disable-next-line @typescript-eslint/no-unused-vars -- params is part of the fake's call signature
    call: jest.fn<Promise<unknown>, [name: string, params?: any]>(async (name, params) => {
      if (name === 'auth.account.findByWebId') return { webId: owner, username: 'alice' };
      if (name === 'solid-storage.getUrl') return root;
      throw Error('Unexpected service call ' + name);
    })
  };
  const membership = jest.fn(async () => proof);
  return {
    ctx,
    membership,
    run: () =>
      service.actions.prepareResourceAuthorizationBatch.handler.call(
        { actions: { resolveResourceMembership: membership } },
        ctx
      )
  };
}
test('preflight composes normalized bounded owner batch and current native membership without granting anything', async () => {
  const f = fixture([
    { grantee, accessModes: ['acl:Read'] },
    { grantee: 'https://other.example/bob', accessModes: [] }
  ]);
  const result = await f.run();
  expect(result).toEqual({
    ...evidence,
    authorizations: f.ctx.params.authorizations,
    evidenceOnly: true,
    permissionsChanged: false
  });
  expect(f.membership).toHaveBeenCalledWith({ shapeTreeUri: tree, resourceUri: resource }, { parentCtx: f.ctx });
  expect(f.ctx.call.mock.calls.map(c => c[0])).toEqual(['auth.account.findByWebId', 'solid-storage.getUrl']);
  expect(Object.isFrozen(result.authorizations)).toBe(true);
});
test('invalid batch fails before any membership resolution, including invalid final entry', async () => {
  const valid = { grantee, accessModes: ['acl:Read'] };
  for (const batch of [
    [valid, { grantee: 'https://other.example/bob', accessModes: ['acl:Admin'] }],
    [valid, valid],
    [valid, { grantee: owner, accessModes: ['acl:Read'] }],
    Array.from({ length: 65 }, (_, i) => ({ grantee: 'https://app.example/' + i, accessModes: ['acl:Read'] }))
  ]) {
    const f = fixture(batch);
    await expect(f.run()).rejects.toThrow();
    expect(f.membership).not.toHaveBeenCalled();
    expect(f.ctx.call.mock.calls.map(c => c[0])).toEqual(['auth.account.findByWebId']);
  }
});
test('impersonation, foreign resources and mismatched membership refuse before returning a plan', async () => {
  const batch = [{ grantee, accessModes: ['acl:Read'] }];
  const f = fixture(batch);
  f.ctx.meta.impersonatedUser = owner;
  await expect(f.run()).rejects.toThrow();
  expect(f.ctx.call).not.toHaveBeenCalled();
  const foreign = fixture(batch);
  foreign.ctx.params.resourceUri = root + '-other/id';
  await expect(foreign.run()).rejects.toThrow();
  expect(foreign.membership).not.toHaveBeenCalled();
  for (const patch of [
    { owner: 'https://provider.example/bob' },
    { shapeTreeUri: tree + '2' },
    { resourceUri: root + '/other' },
    { registryUri: 'https://provider.example/bob/data/registry' }
  ]) {
    await expect(fixture(batch, { ...evidence, ...patch }).run()).rejects.toThrow();
  }
});

test('mutation preparation derives registry-set and queries the authenticated dataset without writing', async () => {
  const f = fixture([{ grantee, accessModes: ['acl:Read'] }]);
  const original = f.ctx.call.getMockImplementation()!;
  f.ctx.call.mockImplementation(async (name, params) => {
    if (name === 'registry-set.getResourceUri') return root + '/registry-set';
    if (name === 'triplestore.query') {
      expect(params.dataset).toBe('alice');
      expect(params.webId).toBe('system');
      expect(params.query).toContain('ASK WHERE');
      expect(params.query).toContain('hasRegistrySet');
      return true;
    }
    return original(name, params);
  });
  const self = { actions: { prepareResourceAuthorizationBatch: jest.fn(async () => evidence) } };
  const result = await service.actions.prepareResourceMutationEvidence.handler.call(self, f.ctx);
  expect(result).toEqual({
    ...evidence,
    storageRoot: root,
    registrySetUri: root + '/registry-set',
    authorizations: f.ctx.params.authorizations,
    evidenceOnly: true,
    permissionsChanged: false
  });
  expect(f.ctx.call.mock.calls.map(c => c[0])).toEqual([
    'auth.account.findByWebId',
    'solid-storage.getUrl',
    'registry-set.getResourceUri',
    'triplestore.query'
  ]);
  for (const denied of [false, undefined, { boolean: true }]) {
    f.ctx.call.mockImplementation(async (name, params) => {
      if (name === 'registry-set.getResourceUri') return root + '/registry-set';
      if (name === 'triplestore.query') return denied;
      return original(name, params);
    });
    await expect(service.actions.prepareResourceMutationEvidence.handler.call(self, f.ctx)).rejects.toThrow();
  }
  f.ctx.call.mockImplementation(async (name, params) => {
    if (name === 'registry-set.getResourceUri') return 'https://foreign.example/bob/data/registry-set';
    if (name === 'triplestore.query') throw Error('Unexpected query');
    return original(name, params);
  });
  await expect(service.actions.prepareResourceMutationEvidence.handler.call(self, f.ctx)).rejects.toMatchObject({
    code: 'SAI_DATA_REGISTRATION_SCOPE_REFUSED'
  });
});
