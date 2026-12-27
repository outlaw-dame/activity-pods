const {
  nativeScopedEndpointEnabled,
  mutateNativeScopedResource,
  discoverNativeScopedResource,
  discoverNativeScopedRegistry
} = require('../services/utils/sai-scoped-endpoint.mts');
const env = {
  NODE_ENV: 'test',
  APODS_ATPROTO_TEST_STORAGE_DISPOSABLE: 'confirmed',
  APODS_SAI_SCOPED_ENDPOINT_DISPOSABLE: 'confirmed',
  SEMAPPS_HOME_URL: 'https://paper-e2e.test:3443/'
};
test('only the exact disposable origin and test markers can enable the scoped endpoint', () => {
  expect(nativeScopedEndpointEnabled(env)).toBe(true);
  for (const patch of [
    { NODE_ENV: 'production' },
    { SEMAPPS_HOME_URL: 'https://paper.social/' },
    { APODS_ATPROTO_TEST_STORAGE_DISPOSABLE: undefined },
    { APODS_SAI_SCOPED_ENDPOINT_DISPOSABLE: 'true' }
  ]) {
    expect(nativeScopedEndpointEnabled({ ...env, ...patch })).toBe(false);
  }
});
test('secondary fixture requires its exact identity and all disposable confirmations', () => {
  const second = {
    ...env,
    SEMAPPS_HOME_URL: 'https://paper-e2e-secondary.test:3443/',
    APODS_SAI_SECOND_PROVIDER_DISPOSABLE: 'confirmed'
  };
  expect(nativeScopedEndpointEnabled(second)).toBe(true);
  for (const patch of [
    { NODE_ENV: 'production' },
    { APODS_SAI_SECOND_PROVIDER_DISPOSABLE: undefined },
    { APODS_ATPROTO_TEST_STORAGE_DISPOSABLE: undefined },
    { APODS_SAI_SCOPED_ENDPOINT_DISPOSABLE: undefined },
    { SEMAPPS_HOME_URL: 'https://paper-e2e.test:3443/' },
    { SEMAPPS_HOME_URL: 'https://other.test:3443/' }
  ]) {
    expect(nativeScopedEndpointEnabled({ ...second, ...patch })).toBe(false);
  }
  expect(nativeScopedEndpointEnabled({ ...env, APODS_SAI_SECOND_PROVIDER_DISPOSABLE: 'invalid' })).toBe(false);
});
test('direct broker invocation fails closed outside the disposable environment', async () => {
  const ctx = { params: {}, meta: {}, call: jest.fn() };
  await expect(mutateNativeScopedResource(ctx, false)).rejects.toMatchObject({ code: 403 });
  await expect(discoverNativeScopedResource(ctx)).rejects.toMatchObject({ code: 403 });
  await expect(discoverNativeScopedRegistry(ctx)).rejects.toMatchObject({ code: 403 });
  expect(ctx.call).not.toHaveBeenCalled();
});

test('removal retrieves historical provenance without live registration or membership', async () => {
  const oldEnv = Object.fromEntries(Object.keys(env).map(k => [k, process.env[k]]));
  Object.assign(process.env, env);
  const owner = 'https://paper-e2e.test:3443/p8ms1234567890123456',
    root = owner + '/data';
  const resource = root + '/private',
    app = 'https://app-e2e.test:3443/app',
    tree = 'https://shapes.example/tree';
  const iri = (value: string) => ({ type: 'uri', value });
  const integer = (value: string) => ({ type: 'literal', datatype: 'http://www.w3.org/2001/XMLSchema#integer', value });
  const boolean = (value: boolean) => ({
    type: 'literal',
    datatype: 'http://www.w3.org/2001/XMLSchema#boolean',
    value: String(value)
  });
  const call = jest.fn(async (action, params) => {
    if (action === 'auth.account.findByWebId') return { webId: owner, username: owner.split('/').pop() };
    if (action === 'solid-storage.getUrl') return root;
    if (action === 'triplestore.query' && params.query.startsWith('SELECT ?revision'))
      return [
        {
          revision: integer('2'),
          registrySetUri: iri(root + '/set'),
          registryUri: iri(root + '/registry'),
          dataRegistrationUri: iri(root + '/registration'),
          shapeTreeUri: iri(tree)
        }
      ];
    if (action === 'triplestore.query' && params.query.startsWith('SELECT ?present'))
      return [
        {
          present: boolean(true),
          recorded: boolean(true),
          current: boolean(true),
          later: boolean(false),
          projection: boolean(true)
        }
      ];
    throw Error('unexpected call ' + action);
  });
  try {
    const ctx = {
      meta: { webId: owner },
      params: {
        resourceUri: resource,
        shapeTreeUri: tree,
        expectedRevision: 1,
        operationId: '00000000-0000-4000-8000-000000000001',
        authorizations: [{ grantee: app, accessModes: [] }]
      },
      call
    };
    await expect(mutateNativeScopedResource(ctx, false)).resolves.toMatchObject({
      outcome: 'committed-current',
      revision: 2
    });
    expect(call.mock.calls.map(c => c[0])).not.toContain('app-registrations.getForAgent');
    expect(call.mock.calls.map(c => c[0])).not.toContain('data-registrations.prepareResourceMutationEvidence');
    expect(call.mock.calls.map(c => c[0])).not.toContain('triplestore.update');
  } finally {
    for (const [k, v] of Object.entries(oldEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
});

test('private registry discovery resolves provider-owned identity, never accepts a caller-selected dataset or grant URI', async () => {
  const oldEnv = Object.fromEntries(Object.keys(env).map(k => [k, process.env[k]]));
  Object.assign(process.env, env);
  const owner = 'https://paper-e2e.test:3443/p8ms1234567890123456',
    dataset = owner.split('/').pop(),
    root = owner + '/data';
  const app = 'https://app-e2e.test:3443/app',
    groupUri = app + '#group',
    ns = 'urn:apods:sai:mutation:v1:';
  const iri = (value: string) => ({ type: 'uri', value }),
    literal = (value: string) => ({ type: 'literal', datatype: 'http://www.w3.org/2001/XMLSchema#string', value });
  const token = '00000000-0000-4000-8000-000000000001';
  let open = true,
    registration = root + '/app-registration';
  const call = jest.fn(async (action, params) => {
    if (action === 'auth.account.findByWebId') return { webId: owner, username: dataset };
    if (action === 'solid-storage.getUrl') return root;
    if (action === 'registry-set.getResourceUri') return root + '/registry-set';
    if (action === 'agent-registry.getResourceUri') return root + '/agent-registry';
    if (action === 'app-registrations.getForAgent')
      return { id: registration, 'interop:registeredBy': owner, 'interop:registeredAgent': app };
    if (action === 'triplestore.query') {
      expect(params.dataset).toBe(dataset);
      expect(params.webId).toBe('system');
      if (params.query.includes('app-epoch:'))
        return [
          { p: iri(ns + 'epochOwner'), o: iri(owner) },
          { p: iri(ns + 'epochGrantee'), o: iri(app) },
          { p: iri(ns + 'epochToken'), o: literal(token) },
          { p: iri(ns + 'epochStatus'), o: literal(open ? 'open' : 'closed') }
        ];
      if (params.query.includes('scoped-registry-selections:v1')) return [];
    }
    throw Error('unexpected call ' + action);
  });
  try {
    const ctx: {
      params: Record<string, unknown>;
      meta: { webId: string; dataset?: string; $responseHeaders?: Record<string, string> };
      call: typeof call;
    } = { params: { agent: app, groupUri }, meta: { webId: owner, dataset: 'settings' }, call };
    await expect(discoverNativeScopedRegistry(ctx)).rejects.toMatchObject({ code: 403 });
    expect(ctx.meta.dataset).toBe(dataset);
    expect(ctx.meta.$responseHeaders).toMatchObject({ 'Cache-Control': 'no-store', Vary: 'Authorization, DPoP' });
    expect(
      call.mock.calls.some(
        ([action, p]) => action === 'triplestore.query' && p.query.includes('scoped-registry-selections:v1')
      )
    ).toBe(true);
    expect(call.mock.calls.some(([action]) => action === 'triplestore.update')).toBe(false);
    for (const params of [
      { agent: app, groupUri, owner },
      { agent: app, groupUri, grantUri: root + '/foreign' },
      { agent: app, groupUri: 'https://foreign.example/group' },
      { agent: 'https://foreign.example/app', groupUri }
    ]) {
      call.mockClear();
      await expect(discoverNativeScopedRegistry({ ...ctx, params })).rejects.toMatchObject({ code: 403 });
      expect(call).not.toHaveBeenCalled();
    }
    call.mockClear();
    await expect(
      discoverNativeScopedRegistry({ ...ctx, meta: { webId: app, impersonatedUser: owner } })
    ).rejects.toMatchObject({ code: 403 });
    expect(call).not.toHaveBeenCalled();
    call.mockClear();
    open = false;
    await expect(discoverNativeScopedRegistry(ctx)).rejects.toMatchObject({ code: 403 });
    expect(call.mock.calls.some(([action]) => action === 'app-registrations.getForAgent')).toBe(false);
    open = true;
    registration = owner + '/outside-storage';
    call.mockClear();
    await expect(discoverNativeScopedRegistry(ctx)).rejects.toMatchObject({ code: 403 });
    expect(
      call.mock.calls.some(
        ([action, p]) => action === 'triplestore.query' && p.query.includes('scoped-registry-selections:v1')
      )
    ).toBe(false);
  } finally {
    for (const [k, v] of Object.entries(oldEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
});
