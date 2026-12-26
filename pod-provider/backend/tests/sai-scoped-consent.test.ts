const { makeNativeScopedConsentFlow } = require('../services/utils/sai-scoped-consent.mts');
const env = {
  NODE_ENV: 'test',
  APODS_ATPROTO_TEST_STORAGE_DISPOSABLE: 'confirmed',
  APODS_SAI_SCOPED_ENDPOINT_DISPOSABLE: 'confirmed',
  SEMAPPS_HOME_URL: 'https://paper-e2e.test:3443/'
};
const owner = 'https://paper-e2e.test:3443/p8ms1234567890123456',
  root = owner + '/data',
  app = 'https://app-e2e.test:3443/app';
const tree = 'https://shapes.example/tree',
  resource = root + '/one';
const selection = { groupUri: app + '#group', needUri: app + '#need' };
const manifest = {
  appUri: app,
  clientId: app,
  callbackUri: 'https://app-e2e.test:3443/callback',
  redirectUris: ['https://app-e2e.test:3443/callback'],
  groups: [
    {
      uri: selection.groupUri,
      necessity: 'optional',
      rights: [],
      needs: [
        {
          uri: selection.needUri,
          shapeTreeUri: tree,
          shapeUri: 'https://shapes.example/shape',
          classUri: 'https://shapes.example/Class',
          accessModes: ['acl:Read', 'acl:Write'],
          scope: 'interop:All'
        }
      ]
    }
  ]
};
const uri = (value: string) => ({ type: 'uri', value });
const lit = (value: unknown, datatype: string) => ({
  type: 'literal',
  value: String(value),
  datatype: 'http://www.w3.org/2001/XMLSchema#' + datatype
});
const token = '00000000-0000-4000-8000-000000000001';
function fixture() {
  let epoch = token;
  const call = jest.fn(async (action: string, params: { query: string }) => {
    if (action === 'auth.account.findByWebId') return { webId: owner, username: owner.split('/').pop() };
    if (action === 'solid-storage.getUrl') return root;
    if (action === 'registry-set.getResourceUri') return root + '/set';
    if (action === 'agent-registry.getResourceUri') return root + '/agent-registry';
    if (
      action === 'triplestore.query' &&
      params.query.includes('scoped-registry-selections:v1') &&
      params.query.startsWith('SELECT ?p ?o')
    )
      return [];
    if (action === 'triplestore.query' && params.query.startsWith('SELECT DISTINCT ?timestamp'))
      return [{ timestamp: lit('2026-12-12T00:00:00Z', 'dateTime') }];
    if (action === 'triplestore.query' && params.query.startsWith('SELECT ?admitted'))
      return [{ admitted: lit(true, 'boolean'), recorded: lit(true, 'boolean'), absent: lit(false, 'boolean') }];
    if (action === 'app-registrations.getForAgent')
      return { id: root + '/registration-app', 'interop:registeredBy': owner, 'interop:registeredAgent': app };
    if (action === 'data-registrations.prepareResourceMutationEvidence')
      return {
        owner,
        storageRoot: root,
        resourceUri: resource,
        shapeTreeUri: tree,
        registrySetUri: root + '/set',
        registryUri: root + '/registry',
        dataRegistrationUri: root + '/registration'
      };
    if (action === 'triplestore.query' && params.query.startsWith('SELECT ?p ?o')) {
      const ns = 'urn:apods:sai:mutation:v1:';
      return [
        { p: uri(ns + 'epochOwner'), o: uri(owner) },
        { p: uri(ns + 'epochGrantee'), o: uri(app) },
        { p: uri(ns + 'epochToken'), o: lit(epoch, 'string') },
        { p: uri(ns + 'epochStatus'), o: lit('open', 'string') }
      ];
    }
    if (action === 'triplestore.query' && params.query.startsWith('SELECT ?present'))
      return [
        {
          present: lit(true, 'boolean'),
          recorded: lit(true, 'boolean'),
          current: lit(true, 'boolean'),
          later: lit(false, 'boolean'),
          projection: lit(true, 'boolean')
        }
      ];
    throw Error('unexpected call ' + action);
  });
  // impersonatedUser and $statusCode are set by the test and by the flow.
  const ctx = {
    meta: { webId: owner } as { webId: string; impersonatedUser?: string; $statusCode?: number },
    params: {
      shapeTreeUri: tree,
      resourceUri: resource,
      expectedRevision: 0,
      operationId: token,
      authorizations: [{ grantee: app, accessModes: ['acl:Read'] }]
    },
    call
  };
  return {
    ctx,
    call,
    changeEpoch: () => {
      epoch = '00000000-0000-4000-8000-000000000002';
    }
  };
}
test('owner review is read only; fresh commit refuses changed document, selection, epoch and app impersonation', async () => {
  const old = Object.fromEntries(Object.keys(env).map(k => [k, process.env[k]]));
  Object.assign(process.env, env);
  try {
    const { ctx, call, changeEpoch } = fixture();
    let resolved = manifest;
    const resolve = jest.fn(async () => JSON.parse(JSON.stringify(resolved)));
    const flow = makeNativeScopedConsentFlow(resolve);
    const reviewed = await flow.review(ctx, selection);
    expect(reviewed).toMatchObject({ owner, resourceUri: resource, appUri: app, approvedModes: ['acl:Read'] });
    expect(reviewed.reviewDigest).toMatch(/^[a-f0-9]{64}$/);
    expect(call.mock.calls.some(([action]) => action === 'triplestore.update')).toBe(false);
    await expect(flow.commit(ctx, selection, reviewed.reviewDigest, false)).resolves.toMatchObject({
      outcome: 'committed-current'
    });
    expect(resolve).toHaveBeenCalledTimes(2);
    expect(
      call.mock.calls.find(
        ([action, params]) => action === 'triplestore.query' && params.query.startsWith('SELECT ?present')
      )![1].query
    ).toContain(reviewed.reviewDigest);
    resolved = JSON.parse(JSON.stringify(manifest));
    resolved.groups[0]!.needs[0]!.classUri = 'https://shapes.example/Changed';
    await expect(flow.commit(ctx, selection, reviewed.reviewDigest, false)).rejects.toMatchObject({ code: 403 });
    resolved = manifest;
    await expect(
      flow.commit(ctx, { ...selection, needUri: app + '#unknown' }, reviewed.reviewDigest, false)
    ).rejects.toMatchObject({ code: 403 });
    changeEpoch();
    await expect(flow.commit(ctx, selection, reviewed.reviewDigest, false)).rejects.toMatchObject({ code: 403 });
    const before = resolve.mock.calls.length;
    ctx.meta.impersonatedUser = owner;
    ctx.meta.webId = app;
    await expect(flow.review(ctx, selection)).rejects.toMatchObject({ code: 403 });
    expect(resolve).toHaveBeenCalledTimes(before);
    expect(call.mock.calls.some(([action]) => action === 'triplestore.update')).toBe(false);
  } finally {
    for (const [key, value] of Object.entries(old)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
});
test('review rejects mode expansion and a lifecycle change during remote I/O', async () => {
  const old = Object.fromEntries(Object.keys(env).map(k => [k, process.env[k]]));
  Object.assign(process.env, env);
  try {
    const { ctx, changeEpoch } = fixture();
    ctx.params.authorizations[0]!.accessModes = ['acl:Append'];
    await expect(makeNativeScopedConsentFlow(async () => manifest).review(ctx, selection)).rejects.toThrow();
    ctx.params.authorizations[0]!.accessModes = ['acl:Read'];
    await expect(
      makeNativeScopedConsentFlow(async () => {
        changeEpoch();
        return manifest;
      }).review(ctx, selection)
    ).rejects.toThrow();
  } finally {
    for (const [key, value] of Object.entries(old)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
});

test('provider consent publication binds the original registry predecessor and distinguishes permission from publication', async () => {
  const old = Object.fromEntries(Object.keys(env).map(k => [k, process.env[k]]));
  Object.assign(process.env, env);
  try {
    const { ctx, call } = fixture();
    const flow = makeNativeScopedConsentFlow(async () => JSON.parse(JSON.stringify(manifest)));
    const review = await flow.reviewPublication(ctx, selection);
    expect(review.previous).toEqual({ revision: 0, accessGrantUri: null });
    expect(review.reviewDigest).not.toBe((await flow.review(ctx, selection)).reviewDigest);
    expect(call.mock.calls.some(([action]) => action === 'triplestore.update')).toBe(false);
    await expect(
      flow.commitPublication(ctx, selection, review.reviewDigest, { revision: 1, accessGrantUri: null }, false)
    ).rejects.toMatchObject({ code: 403 });
    const committed = await flow.commitPublication(ctx, selection, review.reviewDigest, review.previous, false);
    expect(committed.permission).toMatchObject({ outcome: 'committed-current', revision: 1 });
    expect(committed.publication).toMatchObject({ outcome: 'recorded-current', revision: 1 });
    expect(
      call.mock.calls.some(
        ([action, p]) =>
          action === 'triplestore.query' &&
          p.query.startsWith('SELECT ?admitted') &&
          p.query.includes(review.reviewDigest)
      )
    ).toBe(true);
    expect(call.mock.calls.some(([action]) => action === 'triplestore.update')).toBe(false);
    const original = call.getMockImplementation()!;
    call.mockImplementation(async (action, p) =>
      action === 'triplestore.query' && p.query.startsWith('SELECT ?admitted')
        ? [{ admitted: lit(false, 'boolean'), recorded: lit(false, 'boolean'), absent: lit(true, 'boolean') }]
        : original(action, p)
    );
    const partial = await flow.commitPublication(ctx, selection, review.reviewDigest, review.previous, false);
    expect(partial.permission.outcome).toBe('committed-current');
    expect(partial.publication.outcome).toBe('not-admitted');
    expect(ctx.meta.$statusCode).toBe(503);
  } finally {
    for (const [key, value] of Object.entries(old)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
});

test('changed registry predecessor cannot trigger a fresh publication or permission write', async () => {
  const old = Object.fromEntries(Object.keys(env).map(k => [k, process.env[k]]));
  Object.assign(process.env, env);
  try {
    const { ctx, call } = fixture(),
      flow = makeNativeScopedConsentFlow(async () => JSON.parse(JSON.stringify(manifest)));
    const review = await flow.reviewPublication(ctx, selection);
    const ns = 'urn:apods:sai:mutation:v1:',
      original = call.getMockImplementation()!;
    const fields = {
      owner,
      storageRoot: root,
      registrySetUri: root + '/set',
      agentRegistryUri: root + '/agent-registry',
      appRegistrationUri: root + '/registration-app',
      grantee: app,
      accessNeedGroup: selection.groupUri
    };
    call.mockImplementation(async (action, p) => {
      if (
        action === 'triplestore.query' &&
        p.query.startsWith('SELECT ?p ?o') &&
        p.query.includes('scoped-registry-selections:v1')
      )
        return [
          ...Object.entries(fields).map(([k, v]) => ({ p: uri(ns + k), o: uri(v) })),
          { p: uri(ns + 'revision'), o: lit(1, 'integer') },
          { p: uri(ns + 'selectionStatus'), o: lit('withdrawn', 'string') }
        ];
      if (action === 'triplestore.query' && p.query.startsWith('SELECT DISTINCT ?timestamp')) return [];
      return original(action, p);
    });
    await expect(
      flow.commitPublication(ctx, selection, review.reviewDigest, review.previous, false)
    ).rejects.toMatchObject({ code: 403 });
    expect(call.mock.calls.some(([action]) => action === 'triplestore.update')).toBe(false);
  } finally {
    for (const [key, value] of Object.entries(old)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
});
