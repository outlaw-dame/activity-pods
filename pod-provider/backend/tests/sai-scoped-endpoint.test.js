const { nativeScopedEndpointEnabled, mutateNativeScopedResource, discoverNativeScopedResource } = require('../services/utils/sai-scoped-endpoint.mts');
const env = { NODE_ENV: 'test', APODS_ATPROTO_TEST_STORAGE_DISPOSABLE: 'confirmed',
  APODS_SAI_SCOPED_ENDPOINT_DISPOSABLE: 'confirmed', SEMAPPS_HOME_URL: 'https://paper-e2e.test:3443/' };
test('only the exact disposable origin and test markers can enable the scoped endpoint', () => {
  expect(nativeScopedEndpointEnabled(env)).toBe(true);
  for (const patch of [{NODE_ENV:'production'}, {SEMAPPS_HOME_URL:'https://paper.social/'},
    {APODS_ATPROTO_TEST_STORAGE_DISPOSABLE:undefined}, {APODS_SAI_SCOPED_ENDPOINT_DISPOSABLE:'true'}]) {
    expect(nativeScopedEndpointEnabled({...env,...patch})).toBe(false);
  }
});
test('direct broker invocation fails closed outside the disposable environment', async () => {
  const ctx = { params: {}, meta: {}, call: jest.fn() };
  await expect(mutateNativeScopedResource(ctx, false)).rejects.toMatchObject({code:403});
  await expect(discoverNativeScopedResource(ctx)).rejects.toMatchObject({code:403});
  expect(ctx.call).not.toHaveBeenCalled();
});

test('removal retrieves historical provenance without live registration or membership', async () => {
  const oldEnv = Object.fromEntries(Object.keys(env).map(k => [k, process.env[k]]));
  Object.assign(process.env, env);
  const owner = 'https://paper-e2e.test:3443/p8ms1234567890123456', root = owner + '/data';
  const resource = root + '/private', app = 'https://app-e2e.test:3443/app', tree = 'https://shapes.example/tree';
  const iri = value => ({ type: 'uri', value });
  const integer = value => ({type:'literal',datatype:'http://www.w3.org/2001/XMLSchema#integer',value});
  const boolean = value => ({type:'literal',datatype:'http://www.w3.org/2001/XMLSchema#boolean',value:String(value)});
  const call = jest.fn(async (action, params) => {
    if (action === 'auth.account.findByWebId') return {webId:owner,username:owner.split('/').pop()};
    if (action === 'solid-storage.getUrl') return root;
    if (action === 'triplestore.query' && params.query.startsWith('SELECT ?revision')) return [{
      revision:integer('2'),registrySetUri:iri(root+'/set'),registryUri:iri(root+'/registry'),
      dataRegistrationUri:iri(root+'/registration'),shapeTreeUri:iri(tree)
    }];
    if (action === 'triplestore.query' && params.query.startsWith('SELECT ?present')) return [{
      present:boolean(true),recorded:boolean(true),current:boolean(true),later:boolean(false),projection:boolean(true)
    }];
    throw Error('unexpected call '+action);
  });
  try {
    const ctx = { meta:{webId:owner}, params:{resourceUri:resource,shapeTreeUri:tree,expectedRevision:1,
      operationId:'00000000-0000-4000-8000-000000000001',authorizations:[{grantee:app,accessModes:[]}]},call };
    await expect(mutateNativeScopedResource(ctx,false)).resolves.toMatchObject({outcome:'committed-current',revision:2});
    expect(call.mock.calls.map(c=>c[0])).not.toContain('app-registrations.getForAgent');
    expect(call.mock.calls.map(c=>c[0])).not.toContain('data-registrations.prepareResourceMutationEvidence');
    expect(call.mock.calls.map(c=>c[0])).not.toContain('triplestore.update');
  } finally {
    for (const [k,v] of Object.entries(oldEnv)) { if(v===undefined) delete process.env[k]; else process.env[k]=v; }
  }
});
