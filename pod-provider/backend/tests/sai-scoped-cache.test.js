const { ServiceBroker } = require('moleculer');
const { ScopedAuthorizationCacheMiddleware } = require('../middlewares/sai-scoped-cache.mts');
const grantee = 'https://app.example/client', other = 'https://app.example/other';
test('outermost scoped middleware bypasses both real Moleculer cache reads and writes', async () => {
  let allow = false, calls = 0;
  const broker = new ServiceBroker({ logger:false, cacher:'Memory',
    middlewares:[ScopedAuthorizationCacheMiddleware({enabled:true,grantee})] });
  broker.createService({name:'webacl.resource',actions:{hasRights:{
    cache:{keys:['resourceUri','rights','webId']},
    handler(){calls++;return {read:allow};}
  }}});
  await broker.start();
  try {
    const params = {resourceUri:'https://pod.example/alice/private',rights:{read:true},webId:grantee};
    const key = broker.cacher.getCacheKey('webacl.resource.hasRights',params,{},['resourceUri','rights','webId']);
    await broker.cacher.set(key,{read:true});
    expect(await broker.call('webacl.resource.hasRights',params)).toEqual({read:false});
    expect(await broker.cacher.get(key)).toEqual({read:true});
    allow=true;
    expect(await broker.call('webacl.resource.hasRights',params)).toEqual({read:true});
    allow=false;
    expect(await broker.call('webacl.resource.hasRights',params)).toEqual({read:false});
    expect(calls).toBe(3);
    const unrelated={...params,webId:other};
    expect(await broker.call('webacl.resource.hasRights',unrelated)).toEqual({read:false});
    allow=true;
    expect(await broker.call('webacl.resource.hasRights',unrelated)).toEqual({read:false});
    expect(calls).toBe(4);
  } finally { await broker.stop(); }
});
test('disabled and unrelated schemas are unchanged; existing cache predicates and metadata identity are honored', () => {
  const oldEnabled=jest.fn(function(ctx){return this.name==='webacl.resource' && ctx.meta.permitted===true;});
  const action={cache:{enabled:oldEnabled,keys:['webId']}};
  const schema={name:'webacl.resource',actions:{hasRights:action,addRights:action}};
  ScopedAuthorizationCacheMiddleware({enabled:false,grantee}).serviceCreating(null,schema);
  expect(schema.actions.hasRights).toBe(action);
  ScopedAuthorizationCacheMiddleware({enabled:true,grantee}).serviceCreating(null,schema);
  const predicate=schema.actions.hasRights.cache.enabled;
  expect(predicate.call({name:'webacl.resource'},{params:{},meta:{webId:grantee,permitted:true}})).toBe(false);
  expect(oldEnabled).not.toHaveBeenCalled();
  expect(predicate.call({name:'webacl.resource'},{params:{webId:other},meta:{permitted:true}})).toBe(true);
  expect(predicate.call({name:'webacl.resource'},{params:{webId:other},meta:{permitted:false}})).toBe(false);
  expect(schema.actions.addRights).toBe(action);
  expect(schema.actions.hasRights.cache.keys).toEqual(['webId']);
  expect(action.cache.enabled).toBe(oldEnabled);
});
