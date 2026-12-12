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
test('disabled and unrelated actions are unchanged; metadata identity is also honored', () => {
  const next=jest.fn(ctx=>ctx.meta.$cache);
  const action={name:'webacl.resource.hasRights'};
  expect(ScopedAuthorizationCacheMiddleware({enabled:false,grantee}).localAction(next,action)).toBe(next);
  const middleware=ScopedAuthorizationCacheMiddleware({enabled:true,grantee});
  expect(middleware.localAction(next,{name:'triplestore.update'})).toBe(next);
  expect(middleware.localAction(next,action)({params:{},meta:{webId:grantee}})).toBe(false);
});
