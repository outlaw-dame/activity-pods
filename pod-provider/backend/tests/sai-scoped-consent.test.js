const {makeNativeScopedConsentFlow}=require('../services/utils/sai-scoped-consent.mts');
const env={NODE_ENV:'test',APODS_ATPROTO_TEST_STORAGE_DISPOSABLE:'confirmed',
  APODS_SAI_SCOPED_ENDPOINT_DISPOSABLE:'confirmed',SEMAPPS_HOME_URL:'https://paper-e2e.test:3443/'};
const owner='https://paper-e2e.test:3443/p8ms1234567890123456',root=owner+'/data',app='https://app-e2e.test:3443/app';
const tree='https://shapes.example/tree',resource=root+'/one';
const selection={groupUri:app+'#group',needUri:app+'#need'};
const manifest={appUri:app,clientId:app,callbackUri:'https://app-e2e.test:3443/callback',
  redirectUris:['https://app-e2e.test:3443/callback'],groups:[{uri:selection.groupUri,necessity:'optional',rights:[],
    needs:[{uri:selection.needUri,shapeTreeUri:tree,shapeUri:'https://shapes.example/shape',
      classUri:'https://shapes.example/Class',accessModes:['acl:Read','acl:Write'],scope:'interop:All'}]}]};
const uri=value=>({type:'uri',value});
const lit=(value,datatype)=>({type:'literal',value:String(value),datatype:'http://www.w3.org/2001/XMLSchema#'+datatype});
const token='00000000-0000-4000-8000-000000000001';
function fixture(){
  let epoch=token;
  const call=jest.fn(async(action,params)=>{
    if(action==='auth.account.findByWebId')return {webId:owner,username:owner.split('/').pop()};
    if(action==='app-registrations.getForAgent')return {id:root+'/registration-app','interop:registeredBy':owner,'interop:registeredAgent':app};
    if(action==='data-registrations.prepareResourceMutationEvidence')return {owner,storageRoot:root,resourceUri:resource,
      shapeTreeUri:tree,registrySetUri:root+'/set',registryUri:root+'/registry',dataRegistrationUri:root+'/registration'};
    if(action==='triplestore.query'&&params.query.startsWith('SELECT ?p ?o')){
      const ns='urn:apods:sai:mutation:v1:';
      return [{p:uri(ns+'epochOwner'),o:uri(owner)},{p:uri(ns+'epochGrantee'),o:uri(app)},
        {p:uri(ns+'epochToken'),o:lit(epoch,'string')},{p:uri(ns+'epochStatus'),o:lit('open','string')}];
    }
    if(action==='triplestore.query'&&params.query.startsWith('SELECT ?present'))
      return [{present:lit(true,'boolean'),recorded:lit(true,'boolean'),current:lit(true,'boolean'),later:lit(false,'boolean'),projection:lit(true,'boolean')}];
    throw Error('unexpected call '+action);
  });
  const ctx={meta:{webId:owner},params:{shapeTreeUri:tree,resourceUri:resource,expectedRevision:0,operationId:token,
    authorizations:[{grantee:app,accessModes:['acl:Read']}]},call};
  return {ctx,call,changeEpoch:()=>{epoch='00000000-0000-4000-8000-000000000002';}};
}
test('owner review is read only; fresh commit refuses changed document, selection, epoch and app impersonation',async()=>{
  const old=Object.fromEntries(Object.keys(env).map(k=>[k,process.env[k]]));Object.assign(process.env,env);
  try{
    const {ctx,call,changeEpoch}=fixture();
    let resolved=manifest;
    const resolve=jest.fn(async()=>JSON.parse(JSON.stringify(resolved)));
    const flow=makeNativeScopedConsentFlow(resolve);
    const reviewed=await flow.review(ctx,selection);
    expect(reviewed).toMatchObject({owner,resourceUri:resource,appUri:app,approvedModes:['acl:Read']});
    expect(reviewed.reviewDigest).toMatch(/^[a-f0-9]{64}$/);
    expect(call.mock.calls.some(([action])=>action==='triplestore.update')).toBe(false);
    await expect(flow.commit(ctx,selection,reviewed.reviewDigest,false)).resolves.toMatchObject({outcome:'committed-current'});
    expect(resolve).toHaveBeenCalledTimes(2);
    expect(call.mock.calls.find(([action,params])=>action==='triplestore.query'&&params.query.startsWith('SELECT ?present'))[1].query)
      .toContain(reviewed.reviewDigest);
    resolved=JSON.parse(JSON.stringify(manifest));resolved.groups[0].needs[0].classUri='https://shapes.example/Changed';
    await expect(flow.commit(ctx,selection,reviewed.reviewDigest,false)).rejects.toMatchObject({code:403});
    resolved=manifest;
    await expect(flow.commit(ctx,{...selection,needUri:app+'#unknown'},reviewed.reviewDigest,false)).rejects.toMatchObject({code:403});
    changeEpoch();
    await expect(flow.commit(ctx,selection,reviewed.reviewDigest,false)).rejects.toMatchObject({code:403});
    const before=resolve.mock.calls.length;
    ctx.meta.impersonatedUser=owner;ctx.meta.webId=app;
    await expect(flow.review(ctx,selection)).rejects.toMatchObject({code:403});
    expect(resolve).toHaveBeenCalledTimes(before);
    expect(call.mock.calls.some(([action])=>action==='triplestore.update')).toBe(false);
  }finally{for(const [key,value] of Object.entries(old)){if(value===undefined)delete process.env[key];else process.env[key]=value;}}
});
test('review rejects mode expansion and a lifecycle change during remote I/O',async()=>{
  const old=Object.fromEntries(Object.keys(env).map(k=>[k,process.env[k]]));Object.assign(process.env,env);
  try{
    const {ctx,changeEpoch}=fixture();
    ctx.params.authorizations[0].accessModes=['acl:Append'];
    await expect(makeNativeScopedConsentFlow(async()=>manifest).review(ctx,selection)).rejects.toThrow();
    ctx.params.authorizations[0].accessModes=['acl:Read'];
    await expect(makeNativeScopedConsentFlow(async()=>{changeEpoch();return manifest;}).review(ctx,selection)).rejects.toThrow();
  }finally{for(const [key,value] of Object.entries(old)){if(value===undefined)delete process.env[key];else process.env[key]=value;}}
});
