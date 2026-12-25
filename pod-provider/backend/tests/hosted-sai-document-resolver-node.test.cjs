'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { makeResolver } = require('../candidates/hosted-sai-document-resolver.mts');
const { normalizeHostedManifest } = require('../candidates/hosted-sai-manifest');
const app='https://app.example/app',callback='https://app.example/callback',group=app+'/required',need=app+'/need';
const tree='https://shapes.example/tree#note',shape='https://shapes.example/shape#note';
const I='http://www.w3.org/ns/solid/interop#',A='http://activitypods.org/ns/core#',ACL='http://www.w3.org/ns/auth/acl#';
const ST='http://www.w3.org/ns/shapetrees#',SH='http://www.w3.org/ns/shacl#';
const oidc='https://www.w3.org/ns/solid/oidc-context.jsonld',contextUri='https://app.example/context';
const ref=x=>({'@id':x});
function fixture(){
 const ctx={id:'@id',type:'@type',interop:I,
   groups:{'@id':'interop:hasAccessNeedGroup','@type':'@id'},callback:{'@id':'interop:hasAuthorizationCallbackEndpoint','@type':'@id'}};
 const docs=new Map([
 ['application '+app,{'@context':contextUri,id:app,type:'interop:Application',groups:group,callback}],
 ['oidc '+app,{'@context':oidc,client_id:app,redirect_uris:[callback],token_endpoint_auth_method:'none'}],
 ['application '+group,{'@id':group,'@type':[I+'AccessNeedGroup'],[I+'accessNecessity']:[ref(I+'AccessRequired')],
   [I+'hasAccessNeed']:[ref(need)],[A+'hasSpecialRights']:[ref(A+'ReadInbox')]}],
 ['application '+need,{'@id':need,'@type':[I+'AccessNeed'],[I+'registeredShapeTree']:[ref(tree)],[I+'accessMode']:[ref(ACL+'Read')]}],
 ['application '+tree.split('#')[0],[{'@id':tree,[ST+'shape']:[ref(shape)]}]],
 ['application '+shape.split('#')[0],[{'@id':shape,[SH+'targetClass']:[ref('http://xmlns.com/foaf/0.1/Person')]}]]
 ]);
 const calls=[];
 const options={appUri:app,returnUri:callback,allowedShapeOrigins:['https://shapes.example'],
   allowedSpecialRights:['apods:ReadInbox'],trustedContexts:{[contextUri]:{'@context':ctx}}};
 return {docs,calls,resolve:makeResolver(options,async(uri,mode,signal)=>{
   assert(!signal.aborted);const key=mode+' '+uri;calls.push(key);
   if(!docs.has(key))throw Error('unexpected fetch');return JSON.stringify(docs.get(key));
 })};
}
test('real JSON-LD expansion and local context bind native semantic revision',async()=>{
 const f=fixture(),manifest=await f.resolve(app);
 assert.equal(manifest.appUri,app);
 assert.equal(manifest.groups[0].needs[0].classUri,'http://xmlns.com/foaf/0.1/Person');
 assert.deepEqual(manifest.groups[0].needs[0].accessModes,['acl:Read']);
 const first=normalizeHostedManifest(manifest);
 f.docs.get('application '+need)[I+'accessMode']=[ref(ACL+'Write')];
 assert.notEqual(normalizeHostedManifest(await f.resolve(app)).requirements.revision,first.requirements.revision);
 assert.equal(f.calls.filter(x=>x==='application '+contextUri).length,0);
});
test('unknown context, wrong client/callback, unapproved need/shape host or rights refuse before forbidden fetch',async()=>{
 for(const edit of [
  f=>f.docs.get('application '+app)['@context']='https://evil.example/context',
  f=>f.docs.get('oidc '+app).client_id='https://evil.example/app',
  f=>f.docs.get('oidc '+app).redirect_uris=['https://evil.example/callback'],
  f=>f.docs.get('application '+group)[I+'hasAccessNeed']=[ref('https://evil.example/need')],
  f=>f.docs.get('application '+need)[I+'registeredShapeTree']=[ref('https://evil.example/tree')],
  f=>f.docs.get('application '+group)[A+'hasSpecialRights']=[ref(A+'PostOutbox')],
  f=>f.docs.get('application '+need)[I+'scopeOfAuthorization']=[ref(I+'SelectedFromRegistry')]
 ]){const f=fixture();edit(f);await assert.rejects(f.resolve(app));assert(!f.calls.some(x=>x.includes('evil.example')));}
});
test('duplicate subject, ambiguous class or unsupported semantic fields refuse',async()=>{
 for(const edit of [
  f=>{const d=f.docs.get('application '+shape.split('#')[0]);d.push(structuredClone(d[0]));},
  f=>f.docs.get('application '+shape.split('#')[0])[0][SH+'targetClass'].push(ref('https://other.example/Class')),
  f=>f.docs.get('application '+need)[I+'delegationAllowed']=[{'@value':true}],
  f=>f.docs.get('application '+group)[I+'accessScenario']=[ref(I+'SharedAccess')]
 ]){const f=fixture();edit(f);await assert.rejects(f.resolve(app));}
});

// Raw bytes matter: a parsed fixture cannot represent duplicate object keys.
test('ambiguous JSON members refuse before consent, including escaped aliases',async()=>{
 const f=fixture();
 const options={appUri:app,returnUri:callback,allowedShapeOrigins:['https://shapes.example'],
   allowedSpecialRights:['apods:ReadInbox'],trustedContexts:{[contextUri]:{'@context':{
     id:'@id',type:'@type',interop:I,groups:{'@id':'interop:hasAccessNeedGroup','@type':'@id'},
     callback:{'@id':'interop:hasAuthorizationCallbackEndpoint','@type':'@id'}}}}};
 for(const [key,duplicate] of [
   ['oidc '+app,JSON.stringify(f.docs.get('oidc '+app)).replace('"client_id":','"client_id":"https://evil.example/app","client_id":')],
   ['application '+need,JSON.stringify(f.docs.get('application '+need)).replace('"@id":','"\\u0040id":"https://evil.example/need","@id":')],
   ['application '+group,JSON.stringify(f.docs.get('application '+group)).replace('"@type":','"@type":[],"@type":')]
 ]){
   const resolve=makeResolver(options,async(uri,mode)=>mode+' '+uri===key?duplicate:JSON.stringify(f.docs.get(mode+' '+uri)));
   await assert.rejects(resolve(app),{code:'ENROLLMENT_REQUIREMENTS_INVALID'});
 }
 const resolve=makeResolver(options,async(uri,mode)=>JSON.stringify(f.docs.get(mode+' '+uri)));
 assert.equal((await resolve(app)).appUri,app);
});

test('RDF shape fragments preserve one exact class assertion without relaxing application document admission',async()=>{
 const f=fixture();
 const rows=f.docs.get('application '+shape.split('#')[0]);
 rows.push({'@id':shape,[SH+'property']:[ref('https://shapes.example/property')]});
 assert.equal((await f.resolve(app)).groups[0].needs[0].classUri,'http://xmlns.com/foaf/0.1/Person');
 rows.push({'@id':shape,[SH+'targetClass']:[ref('http://xmlns.com/foaf/0.1/Person')]});
 await assert.rejects(f.resolve(app),{code:'ENROLLMENT_REQUIREMENTS_INVALID'});
});

test('RDF Shape Tree fragments preserve exactly one shape assertion',async()=>{
 const f=fixture();
 const rows=f.docs.get('application '+tree.split('#')[0]);
 rows.push({'@id':tree,'@type':[ST+'ShapeTree']});
 assert.equal((await f.resolve(app)).groups[0].needs[0].shapeUri,shape);
 rows.push({'@id':tree,[ST+'shape']:[ref(shape)]});
 await assert.rejects(f.resolve(app),{code:'ENROLLMENT_REQUIREMENTS_INVALID'});
});

test('pinned shape document aliases are exact and not an application identity fallback',async()=>{
 const f=fixture(),treeAlias='https://shapes.example/Note',shapeAlias='https://shapes.example/NoteShape';
 const treeKey='application '+tree.split('#')[0],shapeKey='application '+shape.split('#')[0];
 f.docs.set(treeKey,[{'@id':treeAlias,'@type':[ST+'ShapeTree'],[ST+'shape']:[ref(shape)]}]);
 f.docs.set(shapeKey,[{'@id':shapeAlias,'@type':[SH+'NodeShape'],[SH+'targetClass']:[ref('http://xmlns.com/foaf/0.1/Person')]}]);
 await assert.rejects(f.resolve(app));
 const context={'@context':{id:'@id',type:'@type',interop:I,
   groups:{'@id':'interop:hasAccessNeedGroup','@type':'@id'},callback:{'@id':'interop:hasAuthorizationCallbackEndpoint','@type':'@id'}}};
 const options={appUri:app,returnUri:callback,allowedShapeOrigins:['https://shapes.example'],
   allowedSpecialRights:['apods:ReadInbox'],trustedContexts:{[contextUri]:context},
   shapeSubjectAliases:{[tree]:treeAlias,[shape]:shapeAlias}};
 const resolve=makeResolver(options,async(uri,mode)=>JSON.stringify(f.docs.get(mode+' '+uri)));
 assert.equal((await resolve(app)).groups[0].needs[0].shapeTreeUri,tree);
 assert.equal((await resolve(app)).groups[0].needs[0].shapeUri,shape);
 assert.throws(()=>makeResolver({...options,shapeSubjectAliases:{[tree]:'https://foreign.example/Note'}},async()=>'')); 
 f.docs.get(treeKey).push({'@id':tree,[ST+'shape']:[ref(shape)]});
 await assert.rejects(resolve(app));
 f.docs.get(treeKey).pop();
 delete f.docs.get(treeKey)[0]['@type'];
 await assert.rejects(resolve(app));
});
