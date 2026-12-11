'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {normalizeResourceAuthorizationBatch,authorizeDelegatedGrant,exactNativeAppRegistration,readNativeAppRegistration,resolveNativeRegistrationOwner,hasNativeAppLookupIdentity}=require('../services/utils/sai-v23-policy.mts');
const owner='https://pod.example/alice',friend='https://other.example/bob',app='https://app.example/reader',other='https://third.example/charlie';
const tree='https://shapes.example/tree#article',registration=owner+'/data/articles',resource=registration+'/one';
function fixture(){
 const parent={id:owner+'/grants/1',dataOwner:owner,grantedBy:owner,grantee:friend,dataRegistration:registration,
   shapeTree:tree,scope:'interop:SelectedFromRegistry',instances:[resource],accessModes:['acl:Read'],
   delegationAllowed:false,delegationLimit:0};
 const request={parentGrant:parent.id,dataOwner:owner,grantedBy:friend,grantee:app,granteeType:'interop:Application',
   dataRegistration:registration,shapeTree:tree,scope:parent.scope,instances:[resource],accessModes:['acl:Read']};
 return {parent,request,context:{authenticatedWebId:friend,verifiedGranteeType:'interop:Application',
   verifiedGranteeWebId:app,parentCurrent:true,applicationConsent:{
     current:true,consentingWebId:friend,appUri:app,dataOwner:owner,dataRegistration:registration,
     shapeTree:tree,scope:parent.scope,instances:[resource],accessModes:['acl:Read']}}};
}
test('complete authorization batch validates before any write; no owner escape, duplicates or unknown modes',()=>{
 const selection=[{grantee:friend,accessModes:['acl:Read']},{grantee:other,accessModes:[]}];
 const result=normalizeResourceAuthorizationBatch(owner,resource,selection);
 assert.deepEqual(result.authorizations,selection);
 assert(Object.isFrozen(result.authorizations[0].accessModes));
 for(const bad of [owner+'/../victim/private',owner+'2/private',owner+'/data/%2e%2e/private',owner+'/data/%252fprivate']){
   assert.throws(()=>normalizeResourceAuthorizationBatch(owner,bad,selection));
 }
 for(const invalid of [[...selection,{grantee:friend,accessModes:['acl:Write']}],
   [{grantee:friend,accessModes:['acl:Admin']}],[{grantee:friend,accessModes:['acl:Read'],owner}],
   [{grantee:owner,accessModes:[]}]]){
   assert.throws(()=>normalizeResourceAuthorizationBatch(owner,resource,invalid));
 }
});
test('application exception requires verified app identity and current exact application consent',()=>{
 const f=fixture();const result=authorizeDelegatedGrant(f.parent,f.request,f.context);
 assert.equal(result.delegationAllowed,false);assert.equal(result.delegationLimit,0);
 for(const patch of [{parentCurrent:false},{authenticatedWebId:other},{verifiedGranteeType:'interop:SocialAgent'},
   {verifiedGranteeWebId:other},{applicationConsent:undefined}]){
   assert.throws(()=>authorizeDelegatedGrant(f.parent,f.request,{...f.context,...patch}));
 }
 for(const patch of [{current:false},{consentingWebId:other},{appUri:other},{dataOwner:friend},
   {dataRegistration:owner+'/data/photos'},{shapeTree:'https://shapes.example/other'},
   {accessModes:['acl:Write']},{instances:[registration+'/two']},{scope:'interop:All'},
   {scope:'interop:SelectedFromRegistry',instances:[]}]){
   assert.throws(()=>authorizeDelegatedGrant(f.parent,f.request,{...f.context,
     applicationConsent:{...f.context.applicationConsent,...patch}}));
 }
 const all={...f.parent,scope:'interop:All',instances:[]};
 assert.throws(()=>authorizeDelegatedGrant(all,{...f.request,scope:'interop:All',instances:[]},f.context));
 const allConsent={...f.context,applicationConsent:{...f.context.applicationConsent,scope:'interop:All',instances:[]}};
 assert.equal(authorizeDelegatedGrant(all,{...f.request,scope:'interop:All',instances:[]},allConsent).scope,'interop:All');
 assert.equal(authorizeDelegatedGrant(all,f.request,allConsent).scope,'interop:SelectedFromRegistry');
});
test('social delegation denied without explicit allowance and positive depth',()=>{
 const f=fixture(),request={...f.request,grantee:other,granteeType:'interop:SocialAgent'},
   context={...f.context,verifiedGranteeType:'interop:SocialAgent',verifiedGranteeWebId:other};
 assert.throws(()=>authorizeDelegatedGrant(f.parent,request,context));
 assert.throws(()=>authorizeDelegatedGrant({...f.parent,delegationAllowed:true},request,context));
 assert.equal(authorizeDelegatedGrant({...f.parent,delegationAllowed:true,delegationLimit:1},request,context).delegationLimit,0);
 assert.equal(authorizeDelegatedGrant({...f.parent,delegationAllowed:true,delegationLimit:2},request,context).delegationLimit,1);
});
test('no widening modes, instances, scope, grantee or origin authority',()=>{
 const f=fixture();
 for(const patch of [{accessModes:['acl:Write']},{instances:[registration+'/two']},{scope:'interop:All',instances:[]},
  {dataRegistration:owner+'/data/photos'},{shapeTree:'https://other.example/tree'},{grantedBy:other},
  {grantee:friend},{grantee:other},{dataOwner:other},{parentGrant:owner+'/grants/2'}]){
   assert.throws(()=>authorizeDelegatedGrant(f.parent,{...f.request,...patch},f.context));
 }
 assert.throws(()=>authorizeDelegatedGrant({...f.parent,grantedBy:other},f.request,f.context));
 const all={...f.parent,scope:'interop:All',instances:[]};
 assert.equal(authorizeDelegatedGrant(all,f.request,f.context).scope,'interop:SelectedFromRegistry');
});

test('native registration lookup is exact, handles singular results, rejects duplicate and contradictory records',()=>{
 const r={id:owner+'/registrations/1','interop:registeredBy':owner,'interop:registeredAgent':app};
 assert.equal(exactNativeAppRegistration(undefined,owner,app),undefined);
 assert.equal(exactNativeAppRegistration([],owner,app),undefined);
 assert.deepEqual(exactNativeAppRegistration(r,owner,app),r);
 assert.deepEqual(exactNativeAppRegistration([r],owner,app),r);
 for(const rows of [[r,r],[{...r,'interop:registeredBy':friend}],[{...r,'interop:registeredAgent':other}],
  [{...r,id:friend+'/registrations/1'}],[{...r,'@id':owner+'/registrations/2'}],
  [{...r,id:owner+'/data/%252fprivate'}]]) {
   assert.throws(()=>exactNativeAppRegistration(rows,owner,app));
 }
});

test('registration discovery is owner-only, uses exact native dataset, and fails before lookup on invalid identity',async()=>{
 const calls=[],registration={id:owner+'/registration/1','interop:registeredBy':owner,'interop:registeredAgent':app};
 const ctx={params:{agent:app},meta:{webId:owner,dataset:'settings'},async call(name,params,opts){
   calls.push({name,params,opts});
   if(name==='auth.account.findByWebId')return {webId:owner,username:'alice'};
   assert.equal(name,'app-registrations.getForAgent');return registration;
 }};
 assert.deepEqual(await readNativeAppRegistration(ctx,true),registration);
 assert.equal(ctx.meta.dataset,'alice');
 assert.deepEqual(calls.map(c=>c.params),[{webId:owner},{agentUri:app,podOwner:owner}]);
 assert(calls.every(c=>c.opts.retries===0));
 calls.length=0;
 await assert.rejects(readNativeAppRegistration(ctx,false));
 for(const delta of [{meta:{webId:'anon'}},{meta:{webId:owner,impersonatedUser:friend}},
   {params:{agent:app,podOwner:friend}},{params:{agent:'http://app.example/reader'}}]){
   await assert.rejects(readNativeAppRegistration({...ctx,...delta},true));
 }
 assert.equal(calls.length,0);
 await assert.rejects(readNativeAppRegistration({...ctx,async call(){return {webId:owner,username:'settings'};}},true));
});

test('native system/bootstrap/anonymous identities have no application grant and cannot select an unfiltered registry',()=>{
 for(const value of [undefined,null,'','system','anon','not-a-uri','https://user:pass@app.example/reader']){
  assert.equal(hasNativeAppLookupIdentity(owner,value),false);
  assert.equal(hasNativeAppLookupIdentity(value,app),false);
 }
 assert.equal(hasNativeAppLookupIdentity(owner,app),true);
 assert.equal(hasNativeAppLookupIdentity('http://localhost:3000/alice','http://localhost:3001/app#me'),true);
});

test('native lifecycle admission denies apps, mismatched accounts, and inactive owners before any mutation',async()=>{
 const calls=[];
 const ctx={meta:{webId:owner,dataset:'settings'},async call(name,params,opts){
   calls.push({name,params,opts});return {webId:owner,username:'alice'};
 }};
 assert.equal(await resolveNativeRegistrationOwner(ctx),owner);
 assert.equal(ctx.meta.dataset,'alice');
 assert.deepEqual(calls,[{name:'auth.account.findByWebId',params:{webId:owner},opts:{timeout:5000,retries:0}}]);
 calls.length=0;
 for(const meta of [{webId:app,impersonatedUser:owner},{webId:'anon'},{webId:'system'},{webId:undefined}]){
   await assert.rejects(resolveNativeRegistrationOwner({...ctx,meta}));
 }
 assert.equal(calls.length,0);
 for(const row of [null,{webId:friend,username:'alice'},{webId:owner,username:'settings'},
   {webId:owner,username:'alice',disabled:true},{webId:owner,username:'alice',deletedAt:'now'},
   {webId:owner,username:'alice',suspendedAt:'now'},{webId:owner,username:'alice',status:'suspended'}]){
   const meta={webId:owner,dataset:'untrusted'};
   await assert.rejects(resolveNativeRegistrationOwner({...ctx,meta,async call(){return row;}}));
   assert.equal(meta.dataset,'untrusted');
 }
 const local='http://localhost:3000/alice';
 const legacy={meta:{webId:local},async call(){return {webId:local,username:'alice'};}};
 assert.equal(await resolveNativeRegistrationOwner(legacy),local);
 await assert.rejects(readNativeAppRegistration({...legacy,params:{agent:app}},true));
});
