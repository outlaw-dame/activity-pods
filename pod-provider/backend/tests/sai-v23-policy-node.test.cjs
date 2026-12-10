'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {normalizeResourceAuthorizationBatch,authorizeDelegatedGrant,exactNativeAppRegistration}=require('../services/utils/sai-v23-policy.mts');
const owner='https://pod.example/alice',friend='https://other.example/bob',app='https://app.example/reader',other='https://third.example/charlie';
const tree='https://shapes.example/tree#article',registration=owner+'/data/articles',resource=registration+'/one';
function fixture(){
 const parent={id:owner+'/grants/1',dataOwner:owner,grantedBy:owner,grantee:friend,dataRegistration:registration,
   shapeTree:tree,scope:'interop:SelectedFromRegistry',instances:[resource],accessModes:['acl:Read'],
   delegationAllowed:false,delegationLimit:0};
 const request={parentGrant:parent.id,dataOwner:owner,grantedBy:friend,grantee:app,granteeType:'interop:Application',
   dataRegistration:registration,shapeTree:tree,scope:parent.scope,instances:[resource],accessModes:['acl:Read']};
 return {parent,request,context:{authenticatedWebId:friend,verifiedGranteeType:'interop:Application',
   parentCurrent:true,applicationConsentCurrent:true,applicationAccessModes:['acl:Read']}};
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
   {applicationConsentCurrent:false},{applicationAccessModes:['acl:Write']}]){
   assert.throws(()=>authorizeDelegatedGrant(f.parent,f.request,{...f.context,...patch}));
 }
});
test('social delegation denied without explicit allowance and positive depth',()=>{
 const f=fixture(),request={...f.request,grantee:other,granteeType:'interop:SocialAgent'},
   context={...f.context,verifiedGranteeType:'interop:SocialAgent'};
 assert.throws(()=>authorizeDelegatedGrant(f.parent,request,context));
 assert.throws(()=>authorizeDelegatedGrant({...f.parent,delegationAllowed:true},request,context));
 assert.equal(authorizeDelegatedGrant({...f.parent,delegationAllowed:true,delegationLimit:1},request,context).delegationLimit,0);
 assert.equal(authorizeDelegatedGrant({...f.parent,delegationAllowed:true,delegationLimit:2},request,context).delegationLimit,1);
});
test('no widening modes, instances, scope, grantee or origin authority',()=>{
 const f=fixture();
 for(const patch of [{accessModes:['acl:Write']},{instances:[registration+'/two']},{scope:'interop:All',instances:[]},
  {dataRegistration:owner+'/data/photos'},{shapeTree:'https://other.example/tree'},{grantedBy:other},
  {grantee:friend},{dataOwner:other},{parentGrant:owner+'/grants/2'}]){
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
