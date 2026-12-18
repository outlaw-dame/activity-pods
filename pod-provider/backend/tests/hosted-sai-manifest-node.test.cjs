'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {normalizeHostedManifest,assertHostedSelection,assertHostedGroupApproval,HOSTED_GROUP_RIGHTS}=require('../candidates/hosted-sai-manifest');
const app='https://app.example/app',callback='https://app.example/callback';
function fixture(){
  return {appUri:app,clientId:app,callbackUri:callback,redirectUris:[callback],groups:[
    {uri:app+'/required',necessity:'required',rights:['apods:ReadInbox'],needs:[]},
    {uri:app+'/optional',necessity:'optional',rights:['apods:UpdateWebId'],needs:[
      {uri:app+'/need',shapeTreeUri:'https://shapes.example/tree#notes',shapeUri:'https://shapes.example/shape#note',
        classUri:'https://www.w3.org/ns/activitystreams#Note',accessModes:['acl:Read','acl:Append'],scope:'interop:All'}
    ]}
  ]};
}
test('derive stable, immutable semantic revision and selection from resolved manifest',()=>{
  const input=fixture(),a=normalizeHostedManifest(input,{appUri:app,returnUri:callback});
  input.groups.reverse();input.groups[0].needs[0].accessModes.reverse();
  const b=normalizeHostedManifest(input);assert.deepEqual(a,b);
  assert.deepEqual(a.requirements.required,['apods:ReadInbox']);
  assert.deepEqual(a.requirements.optional,['apods:UpdateWebId',app+'/need']);
  assert(Object.isFrozen(a.manifest.groups[0]));assert(Object.isFrozen(a.manifest.groups));
  assert.deepEqual(assertHostedSelection(a,{appUri:app,acceptedAccessNeeds:[],acceptedSpecialRights:['apods:ReadInbox']}),a);
  input.groups[0].needs[0].accessModes.push('acl:Write');
  assert.notEqual(normalizeHostedManifest(input).requirements.revision,a.requirements.revision);
});
test('same identifiers but changed shape, class, modes, group or callback changes revision',()=>{
  const base=normalizeHostedManifest(fixture()).requirements.revision;
  for(const edit of [
    v=>v.groups[1].needs[0].shapeTreeUri='https://other.example/tree',
    v=>v.groups[1].needs[0].shapeUri='https://other.example/shape',
    v=>v.groups[1].needs[0].classUri='https://other.example/class',
    v=>v.groups[1].needs[0].accessModes=['acl:Write'],
    v=>v.groups[0].uri=app+'/other',
    v=>{v.callbackUri=app+'/new';v.redirectUris.push(v.callbackUri);}
  ]){const v=fixture();edit(v);assert.notEqual(normalizeHostedManifest(v).requirements.revision,base);}
});
test('reject ambiguous identifiers, narrow scopes unsupported by current native grant model, and wrong client',()=>{
  for(const edit of [
    v=>v.groups[1].needs[0].scope='interop:SelectedFromRegistry',
    v=>v.groups[1].rights.push('apods:ReadInbox'),
    v=>v.groups[1].needs[0].uri=v.groups[0].uri,
    v=>v.clientId='https://other.example/app',
    v=>v.redirectUris=['https://other.example/callback'],
    v=>v.groups[1].needs[0].accessModes=['acl:Unknown'],
    v=>v.groups[0].unrecognized=true,
    v=>v.groups[1].needs[0].shapeUri='https://user:pass@other.example/shape'
  ]){const v=fixture();edit(v);assert.throws(()=>normalizeHostedManifest(v),{code:'ENROLLMENT_REQUIREMENTS_INVALID'});}
});
test('reject forged revision, missing required selection, or unknown permissions',()=>{
  const a=normalizeHostedManifest(fixture()),input={appUri:app,acceptedAccessNeeds:[],acceptedSpecialRights:['apods:ReadInbox']};
  assert.throws(()=>assertHostedSelection({...a,requirements:{...a.requirements,revision:'a'.repeat(64)}},input));
  assert.throws(()=>assertHostedSelection(a,{...input,acceptedSpecialRights:[]}));
  assert.throws(()=>assertHostedSelection(a,{...input,acceptedSpecialRights:['apods:ReadInbox','apods:PostOutbox']}));
  assert.throws(()=>assertHostedSelection(a,{...input,acceptedAccessNeeds:['https://other.example/need']}));
});

test('preserve HTTP RDF class identity without allowing HTTP fetch documents',()=>{
  const input=fixture();input.groups[1].needs[0].classUri='http://xmlns.com/foaf/0.1/Person';
  assert.equal(normalizeHostedManifest(input).manifest.groups[0].needs[0].classUri,'http://xmlns.com/foaf/0.1/Person');
  input.groups[1].needs[0].shapeUri='http://shapes.example/shape';
  assert.throws(()=>normalizeHostedManifest(input));
});
test('reject conflicting shape or class mappings and sparse arrays',()=>{
  const a=fixture(),need=a.groups[1].needs[0];
  a.groups[1].needs.push({...need,uri:app+'/need2',shapeUri:'https://other.example/shape'});
  assert.throws(()=>normalizeHostedManifest(a));
  a.groups[1].needs[1]={...need,uri:app+'/need2',shapeTreeUri:'https://other.example/tree'};
  assert.throws(()=>normalizeHostedManifest(a));
  const sparse=fixture();delete sparse.groups[1];assert.throws(()=>normalizeHostedManifest(sparse));
});

test('hosted canonical group grant is capability-only and exactly one required group',()=>{
  const input={appUri:app,clientId:app,callbackUri:callback,redirectUris:[callback],groups:[
    {uri:app+'/required',necessity:'required',rights:[...HOSTED_GROUP_RIGHTS].reverse(),needs:[]}
  ]};
  const approved=normalizeHostedManifest(input);
  const selection={appUri:app,acceptedAccessNeeds:[],acceptedSpecialRights:[...HOSTED_GROUP_RIGHTS].reverse()};
  assert.deepEqual(assertHostedGroupApproval(approved,selection),approved);
  for(const edit of [
    v=>v.groups[0].rights.push('apods:ReadInbox'),
    v=>v.groups[0].uri='https://other.example/group',
    v=>v.groups[0].uri=app+'/required#fragment',
    v=>v.groups.push({uri:app+'/optional',necessity:'optional',rights:['apods:UpdateWebId'],needs:[]})
  ]){
    const changed=structuredClone(input);edit(changed);
    const resolved=normalizeHostedManifest(changed);
    assert.throws(()=>assertHostedGroupApproval(resolved,{...selection,
      acceptedSpecialRights:resolved.requirements.required}),{code:'ENROLLMENT_REQUIREMENTS_INVALID'});
  }
});
