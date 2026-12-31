/**
 * Disposable real SemApps LDP/WebACL/store fixture. Native account lookup is
 * the same synthetic owner lookup used by existing stored-Create harness.
 * No hosted/signup account, production route, managed pointer publication,
 * actual Add creation/signing or membership authorization.
 */
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { createRequire } from 'node:module';
import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { signReviewedManagedBirthCreateProof } from '../lib/activitypub-stored-create-proof.mts';
import { reserveManagedBirthConsent, readManagedBirthConsent, withdrawManagedBirthConsent, observeManagedBirthDraftDigest, confirmManagedBirthDraftReview } from '../lib/activitypub-managed-birth-reservation.mts';
import { deriveManagedBirthIdentity, matchesManagedBirthPointers } from '../lib/activitypub-managed-birth-identity.mts';

type Resource=Record<string,unknown>;
interface Broker { call:(name:string,params:Resource,opts?:{meta:Resource})=>Promise<unknown> }
interface Fixture {baseUrl:string;dataset:string}
const AS='https://www.w3.org/ns/activitystreams';
const PUBLIC=`${AS}#Public`;
const F228='https://w3id.org/fep/f228#contextHistory';
const NS='urn:apods:managed-conversation:v2:';
const GRAPH='<urn:apods:managed-conversation:v2>';
const ownerOf=({baseUrl,dataset}:Fixture)=>`${new URL(dataset,baseUrl).href}/proof-signer`;
const evidencePath=()=>process.env.MANAGED_BIRTH_EVIDENCE||join(tmpdir(),'apods-managed-birth-fixture.json');
const display=(label:string)=>console.log(`ok   managed birth: ${label}`);
function ownerContext(broker:Broker,owner:string,extra:Resource={},loseAck=false){
  let lose=loseAck;
  return {meta:{webId:owner,dataset:'caller-dataset-must-not-authorize',...extra},call:async(name:string,params:Resource,opts?:{meta?:Resource})=>{
    const result=await broker.call(name,params,opts?.meta?{meta:opts.meta}:undefined);
    if(lose&&name==='triplestore.update'&&typeof params.query==='string'&&params.query.includes(`${NS}BirthReservation`)){
      lose=false;throw Error('disposable lost acknowledgement after actual commit');
    }
    return result;
  }};
}
const allocation=(owner:string)=>({rootUri:`${owner}/data/${randomUUID()}`,activityUri:`${owner}/data/${randomUUID()}`});
type Allocation=ReturnType<typeof allocation>;
const resource=(v:unknown)=>{assert.ok(v&&typeof v==='object'&&!Array.isArray(v));return v as Resource;};
export async function proveManagedBirthStore(broker:Broker,fixture:Fixture){
  const owner=ownerOf(fixture),{baseUrl,dataset}=fixture;
  const ctx=ownerContext(broker,owner);
  const meta=(webId:string)=>({meta:{webId,dataset,$cache:false}});
  const system=(name:string,params:Resource)=>broker.call(name,{...params,webId:'system'},meta('system'));
  const select=async(query:string)=>{
    const rows=await system('triplestore.query',{query,dataset,accept:'application/sparql-results+json'});
    assert.ok(Array.isArray(rows));return rows;
  };
  const update=(query:string)=>system('triplestore.update',{query,dataset});
  const reserve=(ids:Allocation,c=ctx)=>reserveManagedBirthConsent(c,{...ids,explicitOwnerChoice:true},baseUrl);
  const read=(ids:Allocation,c=ctx)=>readManagedBirthConsent(c,ids,baseUrl);
  const withdraw=(ids:Allocation,epoch:string)=>withdrawManagedBirthConsent(ctx,{...ids,expectedEpoch:epoch},baseUrl);
  const derive=(ids:Allocation)=>{
    const result=deriveManagedBirthIdentity({actorUri:owner,account:{webId:owner,username:dataset,group:false},baseUrl,...ids});
    assert.ok(result);return result;
  };
  const ldpRead=(uri:string,viewer:string)=>broker.call('ldp.resource.get',{
    resourceUri:uri,webId:viewer,accept:'application/ld+json',jsonContext:AS
  },meta(viewer));
  const deniedAnon=async(uri:string)=>{
    let denied=false;
    try{await ldpRead(uri,'anon');}catch(error){denied=[401,403,404].includes(Number((error as {code?:unknown}).code));}
    assert.ok(denied,'staged resource must not be anonymous-readable');
  };
  const stageContainer=`${owner}/data/managed-private-staging`;
  const ownRights={user:{uri:owner,read:true,write:true,append:true,control:true}};
  // Explicit owner-only direct and default rights BEFORE creating this
  // detached private fixture container or any root/Create resource.
  const privatePermissions={...ownRights,default:ownRights};
  await system('webacl.resource.addRights',{resourceUri:stageContainer,newRights:privatePermissions});
  // Explicitly override SemApps' permissive default registry ACL for this
  // detached, unpublished fixture container and its draft resources.
  await system('ldp.container.create',{containerUri:stageContainer,options:{permissions:privatePermissions}});
  await broker.call('ldp.registry.register',{path:new URL(stageContainer).pathname,name:'managed-private-staging',
    permissions:privatePermissions,newResourcesPermissions:ownRights},meta('system'));
  const registered=resource(await broker.call('ldp.registry.getByUri',{containerUri:stageContainer},meta('system')));
  assert.deepEqual(registered.newResourcesPermissions,ownRights);
  const privateContainerRights=resource(await broker.call('webacl.resource.hasRights',{
    resourceUri:stageContainer,rights:{read:true},webId:'anon'},meta('anon')));
  assert.equal(privateContainerRights.read,false);
  const post=async(containerUri:string,uri:string,map:Resource,viewer='system')=>broker.call('ldp.container.post',{
    containerUri,forcedResourceUri:uri,resource:{'@context':AS,...map},contentType:'application/ld+json',webId:viewer
  },meta(viewer));
  const grantPublic=(uri:string)=>system('webacl.resource.addRights',{resourceUri:uri,additionalRights:{anon:{read:true}}});
  const privatePost=async(uri:string,map:Resource)=>{
    await system('webacl.resource.addRights',{resourceUri:uri,newRights:ownRights});
    // Reduced earlier harness has no DocumentTagger. Preserve the exact typed
    // server metadata shape here; next fixture exercises the real tagger.
    const tags={'http://purl.org/dc/terms/created':{'@value':'2026-12-30T00:00:00Z','@type':'http://www.w3.org/2001/XMLSchema#dateTime'},
      'http://purl.org/dc/terms/modified':{'@value':'2026-12-30T00:00:00Z','@type':'http://www.w3.org/2001/XMLSchema#dateTime'},
      'http://purl.org/dc/terms/creator':{'@id':owner}};
    return post(stageContainer,uri,{...map,...tags},owner);
  };
  const ordinary=allocation(owner),ordinaryIds=derive(ordinary);
  const publicContainer=new URL(dataset,baseUrl).href;
  assert.equal(await post(publicContainer,ordinary.rootUri,{type:'Note',attributedTo:owner,to:PUBLIC,content:'Unmanaged fixture root',
    context:ordinaryIds.posts,[F228]:{'@id':ordinaryIds.ordinaryHistory}}),ordinary.rootUri);
  assert.equal(await post(publicContainer,ordinary.activityUri,{type:'Create',actor:owner,object:ordinary.rootUri,to:PUBLIC,
    context:ordinaryIds.ordinaryHistory}),ordinary.activityUri);
  await grantPublic(ordinary.rootUri);await grantPublic(ordinary.activityUri);
  const ordinaryBeforeRoot=resource(await ldpRead(ordinary.rootUri,'anon')),ordinaryBeforeCreate=resource(await ldpRead(ordinary.activityUri,'anon'));
  assert.equal((await reserve(ordinary)).ok,false);
  assert.equal(await read(ordinary),null);
  display('actual already-present ordinary UUID root/Create cannot establish managed birth consent');

  const fresh=allocation(owner),freshIds=derive(fresh);
  assert.equal((await reserveManagedBirthConsent(ctx,{...fresh,explicitOwnerChoice:false} as never,baseUrl)).ok,false);
  assert.equal((await reserve(fresh,ownerContext(broker,'anon'))).ok,false);
  assert.equal((await reserve(fresh,ownerContext(broker,`${owner}/foreign`))).ok,false);
  assert.equal((await reserve(fresh,ownerContext(broker,owner,{impersonatedUser:'app'}))).ok,false);
  assert.equal(await read(fresh),null);
  const [a,b]=await Promise.all([reserve(fresh),reserve(fresh)]);
  const winners=[a,b].filter(x=>x.ok);
  assert.equal(winners.length,1);
  const winner=winners[0]!;assert.ok(winner.ok);
  const {epoch} = winner;
  assert.deepEqual(await read(fresh),{state:'reserved',epoch});
  assert.equal(await read(fresh,ownerContext(broker,'anon')),null);
  assert.equal(await read(fresh,ownerContext(broker,`${owner}/foreign`)),null);
  assert.equal(await read(fresh,ownerContext(broker,owner,{impersonatedUser:'app'})),null);
  assert.equal((await select(`SELECT ?p ?o WHERE { GRAPH ${GRAPH} { <${freshIds.birthReceiptId}> ?p ?o } }`)).length,13);
  assert.equal((await select(`SELECT ?s WHERE { VALUES ?s { <${fresh.rootUri}> <${fresh.activityUri}> } ?s ?p ?o }`)).length,0);
  display('explicit direct native owner reserves exactly one birth epoch before root/Create exists; simultaneous duplicate and wrong principals refused');
  // Current owner public actor authority changes in the same commit scope.
  const guardCollision=allocation(owner);
  const guarded=ownerContext(broker,owner);
  const normalCall=guarded.call;
  guarded.call=async(name,params,opts)=>{
    if(name==='triplestore.update'&&typeof params.query==='string'&&params.query.includes(`${NS}BirthReservation`)){
      await system('webacl.resource.removeRights',{resourceUri:owner,rights:{anon:{read:true}}});
    }
    return normalCall(name,params,opts);
  };
  assert.equal((await reserve(guardCollision,guarded)).ok,false);
  assert.equal(await read(guardCollision),null);
  await grantPublic(owner);
  display('actual actor ACL withdrawn before reservation update refuses in the same store guard');
  const addCollision=allocation(owner),addCollisionIds=derive(addCollision);
  await update(`INSERT DATA { <${addCollisionIds.rootAddId}> a <${AS}#Add> . }`);
  assert.equal((await reserve(addCollision)).ok,false);
  assert.equal(await read(addCollision),null);
  display('pre-existing deterministic managed root Add ID refuses birth before any replacement');
  const draftCollision=allocation(owner),draftCollisionIds=derive(draftCollision);
  await update(`INSERT DATA { <${draftCollisionIds.draftRoot}> a <${AS}#Note> . }`);
  assert.equal((await reserve(draftCollision)).ok,false);
  assert.equal(await read(draftCollision),null);
  display('pre-existing deterministic private draft ID refuses birth before any replacement');

  // Real private UNPUBLISHED drafts at distinct IDs, owner audience only;
  // reserved final root/Create do not exist yet. Never stage a Public Note
  // under a final canonical ID or treat the draft as final signed material.
  const {draftRoot,draftCreate}=freshIds;
  assert.equal(await privatePost(draftRoot,{type:'Note',attributedTo:owner,to:owner,content:'Private unpublished managed birth draft'}),draftRoot);
  await deniedAnon(draftRoot);
  assert.equal(await privatePost(draftCreate,{type:'Create',actor:owner,object:draftRoot,to:owner}),draftCreate);
  await deniedAnon(draftRoot);await deniedAnon(draftCreate);
  const newRoot=resource(await ldpRead(draftRoot,owner)),newCreate=resource(await ldpRead(draftCreate,owner));
  assert.equal(newRoot.id,draftRoot);assert.equal(newCreate.id,draftCreate);
  assert.equal(newRoot.to,owner);assert.equal(newCreate.to,owner);assert.equal(newCreate.object,draftRoot);
  assert.equal(newCreate.context,undefined);assert.equal(newRoot.context,undefined);
  assert.equal(newRoot.contextHistory,undefined);assert.equal(newRoot[F228],undefined);
  assert.equal(newRoot.proof,undefined);assert.equal(newCreate.proof,undefined);
  assert.equal(matchesManagedBirthPointers(freshIds,newRoot,newCreate),false);
  assert.equal((await select(`SELECT ?s WHERE { VALUES ?s { <${fresh.rootUri}> <${fresh.activityUri}> <${freshIds.rootAddId}> <${freshIds.managedHistory}> } ?s ?p ?o }`)).length,0);
  assert.equal((await reserve(fresh)).ok,false);
  for(const uri of [draftRoot,draftCreate]){
    assert.equal((await select(`SELECT ?acl WHERE { GRAPH <http://semapps.org/webacl> { ?acl <http://www.w3.org/ns/auth/acl#accessTo> <${uri}> ; <http://www.w3.org/ns/auth/acl#agentClass> <http://xmlns.com/foaf/0.1/Agent> } }`)).length,0);
  }
  display('actual owner-only unpublished LDP Note/Create drafts use distinct private IDs/audience, reserved final root/Create and managed pointer/first Add/collection absent');

  const reviewRead={...fresh,expectedEpoch:epoch};
  const reviewDigest=await observeManagedBirthDraftDigest(ctx,reviewRead,baseUrl);
  assert.ok(reviewDigest);
  const reviewInput={...reviewRead,expectedDraftDigest:reviewDigest,explicitPublishChoice:true as const};
  const signingInput={...reviewRead,expectedDraftDigest:reviewDigest};
  const signingCtx=ownerContext(broker,owner),normalSignCall=signingCtx.call;
  let secretReads=0;
  let afterSecretRead:(()=>Promise<void>)|undefined;
  signingCtx.call=async(name,params,opts)=>{
    const result=await normalSignCall(name,params,opts);
    if(name==='keys.container.get'&&params.webId===owner){
      secretReads+=1;if(afterSecretRead){const change=afterSecretRead;afterSecretRead=undefined;await change();}
    }
    return result;
  };
  assert.equal((await signReviewedManagedBirthCreateProof(signingCtx,signingInput,baseUrl)).ok,false);
  assert.equal(secretReads,0);
  assert.equal(await observeManagedBirthDraftDigest(ownerContext(broker,'anon'),reviewRead,baseUrl),null);
  assert.equal(await confirmManagedBirthDraftReview(ownerContext(broker,owner,{impersonatedUser:'app'}),reviewInput,baseUrl),false);
  assert.equal(await confirmManagedBirthDraftReview(ctx,{...reviewInput,expectedDraftDigest:'0'.repeat(64)},baseUrl),false);
  assert.equal(await confirmManagedBirthDraftReview(ctx,{...reviewInput,explicitPublishChoice:false} as never,baseUrl),false);
  const reviewGuarded=ownerContext(broker,owner),normalReviewCall=reviewGuarded.call;
  reviewGuarded.call=async(name,params,opts)=>{
    if(name==='triplestore.update'&&typeof params.query==='string'&&params.query.includes(`${NS}BirthDraftReview`)){
      await update(`DELETE { <${draftRoot}> <${AS}#content> ?content } INSERT { <${draftRoot}> <${AS}#content> "Changed after review" } WHERE { <${draftRoot}> <${AS}#content> ?content }`);
    }
    return normalReviewCall(name,params,opts);
  };
  assert.equal(await confirmManagedBirthDraftReview(reviewGuarded,reviewInput,baseUrl),false);
  assert.deepEqual(await select(`SELECT ?p WHERE { GRAPH ${GRAPH} { <${freshIds.birthReceiptId}:draft-review> ?p ?o } }`),[]);
  await update(`DELETE { <${draftRoot}> <${AS}#content> ?content } INSERT { <${draftRoot}> <${AS}#content> ${JSON.stringify(newRoot.content)} } WHERE { <${draftRoot}> <${AS}#content> ?content }`);
  assert.equal(await observeManagedBirthDraftDigest(ctx,reviewRead,baseUrl),reviewDigest);
  const aclGuarded=ownerContext(broker,owner),normalAclCall=aclGuarded.call;
  aclGuarded.call=async(name,params,opts)=>{
    if(name==='triplestore.update'&&typeof params.query==='string'&&params.query.includes(`${NS}BirthDraftReview`)){
      await grantPublic(draftRoot);
    }
    return normalAclCall(name,params,opts);
  };
  assert.equal(await confirmManagedBirthDraftReview(aclGuarded,reviewInput,baseUrl),false);
  assert.deepEqual(await select(`SELECT ?p WHERE { GRAPH ${GRAPH} { <${freshIds.birthReceiptId}:draft-review> ?p ?o } }`),[]);
  await system('webacl.resource.removeRights',{resourceUri:draftRoot,rights:{anon:{read:true}}});
  await deniedAnon(draftRoot);
  assert.equal(await confirmManagedBirthDraftReview(ctx,reviewInput,baseUrl),true);
  assert.equal(await confirmManagedBirthDraftReview(ctx,reviewInput,baseUrl),true);
  assert.equal((await select(`SELECT ?p WHERE { GRAPH ${GRAPH} { <${freshIds.birthReceiptId}:draft-review> ?p ?o } }`)).length,4);
  display('actual explicit owner draft review binds exact private content revision at commit; in-flight edit/ACL, wrong digest and impersonation denied');
  const signed=await signReviewedManagedBirthCreateProof(signingCtx,signingInput,baseUrl);
  assert.ok(signed.ok,signed.ok?'':signed.error);
  assert.equal(secretReads,1);
  assert.equal(JSON.stringify(signed.activity).includes('secretKeyMultibase'),false);
  assert.equal(JSON.stringify(signed.activity).includes(draftRoot),false);
  const signedRoot=resource(signed.activity.object);
  assert.equal(signed.activity.id,freshIds.create);
  assert.equal(signed.activity.actor,owner);
  assert.equal(signed.activity.context,freshIds.managedHistory);
  assert.equal(signed.activity.to,PUBLIC);
  assert.equal(signedRoot.id,freshIds.root);assert.equal(signedRoot.to,PUBLIC);
  assert.equal(signedRoot.content,newRoot.content);
  assert.equal(signedRoot.contextHistory,freshIds.managedHistory);
  const proof=resource(signed.activity.proof);
  const publicKeyId=String(proof.verificationMethod);
  const publishedKey=resource(await broker.call('keys.container.get',{resourceUri:publicKeyId,webId:'anon',accept:'application/ld+json'},meta('anon')));
  const pkm=publishedKey.publicKeyMultibase??publishedKey['sec:publicKeyMultibase']??publishedKey['https://w3id.org/security#publicKeyMultibase'];
  const publicMaterial=typeof pkm==='string'?pkm:resource(pkm)['@value'];
  assert.equal(typeof publicMaterial,'string');
  const require=createRequire(import.meta.url);
  const multi=require('@digitalbazaar/ed25519-multikey'),base58=require('base58-universal');
  const suite=require('@digitalbazaar/eddsa-jcs-2022-cryptosuite').createVerifyCryptosuite();
  const document=structuredClone(signed.activity);delete document.proof;
  const verifyData=await suite.createVerifyData({cryptosuite:suite,document,proof:structuredClone(proof)});
  const verifier=await multi.from({'@context':'https://w3id.org/security/multikey/v1',type:'Multikey',controller:owner,id:publicKeyId,publicKeyMultibase:publicMaterial});
  const signature=base58.decode(String(proof.proofValue).slice(1));
  assert.equal(await verifier.verifier().verify({data:verifyData,signature}),true);
  const tampered=structuredClone(document);resource(tampered.object).content='tampered draft after signing';
  assert.equal(await verifier.verifier().verify({data:await suite.createVerifyData({cryptosuite:suite,document:tampered,proof:structuredClone(proof)}),signature}),false);
  display('genuine reviewed newborn Create proof uses exactly one persisted owner-key read and independently verifies with current public key; tampered content denied');
  const revoked=`<${publicKeyId}> <https://w3id.org/security#revoked> "2000-01-01T00:00:00Z"^^<http://www.w3.org/2001/XMLSchema#dateTime> .`;
  afterSecretRead=async()=>{await update(`INSERT DATA { ${revoked} }`);};
  const revokedProof=await signReviewedManagedBirthCreateProof(signingCtx,signingInput,baseUrl);
  assert.equal(revokedProof.ok,false);assert.deepEqual(Object.keys(revokedProof).sort(),['error','ok','retryable']);
  assert.equal(secretReads,2);
  await update(`DELETE DATA { ${revoked} }`);
  display('actual key revocation during newborn signing discards the candidate; no proof or secret leakage');

  assert.equal((await withdraw(fresh,'0'.repeat(64))).ok,false);
  assert.deepEqual(await read(fresh),{state:'reserved',epoch});
  // A real withdrawal after secret read but before final authority check must
  // discard the proof and return no precomputed raw map.
  afterSecretRead=async()=>{assert.deepEqual(await withdraw(fresh,epoch),{ok:true,state:'withdrawn',epoch});};
  const inFlight=await signReviewedManagedBirthCreateProof(signingCtx,signingInput,baseUrl);
  assert.equal(inFlight.ok,false);assert.deepEqual(Object.keys(inFlight).sort(),['error','ok','retryable']);
  assert.equal(secretReads,3);
  assert.equal((await signReviewedManagedBirthCreateProof(signingCtx,signingInput,baseUrl)).ok,false);
  assert.equal(secretReads,3);
  assert.deepEqual(await withdraw(fresh,epoch),{ok:true,state:'withdrawn',epoch});
  assert.deepEqual(await withdraw(fresh,epoch),{ok:true,state:'withdrawn',epoch});
  assert.deepEqual(await read(fresh),{state:'withdrawn',epoch});
  assert.equal(await observeManagedBirthDraftDigest(ctx,reviewRead,baseUrl),null);
  assert.equal(await confirmManagedBirthDraftReview(ctx,reviewInput,baseUrl),false);
  assert.equal((await reserve(fresh)).ok,false);
  await deniedAnon(draftRoot);await deniedAnon(draftCreate);
  assert.equal(resource(await ldpRead(draftRoot,owner)).id,draftRoot);
  assert.equal((await select(`SELECT ?s WHERE { VALUES ?s { <${fresh.rootUri}> <${fresh.activityUri}> } ?s ?p ?o }`)).length,0);
  display('stale withdrawal denied, actual epoch withdrawn idempotently; unpublished drafts remain private and final root/Create absent');

  const abandoned=allocation(owner);
  const lost=await reserve(abandoned,ownerContext(broker,owner,{},true));
  assert.ok(lost.ok,'lost acknowledgement resolves only exact actual readback');
  assert.deepEqual(await read(abandoned),{state:'reserved',epoch:lost.epoch});
  assert.deepEqual(await withdraw(abandoned,lost.epoch),{ok:true,state:'withdrawn',epoch:lost.epoch});
  assert.equal((await reserve(abandoned)).ok,false);
  assert.equal((await select(`SELECT ?s WHERE { VALUES ?s { <${abandoned.rootUri}> <${abandoned.activityUri}> } ?s ?p ?o }`)).length,0);
  display('lost reserve acknowledgement resolves exact committed epoch; withdrawn abandoned root cannot be re-reserved despite absent root/Create');

  // Same root/other Create concurrent identities; same root scope must not fork.
  const collision=allocation(owner),collisionOther={rootUri:collision.rootUri,activityUri:allocation(owner).activityUri};
  const results=await Promise.all([reserve(collision),reserve(collisionOther)]);
  assert.equal(results.filter(x=>x.ok).length,1);
  const selected=results[0]!.ok?collision:collisionOther,rejected=results[0]!.ok?collisionOther:collision;
  const chosen=await read(selected);assert.ok(chosen);assert.equal(await read(rejected),null);
  assert.deepEqual(await withdraw(selected,chosen.epoch),{ok:true,state:'withdrawn',epoch:chosen.epoch});
  assert.equal((await reserve(rejected)).ok,false);
  display('same-root different-Create collision cannot create a second birth epoch or revive withdrawn scope');

  const history=allocation(owner);
  await update(`INSERT DATA { GRAPH <urn:apods:conversation-admission:v1> { <urn:fixture:legacy-birth-history> <urn:apods:conversation-admission:v1:root> <${history.rootUri}> . } }`);
  assert.equal((await reserve(history)).ok,false);
  assert.equal(await read(history),null);
  display('retained historical root reference denies implicit managed birth even when actual resource is absent');
  assert.deepEqual(resource(await ldpRead(ordinary.rootUri,'anon')),ordinaryBeforeRoot);
  assert.deepEqual(resource(await ldpRead(ordinary.activityUri,'anon')),ordinaryBeforeCreate);
  display('ordinary public root and direct Create history pointers exactly unchanged');
  await writeFile(evidencePath(),JSON.stringify({fresh,epoch,abandoned,abandonedEpoch:lost.epoch,ordinary,ordinaryBeforeRoot,ordinaryBeforeCreate,
    draftRoot,draftCreate,newRoot,newCreate,reviewDigest}),{mode:0o600});
}

export async function verifyManagedBirthStoreAfterRestart(broker:Broker,fixture:Fixture){
  const expected=JSON.parse(await readFile(evidencePath(),'utf8')) as {fresh:Allocation;epoch:string;abandoned:Allocation;abandonedEpoch:string;
    ordinary:Allocation;ordinaryBeforeRoot:Resource;ordinaryBeforeCreate:Resource;draftRoot:string;draftCreate:string;newRoot:Resource;newCreate:Resource;reviewDigest:string};
  const owner=ownerOf(fixture),ctx=ownerContext(broker,owner);
  const meta=(webId:string)=>({meta:{webId,dataset:fixture.dataset,$cache:false}});
  const read=(uri:string,viewer:string)=>broker.call('ldp.resource.get',{
    resourceUri:uri,webId:viewer,accept:'application/ld+json',jsonContext:AS
  },meta(viewer));
  assert.deepEqual(await readManagedBirthConsent(ctx,expected.fresh,fixture.baseUrl),{state:'withdrawn',epoch:expected.epoch});
  assert.deepEqual(await readManagedBirthConsent(ctx,expected.abandoned,fixture.baseUrl),{state:'withdrawn',epoch:expected.abandonedEpoch});
  assert.equal((await reserveManagedBirthConsent(ctx,{...expected.abandoned,explicitOwnerChoice:true},fixture.baseUrl)).ok,false);
  const review=deriveManagedBirthIdentity({actorUri:owner,rootUri:expected.fresh.rootUri,activityUri:expected.fresh.activityUri,
    baseUrl:fixture.baseUrl,account:{webId:owner,username:fixture.dataset,group:false}});assert.ok(review);
  const reviewRows=await broker.call('triplestore.query',{query:`SELECT ?digest WHERE { GRAPH ${GRAPH} { <${review.birthReceiptId}:draft-review> <${NS}digest> ?digest } }`,dataset:fixture.dataset,webId:'system',accept:'application/sparql-results+json'},meta('system'));
  assert.ok(Array.isArray(reviewRows));assert.equal(reviewRows.length,1);assert.equal(reviewRows[0].digest.value,expected.reviewDigest);
  assert.equal(await confirmManagedBirthDraftReview(ctx,{...expected.fresh,expectedEpoch:expected.epoch,expectedDraftDigest:expected.reviewDigest,explicitPublishChoice:true},fixture.baseUrl),false);
  assert.deepEqual(resource(await read(expected.draftRoot,owner)),expected.newRoot);
  assert.deepEqual(resource(await read(expected.draftCreate,owner)),expected.newCreate);
  for(const uri of [expected.draftRoot,expected.draftCreate]){
    let denied=false;try{await read(uri,'anon');}catch(error){denied=[401,403,404].includes(Number((error as {code?:unknown}).code));}
    assert.ok(denied);
  }
  const absent=await broker.call('triplestore.query',{query:`SELECT ?s WHERE { VALUES ?s { <${expected.fresh.rootUri}> <${expected.fresh.activityUri}> } ?s ?p ?o }`,dataset:fixture.dataset,webId:'system',accept:'application/sparql-results+json'},meta('system'));
  assert.deepEqual(absent,[]);
  assert.deepEqual(resource(await read(expected.ordinary.rootUri,'anon')),expected.ordinaryBeforeRoot);
  assert.deepEqual(resource(await read(expected.ordinary.activityUri,'anon')),expected.ordinaryBeforeCreate);
  display('actual replaced store/fresh broker retains exact withdrawn epochs/private unpublished drafts and absent final root/Create; no re-reserve or ordinary history drift');
}
