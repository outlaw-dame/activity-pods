/** Actual disposable owner-store foreign Create receipt proof, no active
 * route/outbox event/fanout. Owner identifiers are canonical HTTPS storage
 * identities; the reader fixture maps synthetic peer identity docs to
 * controlled HTTP only, not production network provenance. */
import assert from 'node:assert/strict';
import { readFile,writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { createHash } from 'node:crypto';
import { ephemeralSigner } from './proof-managed-birth-delivery.mts';
import { SidecarRemoteFetch } from '../utils/sidecar-remote-fetch.mts';
import { allocateManagedBirthWithProvider,observeManagedBirthDraftDigest,confirmManagedBirthDraftReview,qualifyManagedBirthMaterialization,
  readDisposableManagedBirthCollection,observeDisposablePublishedManagedInboundScope,readDisposableManagedHistoryPage,readDisposableManagedForeignActivity,withdrawDisposablePublishedManagedScope,readDisposableManagedPendingSources } from '../lib/activitypub-managed-birth-reservation.mts';
import { qualifyDisposableManagedForeignCreate,qualifyDisposableManagedScopedRemove } from '../lib/activitypub-stored-create-proof.mts';

type Json=Record<string,unknown>;
interface Broker{call:(name:string,params:Json,opts?:{meta?:Json})=>Promise<unknown>}
const AS='https://www.w3.org/ns/activitystreams',PUBLIC=AS+'#Public',DI='https://w3id.org/security/data-integrity/v2',LEDGER='urn:apods:managed-conversation:v2';
const require=createRequire(import.meta.url);
const digest=(value:string)=>createHash('sha256').update(value).digest('hex');
const author='https://managed-remote.example/actor';
export async function proveManagedForeignAdmission(broker:Broker,{owner,dataset,baseUrl,storage}:{owner:string;dataset:string;baseUrl:string;storage:string},verifyOnly=false){
  assert.equal(process.env.NODE_ENV,'test');assert.equal(process.env.APODS_MANAGED_BIRTH_DISPOSABLE,'confirmed');
  assert.equal(process.env.APODS_MANAGED_REMOTE_ADMISSION_DISPOSABLE,'confirmed');assert.equal(baseUrl,'https://managed-provider.example/');
  assert.equal(dataset,'managedallocator');
  const file=process.env.MANAGED_FOREIGN_EVIDENCE;assert.ok(file);
  const native={meta:{webId:owner},call:(name:string,params:Json,opts?:{meta?:Json})=>broker.call(name,params,opts)};
  const call=(name:string,params:Json,webId='system')=>broker.call(name,params,{meta:{dataset,webId,$cache:false}});
  const update=(q:string)=>call('triplestore.update',{query:q,dataset,webId:'system'});
  const query=async(q:string)=>{const rows=await call('triplestore.query',{query:q,dataset,webId:'system',accept:'application/sparql-results+json'});
    assert.ok(Array.isArray(rows));return rows as Record<string,{value:string}>[];};
  if(verifyOnly){
    const saved=JSON.parse(await readFile(file,'utf8'));
    const rows=await query(`SELECT ?raw ?sha WHERE { GRAPH <${LEDGER}> { <${saved.receiptId}> <${LEDGER}:rawAdd> ?raw ; <${LEDGER}:rawSha> ?sha ;
      <${LEDGER}:state> "removed" . } <${owner}/outbox> <${AS}#items> <${saved.addId}> .
      FILTER NOT EXISTS { <${saved.history}> <${AS}#items> <${saved.addId}> . } } LIMIT 2`);
    assert.equal(rows.length,1);assert.equal(rows[0]!.raw!.value,saved.raw);assert.equal(rows[0]!.sha!.value,saved.sha);
    assert.equal(digest(rows[0]!.raw!.value),saved.sha);assert.equal(JSON.stringify(JSON.parse(saved.raw).object),saved.innerRaw);
    const historical=JSON.parse(saved.innerRaw);
    assert.deepEqual([historical.actor,historical.context,historical.object.attributedTo,historical.object.inReplyTo],
      [{id:author},{id:saved.history},{id:author},{id:saved.history.replace(/\/context\/managed-history$/u,'')}]);
    assert.equal((await query(`SELECT ?x WHERE { <${saved.remoteObject}> ?p ?x . } LIMIT 1`)).length,0);
    const viewer={meta:{webId:'anon'},call:native.call};
    const page=await readDisposableManagedHistoryPage(viewer,saved.history,baseUrl,{limit:3});
    assert.deepEqual(page?.orderedItems,[saved.rootAdd,saved.secondAdd]);assert.equal(page?.next,null);
    assert.equal(await readDisposableManagedForeignActivity(viewer,{historyUri:saved.history,addId:saved.addId},baseUrl),null);
    assert.deepEqual(await readDisposableManagedForeignActivity(viewer,{historyUri:saved.history,addId:saved.secondAdd},baseUrl),{raw:saved.secondRaw,sha:saved.secondSha});
    const removed=await query(`SELECT ?raw ?sha WHERE { GRAPH <${LEDGER}> { ?r <${LEDGER}:remove> <${saved.removeId}> ; <${LEDGER}:rawRemove> ?raw ; <${LEDGER}:rawSha> ?sha . }
      <${owner}/outbox> <${AS}#items> <${saved.removeId}> . } LIMIT 2`);
    assert.equal(removed.length,1);assert.equal(removed[0]!.raw!.value,saved.removeRaw);assert.equal(removed[0]!.sha!.value,saved.removeSha);
    const pendingRows=await query(`SELECT ?source ?sha WHERE { GRAPH <${LEDGER}> { ?source a <${LEDGER}:ManagedEventSource> ;
      <${LEDGER}:scope> <${saved.scopeId}> ; <${LEDGER}:rawSha> ?sha ; <${LEDGER}:state> "pending" . } } LIMIT 6`);
    assert.deepEqual(pendingRows.map(r=>[r.source!.value,r.sha!.value]).sort(),saved.allSources);

    console.log('ok actual replaced store retains exact historic original Add, active chronological page and exact surviving raw Add, scoped Remove outbox/raw digest, no foreign object copy');
    return;
  }
  const allocation=await allocateManagedBirthWithProvider(native,{explicitOwnerChoice:true},baseUrl);assert.ok(allocation);
  const {ids,epoch}=allocation,rights={user:{uri:owner,read:true,write:true,append:true,control:true}};
  const privateContainer=storage+'/managed-private-staging';
  for(const [uri,map] of [[ids.draftRoot,{type:'Note',attributedTo:owner,to:owner,content:'Isolated remote-admission root'}],[ids.draftCreate,{type:'Create',actor:owner,to:owner,object:ids.draftRoot}]] as const){
    await call('webacl.resource.addRights',{resourceUri:uri,newRights:rights});
    assert.equal(await call('ldp.container.post',{containerUri:privateContainer,forcedResourceUri:uri,resource:{'@context':AS,...map},contentType:'application/ld+json',webId:owner},owner),uri);
  }
  const input={rootUri:ids.root,activityUri:ids.create,expectedEpoch:epoch};
  let draft:string|null=null;
  for(let attempt=0;attempt<30;attempt++){draft=await observeManagedBirthDraftDigest(native,input,baseUrl);if(draft)break;await new Promise(resolve=>setTimeout(resolve,100));}
  assert.ok(draft);
  const review={...input,expectedDraftDigest:draft};
  assert.equal(await confirmManagedBirthDraftReview(native,{...review,explicitPublishChoice:true},baseUrl),true);
  const published=await qualifyManagedBirthMaterialization(native,review,baseUrl);assert.ok(published);
  const remote=ephemeralSigner(author);
  const actorDoc={'@context':[AS,'https://w3id.org/security/v1','https://w3id.org/security/multikey/v1',
    {assertionMethod:{'@id':'https://w3id.org/security#assertionMethod','@type':'@id'}}],
    id:author,type:'Person',assertionMethod:[{id:remote.keyId,type:'Multikey',controller:author,publicKeyMultibase:remote.publicKeyMultibase}]};
  let current:Json=actorDoc,hits=0;
  const token='managed-disposable-proof-only';
  // Real local HTTP contract and independently generated author key. This
  // does not certify deployed sidecar TLS or a trusted live ingress route.
  const bridge=createServer(async(req,res)=>{
    try{
      const chunks:Buffer[]=[];for await(const chunk of req)chunks.push(Buffer.from(chunk));
      const body=JSON.parse(Buffer.concat(chunks).toString()) as Json,selector=body.managedAssertionRead as Json;
      if(req.url!=='/internal/ap/fetch'||req.headers.authorization!=='Bearer '+token||body.url!==author||selector.actorUri!==author||selector.verificationMethodUri!==null){
        res.statusCode=400;res.end();return;
      }
      hits++;res.setHeader('content-type','application/json');res.end(JSON.stringify({body:current,contentType:'application/activity+json',finalUrl:author,cached:false,managedAssertionRead:selector}));
    }catch{res.statusCode=500;res.end();}
  });
  await new Promise<void>(resolve=>bridge.listen(0,'127.0.0.1',resolve));
  const reader=new SidecarRemoteFetch({endpoint:'http://127.0.0.1:'+(bridge.address() as AddressInfo).port+'/internal/ap/fetch',token,timeoutMs:5000});
  // Real signatures for both admitted reference representations. The first
  // exercises the object-ref loader and scoped removal; second remains plain.
  const signed=(name:string,object=name,content='Genuine original remote reply')=>{
    const ref=(uri:string)=>name==='first'?{id:uri}:uri;
    return remote.signDoc({'@context':[AS,DI],id:author+'/create/'+name,
      type:'Create',actor:ref(author),to:'as:Public',context:ref(ids.managedHistory),object:{id:author+'/note/'+object,type:'Note',attributedTo:ref(author),
        to:'as:Public',inReplyTo:ref(ids.root),content}});
  };
  const request=(map:Json)=>({routedInboxUri:owner+'/inbox',transportActorUri:author,rawBody:JSON.stringify(map),normalizedBody:JSON.stringify({...map,to:PUBLIC,
    object:{...map.object as Json,to:PUBLIC}}),baseUrl});
  const inner=signed('first');assert.ok(remote.verifies(inner));
  const original=request(inner);
  let ownerSecretReads=0,writes=0;
  const observed={...native,call:async(name:string,params:Json,opts?:{meta?:Json})=>{
    if(name==='keys.container.get'&&params.webId===owner)ownerSecretReads++;
    if(name==='triplestore.update')writes++;
    return broker.call(name,params,opts);
  }};
  try{
    assert.equal(await qualifyDisposableManagedForeignCreate(observed,{...original,transportActorUri:author+'-forged'},reader),null);
    const {proof:_oldProof,...unsignedInner}=inner;void _oldProof;
    const broad=remote.signDoc({...unsignedInner,actor:{id:author,name:'Not a single reference'}});
    assert.equal(await qualifyDisposableManagedForeignCreate(observed,request(broad),reader),null);
    assert.equal(await qualifyDisposableManagedForeignCreate(observed,{...original,rawBody:original.rawBody.replace('Genuine','Forged'),normalizedBody:original.normalizedBody.replace('Genuine','Forged')},reader),null);
    current={...actorDoc,assertionMethod:[]};
    assert.equal(await qualifyDisposableManagedForeignCreate(observed,original,reader),null);
    assert.equal(ownerSecretReads,0);assert.equal(writes,0);
    current=actorDoc;
    // Two genuine current proofs/owner signatures race into the same actual
    // store conditional insert. One real committed acknowledgement is lost.
    let arrivals=0,release:()=>void=()=>undefined;
    const barrier=new Promise<void>(resolve=>{release=resolve;});
    const concurrent={...observed,call:async(name:string,params:Json,opts?:{meta?:Json})=>{
      if(name==='triplestore.update'&&String(params.query).includes('ForeignCreateAdmission')){
        arrivals++;if(arrivals===2)release();
        let timer:ReturnType<typeof setTimeout>|undefined;
        try{await Promise.race([barrier,new Promise<never>((_,reject)=>{timer=setTimeout(()=>reject(Error('Real admission CAS race timeout')),10000);})]);}
        finally{if(timer)clearTimeout(timer);}
        await observed.call(name,params,opts);throw Error('Disposable lost admission acknowledgement');
      }
      return observed.call(name,params,opts);
    }};
    const results=await Promise.all([qualifyDisposableManagedForeignCreate(concurrent,original,reader),qualifyDisposableManagedForeignCreate(concurrent,original,reader)]);
    assert.equal(arrivals,2);assert.ok(results[0]&&results[1],JSON.stringify({results,ownerSecretReads,writes,hits}));
    const [a,b]=results;assert.equal(a.addId,b.addId);assert.equal(a.receiptId,b.receiptId);assert.equal(a.raw,b.raw);assert.equal(a.sha,b.sha);
    assert.deepEqual([a.status,b.status].sort(),['existing','recorded']);
    assert.equal(JSON.stringify(JSON.parse(a.raw).object),original.rawBody);assert.ok(remote.verifies(JSON.parse(a.raw).object));
    const ownerKey=JSON.parse(a.raw).proof.verificationMethod;
    const publicResponse=await call('keys.container.get',{resourceUri:ownerKey,webId:'anon',accept:'application/ld+json'},'anon');
    assert.ok(publicResponse&&typeof publicResponse==='object'&&!Array.isArray(publicResponse));const publicDoc=publicResponse as Json;
    const publicField=publicDoc.publicKeyMultibase??publicDoc['sec:publicKeyMultibase']??publicDoc['https://w3id.org/security#publicKeyMultibase'];
    const publicValue=typeof publicField==='string'?publicField:(publicField as Json)?.['@value'];assert.equal(typeof publicValue,'string');
    const multi=require('@digitalbazaar/ed25519-multikey'),suite=require('@digitalbazaar/eddsa-jcs-2022-cryptosuite').createVerifyCryptosuite(),base58=require('base58-universal');
    const verifier=await multi.from({'@context':'https://w3id.org/security/multikey/v1',type:'Multikey',controller:owner,id:ownerKey,publicKeyMultibase:publicValue});
    const outer=JSON.parse(a.raw),proof=outer.proof;delete outer.proof;
    assert.equal(await verifier.verifier().verify({data:await suite.createVerifyData({cryptosuite:suite,document:outer,proof}),signature:base58.decode(proof.proofValue.slice(1))}),true);
    const before=ownerSecretReads;
    assert.equal((await qualifyDisposableManagedForeignCreate(observed,original,reader))?.raw,a.raw);
    assert.equal(ownerSecretReads,before);
    assert.equal(await qualifyDisposableManagedForeignCreate(observed,request(signed('first','first','Genuinely different Create collision')),reader),null);
    assert.equal(ownerSecretReads,before);
    assert.equal(await qualifyDisposableManagedForeignCreate(observed,request(signed('new-id','first')),reader),null);
    assert.equal(ownerSecretReads,before);
    assert.equal((await query(`SELECT ?item WHERE { <${ids.managedHistory}> <${AS}#items> ?item . } LIMIT 3`)).length,2);
    assert.equal((await query(`SELECT ?item WHERE { <${owner}/outbox> <${AS}#items> ?item . FILTER(sameTerm(?item,<${a.addId}>)) } LIMIT 2`)).length,1);
    assert.equal((await query(`SELECT ?x WHERE { <${author}/note/first> ?p ?x . } LIMIT 1`)).length,0);
    const viewer={meta:{webId:'anon'},call:native.call};
    assert.equal(await readDisposableManagedBirthCollection(viewer,ids.managedHistory,baseUrl),null);
    const firstPage=await readDisposableManagedHistoryPage(viewer,ids.managedHistory,baseUrl,{limit:1});
    assert.deepEqual(firstPage?.orderedItems,[ids.rootAddId]);assert.ok(firstPage?.next);
    assert.deepEqual((await readDisposableManagedHistoryPage(viewer,ids.managedHistory,baseUrl,{limit:1,after:firstPage.next}))?.orderedItems,[a.addId]);
    assert.deepEqual(await readDisposableManagedForeignActivity(viewer,{historyUri:ids.managedHistory,addId:a.addId},baseUrl),{raw:a.raw,sha:a.sha});
    const exactObjectRef=JSON.parse(a.raw).object;
    assert.deepEqual([exactObjectRef.actor,exactObjectRef.context,exactObjectRef.object.attributedTo,exactObjectRef.object.inReplyTo],
      [{id:author},{id:ids.managedHistory},{id:author},{id:ids.root}]);
    assert.equal(JSON.stringify(exactObjectRef),original.rawBody);assert.ok(remote.verifies(exactObjectRef));
    const objectRefSources=await readDisposableManagedPendingSources(native,{rootUri:ids.root,activityUri:ids.create,expectedEpoch:epoch,limit:10},baseUrl);
    assert.ok(objectRefSources);assert.equal(objectRefSources.find(s=>s.activityId===a.addId)?.rawSha,a.sha);
    assert.equal(objectRefSources.length,3);
    console.log('ok actual signed object references retained byte-exact through admitted Add read and pending dispatch source; unchanged original signature');
    const injected=owner+'/unqualified-history-test';
    await update(`INSERT DATA { <${ids.managedHistory}> <${AS}#items> <${injected}> . }`);
    assert.deepEqual((await readDisposableManagedHistoryPage(viewer,ids.managedHistory,baseUrl,{limit:3}))?.orderedItems,[ids.rootAddId,a.addId]);
    await update(`DELETE DATA { <${ids.managedHistory}> <${AS}#items> <${injected}> . }`);
    assert.equal(await readDisposableManagedHistoryPage(viewer,ids.managedHistory,baseUrl,{limit:51}),null);
    let pageRace=false;
    const changedViewer={...viewer,call:async(name:string,params:Json,opts?:{meta?:Json})=>{
      const result=await viewer.call(name,params,opts);
      if(!pageRace&&name==='triplestore.query'&&String(params.query).includes('ORDER BY ?date STR(?add)')){
        pageRace=true;await update(`DELETE DATA { <${ids.managedHistory}> <${AS}#items> <${a.addId}> . }`);
      }
      return result;
    }};
    assert.equal(await readDisposableManagedHistoryPage(changedViewer,ids.managedHistory,baseUrl,{limit:3}),null);assert.ok(pageRace);
    await update(`INSERT DATA { <${ids.managedHistory}> <${AS}#items> <${a.addId}> . }`);
    await call('webacl.resource.removeRights',{resourceUri:a.addId,rights:{anon:{read:true}},webId:'system'});
    assert.equal(await readDisposableManagedForeignActivity(viewer,{historyUri:ids.managedHistory,addId:a.addId},baseUrl),null);
    assert.deepEqual((await readDisposableManagedHistoryPage(viewer,ids.managedHistory,baseUrl,{limit:3}))?.orderedItems,[ids.rootAddId]);
    await call('webacl.resource.addRights',{resourceUri:a.addId,newRights:{anon:{read:true}},webId:'system'});

    console.log('ok actual bounded chronological owner receipt page/point raw Add read, over-limit and unreceipted edge never exposed');

    assert.ok(await observeDisposablePublishedManagedInboundScope(native,{routedInboxUri:owner+'/inbox',transportActorUri:author,activity:inner,baseUrl}));
    const {CAN_REPLY_IRI}=require('../utils/reply-policies.mts');
    const deny=request(signed('second'));let denialReached=false;
    const changed={...native,call:async(name:string,params:Json,opts?:{meta?:Json})=>{
      if(name==='triplestore.update'&&String(params.query).includes('ForeignCreateAdmission')){
        denialReached=true;await update(`INSERT DATA { <${ids.root}> <${CAN_REPLY_IRI}> <${owner}> . }`);
      }
      return broker.call(name,params,opts);
    }};
    assert.equal(await qualifyDisposableManagedForeignCreate(changed,deny,reader),null);assert.ok(denialReached);
    await update(`DELETE DATA { <${ids.root}> <${CAN_REPLY_IRI}> <${owner}> . }`);
    let aclReached=false;
    const aclChanged={...native,call:async(name:string,params:Json,opts?:{meta?:Json})=>{
      if(name==='triplestore.update'&&String(params.query).includes('ForeignCreateAdmission')){
        aclReached=true;await call('webacl.resource.removeRights',{resourceUri:ids.root,rights:{anon:{read:true}},webId:'system'});
      }
      return broker.call(name,params,opts);
    }};
    assert.equal(await qualifyDisposableManagedForeignCreate(aclChanged,deny,reader),null);assert.ok(aclReached);
    await call('webacl.resource.addRights',{resourceUri:ids.root,newRights:{anon:{read:true}},webId:'system'});
    let keyReached=false;
    const keyChanged={...native,call:async(name:string,params:Json,opts?:{meta?:Json})=>{
      if(name==='triplestore.update'&&String(params.query).includes('ForeignCreateAdmission')){
        keyReached=true;await update(`DELETE DATA { <${owner}> <https://w3id.org/security#assertionMethod> <${ownerKey}> . }`);
      }
      return broker.call(name,params,opts);
    }};
    assert.equal(await qualifyDisposableManagedForeignCreate(keyChanged,deny,reader),null);assert.ok(keyReached);
    await update(`INSERT DATA { <${owner}> <https://w3id.org/security#assertionMethod> <${ownerKey}> . }`);
    assert.equal((await query(`SELECT ?r WHERE { GRAPH <${LEDGER}> { ?r a <${LEDGER}:ForeignCreateAdmission> ; <${LEDGER}:scope> <${ids.scopeId}> . } } LIMIT 3`)).length,1);

    const removeInput={rootUri:ids.root,activityUri:ids.create,addId:a.addId,expectedEpoch:epoch,explicitRemoveChoice:true as const};
    assert.equal(await qualifyDisposableManagedScopedRemove({...native,meta:{webId:author}},removeInput,baseUrl),null);
    assert.equal(await qualifyDisposableManagedScopedRemove(native,{...removeInput,expectedEpoch:'0'.repeat(64)},baseUrl),null);
    assert.equal(await qualifyDisposableManagedScopedRemove(native,{...removeInput,addId:ids.rootAddId},baseUrl),null);
    let removeAclReached=false;
    const removeAclChanged={...native,call:async(name:string,params:Json,opts?:{meta?:Json})=>{
      if(name==='triplestore.update'&&String(params.query).includes('ForeignMembershipRemoval')){
        removeAclReached=true;await call('webacl.resource.removeRights',{resourceUri:ids.root,rights:{anon:{read:true}},webId:'system'});
      }
      return broker.call(name,params,opts);
    }};
    assert.equal(await qualifyDisposableManagedScopedRemove(removeAclChanged,removeInput,baseUrl),null);assert.ok(removeAclReached);
    await call('webacl.resource.addRights',{resourceUri:ids.root,newRights:{anon:{read:true}},webId:'system'});

    let mutationArrivals=0,unlock:()=>void=()=>undefined;
    const gate=new Promise<void>(resolve=>{unlock=resolve;});
    const race={...native,call:async(name:string,params:Json,opts?:{meta?:Json})=>{
      if(name==='triplestore.update'&&/ForeignCreateAdmission|ForeignMembershipRemoval/u.test(String(params.query))){
        mutationArrivals++;if(mutationArrivals===3)unlock();
        let timer:ReturnType<typeof setTimeout>|undefined;try{await Promise.race([gate,new Promise<never>((_,reject)=>{timer=setTimeout(()=>reject(Error('Actual append/remove CAS race timeout')),10000);})]);}
        finally{if(timer)clearTimeout(timer);}
        await broker.call(name,params,opts);throw Error('Disposable lost append/remove ACK');
      }
      return broker.call(name,params,opts);
    }};
    const [removeA,removeB,second]=await Promise.all([qualifyDisposableManagedScopedRemove(race,removeInput,baseUrl),
      qualifyDisposableManagedScopedRemove(race,removeInput,baseUrl),qualifyDisposableManagedForeignCreate(race,deny,reader)]);
    assert.equal(mutationArrivals,3);assert.ok(removeA&&removeB&&second,JSON.stringify({removeA,removeB,second}));
    assert.deepEqual([removeA.status,removeB.status].sort(),['existing','recorded']);assert.equal(removeA.raw,removeB.raw);
    const removed=JSON.parse(removeA.raw);
    assert.equal(removed.type,'Remove');assert.equal(removed.object,author+'/note/first');assert.equal(removed.target.id,ids.managedHistory);
    assert.equal(removed.target.attributedTo,owner);assert.notEqual(removed.type,'Delete');
    assert.equal(await qualifyDisposableManagedForeignCreate(observed,original,reader),null,'removed original cannot be re-admitted');
    assert.equal((await qualifyDisposableManagedScopedRemove(native,removeInput,baseUrl))?.raw,removeA.raw);
    assert.equal(await readDisposableManagedForeignActivity(viewer,{historyUri:ids.managedHistory,addId:a.addId},baseUrl),null);
    assert.deepEqual(await readDisposableManagedForeignActivity(viewer,{historyUri:ids.managedHistory,addId:second.addId},baseUrl),{raw:second.raw,sha:second.sha});
    assert.deepEqual((await readDisposableManagedHistoryPage(viewer,ids.managedHistory,baseUrl,{limit:3}))?.orderedItems,[ids.rootAddId,second.addId]);
    assert.equal((await query(`SELECT ?item WHERE { <${owner}/outbox> <${AS}#items> ?item . VALUES ?item { <${a.addId}> <${second.addId}> <${removeA.removeId}> } } LIMIT 4`)).length,3);
    assert.equal((await query(`SELECT ?x WHERE { <${author}/note/first> ?p ?x . } LIMIT 1`)).length,0);
    assert.equal((await observeDisposablePublishedManagedInboundScope(native,{routedInboxUri:owner+'/inbox',transportActorUri:author,activity:inner,baseUrl}))?.rootRawSha,published.sha);
    const sourceInput={rootUri:ids.root,activityUri:ids.create,expectedEpoch:epoch,limit:10};
    const sources=await readDisposableManagedPendingSources(native,sourceInput,baseUrl);assert.ok(sources);
    assert.deepEqual(sources.map(s=>s.activityId).sort(),[ids.create,ids.rootAddId,second.addId,removeA.removeId].sort());
    assert.equal(sources.find(s=>s.activityId===ids.create)?.rawSha,digest(JSON.stringify(published.activity)));
    assert.equal(sources.find(s=>s.activityId===ids.rootAddId)?.rawSha,published.sha);
    assert.equal(sources.find(s=>s.activityId===second.addId)?.rawSha,second.sha);
    assert.equal(sources.find(s=>s.activityId===removeA.removeId)?.rawSha,removeA.sha);
    const allRows=await query(`SELECT ?source ?sha WHERE { GRAPH <${LEDGER}> { ?source a <${LEDGER}:ManagedEventSource> ;
      <${LEDGER}:scope> <${ids.scopeId}> ; <${LEDGER}:rawSha> ?sha ; <${LEDGER}:state> "pending" . } } LIMIT 6`);
    const allSources=allRows.map(r=>[r.source!.value,r.sha!.value]).sort();assert.equal(allSources.length,5);
    assert.equal(await readDisposableManagedPendingSources({...native,meta:{webId:author}},sourceInput,baseUrl),null);
    console.log('ok actual same-store atomic pending outbox source markers root Create/Add and foreign Add/Remove: exact raw hashes, removed Add no current dispatch authority, no synthetic handoff');

    assert.deepEqual(await withdrawDisposablePublishedManagedScope(native,{rootUri:ids.root,activityUri:ids.create,expectedEpoch:epoch,explicitWithdrawChoice:true},baseUrl),
      {state:'withdrawn',epoch,rawSha:published.sha});
    assert.equal(await qualifyDisposableManagedForeignCreate(observed,request(signed('third')),reader),null);
    assert.equal(await qualifyDisposableManagedScopedRemove(native,{...removeInput,addId:second.addId},baseUrl),null);
    assert.equal(await readDisposableManagedPendingSources(native,sourceInput,baseUrl),null);
    assert.deepEqual((await readDisposableManagedHistoryPage(viewer,ids.managedHistory,baseUrl,{limit:3}))?.orderedItems,[ids.rootAddId,second.addId]);

    console.log('ok actual concurrent distinct append and duplicate scoped owner Remove, lost ACK exact single removal, original Add historic outbox retained/no foreign Delete, current page root + surviving Add, removed replay denied');
    const saved={receiptId:a.receiptId,addId:a.addId,raw:a.raw,sha:a.sha,history:ids.managedHistory,remoteObject:author+'/note/first',innerRaw:original.rawBody,
      rootAdd:ids.rootAddId,secondAdd:second.addId,secondRaw:second.raw,secondSha:second.sha,removeId:removeA.removeId,removeRaw:removeA.raw,removeSha:removeA.sha,scopeId:ids.scopeId,allSources};

    await writeFile(file,JSON.stringify(saved),{mode:0o600});
    console.log('ok actual genuine independently verified foreign original Create and owner Add, concurrent same-commit/lost ACK single receipt+outbox+history, no foreign content copy; invalid proof/collision no secret, changed reply policy CAS denial');
  }finally{
    bridge.closeAllConnections();await new Promise<void>(resolve=>bridge.close(()=>resolve()));
  }
}
