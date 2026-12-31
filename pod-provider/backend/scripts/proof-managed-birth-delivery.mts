/** Disposable existing planner/reconciler/Bull handoff and controlled loopback peer boundary; no live worker. */
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {readFile,writeFile} from 'node:fs/promises';
import {isDeepStrictEqual} from 'node:util';
import {createHash,generateKeyPairSync,sign,verify} from 'node:crypto';
const require=createRequire(import.meta.url);
const {buildDeliveryPlanV1}=require('../utils/activitypub-delivery-planner.mts');
const {validateDeliveryPlanV1,sanitizeDeliveryActivity}=require('../utils/activitypub-delivery-plan.mts');
const {toSidecarOutboxPayload,DELIVERY_HANDOFF_QUEUE}=require('../utils/activitypub-delivery-handoff.mts');
const {enqueueDeliveryHandoffWithObservation}=require('../lib/activitypub-phase5-observation-handoff.mts');
const {ActivityPubDeliveryReconcilerService}=require('../services/activitypub-delivery-reconciler.service.mts');
type Json=Record<string,unknown>;
interface Broker{call:(name:string,params:Json,opts?:{meta?:Json})=>Promise<unknown>}
const AS='https://www.w3.org/ns/activitystreams',PUBLIC=AS+'#Public';
const rawHash=(raw:string)=>createHash('sha256').update(raw).digest('hex');
const DI='https://w3id.org/security/data-integrity/v2';
const canonicalize=createRequire(require.resolve('@digitalbazaar/eddsa-jcs-2022-cryptosuite'))('canonicalize');
const base58=require('base58-universal');
const hash=(v:unknown)=>createHash('sha256').update(canonicalize(v)).digest();
export function ephemeralSigner(actor:string){
  const pair=generateKeyPairSync('ed25519'),keyId=actor+'#fixture-key';
  return {
    keyId,publicKeyMultibase:'z'+base58.encode(Buffer.concat([Buffer.from([0xed,1]),Buffer.from(String(pair.publicKey.export({format:'jwk'}).x),'base64url')])),
    signDoc(doc:Json){
      const options={'@context':doc['@context'],type:'DataIntegrityProof',cryptosuite:'eddsa-jcs-2022',
        proofPurpose:'assertionMethod',verificationMethod:keyId,created:'2026-01-01T00:00:00Z'};
      const sig=sign(null,Buffer.concat([hash(options),hash(doc)]),pair.privateKey);
      return {...doc,proof:{...options,proofValue:'z'+base58.encode(sig)}};
    },
    verifies(signed:Json){
      const document=structuredClone(signed),proof= document.proof as Json;delete document.proof;
      const options={...proof};delete options.proofValue;
      return verify(null,Buffer.concat([hash(options),hash(document)]),pair.publicKey,base58.decode(String(proof.proofValue).slice(1)));
    }
  };
}
async function proveStrictAliasPlan(ctx:{call:(name:string,params?:Json,opts?:{meta?:Json})=>Promise<unknown>}){
  // Independent genuine W3C raw JCS signatures over a literal compact
  // Public alias. These are fixture-only ephemeral keys, not a provider
  // signing service or a fabricated verified boolean.
  const actor='https://remote-fixture.example/actor',owner='https://owner-fixture.example/alice';
  const history=owner+'/posts/root/context/managed-history';
  const authorKey=ephemeralSigner(actor),ownerKey=ephemeralSigner(owner);
  const inner=authorKey.signDoc({'@context':[AS,DI],id:actor+'/activities/reply',type:'Create',actor,context:history,to:'as:Public',
    object:{id:actor+'/posts/reply',type:'Note',attributedTo:actor,to:'as:Public',inReplyTo:owner+'/posts/root',content:'Disposable exact W3C signed alias'},
    published:'2026-01-01T00:00:00Z'});
  const add=ownerKey.signDoc({'@context':[AS,DI],id:owner+'/activities/add-reply',type:'Add',actor:owner,to:PUBLIC,context:history,
    target:{id:history,type:'OrderedCollection',attributedTo:owner},object:inner,published:'2026-01-01T00:00:00Z'});
  assert.ok(authorKey.verifies(inner)&&ownerKey.verifies(add));
  const raw=JSON.stringify(add);
  const ordinary=await buildDeliveryPlanV1(ctx,{activity:add,localRecipientUris:[],remoteRecipientUris:[]});
  assert.notEqual(JSON.stringify(ordinary.activity),raw);
  assert.equal(ordinary.activity.object.to,PUBLIC);
  assert.equal(ownerKey.verifies(ordinary.activity),false);
  assert.equal(authorKey.verifies(ordinary.activity.object),false);
  // The existing sanitizer itself must leave every signed field unchanged;
  // only the already cryptographically verified fixture raw map is eligible.
  assert.equal(JSON.stringify(sanitizeDeliveryActivity(add)),raw);
  const exact={...ordinary,activity:JSON.parse(raw)};
  assert.ok(validateDeliveryPlanV1(exact));assert.equal(exact.intentId,ordinary.intentId);
  assert.equal(JSON.stringify(toSidecarOutboxPayload(exact).activity),raw);
  assert.ok(ownerKey.verifies(exact.activity)&&authorKey.verifies(exact.activity.object));
  // Even genuine signatures over blind recipient fields must NOT be raw
  // delivered. An exact sanitizer change denies; no broad bypass.
  const blindInnerDoc:Json=structuredClone(inner);delete blindInnerDoc.proof;
  const blind=authorKey.signDoc({...blindInnerDoc,bto:'https://hidden-fixture.example/actor'});
  const blindOuterDoc:Json=structuredClone(add);delete blindOuterDoc.proof;
  const blindAdd=ownerKey.signDoc({...blindOuterDoc,object:blind});
  assert.notEqual(JSON.stringify(sanitizeDeliveryActivity(blindAdd)),JSON.stringify(blindAdd));
  assert.equal(validateDeliveryPlanV1({...exact,activity:blindAdd}),false);
  console.log('ok genuine strict W3C compact-Public inner+owner outer JCS: ordinary normalization invalidates both; exact sanitized-unchanged plan retains both signatures/intent, blind recipient denied');
}
export async function proveManagedDeliveryBoundary(broker:Broker,fixture:{owner:string;dataset:string;baseUrl:string;storage:string;rawAdd:string;ordinaryCreate?:string},verifyOnly=false){
  const {owner,dataset,baseUrl,storage,rawAdd}=fixture;
  assert.equal(process.env.NODE_ENV,'test');assert.equal(process.env.APODS_MANAGED_BIRTH_DISPOSABLE,'confirmed');assert.equal(dataset,'managedallocator');
  const queueUrl=process.env.MANAGED_DELIVERY_VALKEY_URL,evidencePath=process.env.MANAGED_DELIVERY_EVIDENCE;
  assert.ok(queueUrl&&evidencePath&&['127.0.0.1','localhost','[::1]'].includes(new URL(queueUrl).hostname));
  const ctx={call:(name:string,params:Json={},opts?:{meta?:Json})=>broker.call(name,params,{meta:{dataset,webId:'system',$cache:false,...opts?.meta}})};
  const call=(name:string,params:Json,webId='system')=>ctx.call(name,params,{meta:{webId}});
  const add=JSON.parse(rawAdd),create=add.object;
  const {observeDisposablePublishedManagedInboundScope,readDisposablePublishedManagedScope,readDisposableManagedBirthCollection}=require('../lib/activitypub-managed-birth-reservation.mts');
  const {deriveManagedBirthIdentity}=require('../lib/activitypub-managed-birth-identity.mts');
  const native={meta:{webId:owner},call:(name:string,params:Json,opts?:{meta?:Json})=>broker.call(name,params,opts)};
  const ownerIds=deriveManagedBirthIdentity({actorUri:owner,rootUri:create.object.id,activityUri:create.id,baseUrl,account:{username:dataset,webId:owner,group:false}});
  assert.ok(ownerIds);
  const remoteAuthor='https://published-observation-fixture.example/actor';
  const remoteKey=ephemeralSigner(remoteAuthor);
  const candidate=remoteKey.signDoc({'@context':[AS,DI],id:remoteAuthor+'/activities/reply',type:'Create',actor:remoteAuthor,
    to:PUBLIC,context:ownerIds.managedHistory,object:{id:remoteAuthor+'/posts/reply',type:'Note',attributedTo:remoteAuthor,
      inReplyTo:ownerIds.root,to:PUBLIC,content:'Synthetic remote proof for current published scope observation only'}});
  const observerInput={routedInboxUri:owner+'/inbox',transportActorUri:remoteAuthor,activity:candidate,baseUrl};
  const observed=await observeDisposablePublishedManagedInboundScope(native,observerInput);
  if(!verifyOnly){
    assert.equal(observed?.version,'published-managed-v2');assert.equal(observed?.audienceMode,'public-only');assert.equal(observed?.followersUri,null);
    assert.equal(observed?.historyUri,ownerIds.managedHistory);assert.equal(observed?.rootCreateUri,ownerIds.create);
    assert.equal(await observeDisposablePublishedManagedInboundScope(native,{...observerInput,activity:{...candidate,context:ownerIds.ordinaryHistory}}),null);
    const existing=await readDisposablePublishedManagedScope(native,{rootUri:ownerIds.root,activityUri:ownerIds.create},baseUrl);
    assert.equal(existing?.state,'active');
    // Simulate a pre-published-scope historical materialization by removing
    // only its synthetic current scope record. An immutable receipt is not
    // implicitly converted to current authority by either reader or sender.
    await call('triplestore.update',{query:`DELETE WHERE { GRAPH <urn:apods:managed-conversation:v2> { <${ownerIds.scopeId}> ?p ?o . } }`,dataset,webId:'system'});
    assert.equal(await observeDisposablePublishedManagedInboundScope(native,observerInput),null);
  }else assert.equal(observed,null);
  assert.equal(await readDisposablePublishedManagedScope(native,{rootUri:ownerIds.root,activityUri:ownerIds.create},baseUrl),null);
  const historicalViewer={meta:{webId:'anon'},call:(name:string,params:Json,opts?:{meta?:Json})=>broker.call(name,params,opts)};
  assert.equal((await readDisposableManagedBirthCollection(historicalViewer,ownerIds.managedHistory,baseUrl))?.rawSha,rawHash(rawAdd));
  console.log('ok actual published Public-only routed scope and explicit old-f228 rejection; simulated pre-scope historical root stays readable but grants no current authority');

  const methods=ActivityPubDeliveryReconcilerService.methods;
  const reconciler={settings:{baseUri:baseUrl},logger:{debug(){return undefined;}},
    resolveReconciliationRecipients:methods.resolveReconciliationRecipients,expandConcreteRecipients:methods.expandConcreteRecipients,
    listSenderFollowerUris:methods.listSenderFollowerUris,findLocalAccountsByWebIds:methods.findLocalAccountsByWebIds};
  const reconcile=(activity:Json)=>methods.reconcileActivity.call(reconciler,ctx,activity,dataset,{actorUri:owner,followersUri:null,items:null});
  // Actual existing resolver gets the real local actor. Public alone means
  // there is no concrete remote destination; never synthesize recipients.
  assert.equal(await reconcile(create),null);
  assert.equal(await reconcile(add),null);
  const managedCreatePlan=await buildDeliveryPlanV1(ctx,{activity:create,localRecipientUris:[],remoteRecipientUris:[],captureSearchConsent:true});
  const managedAddPlan=await buildDeliveryPlanV1(ctx,{activity:add,localRecipientUris:[],remoteRecipientUris:[]});
  assert.ok(validateDeliveryPlanV1(managedCreatePlan));assert.ok(validateDeliveryPlanV1(managedAddPlan));
  assert.equal(JSON.stringify(managedCreatePlan.activity),JSON.stringify(create));
  assert.equal(JSON.stringify(managedAddPlan.activity),rawAdd);
  assert.deepEqual(toSidecarOutboxPayload(managedCreatePlan).remoteTargets,[]);
  assert.deepEqual(toSidecarOutboxPayload(managedAddPlan).remoteTargets,[]);
  assert.equal(JSON.stringify(toSidecarOutboxPayload(managedAddPlan).activity),rawAdd);
  // Exact original map equality is mandatory for signed raw managed body.
  // Demonstrate why the incumbent normalizer cannot be used on an alias
  // inside an otherwise value-equivalent nested JCS-protected activity.
  const alias=structuredClone(add);alias.object.to='as:Public';
  const aliasPlan=await buildDeliveryPlanV1(ctx,{activity:alias,localRecipientUris:[],remoteRecipientUris:[]});
  assert.notEqual(JSON.stringify(aliasPlan.activity),JSON.stringify(alias));
  assert.equal(aliasPlan.activity.object.to,PUBLIC);
  // The alias mutation above is NOT a verified proof; actual strict alias
  // cryptographic fixture belongs to the independent cross-library lane.
  // The normalizer change is a denial signal, not a permission to re-sign.
  console.log('ok actual existing managed raw planner/handoff is byte-exact for full-Public root and Add; zero targets, nested alias transformation detected');
  await proveStrictAliasPlan(ctx);
  const mixin=require('moleculer-bull')(queueUrl);
  const service={...mixin.methods,$queues:{},schema:{},broker,logger:{warn(){return undefined;}},
    settings:{remoteDeliveryMode:'external',queueServiceUrl:queueUrl,deliveryHandoffUrl:'http://127.0.0.1:1/webhook/outbox',
      deliveryHandoffToken:'disposable-local-only',deliveryHandoffTimeoutMs:1000}};
  mixin.created.call(service);
  const queue=service.getQueue(DELIVERY_HANDOFF_QUEUE);
  try{
    if(verifyOnly){
      const expected=JSON.parse(await readFile(evidencePath,'utf8'));
      const managedJob=await queue.getJob(expected.managedIntent),ordinaryJob=await queue.getJob(expected.ordinaryIntent);
      assert.ok(managedJob&&ordinaryJob);
      assert.equal(rawHash(JSON.stringify(managedJob.data.deliveryPlan.activity)),expected.managedRawSha);
      assert.equal(managedJob.data.deliveryPlan.activityId,create.id);
      assert.equal(await queue.getJob(expected.addIntent),null);
      assert.equal(await queue.getWaitingCount(),process.env.MANAGED_FOLLOWER_EVIDENCE?4:2);
      assert.equal(managedCreatePlan.intentId,expected.managedIntent);
      console.log('ok actual Bull AOF restart preserves exact existing zero-target managed/ordinary Create handoff jobs; no synthetic Add delivery');
      return;
    }
    // Real ordinary provider object/Create, not generated recipient guesses.
    const ordinaryRoot=await call('ldp.resource.generateId',{containerUri:storage+'/as/object'},owner);
    const ordinaryCreate=await call('ldp.resource.generateId',{containerUri:storage+'/as/activity'},owner);
    assert.equal(typeof ordinaryRoot,'string');assert.equal(typeof ordinaryCreate,'string');
    for(const uri of [ordinaryRoot,ordinaryCreate])await call('webacl.resource.addRights',{resourceUri:uri,newRights:{anon:{read:true},user:{uri:owner,read:true}}});
    await call('ldp.container.post',{containerUri:storage+'/as/object',forcedResourceUri:ordinaryRoot,resource:{'@context':AS,type:'Note',attributedTo:owner,to:PUBLIC,content:'Ordinary zero-target fixture'},contentType:'application/ld+json',webId:'system'});
    await call('ldp.container.post',{containerUri:storage+'/as/activity',forcedResourceUri:ordinaryCreate,resource:{'@context':AS,type:'Create',actor:owner,to:PUBLIC,object:ordinaryRoot},contentType:'application/ld+json',webId:'system'});
    const ordinary=await call('ldp.resource.get',{resourceUri:ordinaryCreate,webId:'anon',accept:'application/ld+json',jsonContext:AS},'anon') as Json;
    assert.equal(await reconcile(ordinary),null);
    const ordinaryPlan=await buildDeliveryPlanV1(ctx,{activity:ordinary,localRecipientUris:[],remoteRecipientUris:[],captureSearchConsent:true});
    assert.ok(validateDeliveryPlanV1(ordinaryPlan));assert.deepEqual(ordinaryPlan.remoteRecipients,[]);
    assert.deepEqual(toSidecarOutboxPayload(ordinaryPlan).remoteTargets,[]);
    await enqueueDeliveryHandoffWithObservation(service,ordinaryPlan);
    // Actual Bull durable enqueue, then a deliberately lost acknowledgement.
    const original=service.createJob.bind(service);
    let committed=false;
    service.createJob=async(...args:unknown[])=>{
      const job=await original(...args);
      const stored=await queue.getJob(managedCreatePlan.intentId);
      assert.ok(stored);assert.equal(stored.id,job.id);
      committed=true;throw Error('disposable lost Bull acknowledgement');
    };
    await assert.rejects(enqueueDeliveryHandoffWithObservation(service,managedCreatePlan),/lost Bull acknowledgement/);
    assert.ok(committed);
    service.createJob=original;
    assert.equal(await enqueueDeliveryHandoffWithObservation(service,managedCreatePlan),managedCreatePlan.intentId);
    assert.equal(await queue.getWaitingCount(),2);
    const persisted=await queue.getJob(managedCreatePlan.intentId);
    assert.ok(persisted);
    assert.ok(isDeepStrictEqual(persisted.data.deliveryPlan.activity,create));
    assert.equal(JSON.stringify(persisted.data.deliveryPlan.activity),JSON.stringify(create));
    assert.equal(await queue.getJob(managedAddPlan.intentId),null);
    await writeFile(evidencePath,JSON.stringify({managedIntent:managedCreatePlan.intentId,ordinaryIntent:ordinaryPlan.intentId,
      addIntent:managedAddPlan.intentId,managedRawSha:rawHash(JSON.stringify(create))}),{mode:0o600});
    console.log('ok actual existing Bull queue zero-target ordinary/managed Create durable handoff, genuine lost ACK/dedupe; no Add job and no synthetic network delivery');
  }finally{await queue.close();}
}

// Real controlled loopback protocol receivers, not evidence about real Forte,
// Hubzilla, Mastodon etc. Capability is observed acceptance of an exact
// signed container challenge, never an actor self-description or software name.
export async function proveManagedFollowerDeliveryBoundary(broker:Broker,fixture:{owner:string;dataset:string;baseUrl:string;storage:string;rawAdd:string},verifyOnly=false){
  const {owner,dataset,baseUrl,storage,rawAdd}=fixture;
  assert.equal(process.env.NODE_ENV,'test');assert.equal(process.env.APODS_MANAGED_BIRTH_DISPOSABLE,'confirmed');assert.equal(dataset,'managedallocator');
  const queueUrl=process.env.MANAGED_DELIVERY_VALKEY_URL,evidencePath=process.env.MANAGED_FOLLOWER_EVIDENCE;
  assert.ok(queueUrl&&evidencePath&&['127.0.0.1','localhost','[::1]'].includes(new URL(queueUrl).hostname));
  const ctx={call:(name:string,params:Json={},opts?:{meta?:Json})=>broker.call(name,params,{meta:{dataset,webId:'system',$cache:false,...opts?.meta}})};
  const call=(name:string,params:Json,webId='system')=>ctx.call(name,params,{meta:{webId}});
  const native={meta:{webId:owner},call:(name:string,params:Json,opts?:{meta?:Json})=>broker.call(name,params,opts)};
  const mixin=require('moleculer-bull')(queueUrl);
  const service={...mixin.methods,$queues:{},schema:{},broker,logger:{warn(){return undefined;}},
    settings:{remoteDeliveryMode:'external',queueServiceUrl:queueUrl,deliveryHandoffUrl:'http://127.0.0.1:1/webhook/outbox',
      deliveryHandoffToken:'disposable-local-only',deliveryHandoffTimeoutMs:1000}};
  mixin.created.call(service);
  const queue=service.getQueue(DELIVERY_HANDOFF_QUEUE);
  try{
    if(verifyOnly){
      const exp=JSON.parse(await readFile(evidencePath,'utf8'));
      for(const [intent,recipient,sha] of [[exp.addIntent,exp.capable,exp.addSha],[exp.createIntent,exp.legacy,exp.createSha]]){
        const job=await queue.getJob(intent);assert.ok(job);
        assert.deepEqual(job.data.deliveryPlan.remoteRecipients.map((t:Json)=>t.actorUri),[recipient]);
        assert.equal(rawHash(JSON.stringify(job.data.deliveryPlan.activity)),sha);
      }
      const members=await call('triplestore.query',{query:`SELECT ?member WHERE { <${owner}/followers> <${AS}#items> ?member }`,dataset,webId:'system',accept:'application/sparql-results+json'}) as {member:{value:string}}[];
      assert.deepEqual(members.map(r=>r.member.value),[exp.capable]);
      assert.equal(await queue.getWaitingCount(),4);
      const {readDisposablePublishedManagedScope,withdrawDisposablePublishedManagedScope,readDisposableManagedBirthCollection}=require('../lib/activitypub-managed-birth-reservation.mts');
      const ids={rootUri:exp.scopeRoot,activityUri:exp.scopeCreate};
      const historical=await readDisposablePublishedManagedScope(native,ids,baseUrl);
      assert.deepEqual(historical,{state:'withdrawn',epoch:exp.scopeEpoch,rawSha:exp.scopeRawSha});
      assert.deepEqual(await withdrawDisposablePublishedManagedScope(native,{...ids,expectedEpoch:exp.scopeEpoch,explicitWithdrawChoice:true},baseUrl),historical);
      const viewer={meta:{webId:'anon'},call:(name:string,params:Json,opts?:{meta?:Json})=>broker.call(name,params,opts)};
      assert.equal((await readDisposableManagedBirthCollection(viewer,exp.scopeHistory,baseUrl))?.rawSha,exp.scopeRawSha);
      console.log('ok actual replaced store preserves exact withdrawn published scope epoch/raw digest and immutable historical root collection, no reactivation');
      assert.equal(await queue.getWaitingCount(),4);
      console.log('ok actual Bull/store restart retains exactly two positive disjoint recipient plans and withdrawn legacy membership; stale queued plan requires current re-admission');
      if(process.env.MANAGED_SIDECAR_PROOF_DIR){
        const {execFile}=await import('node:child_process');
        const sidecarDir=process.env.MANAGED_SIDECAR_PROOF_DIR;
        const plan=async(intentId:string)=>{
          const job=await queue.getJob(intentId),p=job.data.deliveryPlan;
          return {actorUri:p.actorUri,activityId:p.activityId,intentId:p.intentId,raw:JSON.stringify(p.activity),target:p.remoteRecipients[0].inboxUrl,payload:toSidecarOutboxPayload(p)};
        };
        const add=await plan(exp.addIntent),fallback=await plan(exp.createIntent);
        await new Promise<void>((resolve,reject)=>{
          execFile(process.execPath,['--import','tsx','src/delivery/tests/ManagedProviderTransportLoopbackProof.ts'],{
            cwd:sidecarDir,timeout:30000,maxBuffer:2*1024*1024,env:{...process.env,NODE_ENV:'development',
              APDM_ALLOW_LOOPBACK_HTTP:'true',MANAGED_LOOPBACK_TRANSPORT_FIXTURE:'confirmed',
              MANAGED_LOOPBACK_PROVIDER_TRANSPORT:JSON.stringify({signer:new URL(add.target).origin,token:'synthetic-managed-fixture-not-a-production-token-20261231',redisUrl:queueUrl,mode:'verify',add,fallback})}
          },(error,stdout,stderr)=>{if(error){console.error(stdout,stderr);reject(error);}else{console.log(stdout.trim());resolve();}});
        });
      }

      return;
    }
    const {createServer}=await import('node:http');
    const publicProof=JSON.parse(rawAdd).proof;
    const publicKeyDoc=await call('keys.container.get',{resourceUri:publicProof.verificationMethod,webId:'anon',accept:'application/ld+json'},'anon') as Json;
    const pkm=publicKeyDoc.publicKeyMultibase??publicKeyDoc['sec:publicKeyMultibase']??publicKeyDoc['https://w3id.org/security#publicKeyMultibase'];
    const publicMaterial=typeof pkm==='string'?pkm:(pkm as Json)['@value'];
    const multi=require('@digitalbazaar/ed25519-multikey'),suite=require('@digitalbazaar/eddsa-jcs-2022-cryptosuite').createVerifyCryptosuite();
    const verifier=await multi.from({'@context':'https://w3id.org/security/multikey/v1',type:'Multikey',controller:owner,id:publicProof.verificationMethod,publicKeyMultibase:publicMaterial});
    const verifies=async(signed:Json)=>{
      const document=structuredClone(signed),proof=document.proof as Json;delete document.proof;
      if(proof.verificationMethod!==publicProof.verificationMethod||signed.actor!==owner)return false;
      return verifier.verifier().verify({data:await suite.createVerifyData({cryptosuite:suite,document,proof:structuredClone(proof)}),
        signature:base58.decode(String(proof.proofValue).slice(1))});
    };
    let peerBase='';const inboxOverrides=new Map<string,string>();
    const managedSeen=new Map<string,string>(),legacySeen=new Map<string,string>();
    let wireSigning:((body:Json,auth:unknown)=>Promise<Json|null>)|null=null;
    let verifyTransport:((headers:Record<string,unknown>,url:string,raw:string)=>boolean)|null=null;
    const authenticatedWorkerPosts:string[]=[];
    const server=createServer(async(req,res)=>{
      try{
        const url=req.url??'',kind=url.startsWith('/managed/')?'managed':url.startsWith('/legacy/')?'legacy':'outsider';
        if(url==='/api/internal/signatures/batch'&&req.method==='POST'&&wireSigning){
          const chunks:Buffer[]=[];let bytes=0;for await(const chunk of req){const b=Buffer.from(chunk);bytes+=b.length;if(bytes>512*1024){res.statusCode=413;res.end();return;}chunks.push(b);}
          const result=await wireSigning(JSON.parse(Buffer.concat(chunks).toString()),req.headers.authorization);
          if(!result){res.statusCode=403;res.end();return;}res.setHeader('content-type','application/json');res.end(JSON.stringify(result));return;
        }
        if(req.method==='GET'&&url.endsWith('/actor')){
          res.setHeader('content-type','application/activity+json');res.end(JSON.stringify({'@context':AS,type:'Person',id:`${peerBase}/${kind}/actor`,inbox:inboxOverrides.get(`${peerBase}/${kind}/actor`)??`${peerBase}/${kind}/inbox`}));return;
        }
        if(req.method!=='POST'||!url.endsWith('/inbox')||kind==='outsider'){res.statusCode=404;res.end();return;}
        const chunks:Buffer[]=[];let length=0;for await(const chunk of req){const b=Buffer.from(chunk);length+=b.length;if(length>256*1024){res.statusCode=413;res.end();return;}chunks.push(b);}
        const raw=Buffer.concat(chunks).toString(),activity=JSON.parse(raw);
        if(verifyTransport){
          if(!verifyTransport(req.headers,peerBase+url,raw)){res.statusCode=403;res.end();return;}
          authenticatedWorkerPosts.push(rawHash(raw));
        }
        if(kind==='legacy'&&activity.type==='Add'){res.statusCode=422;res.end();return;}
        if(kind==='managed'&&activity.type!=='Add'){res.statusCode=422;res.end();return;}
        if(!await verifies(activity)||kind==='managed'&&(!await verifies(activity.object)||
          activity.target?.attributedTo!==owner||activity.target?.type!=='OrderedCollection'||
          activity.target?.id!==activity.object.context)){res.statusCode=403;res.end();return;}
        const seen=kind==='managed'?managedSeen:legacySeen,sha=rawHash(raw),previous=seen.get(activity.id);
        if(previous&&previous!==sha){res.statusCode=409;res.end();return;}
        seen.set(activity.id,sha);res.statusCode=202;res.setHeader('content-type','application/json');res.end(JSON.stringify({accepted:true,sha}));
      }catch{res.statusCode=400;res.end();}
    });
    server.requestTimeout=5000;server.headersTimeout=5000;
    await new Promise<void>((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',()=>{server.off('error',reject);resolve();});});
    peerBase='http://127.0.0.1:'+ (server.address() as {port:number}).port;
    try{
      const capable=peerBase+'/managed/actor',legacy=peerBase+'/legacy/actor',outsider=peerBase+'/outsider/actor';
      const targets=new Map<string,Json>();
      for(const actor of [capable,legacy]){
        const response=await fetch(actor,{signal:AbortSignal.timeout(5000)});assert.equal(response.status,200);const doc=await response.json() as Json;
        assert.equal(doc.id,actor);assert.equal(doc.inbox,actor.replace(/\/actor$/u,'/inbox'));
        targets.set(actor,{actorUri:actor,inboxUrl:doc.inbox,targetDomain:'127.0.0.1'});
      }
      const send=async(actor:string,raw:string)=>fetch(String(targets.get(actor)?.inboxUrl),{method:'POST',headers:{'Content-Type':'application/activity+json'},body:raw,signal:AbortSignal.timeout(5000)});
      const challenge=await send(capable,rawAdd);
      assert.equal(challenge.status,202);assert.equal((await challenge.json() as Json).sha,rawHash(rawAdd));
      assert.equal((await send(legacy,rawAdd)).status,422);
      const legacyChallenge=JSON.stringify(JSON.parse(rawAdd).object);
      const accepted=await send(legacy,legacyChallenge);assert.equal(accepted.status,202);
      assert.equal((await accepted.json() as Json).sha,rawHash(legacyChallenge));
      // Positive capability comes ONLY from actual observed signed challenge
      // acceptance by this disposable controlled receiver.
      const verifiedManaged=new Set([capable]);
      const followers=owner+'/followers';
      await call('triplestore.update',{query:`INSERT DATA { <${owner}> <${AS}#followers> <${followers}> .
        <${followers}> a <${AS}#Collection> ; <${AS}#items> <${capable}>, <${legacy}> . }`,dataset,webId:'system'});
      await call('webacl.resource.addRights',{resourceUri:followers,newRights:{user:{uri:owner,read:true}}});
      const {allocateManagedBirthWithProvider,observeManagedBirthDraftDigest,confirmManagedBirthDraftReview,qualifyManagedBirthMaterialization,readDisposableManagedBirthCollection}=require('../lib/activitypub-managed-birth-reservation.mts');
      const alloc=await allocateManagedBirthWithProvider(native,{explicitOwnerChoice:true},baseUrl);assert.ok(alloc);
      const {ids,epoch}=alloc,stage=storage+'/managed-private-staging';
      const rights={user:{uri:owner,read:true,write:true,append:true,control:true}};
      for(const [uri,map] of [[ids.draftRoot,{type:'Note',attributedTo:owner,to:owner,content:'Explicitly reviewed public-followers managed root'}],[ids.draftCreate,{type:'Create',actor:owner,to:owner,object:ids.draftRoot}]] as const){
        await call('webacl.resource.addRights',{resourceUri:uri,newRights:rights});
        await call('ldp.container.post',{containerUri:stage,forcedResourceUri:uri,resource:{'@context':AS,...map},contentType:'application/ld+json',webId:owner},owner);
      }
      const readInput={rootUri:ids.root,activityUri:ids.create,expectedEpoch:epoch,audienceMode:'public-followers'};
      let digest:string|null=null;
      for(let i=0;i<30;i++){digest=await observeManagedBirthDraftDigest(native,readInput,baseUrl);if(digest)break;await new Promise(r=>setTimeout(r,100));}
      assert.ok(digest);
      const publicOnly=await observeManagedBirthDraftDigest(native,{rootUri:ids.root,activityUri:ids.create,expectedEpoch:epoch},baseUrl);
      assert.ok(publicOnly&&publicOnly!==digest);
      const review={...readInput,expectedDraftDigest:digest};
      assert.equal(await confirmManagedBirthDraftReview(native,{...review,expectedDraftDigest:publicOnly,explicitPublishChoice:true},baseUrl),false);
      await call('triplestore.update',{query:`INSERT DATA { <${owner}> <${AS}#followers> <${owner}/ambiguous-followers> . }`,dataset,webId:'system'});
      assert.equal(await confirmManagedBirthDraftReview(native,{...review,explicitPublishChoice:true},baseUrl),false);
      await call('triplestore.update',{query:`DELETE DATA { <${owner}> <${AS}#followers> <${owner}/ambiguous-followers> . }`,dataset,webId:'system'});
      assert.equal(await confirmManagedBirthDraftReview(native,{...review,explicitPublishChoice:true},baseUrl),true);
      const publication=await qualifyManagedBirthMaterialization(native,review,baseUrl);assert.ok(publication);
      assert.equal(publication.add.cc,followers);assert.equal(publication.activity.cc,followers);assert.equal(publication.activity.object.cc,followers);
      const viewer={meta:{webId:'anon'},call:(name:string,params:Json,opts?:{meta?:Json})=>broker.call(name,params,opts)};
      assert.equal((await readDisposableManagedBirthCollection(viewer,ids.managedHistory,baseUrl))?.rawSha,publication.sha);
      const {readDisposablePublishedManagedScope,withdrawDisposablePublishedManagedScope}=require('../lib/activitypub-managed-birth-reservation.mts');
      const identityInput={rootUri:ids.root,activityUri:ids.create};
      assert.deepEqual(await readDisposablePublishedManagedScope(native,identityInput,baseUrl),{state:'active',epoch,rawSha:publication.sha});
      const {observeDisposablePublishedManagedInboundScope}=require('../lib/activitypub-managed-birth-reservation.mts');
      const remoteAuthor='https://published-followers-observation.example/actor',remoteKey=ephemeralSigner(remoteAuthor);
      const inbound:Json=remoteKey.signDoc({'@context':[AS,DI],id:remoteAuthor+'/activity/reply',type:'Create',actor:remoteAuthor,to:PUBLIC,cc:followers,
        context:ids.managedHistory,object:{id:remoteAuthor+'/post/reply',type:'Note',attributedTo:remoteAuthor,to:PUBLIC,cc:followers,
          inReplyTo:ids.root,content:'Synthetic remote original proof for local current scope observation only'}});
      const inboundInput={routedInboxUri:owner+'/inbox',transportActorUri:remoteAuthor,activity:inbound,baseUrl};
      let unexpectedWrites=0;
      const readObservation={...native,call:async(name:string,params:Json,opts?:{meta?:Json})=>{
        if(name==='triplestore.update'||name==='keys.getOrCreateWebIdKeys'||name==='ldp.resource.put')unexpectedWrites++;
        return broker.call(name,params,opts);
      }};
      const observed=await observeDisposablePublishedManagedInboundScope(readObservation,inboundInput);
      assert.equal(observed?.version,'published-managed-v2');assert.equal(observed?.epoch,epoch);assert.equal(observed?.rootRawSha,publication.sha);
      assert.equal(observed?.audienceMode,'public-followers');assert.equal(observed?.followersUri,followers);assert.equal(observed?.historyUri,ids.managedHistory);
      // Actual bounded birth authority remains independent of extra history
      // items. This does NOT qualify those items: the root-only public fixture
      // explicitly refuses foreign/unreceipted members.
      let historyLoads=0;
      const pointOnly={...readObservation,call:async(name:string,params:Json,opts?:{meta?:Json})=>{
        if(name==='ldp.resource.get'&&params.resourceUri===ids.managedHistory){historyLoads++;throw Error('Full history read forbidden');}
        return readObservation.call(name,params,opts);
      }};
      const extraMember=owner+'/unqualified-history-member';
      await call('triplestore.update',{query:`INSERT DATA { <${ids.managedHistory}> <${AS}#items> <${extraMember}> . }`,dataset,webId:'system'});
      assert.deepEqual(await observeDisposablePublishedManagedInboundScope(pointOnly,inboundInput),observed);
      assert.equal(historyLoads,0);
      assert.equal(await readDisposableManagedBirthCollection(viewer,ids.managedHistory,baseUrl),null);
      await call('triplestore.update',{query:`DELETE DATA { <${ids.managedHistory}> <${AS}#items> <${ids.rootAddId}> . }`,dataset,webId:'system'});
      assert.equal(await observeDisposablePublishedManagedInboundScope(pointOnly,inboundInput),null);
      await call('triplestore.update',{query:`INSERT DATA { <${ids.managedHistory}> <${AS}#items> <${ids.rootAddId}> . };
        DELETE DATA { <${ids.managedHistory}> <${AS}#items> <${extraMember}> . }`,dataset,webId:'system'});
      await call('triplestore.update',{query:`INSERT DATA { <${ids.managedHistory}> <${AS}#attributedTo> <${extraMember}> . }`,dataset,webId:'system'});
      assert.equal(await observeDisposablePublishedManagedInboundScope(pointOnly,inboundInput),null);
      await call('triplestore.update',{query:`DELETE DATA { <${ids.managedHistory}> <${AS}#attributedTo> <${extraMember}> . }`,dataset,webId:'system'});
      assert.deepEqual(await observeDisposablePublishedManagedInboundScope(pointOnly,inboundInput),observed);
      assert.equal(historyLoads,0);
      assert.equal((await readDisposableManagedBirthCollection(viewer,ids.managedHistory,baseUrl))?.rawSha,publication.sha);
      console.log('ok actual point-read immutable root membership/collection metadata: additional unqualified item never authorize public membership, missing root or conflicting owner denied, zero full history LDP reads');


      const {cc:_cc,...withoutAudience}=inbound;void _cc;
      assert.equal(await observeDisposablePublishedManagedInboundScope(readObservation,{...inboundInput,activity:withoutAudience}),null);
      assert.equal(await observeDisposablePublishedManagedInboundScope(readObservation,{...inboundInput,activity:{...inbound,cc:owner+'/wrong-followers'}}),null);
      assert.equal(await observeDisposablePublishedManagedInboundScope(readObservation,{...inboundInput,activity:{...inbound,context:ids.ordinaryHistory}}),null);
      assert.equal(await observeDisposablePublishedManagedInboundScope(readObservation,{...inboundInput,transportActorUri:remoteAuthor+'-other'}),null);
      assert.equal(await observeDisposablePublishedManagedInboundScope(readObservation,{...inboundInput,routedInboxUri:owner+'/shared/inbox'}),null);
      const {CAN_REPLY_IRI}=require('../utils/reply-policies.mts');
      await call('triplestore.update',{query:`INSERT DATA { <${ids.root}> <${CAN_REPLY_IRI}> <${followers}> . }`,dataset,webId:'system'});
      assert.equal(await observeDisposablePublishedManagedInboundScope(readObservation,inboundInput),null);
      await call('triplestore.update',{query:`DELETE DATA { <${ids.root}> <${CAN_REPLY_IRI}> <${followers}> . }`,dataset,webId:'system'});
      await call('triplestore.update',{query:`INSERT DATA { <${ids.root}> <https://w3id.org/fep/171b/canReply> <${followers}> . }`,dataset,webId:'system'});
      assert.equal(await observeDisposablePublishedManagedInboundScope(readObservation,inboundInput),null);
      await call('triplestore.update',{query:`DELETE DATA { <${ids.root}> <https://w3id.org/fep/171b/canReply> <${followers}> . }`,dataset,webId:'system'});

      await call('triplestore.update',{query:`INSERT DATA { <${owner}> <${AS}#inbox> <${owner}/inbox> . }`,dataset,webId:'system'});
      assert.equal(await observeDisposablePublishedManagedInboundScope(readObservation,inboundInput),null);
      await call('triplestore.update',{query:`DELETE DATA { <${owner}> <${AS}#inbox> <${owner}/inbox> . }`,dataset,webId:'system'});
      await call('triplestore.update',{query:`DELETE DATA { GRAPH <urn:apods:managed-conversation:v2> { <${ids.scopeId}> <urn:apods:managed-conversation:v2:epoch> "${epoch}" . } };
        INSERT DATA { GRAPH <urn:apods:managed-conversation:v2> { <${ids.scopeId}> <urn:apods:managed-conversation:v2:epoch> "${'0'.repeat(64)}" . } }`,dataset,webId:'system'});
      assert.equal(await observeDisposablePublishedManagedInboundScope(readObservation,inboundInput),null);
      await call('triplestore.update',{query:`DELETE DATA { GRAPH <urn:apods:managed-conversation:v2> { <${ids.scopeId}> <urn:apods:managed-conversation:v2:epoch> "${'0'.repeat(64)}" . } };
        INSERT DATA { GRAPH <urn:apods:managed-conversation:v2> { <${ids.scopeId}> <urn:apods:managed-conversation:v2:epoch> "${epoch}" . } }`,dataset,webId:'system'});
      assert.deepEqual(await observeDisposablePublishedManagedInboundScope(readObservation,inboundInput),observed);
      assert.equal(unexpectedWrites,0);
      console.log('ok actual versioned published routed scope: exact copied followers audience/current epoch/root pointer; wrong audience/legacy history/transport actor/inbox/policy/epoch denied, zero writes; no remote admission claimed');


      const methods=ActivityPubDeliveryReconcilerService.methods;
      const recon={settings:{baseUri:baseUrl},logger:{debug(){return undefined;}},listSenderFollowerUris:methods.listSenderFollowerUris};
      const currentFollowers=async()=>methods.resolveReconciliationRecipients.call(recon,ctx,publication.add,dataset,{actorUri:owner,followersUri:followers,items:null});
      const authoritative=await currentFollowers() as string[];
      assert.deepEqual(new Set(authoritative),new Set([capable,legacy]));
      assert.ok(!authoritative.includes(outsider));
      const managed=authoritative.filter(actor=>verifiedManaged.has(actor));
      const fallback=authoritative.filter(actor=>!verifiedManaged.has(actor));
      const addPlan=await buildDeliveryPlanV1(ctx,{activity:publication.add,remoteRecipientUris:managed,remoteDeliveryTargets:targets});
      const createPlan=await buildDeliveryPlanV1(ctx,{activity:publication.activity,remoteRecipientUris:fallback,remoteDeliveryTargets:targets,captureSearchConsent:true});
      assert.deepEqual(addPlan.remoteRecipients.map((t:Json)=>t.actorUri),[capable]);
      assert.deepEqual(createPlan.remoteRecipients.map((t:Json)=>t.actorUri),[legacy]);
      assert.equal(JSON.stringify(addPlan.activity),publication.raw);
      assert.equal(JSON.stringify(createPlan.activity),JSON.stringify(publication.activity));
      assert.equal(new Set([...managed,...fallback]).size,authoritative.length);
      await enqueueDeliveryHandoffWithObservation(service,addPlan);await enqueueDeliveryHandoffWithObservation(service,createPlan);
      await enqueueDeliveryHandoffWithObservation(service,addPlan);await enqueueDeliveryHandoffWithObservation(service,createPlan);
      assert.equal(await queue.getWaitingCount(),4);
      // Actual controlled HTTP receivers validate bytes/signatures produced
      // by the existing plan mapper. No live sidecar worker or real peer.
      const addBody=JSON.stringify(toSidecarOutboxPayload(addPlan).activity),createBody=JSON.stringify(toSidecarOutboxPayload(createPlan).activity);
      assert.equal((await send(capable,addBody)).status,202);assert.equal((await send(legacy,createBody)).status,202);
      assert.equal((await send(capable,addBody)).status,202);assert.equal((await send(legacy,createBody)).status,202);
      assert.equal(managedSeen.get(publication.add.id),rawHash(addBody));assert.equal(legacySeen.get(publication.activity.id),rawHash(createBody));
      assert.equal(managedSeen.has(publication.activity.id),false);assert.equal(legacySeen.has(publication.add.id),false);
      assert.equal(managedSeen.size,2);assert.equal(legacySeen.size,2); // one challenge + one actual candidate each
      console.log('ok explicit reviewed current unique owner followers + observed controlled peer capability partition: one raw Add and one ordinary Create distinct actor/personal inbox, actual Bull retry dedupe and controlled signed receiver dedupe');
      const {observeDisposableManagedSendScope}=require('../lib/activitypub-managed-birth-reservation.mts');
      // Fresh controlled origin actor data with capability from the actual
      // signed challenge above, never a software name or a caller proof flag.
      const observeRecipient=async(actorUri:string)=>{
        if(![capable,legacy].includes(actorUri))return null;
        const response=await fetch(actorUri,{signal:AbortSignal.timeout(5000),redirect:'error'});
        if(response.status!==200)return null;
        const doc=await response.json() as Json;
        if(doc.id!==actorUri||typeof doc.inbox!=='string')return null;
        return {actorUri,personalInbox:doc.inbox,accepted:verifiedManaged.has(actorUri)?'managed-add':'ordinary-create'};
      };
      const request=(actorUri:string,rawBody:string)=>({actorUri:owner,recipientUri:actorUri,targetInbox:String(targets.get(actorUri)?.inboxUrl),expectedEpoch:epoch,rawBody});
      let publicReads=0,secretOrCreateCalls=0;
      const RSA_PUBLIC=owner+'/public-key/managed-transport-fixture',RSA_PRIVATE=owner+'/key/managed-transport-fixture';
      let afterPublicRead:(()=>Promise<void>)|null=null;
      const readGuard={meta:{webId:'system'},call:async(name:string,params:Json,options?:{meta?:Json})=>{
        if(name==='keys.getOrCreateWebIdKeys'||name==='keys.container.get'&&String(params.resourceUri).includes('/key/'))secretOrCreateCalls++;
        const result=await broker.call(name,params,options);
        if(name==='keys.container.get'&&params.resourceUri===publicProof.verificationMethod){
          publicReads++;
          const action=afterPublicRead;afterPublicRead=null;if(action)await action();
        }
        return result;
      }};
      const observe=(req:ReturnType<typeof request>)=>observeDisposableManagedSendScope(readGuard,req,baseUrl,observeRecipient);
      const addRequest=request(capable,addBody),fallbackRequest=request(legacy,createBody);
      const before=publicReads;
      assert.equal(await observe({...addRequest,rawBody:addBody.replace('Explicitly reviewed','Tampered')}),null);
      assert.equal(await observe({...addRequest,targetInbox:String(targets.get(legacy)?.inboxUrl)}),null);
      assert.equal(await observe({...addRequest,expectedEpoch:'0'.repeat(64)}),null);
      assert.equal(await observe({...addRequest,recipientUri:outsider}),null);
      assert.equal(await observe(request(legacy,addBody)),null); // legacy does not accept Add
      assert.equal(publicReads,before,'invalid scope/target/body denied before public proof lookup');
      const allowed=await observe(addRequest);assert.equal(allowed?.rawSha,rawHash(addBody));
      assert.equal((await observe(fallbackRequest))?.rawSha,rawHash(createBody));
      const SEC='https://w3id.org/security#';
      const proofPrivate=owner+'/key/managed-fixture';
      await call('webacl.resource.removeRights',{resourceUri:proofPrivate,rights:{user:{uri:owner,read:true}},webId:'system'});
      assert.equal(await observe(addRequest),null);
      await call('webacl.resource.addRights',{resourceUri:proofPrivate,additionalRights:{user:{uri:owner,read:true}},webId:'system'});
      await call('webacl.cache.invalidateResourceRights',{uri:proofPrivate,specificUriOnly:true});

      await call('triplestore.update',{query:`INSERT DATA { <${publicProof.verificationMethod}> <${SEC}revoked> "true" . }`,dataset,webId:'system'});
      assert.equal(await observe(addRequest),null);
      await call('triplestore.update',{query:`DELETE DATA { <${publicProof.verificationMethod}> <${SEC}revoked> "true" . }`,dataset,webId:'system'});
      // A target changed after current proof reads cannot be reused.
      afterPublicRead=async()=>{inboxOverrides.set(capable,peerBase+'/managed/changed-inbox');};
      assert.equal(await observe(addRequest),null);assert.equal(afterPublicRead,null);inboxOverrides.clear();
      // Actual follower removal during proof verification also denies.
      afterPublicRead=async()=>{await call('triplestore.update',{query:`DELETE DATA { <${followers}> <${AS}#items> <${capable}> . }`,dataset,webId:'system'});};
      assert.equal(await observe(addRequest),null);assert.equal(afterPublicRead,null);
      await call('triplestore.update',{query:`INSERT DATA { <${followers}> <${AS}#items> <${capable}> . }`,dataset,webId:'system'});
      assert.equal((await observe(addRequest))?.rawSha,rawHash(addBody));
      assert.equal(secretOrCreateCalls,0,'scope qualification reads no secret and never creates a signing key');
      console.log('ok actual current managed send scope exact raw body+epoch+recipient+personal target and current owner proof; wrong body/target/epoch/outsider/legacy Add pre-proof denied, revoked key and in-flight target/follower change denied; zero secret/create calls');
      // Only after current scope proof is qualified do we exercise the
      // incumbent real RSA transport authority on an existing persisted key.
      const rsa=await require('@semapps/crypto').KeysService.actions.generateRsaKey.handler();
      const rsaBase={'@type':rsa['@type'],[SEC+'owner']:{'@id':owner},[SEC+'controller']:{'@id':owner},[SEC+'publicKeyPem']:rsa.publicKeyPem};
      await call('triplestore.insert',{resource:{'@id':RSA_PUBLIC,...rsaBase},contentType:'application/ld+json',dataset,webId:'system'});
      await call('triplestore.insert',{resource:{'@id':RSA_PRIVATE,...rsaBase,[SEC+'privateKeyPem']:rsa.privateKeyPem,'http://www.w3.org/2000/01/rdf-schema#seeAlso':{'@id':RSA_PUBLIC}},contentType:'application/ld+json',dataset,webId:'system'});
      await call('webacl.resource.addRights',{resourceUri:RSA_PUBLIC,newRights:{anon:{read:true}}});
      await call('webacl.resource.addRights',{resourceUri:RSA_PRIVATE,newRights:{user:{uri:owner,read:true}}});
      await call('triplestore.update',{query:`INSERT DATA { <${owner}> <${SEC}publicKey> <${RSA_PUBLIC}> . }`,dataset,webId:'system'});
      const storedWebid=await call('webid.get',{resourceUri:owner,webId:'system',accept:'application/ld+json'}) as Json;
      assert.ok(storedWebid.publicKey&&typeof storedWebid.publicKey==='object'&&!Array.isArray(storedWebid.publicKey));
      assert.equal((storedWebid.publicKey as Json).id,RSA_PUBLIC);assert.equal((storedWebid.publicKey as Json).publicKeyPem,rsa.publicKeyPem);
      const {SigningService}=require('../services/signing.service.mts');
      const token='synthetic-managed-fixture-not-a-production-token-20261231';
      const signingService={...SigningService.methods,settings:{...SigningService.settings,auth:{bearerToken:token}},broker,logger:{warn(){return undefined;},error(){return undefined;}}};
      let batchCalls=0,transportReads=0;
      let afterTransportRead:(()=>Promise<void>)|null=null;
      const transport=async(req:ReturnType<typeof request>,signatureFormat:'cavage'|'rfc9421'='cavage',wireItem?:Json)=>{
        const first=await observe(req);
        if(!first)return null;
        const target=new URL(req.targetInbox);
        batchCalls++;
        const result=await SigningService.actions.signHttpRequestsBatch.handler.call(signingService,{
          params:{requests:[wireItem??{requestId:rawHash(req.rawBody),actorUri:owner,method:'POST',profile:'ap_post_v1',
            target:{scheme:target.protocol.slice(0,-1),host:target.host,path:target.pathname,query:target.search},body:{bytes:req.rawBody,encoding:'utf8'},signatureFormat}]},
          meta:{$headers:{authorization:'Bearer '+token}},
          call:async(name:string,params:Json,opts?:{meta?:Json})=>{
            if(name==='keys.getOrCreateWebIdKeys'){
              transportReads++;
              const material=await broker.call(name,params,opts);
              const action=afterTransportRead;afterTransportRead=null;if(action)await action();
              return material;
            }
            return broker.call(name,params,opts);
          }
        });
        if(result.results?.[0]?.ok!==true)throw Error('Actual incumbent RSA transport signing fixture refused: '+String(result.results?.[0]?.error?.code)+' '+String(result.results?.[0]?.error?.message));
        if(!isDeepStrictEqual(await observe(req),first))return null;
        return result.results[0];
      };
      assert.equal(await transport({...addRequest,targetInbox:String(targets.get(legacy)?.inboxUrl)}),null);
      assert.equal(await transport({...addRequest,rawBody:addBody.replace('Explicitly reviewed','Tampered')}),null);
      assert.equal(batchCalls,0);assert.equal(transportReads,0);
      const signed=await transport(addRequest);assert.ok(signed?.outHeaders?.Signature);
      assert.equal(signed.outHeaders.Digest,'SHA-256='+createHash('sha256').update(addBody).digest('base64'));
      const sig=String(signed.outHeaders.Signature).match(/signature="([^"]+)"/u)?.[1];assert.ok(sig);
      const target=new URL(addRequest.targetInbox);
      const signingString=`(request-target): post ${target.pathname}\nhost: ${target.host}\ndate: ${signed.outHeaders.Date}\ndigest: ${signed.outHeaders.Digest}`;
      assert.equal(verify('RSA-SHA256',Buffer.from(signingString),rsa.publicKeyPem,Buffer.from(sig,'base64')),true);
      const signedModern=await transport(addRequest,'rfc9421');
      assert.ok(signedModern?.outHeaders?.['Signature-Input']);assert.equal(signedModern.outHeaders['Content-Digest'],'sha-256=:'+createHash('sha256').update(addBody).digest('base64')+':');
      const modernParams=String(signedModern.outHeaders['Signature-Input']).replace(/^sig1=/u,'');
      const modernSig=String(signedModern.outHeaders.Signature).match(/^sig1=:([^:]+):$/u)?.[1];assert.ok(modernSig);
      assert.match(modernParams,/^\("@method" "@target-uri" "content-digest"\);created=\d+;keyid=/u);
      const modernBase=`"@method": POST\n"@target-uri": ${target.href}\n"content-digest": ${signedModern.outHeaders['Content-Digest']}\n"@signature-params": ${modernParams}`;
      assert.equal(verify('RSA-SHA256',Buffer.from(modernBase),rsa.publicKeyPem,Buffer.from(modernSig,'base64')),true);

      afterTransportRead=async()=>{await call('triplestore.update',{query:`DELETE DATA { <${followers}> <${AS}#items> <${capable}> . }`,dataset,webId:'system'});};
      assert.equal(await transport(addRequest),null);assert.equal(afterTransportRead,null);
      await call('triplestore.update',{query:`INSERT DATA { <${followers}> <${AS}#items> <${capable}> . }`,dataset,webId:'system'});
      assert.equal(batchCalls,3);assert.equal(transportReads,3);
      console.log('ok real incumbent RSA transport batch after exact scope: denied body/target causes zero RSA lookup; independently verified Cavage and RFC9421 signatures, in-flight follower withdrawal discards transport signature before return');
      // Optional local cross-repository worker proof. The bounded loopback
      // endpoint serves the actual existing signing batch contract only for
      // the two already qualified controlled requests. No public route.
      let runSidecar:((mode:'positive'|'stale')=>Promise<void>)|null=null;
      if(process.env.MANAGED_SIDECAR_PROOF_DIR){
        const {execFile}=await import('node:child_process');
        const sidecarDir=process.env.MANAGED_SIDECAR_PROOF_DIR;
        wireSigning=async(body:Json,authorization:unknown)=>{
          if(authorization!=='Bearer '+token||!Array.isArray(body.requests)||body.requests.length!==1)return null;
          const item=body.requests[0] as Json,details=item.target as Json,wireBody=item.body as Json;
          const denied=()=>({results:[{requestId:item.requestId,ok:false,error:{code:'MANAGED_SCOPE_DENIED',message:'Current managed scope denied',retryable:false}}]});
          if(item.actorUri!==owner||item.method!=='POST'||item.profile!=='ap_post_v1'||typeof item.requestId!=='string'||
            typeof wireBody?.bytes!=='string'||wireBody.encoding!=='utf8'||!details||typeof details.host!=='string'||typeof details.path!=='string'||
            (item.signatureFormat==='rfc9421'?details.scheme!=='http':details.scheme!==undefined&&details.scheme!=='http')){
            console.log('fixture wire request shape denied',{method:item.method,profile:item.profile,format:item.signatureFormat,scheme:details?.scheme,encoding:wireBody?.encoding});return denied();
          }
          const targetUrl=new URL(`http://${details.host}${details.path}${details.query??''}`).href;
          const candidate=[addRequest,fallbackRequest].find(r=>r.targetInbox===targetUrl&&r.rawBody===wireBody.bytes);
          if(!candidate){console.log('fixture wire target/body binding denied',{targetMatches:[addRequest,fallbackRequest].some(r=>r.targetInbox===targetUrl),bodyMatches:[addRequest,fallbackRequest].some(r=>r.rawBody===wireBody.bytes)});return denied();}
          const result=await transport(candidate,item.signatureFormat==='rfc9421'?'rfc9421':'cavage',item);
          if(!result)console.log('fixture current managed scope denied at actual signing boundary');
          return result?{results:[result]}:denied();
        };
        verifyTransport=(headers,url,raw)=>{
          if(typeof headers.signature!=='string'||typeof headers.date!=='string')return false;
          const target=new URL(url),hash=createHash('sha256').update(raw).digest('base64');
          if(typeof headers['signature-input']==='string'){
            const params=headers['signature-input'].replace(/^sig1=/u,''),sig=headers.signature.match(/^sig1=:([^:]+):$/u)?.[1];
            if(!sig||headers['content-digest']!=='sha-256=:'+hash+':')return false;
            const base=`"@method": POST\n"@target-uri": ${target.href}\n"content-digest": ${headers['content-digest']}\n"@signature-params": ${params}`;
            return verify('RSA-SHA256',Buffer.from(base),rsa.publicKeyPem,Buffer.from(sig,'base64'));
          }
          const sig=headers.signature.match(/signature="([^"]+)"/u)?.[1];
          if(!sig||headers.digest!=='SHA-256='+hash)return false;
          const base=`(request-target): post ${target.pathname}${target.search}\nhost: ${target.host}\ndate: ${headers.date}\ndigest: ${headers.digest}`;
          return verify('RSA-SHA256',Buffer.from(base),rsa.publicKeyPem,Buffer.from(sig,'base64'));
        };
        const plan=(p:Json,req:ReturnType<typeof request>)=>({actorUri:owner,activityId:p.activityId,intentId:p.intentId,raw:req.rawBody,target:req.targetInbox,payload:toSidecarOutboxPayload(p)});
        runSidecar=mode=>new Promise<void>((resolve,reject)=>{
          execFile(process.execPath,['--import','tsx','src/delivery/tests/ManagedProviderTransportLoopbackProof.ts'],{
            cwd:sidecarDir,timeout:90000,maxBuffer:2*1024*1024,env:{...process.env,NODE_ENV:'development',
              APDM_ALLOW_LOOPBACK_HTTP:'true',APDM_COMPLETION_MARKER_V2_CUTOVER:'fresh',MANAGED_LOOPBACK_TRANSPORT_FIXTURE:'confirmed',
              MANAGED_LOOPBACK_PROVIDER_TRANSPORT:JSON.stringify({signer:peerBase,token,redisUrl:queueUrl,mode,add:plan(addPlan,addRequest),fallback:plan(createPlan,fallbackRequest)})}
          },(error,stdout,stderr)=>{if(error){console.error(stdout,stderr);reject(error);}else{console.log(stdout.trim());resolve();}});
        });
        await runSidecar('positive');
        assert.deepEqual(authenticatedWorkerPosts,[rawHash(addBody),rawHash(createBody)]);
        console.log('ok actual existing sidecar signing client and durable outbound worker send exact raw Add/Fallback through genuine provider signing and controlled HTTP proof; completed duplicates issue no POST');
      }



      await call('triplestore.update',{query:`DELETE DATA { <${followers}> <${AS}#items> <${legacy}> . }`,dataset,webId:'system'});
      const now=await currentFollowers() as string[];
      assert.deepEqual(now,[capable]);assert.ok(!now.includes(legacy));
      // Old target plan is now stale. Do not dispatch it. Existing active
      // worker guard still needs implementation/qualification.
      assert.equal(createPlan.remoteRecipients.every((t:Json)=>now.includes(String(t.actorUri))),false);
      assert.equal(await observe(fallbackRequest),null);
      if(runSidecar){
        await runSidecar('stale');
        assert.deepEqual(authenticatedWorkerPosts,[rawHash(addBody),rawHash(createBody)]);
      }


      const withdrawal={...identityInput,expectedEpoch:epoch,explicitWithdrawChoice:true};
      assert.equal(await withdrawDisposablePublishedManagedScope(native,{...withdrawal,expectedEpoch:'0'.repeat(64)},baseUrl),null);
      assert.equal(await withdrawDisposablePublishedManagedScope({...native,meta:{webId:capable}},withdrawal,baseUrl),null);
      assert.equal(await withdrawDisposablePublishedManagedScope({...native,meta:{webId:owner,impersonatedUser:owner}},withdrawal,baseUrl),null);
      const revokeProof=`<${publicProof.verificationMethod}> <${SEC}revoked> "true" .`;
      await call('triplestore.update',{query:`INSERT DATA { ${revokeProof} }`,dataset,webId:'system'});
      let lost=false,arrivals=0,release:()=>void=()=>undefined;
      const bothAtCommit=new Promise<void>(resolve=>{release=resolve;});
      const concurrent=(loseAck:boolean)=>({...native,call:async(name:string,params:Json,opts?:{meta?:Json})=>{
        const isWithdrawal=name==='triplestore.update'&&typeof params.query==='string'&&params.query.includes('PublishedManagedWithdrawal');
        if(isWithdrawal){
          if(++arrivals===2)release();
          let timer:ReturnType<typeof setTimeout>|undefined;
          try{await Promise.race([bothAtCommit,new Promise<never>((_,reject)=>{timer=setTimeout(()=>reject(Error('Both withdrawal attempts must reach the actual store CAS')),5000);})]);}
          finally{if(timer)clearTimeout(timer);}
        }
        const result=await broker.call(name,params,opts);
        if(isWithdrawal&&loseAck){
          const state=await readDisposablePublishedManagedScope(native,identityInput,baseUrl);
          assert.equal(state?.state,'withdrawn');lost=true;throw Error('disposable lost withdrawal acknowledgement after actual commit');
        }
        return result;
      }});
      const [withdrawnA,withdrawnB]=await Promise.all([withdrawDisposablePublishedManagedScope(concurrent(true),withdrawal,baseUrl),withdrawDisposablePublishedManagedScope(concurrent(false),withdrawal,baseUrl)]);
      assert.equal(arrivals,2);assert.ok(lost);assert.deepEqual(withdrawnA,{state:'withdrawn',epoch,rawSha:publication.sha});
      const withdrawnC=await withdrawDisposablePublishedManagedScope(native,withdrawal,baseUrl);
      assert.deepEqual(withdrawnB,withdrawnA);assert.deepEqual(withdrawnC,withdrawnA);
      await call('triplestore.update',{query:`DELETE DATA { ${revokeProof} }`,dataset,webId:'system'});
      const withdrawalRows=await call('triplestore.query',{query:`SELECT ?receipt WHERE { GRAPH <urn:apods:managed-conversation:v2> {
        ?receipt a <urn:apods:managed-conversation:v2:PublishedManagedWithdrawal> ; <urn:apods:managed-conversation:v2:scope> <${ids.scopeId}> . } }`,dataset,webId:'system',accept:'application/sparql-results+json'}) as {receipt:{value:string}}[];
      assert.deepEqual(withdrawalRows.map(row=>row.receipt.value),[ids.scopeId+':withdrawal:'+epoch]);
      assert.equal(await qualifyManagedBirthMaterialization(native,review,baseUrl),null,'withdrawn historical materialization cannot qualify again');
      const preserved=await readDisposableManagedBirthCollection(viewer,ids.managedHistory,baseUrl);
      assert.equal(preserved?.rawSha,publication.sha);assert.equal(preserved?.rawAdd,publication.raw);
      assert.equal(await observe(addRequest),null,'still-following recipient denied after actual published scope withdrawal');
      assert.equal(await observeDisposablePublishedManagedInboundScope(readObservation,inboundInput),null);
      assert.equal(await transport(addRequest),null);
      console.log('ok direct owner published scope withdrawal with revoked proof key, wrong epoch/actor/app denied, actual lost ACK + identical retries one receipt, stale Add denied despite continuing follower; immutable historical root/Add retained');
      await writeFile(evidencePath,JSON.stringify({addIntent:addPlan.intentId,createIntent:createPlan.intentId,capable,legacy,addSha:rawHash(addBody),createSha:rawHash(createBody),
        scopeRoot:ids.root,scopeCreate:ids.create,scopeHistory:ids.managedHistory,scopeEpoch:epoch,scopeRawSha:publication.sha}),{mode:0o600});
      console.log('ok actual follower withdrawal removes legacy from fresh authoritative snapshot; stale queued plan denied at proposed pre-send gate (no active worker)');
    }finally{await new Promise<void>(resolve=>server.close(()=>resolve()));}
  }finally{await queue.close();}
}
