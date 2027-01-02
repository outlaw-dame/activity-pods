/** Cross-repo disposable real-store/queue receipt CAS proof. Existing Bull
 * processor only, no production caller, remote delivery or event worker. */
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {fork,type ChildProcess} from 'node:child_process';
import {readFile,writeFile} from 'node:fs/promises';
import path from 'node:path';
import {qualifyDisposableManagedRootCreateReceipt,readDisposablePublishedManagedScope,withdrawDisposablePublishedManagedScope,readDisposableManagedRootSearchSource,readDisposableManagedAdmittedSearchSource} from '../lib/activitypub-managed-birth-reservation.mts';
import {DELIVERY_HANDOFF_QUEUE,DELIVERY_HANDOFF_JOB_NAME} from '../utils/activitypub-delivery-handoff.mts';
import {proveManagedSearchHttps} from './proof-managed-search-https.mts';
import {deliveryPlanFingerprint} from '../utils/activitypub-delivery-plan.mts';
import { AS_PUBLIC, SEARCHABLE_BY_IRI, TOOT_DISCOVERABLE_IRI, TOOT_INDEXABLE_IRI, getIndexableValue, getSearchableBy, resolvePublicSearchConsent } from '../utils/search-consent.mts';
const require=createRequire(import.meta.url);
const NS='urn:apods:managed-conversation:v2';
type Json=Record<string,unknown>;
interface Broker {call:(name:string,params:Json,opts?:{meta?:Json})=>Promise<unknown>}
interface Receipt {intentId:string;bindingDigest:string;rawSha:string;messageId:string;sourcePublished:string}
interface SourceEvidence {sourceId:string;intentId:string;rawSha:string;planDigest:string;status:string}
interface PeerMessage {type:string;endpoint?:string;requests?:number;receipt?:Receipt;outbox?:number;outbound?:number}
function waitPeer(child:ChildProcess,type:string):Promise<PeerMessage>{
  return new Promise((resolve,reject)=>{
    const cleanup=()=>{clearTimeout(timer);child.off('message',onMessage);child.off('exit',onExit);};
    const onMessage=(m:unknown)=>{const data=m as PeerMessage;if(data?.type!==type)return;cleanup();resolve(data);};
    const onExit=()=>{cleanup();reject(Error('Disposable sidecar fixture exited before '+type));};
    const timer=setTimeout(()=>{cleanup();reject(Error('Disposable sidecar fixture deadline '+type));},15000);
    child.on('message',onMessage);child.once('exit',onExit);
  });
}
export async function proveManagedRootSourceReceiptCas(broker:Broker,fixture:{owner:string;dataset:string;baseUrl:string;root:string;create:string},verifyOnly=false){
  assert.equal(process.env.APODS_MANAGED_SOURCE_RECEIPT_DISPOSABLE,'confirmed');
  const {owner,dataset,baseUrl,root,create}=fixture;assert.equal(dataset,'managedallocator');
  const redis=process.env.MANAGED_SOURCE_VALKEY_URL,sourceFile=process.env.MANAGED_SOURCE_HANDOFF_EVIDENCE,
    file=process.env.MANAGED_SOURCE_RECEIPT_EVIDENCE,sidecarDir=process.env.MANAGED_SOURCE_RECEIPT_SIDECAR_DIR;
  assert.ok(redis&&sourceFile&&file&&sidecarDir&&new URL(redis).hostname==='127.0.0.1'&&new URL(redis).pathname==='/1');
  const source=JSON.parse(await readFile(sourceFile,'utf8')) as SourceEvidence;assert.equal(source.status,'bull-queued');
  assert.match(source.sourceId,/^urn:apods:managed-conversation:v2:event-source:[a-f0-9]{64}$/u);
  const ctx={meta:{webId:owner},call:(name:string,params:Json,opts?:{meta?:Json})=>broker.call(name,params,opts)};
  const current=await readDisposablePublishedManagedScope(ctx,{rootUri:root,activityUri:create},baseUrl);assert.equal(current?.state,'active');assert.ok(current?.epoch);
  const input={rootUri:root,activityUri:create,expectedEpoch:current.epoch};
  const system=(name:string,params:Json)=>broker.call(name,params,{meta:{dataset,webId:'system',$cache:false}});
  const readRows=async()=>{
    const rows=await system('triplestore.query',{query:`SELECT ?state ?binding ?admission ?raw ?published WHERE { GRAPH <${NS}> { <${source.sourceId}> <${NS}:state> ?state .
      OPTIONAL { <${source.sourceId}> <${NS}:sidecarBindingDigest> ?binding ; <${NS}:sidecarAdmissionId> ?admission ; <${NS}:sidecarRawSha> ?raw ; <${NS}:sidecarSourcePublished> ?published . } } } LIMIT 2`,dataset,webId:'system',accept:'application/sparql-results+json'});
    assert.ok(Array.isArray(rows));assert.equal(rows.length,1);return rows[0];
  };
  const state=async()=>String((await readRows()).state.value);
  const assertStored=async(r:Receipt)=>{const row=await readRows();assert.equal(row.state.value,'sidecar-accepted');assert.deepEqual([row.binding.value,row.admission.value,row.raw.value,row.published.value],[r.bindingDigest,r.messageId,r.rawSha,r.sourcePublished]);};
  let selector:Parameters<typeof readDisposableManagedAdmittedSearchSource>[1]|undefined;
  const sourceCtx={meta:{},call:ctx.call};
  const observeAdmitted=()=>selector?readDisposableManagedAdmittedSearchSource(sourceCtx,selector,baseUrl):Promise.resolve(null);
  const observeSearch=async()=>{
    const direct=await readDisposableManagedRootSearchSource(ctx,input,baseUrl);
    if(selector){
      const admitted=await observeAdmitted();
      if(!direct)assert.equal(admitted,null);
      else {
        assert.ok(admitted,'exact source-derived native policy pair');
        assert.deepEqual([admitted.actor,admitted.object],[direct.actor,direct.object]);
      }
    }
    return direct;
  };
  const checkCurrent=async()=>{
    const row=await observeSearch();
    if(!row){
      // Synthetic fixture-only structure, not the raw policy value, subject
      // URI, profile or content. Helps distinguish storage terms from the
      // independent ACL/source/identity guard on a failed qualification.
      try{
        const rows=await system('triplestore.query',{query:`SELECT DISTINCT ?subject ?predicate ?value WHERE {
          VALUES ?subject { <${owner}> <${root}> }
          VALUES ?predicate { <${SEARCHABLE_BY_IRI}> <${TOOT_INDEXABLE_IRI}> <http://joinmastodon.org/ns#discoverable> }
          ?subject ?predicate ?value .
        } LIMIT 133`,dataset,webId:'system',accept:'application/sparql-results+json'});
        console.warn('managed search source proof RDF structure',Array.isArray(rows)?rows.map(r=>{
          const v=r.value,datatype=typeof v?.datatype==='string'?v.datatype:v?.datatype?.value;
          return {subject:r.subject?.value===owner?'actor':r.subject?.value===root?'object':'unexpected',
            predicate:r.predicate?.value===SEARCHABLE_BY_IRI?'searchableBy':r.predicate?.value===TOOT_INDEXABLE_IRI?'indexable':'other',
            termType:v?.termType??v?.type??'unknown',datatype:datatype==='http://www.w3.org/2001/XMLSchema#boolean'?'boolean':datatype?'other':'none'};
        }):'unrecognized row shape');
      }catch{console.warn('managed search source proof RDF structure unavailable');}
    }
    assert.ok(row,'exact native same-Pod public source pair');
    assert.deepEqual([row.actorUri,row.objectUri,row.activityUri,row.epoch,row.rawSha],[owner,root,create,current.epoch,current.rawSha]);
    assert.equal(row.actor.id,owner);assert.equal(row.object.id,root);
    for(const doc of [row.actor,row.object])for(const key of Object.keys(doc))
      assert.ok(['id','type','attributedTo','to','cc','searchableBy','indexable','discoverable','noindex','tag','summary','content','name'].includes(key));
    return row;
  };
  const proveCurrentSearch=async()=>{
    const baseline=await checkCurrent();
    assert.equal(getIndexableValue(baseline.actor),null,'raw native profile must not synthesize local default indexable');
    assert.equal(getSearchableBy(baseline.object).length,0);
    assert.equal(resolvePublicSearchConsent(baseline.object,{attributedToActor:baseline.actor}).explicitlySet,false);
    assert.equal(await readDisposableManagedRootSearchSource({...ctx,meta:{webId:'https://other.example/actor'}},input,baseUrl),null);
    assert.equal(await readDisposableManagedRootSearchSource(ctx,{...input,rootUri:owner},baseUrl),null);
    const change=async(uri:string,predicate:string,value:string|null)=>{
      await system('triplestore.update',{query:`DELETE { <${uri}> <${predicate}> ?old } ${value===null?'':`INSERT { <${uri}> <${predicate}> ${value} }`} WHERE { OPTIONAL { <${uri}> <${predicate}> ?old } }`,dataset,webId:'system'});
    };
    try{
      await change(owner,TOOT_INDEXABLE_IRI,'true');
      const yes=await checkCurrent();
      assert.equal(getIndexableValue(yes.actor),true);
      assert.equal(resolvePublicSearchConsent(yes.object,{attributedToActor:yes.actor}).isPublic,true);
      // Warm the earlier native resource read without relying on its cache.
      await broker.call('ldp.resource.get',{resourceUri:owner,webId:'anon',accept:'application/ld+json'},{meta:{dataset,webId:'anon',$cache:true}});
      await change(owner,TOOT_INDEXABLE_IRI,'"0"^^<http://www.w3.org/2001/XMLSchema#boolean>');
      const no=await checkCurrent();
      assert.equal(getIndexableValue(no.actor),false);
      assert.equal(resolvePublicSearchConsent(no.object,{attributedToActor:no.actor}).isPublic,false);
      assert.equal(resolvePublicSearchConsent(no.object,{attributedToActor:no.actor}).explicitlySet,true);
      await change(root,SEARCHABLE_BY_IRI,`<${AS_PUBLIC}>`);
      const override=await checkCurrent();
      assert.deepEqual(getSearchableBy(override.object),[AS_PUBLIC]);
      assert.equal(resolvePublicSearchConsent(override.object,{attributedToActor:override.actor}).isPublic,true);
      await change(root,SEARCHABLE_BY_IRI,`<${owner}>`);
      const narrower=await checkCurrent();
      assert.deepEqual(getSearchableBy(narrower.object),[owner]);
      assert.equal(resolvePublicSearchConsent(narrower.object,{attributedToActor:narrower.actor}).isPublic,false);
      // Untyped string and competing current policy values are unresolved,
      // never sticky denial. Standard typed lexical forms are accepted.
      await change(owner,TOOT_INDEXABLE_IRI,'"true"');
      assert.equal(await observeSearch(),null);
      await change(owner,TOOT_INDEXABLE_IRI,'"1"^^<http://www.w3.org/2001/XMLSchema#boolean>');
      assert.equal(getIndexableValue((await checkCurrent()).actor),true);
      await change(owner,TOOT_INDEXABLE_IRI,'false');
      await system('triplestore.update',{query:`INSERT DATA { <${owner}> <${TOOT_INDEXABLE_IRI}> true }`,dataset,webId:'system'});
      assert.equal(await observeSearch(),null);
      await change(owner,TOOT_INDEXABLE_IRI,'true');
      // A root or actor whose public right is no longer established yields
      // no document pair, not an inferred global opt-out.
      for(const resourceUri of [root,owner]){
        await system('webacl.resource.removeRights',{resourceUri,rights:{anon:{read:true}}});
        try{assert.equal(await observeSearch(),null);}finally{
          await system('webacl.resource.addRights',{resourceUri,additionalRights:{anon:{read:true}}});
        }
        await checkCurrent();
      }
    }finally{
      await change(owner,TOOT_INDEXABLE_IRI,null);
      await change(root,SEARCHABLE_BY_IRI,null);
      for(const resourceUri of [owner,root]){
        await system('webacl.cache.invalidateResourceRights',{uri:resourceUri,specificUriOnly:true});
        await system('ldp.cache.invalidateResource',{resourceUri,dataset});
      }
    }
    const restored=await checkCurrent();
    assert.equal(getIndexableValue(restored.actor),null);
    assert.equal(getSearchableBy(restored.object).length,0);
    console.log('ok actual native same-Pod current actor/object source after signed receipt: explicit allow/deny/object override/narrowing, missing/malformed policy and actor/root ACL loss unavailable, wrong owner and root denied; immutable receipt unchanged');
  };
  const child=fork(path.join(sidecarDir,'src/delivery/tests/ManagedSourceReceiptCasPeer.ts'),[],{cwd:sidecarDir,execArgv:['--import','tsx'],stdio:['ignore','inherit','inherit','ipc'],
    env:{...process.env,NODE_ENV:'development',APDM_COMPLETION_MARKER_V2_CUTOVER:'fresh',MANAGED_OUTBOX_ADMISSION_DISPOSABLE:'confirmed',
      MANAGED_PROVIDER_RECEIPT_CAS_DISPOSABLE:'confirmed',MANAGED_RECEIPT_REDIS_URL:redis,MANAGED_RECEIPT_CAS_MODE:verifyOnly?'verify':'prepare'}});
  let queue:ReturnType<typeof require>;
  try{
    const ready=await waitPeer(child,'ready');assert.ok(ready.endpoint);
    const mixin=require('moleculer-bull')(redis),service={...mixin.methods,$queues:{},schema:{},broker,logger:{warn(){return undefined;}},
      settings:{remoteDeliveryMode:'external',queueServiceUrl:redis,deliveryHandoffUrl:ready.endpoint,deliveryHandoffToken:'disposable-managed-source-receipt-cas',deliveryHandoffTimeoutMs:5000}};
    mixin.created.call(service);queue=service.getQueue(DELIVERY_HANDOFF_QUEUE);
    assert.ok(queue);
    const job=await queue.getJob(source.intentId);assert.ok(job);assert.equal(job.data.deliveryPlan.activityId,create);
    const signed=job.data.deliveryPlan.activity;
    selector={actorUri:owner,rootUri:root,activityUri:create,intentId:source.intentId,sourceId:source.sourceId,
      epoch:current.epoch,rootRawSha:current.rawSha,rawSha:source.rawSha,providerPlanDigest:source.planDigest,
      sourcePublished:signed.published,activityDigest:deliveryPlanFingerprint(signed)};
    const proveAdmittedBinding=async()=>{
      const exact=await observeAdmitted();assert.ok(exact,'actual admitted source binding');
      assert.deepEqual([exact.actorUri,exact.objectUri,exact.activityUri,exact.sourceId,exact.intentId,exact.rootRawSha,exact.rawSha,exact.activityDigest],
        [owner,root,create,source.sourceId,source.intentId,current.rawSha,source.rawSha,selector!.activityDigest]);
      assert.notEqual(exact.rawSha,exact.rootRawSha);
      for(const patch of [{actorUri:'https://managed-provider.example/other'},{rootUri:owner},{activityUri:root},
        {sourceId:'urn:apods:managed-conversation:v2:event-source:'+'0'.repeat(64)},{intentId:'wrong'},
        {epoch:'0'.repeat(64)},{rootRawSha:source.rawSha},{rawSha:current.rawSha},
        {providerPlanDigest:'0'.repeat(64)},{sourcePublished:'2000-01-01T00:00:00Z'},
        {activityDigest:deliveryPlanFingerprint({...signed,object:{...signed.object,content:'changed fixture'}})}]){
        assert.equal(await readDisposableManagedAdmittedSearchSource(sourceCtx,{...selector!,...patch},baseUrl),null);
      }
      // Exact persisted marker corruption cannot be masked by a matching
      // caller or warm current policy. Restore before incumbent CAS replay.
      const pred=NS+':rawSha';
      const replaceRaw=(from:string,to:string)=>system('triplestore.update',{query:`DELETE { GRAPH <${NS}> { <${source.sourceId}> <${pred}> ${JSON.stringify(from)} } }
        INSERT { GRAPH <${NS}> { <${source.sourceId}> <${pred}> ${JSON.stringify(to)} } } WHERE { GRAPH <${NS}> { <${source.sourceId}> <${pred}> ${JSON.stringify(from)} } }`,dataset,webId:'system'});
      await replaceRaw(source.rawSha,'0'.repeat(64));
      try{assert.equal(await observeAdmitted(),null);}finally{await replaceRaw('0'.repeat(64),source.rawSha);}
      assert.ok(await observeAdmitted());
      console.log('ok actual admitted native source-derived identity and separate Add/Create/canonical event digests; wrong scope and corrupt source denied, receipt preserved');
    };

    const snapshot=async()=>{const pending=waitPeer(child,'snapshot');child.send({type:'snapshot'});return pending;};
    let manualProgress=0;
    const manual={data:job.data,progress(){manualProgress++;}};
    const process=(candidate:typeof manual|typeof job,lose=false)=>qualifyDisposableManagedRootCreateReceipt(ctx,input,baseUrl,service,candidate,lose);
    if(!verifyOnly){
      assert.equal(await state(),'bull-queued');assert.equal(await queue.getWaitingCount(),1);
      assert.equal(await queue.getCompletedCount(),0);
      // Changed frozen plan body/metadata/target, wrong owner/epoch cannot
      // consume the existing queue or HTTP receipt authority.
      for(const mutate of [(plan:Json)=>{(plan.activity as Json).id=create+'/wrong';},(plan:Json)=>{(plan.meta as Json).visibility='direct';},
        (plan:Json)=>{plan.remoteRecipients=[{actorUri:'https://remote.example/test',inboxUrl:'https://remote.example/inbox',targetDomain:'remote.example'}];}]){
        const bad=structuredClone(job.data);mutate(bad.deliveryPlan);
        await assert.rejects(process({data:bad,progress:manual.progress}));
      }
      await assert.rejects(qualifyDisposableManagedRootCreateReceipt(ctx,{...input,expectedEpoch:'0'.repeat(64)},baseUrl,service,manual));
      await assert.rejects(qualifyDisposableManagedRootCreateReceipt({...ctx,meta:{webId:'https://other.example/actor'}},input,baseUrl,service,manual));
      assert.equal((await snapshot()).requests,0);assert.equal(manualProgress,0);assert.equal(await state(),'bull-queued');
      await assert.rejects(process(manual)); // actual sidecar admitted, socket lost
      assert.equal(await state(),'bull-queued');assert.equal(manualProgress,0);
      const first=await snapshot();assert.equal(first.requests,1);assert.equal(first.outbox,1);assert.ok(first.receipt);
      await assert.rejects(process(manual)); // corrupt ACK after same actual admission
      assert.equal(await state(),'bull-queued');assert.equal(manualProgress,0);
      const second=await snapshot();assert.equal(second.requests,2);assert.deepEqual(second.receipt,first.receipt);
      await assert.rejects(process(manual)); // duplicate JSON acknowledgement key
      await assert.rejects(process(manual)); // oversized acknowledgement
      assert.equal(await state(),'bull-queued');assert.equal(manualProgress,0);
      const malformed=await snapshot();assert.equal(malformed.requests,4);assert.deepEqual(malformed.receipt,first.receipt);assert.equal(malformed.outbox,1);
      // Real current owner ACL change after sidecar admitted, before its HTTP ACK.
      const hold=waitPeer(child,'before-response').then(async()=>{
        await system('webacl.resource.removeRights',{resourceUri:root,rights:{anon:{read:true}},webId:'system'});
        child.send({type:'release'});
      });
      await Promise.all([assert.rejects(process(manual)),hold]);
      assert.equal(await state(),'bull-queued');assert.equal(manualProgress,0);
      await system('webacl.resource.addRights',{resourceUri:root,additionalRights:{anon:{read:true}},webId:'system'});
      assert.equal((await snapshot()).requests,5);
      let attempts=0,lost=false;
      // Existing actual named Bull processor; test-only short backoff of the
      // already durable source job permits actual retry within the fixture.
      queue.process(DELIVERY_HANDOFF_JOB_NAME,1,async(actualJob:typeof job)=>{
        attempts++;
        try{return await process(actualJob,attempts===1);}
        catch(error){if(attempts===1){assert.equal(await state(),'sidecar-accepted');assert.equal(actualJob.progress(),0);lost=true;}throw error;}
      });
      const deadline=AbortSignal.timeout(20000);
      const result=await Promise.race([job.finished(),new Promise<never>((_,reject)=>deadline.addEventListener('abort',()=>reject(Error('Actual Bull receipt completion deadline')),{once:true}))]);
      assert.equal(attempts,2);assert.ok(lost);assert.equal(result.result.status,'accepted');assert.deepEqual(result.receipt,first.receipt);
      assert.equal(result.sourceId,source.sourceId);assert.equal(result.planDigest,source.planDigest);await assertStored(result.receipt);
      const durable=await queue.getJob(source.intentId);assert.ok(durable);assert.equal(durable.progress(),100);assert.equal(durable.attemptsMade,1);
      const observed=await snapshot();assert.equal(observed.requests,7);assert.deepEqual(observed.receipt,result.receipt);assert.equal(observed.outbox,1);assert.equal(observed.outbound,0);
      assert.equal(await queue.getCompletedCount(),1);assert.equal(await queue.getWaitingCount(),0);
      await proveAdmittedBinding();
      await proveCurrentSearch();
      await proveManagedSearchHttps(selector!,observeAdmitted,async check=>{
        const setPolicy=async(predicate:typeof TOOT_INDEXABLE_IRI|typeof TOOT_DISCOVERABLE_IRI,value:'true'|'false'|null)=>{
          await system('triplestore.update',{query:`DELETE { <${owner}> <${predicate}> ?old }
            ${value===null?'':`INSERT { <${owner}> <${predicate}> ${value} }`}
            WHERE { OPTIONAL { <${owner}> <${predicate}> ?old } }`,dataset,webId:'system'});
        };
        try{
          await setPolicy(TOOT_INDEXABLE_IRI,'true'); await check('public');
          await setPolicy(TOOT_INDEXABLE_IRI,'false'); await check('not-public');
          await setPolicy(TOOT_INDEXABLE_IRI,'true'); await check('public');
          // Local owner discovery preference applies even when indexable is true.
          await setPolicy(TOOT_DISCOVERABLE_IRI,'false'); await check('not-public');
          await setPolicy(TOOT_DISCOVERABLE_IRI,'true'); await check('public');
          await system('webacl.resource.removeRights',{resourceUri:root,rights:{anon:{read:true}}});
          try{await check('unavailable');}finally{
            await system('webacl.resource.addRights',{resourceUri:root,additionalRights:{anon:{read:true}}});
          }
          await check('public');
        }finally{
          await setPolicy(TOOT_INDEXABLE_IRI,null);
          await setPolicy(TOOT_DISCOVERABLE_IRI,null);
        }
      });
      await assertStored(result.receipt);
      await writeFile(file,JSON.stringify({receipt:result.receipt,sourceId:source.sourceId,planDigest:source.planDigest}),{mode:0o600});
      console.log('ok actual native same-Pod source receipt CAS after changed frozen plan/actor/epoch and sidecar lost/corrupt/duplicate/oversized ACK and in-flight root ACL denial, then lost post-CAS result and actual Bull retry, one durable job/receipt/outbox row, no outbound/event');
    }else{
      const saved=JSON.parse(await readFile(file,'utf8')) as {receipt:Receipt;sourceId:string;planDigest:string};
      assert.equal(saved.sourceId,source.sourceId);assert.equal(saved.planDigest,source.planDigest);await assertStored(saved.receipt);
      assert.equal(await queue.getCompletedCount(),1);assert.equal(job.progress(),100);
      const replay=await process(manual);assert.equal(replay.sourceId,saved.sourceId);assert.deepEqual(replay.receipt,saved.receipt);assert.equal(manualProgress,1);
      const observed=await snapshot();assert.deepEqual(observed.receipt,saved.receipt);assert.equal(observed.outbox,1);assert.equal(observed.outbound,0);
      // Historic receipt collision: a changed plausible identity never
      // authorizes completion from an otherwise genuine sidecar 202.
      const receiptPredicate=`${NS}:sidecarAdmissionId`,badId=saved.receipt.messageId==='1-1'?'1-2':'1-1';
      const replace=(from:string,to:string)=>system('triplestore.update',{query:`DELETE { GRAPH <${NS}> { <${source.sourceId}> <${receiptPredicate}> ${JSON.stringify(from)} } }
        INSERT { GRAPH <${NS}> { <${source.sourceId}> <${receiptPredicate}> ${JSON.stringify(to)} } } WHERE { GRAPH <${NS}> { <${source.sourceId}> <${receiptPredicate}> ${JSON.stringify(from)} } }`,dataset,webId:'system'});
      await replace(saved.receipt.messageId,badId);
      await assert.rejects(process(manual));assert.equal(manualProgress,1);assert.equal((await snapshot()).requests,(observed.requests??0)+1);
      await replace(badId,saved.receipt.messageId);await assertStored(saved.receipt);
      await proveAdmittedBinding();
      const restoredSearch=await checkCurrent();
      assert.equal(getIndexableValue(restoredSearch.actor),null);
      assert.equal(getSearchableBy(restoredSearch.object).length,0);
      await proveManagedSearchHttps(selector!,observeAdmitted,async check=>{
        assert.ok(await withdrawDisposablePublishedManagedScope(ctx,{...input,explicitWithdrawChoice:true},baseUrl));
        assert.equal(await observeSearch(),null,'managed membership withdrawal is unavailable, not global search denial');
        await check('unavailable');
      });
      await assert.rejects(process(manual));assert.equal(manualProgress,1);assert.equal((await snapshot()).requests,(observed.requests??0)+1);
      await assertStored(saved.receipt);assert.equal(await queue.getCompletedCount(),1);
      console.log('ok actual independent owner-store and Valkey AOF replacement retains exact completed Bull/sidecar receipt and same-Pod historical receipt; conflicting historic receipt denied, current withdrawal refuses replay before network/progress, no requeue/outbound');
    }
  }finally{
    if(queue)await queue.close();
    if(child.connected){const closed=waitPeer(child,'closed');child.send({type:'close'});await closed.catch(()=>undefined);}
    if(child.exitCode===null)child.kill();
  }
}
