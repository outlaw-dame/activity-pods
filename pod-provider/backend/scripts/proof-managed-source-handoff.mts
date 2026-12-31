/** Actual disposable existing Bull source handoff proof. No synthetic sidecar
 * 202, no Stream1/publication/active receiver claim. */
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {readFile,writeFile} from 'node:fs/promises';
import {qualifyDisposableManagedRootCreateSourceHandoff,readDisposablePublishedManagedScope} from '../lib/activitypub-managed-birth-reservation.mts';
import {DELIVERY_HANDOFF_QUEUE} from '../utils/activitypub-delivery-handoff.mts';
type Json=Record<string,unknown>;
interface Broker {call:(name:string,params:Json,opts?:{meta?:Json})=>Promise<unknown>}
const require=createRequire(import.meta.url);
export async function proveManagedRootSourceHandoff(broker:Broker,fixture:{owner:string;dataset:string;baseUrl:string;root:string;create:string},verifyOnly=false){
  assert.equal(process.env.APODS_MANAGED_SOURCE_HANDOFF_DISPOSABLE,'confirmed');
  const {owner,dataset,baseUrl,root,create}=fixture;assert.equal(dataset,'managedallocator');
  const redisUrl=process.env.MANAGED_SOURCE_VALKEY_URL,file=process.env.MANAGED_SOURCE_HANDOFF_EVIDENCE;
  assert.ok(redisUrl&&file&&new URL(redisUrl).hostname==='127.0.0.1');
  let localConsentReads=0;
  const ctx={meta:{webId:owner},call:async(name:string,params:Json,opts?:{meta?:Json})=>{
    if(name==='activitypub.actor.get'){
      assert.equal(params.actorUri,owner);assert.equal(opts?.meta?.dataset,dataset);
      const result=await broker.call(name,params,opts);
      assert.ok(result&&typeof result==='object'&&(result as Json).id===owner);localConsentReads++;
      return result;
    }
    return broker.call(name,params,opts);
  }};
  const {epoch}=await readDisposablePublishedManagedScope(ctx,{rootUri:root,activityUri:create},baseUrl)??{};
  assert.ok(epoch);
  const mixin=require('moleculer-bull')(redisUrl),service={...mixin.methods,$queues:{},schema:{},broker,logger:{warn(){return undefined;}},
    settings:{remoteDeliveryMode:'external',queueServiceUrl:redisUrl,deliveryHandoffUrl:'http://127.0.0.1:1/webhook/outbox',
      deliveryHandoffToken:'disposable-source-only',deliveryHandoffTimeoutMs:1000}};
  mixin.created.call(service);
  const queue=service.getQueue(DELIVERY_HANDOFF_QUEUE),input={rootUri:root,activityUri:create,expectedEpoch:epoch};
  try{
    let enqueueCalls=0;
    const original=service.createJob.bind(service);
    service.createJob=async(...args:unknown[])=>{
      enqueueCalls++;
      if(process.env.APODS_MANAGED_SOURCE_RECEIPT_DISPOSABLE==='confirmed'){
        // Disposable test opts only; production timing is qualified separately.
        const opts=args[3] as Record<string,unknown>;
        args[3]={...opts,attempts:2,backoff:{type:'fixed',delay:250}};
      }
      const job=await original(...args);
      assert.ok(await queue.getJob(job.id));
      throw Error('Disposable lost actual Bull source handoff acknowledgement');
    };
    if(verifyOnly){
      const expected=JSON.parse(await readFile(file,'utf8'));
      assert.deepEqual(await qualifyDisposableManagedRootCreateSourceHandoff(ctx,input,baseUrl,service),expected);
      assert.equal(enqueueCalls,0);assert.equal(await queue.getWaitingCount(),1);assert.ok(localConsentReads>0);
      console.log('ok actual replaced owner store and Bull AOF retains exact committed source marker/zero-target job, no requeue or fake sidecar ACK');
    }else{
      const [a,b]=await Promise.all([qualifyDisposableManagedRootCreateSourceHandoff(ctx,input,baseUrl,service),
        qualifyDisposableManagedRootCreateSourceHandoff(ctx,input,baseUrl,service)]);
      assert.ok(a&&b,JSON.stringify({a,b,enqueueCalls}));
      assert.deepEqual(a,b);assert.equal(a.status,'bull-queued');assert.ok(enqueueCalls>=1);assert.equal(await queue.getWaitingCount(),1);
      const calls=enqueueCalls;
      assert.deepEqual(await qualifyDisposableManagedRootCreateSourceHandoff(ctx,input,baseUrl,service),a);
      assert.equal(enqueueCalls,calls);
      const persisted=await queue.getJob(a.intentId);assert.ok(persisted);
      assert.equal(persisted.data.deliveryPlan.activityId,create);assert.deepEqual(persisted.data.deliveryPlan.remoteRecipients,[]);
      assert.deepEqual(persisted.data.deliveryPlan.localRecipients,[]);assert.ok(localConsentReads>0);
      assert.notEqual(persisted.data.deliveryPlan.meta.searchConsent.unresolved,true);
      await writeFile(file,JSON.stringify(a),{mode:0o600});
      console.log('ok actual immutable source marker planned then exact durable incumbent Bull zero-target Create handoff, concurrent lost ACK stable same job/proof, no synthetic delivery or sidecar acceptance');
    }
  }finally{await queue.close();}
}
