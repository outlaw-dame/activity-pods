/**
 * Actual disposable ProviderLdpService materialization proof.
 * One synthetic local account lookup; real storage allocation/registry,
 * LDP/WebACL/DocumentTagger, existing key authority and store. No hosted
 * account creation, public HTTP listener, federation or delivery worker.
 * Run only against a disposable loopback store with explicit fixture env.
 */
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import path from 'node:path';
import {readFile,writeFile} from 'node:fs/promises';
import {setTimeout as sleep} from 'node:timers/promises';

const require=createRequire(import.meta.url);
const proveForeign=process.env.APODS_MANAGED_REMOTE_ADMISSION_DISPOSABLE==='confirmed';
const proveReceipt=process.env.APODS_MANAGED_SOURCE_RECEIPT_DISPOSABLE==='confirmed';
assert.ok(!proveReceipt||(proveForeign&&process.env.APODS_MANAGED_SOURCE_HANDOFF_DISPOSABLE==='confirmed')); 
const BASE=proveForeign?'https://managed-provider.example/':'http://localhost:3000/',DATASET='managedallocator',owner=BASE+DATASET;
const AS='https://www.w3.org/ns/activitystreams';
process.env.SEMAPPS_HOME_URL=BASE;process.env.SEMAPPS_AVAILABLE_LOCALES='en';
const {ServiceBroker}=require('moleculer');
const {TripleStoreService}=require('@semapps/triplestore');
const {JsonLdService}=require('@semapps/jsonld');
const {OntologiesService,as,dc,pair,sec}=require('@semapps/ontologies');
const {WebAclService,WebAclMiddleware}=require('@semapps/webacl');
const {StorageService}=require('@semapps/solid');
const {ProviderLdpService}=require('../services/core/ldp.mts');
const {createStorageRoot}=require('../services/utils/solid-storage-root.mts');
const {mediaTerms}=require('../utils/media-jsonld-terms.mts');
const {allocateManagedBirthWithProvider,observeManagedBirthDraftDigest,confirmManagedBirthDraftReview,qualifyManagedBirthMaterialization,readDisposableManagedBirthCollection}=require('../lib/activitypub-managed-birth-reservation.mts');
const {signReviewedManagedBirthBundle}=require('../lib/activitypub-stored-create-proof.mts');
const {proveManagedDeliveryBoundary,proveManagedFollowerDeliveryBoundary}=require('./proof-managed-birth-delivery.mts');
const deliveryEnv=['MANAGED_DELIVERY_VALKEY_URL','MANAGED_DELIVERY_EVIDENCE','MANAGED_FOLLOWER_EVIDENCE'];
const proveDelivery=deliveryEnv.some(key=>process.env[key]);
assert.ok(!proveDelivery||deliveryEnv.every(key=>process.env[key]),'All disposable delivery parameters are required together');

const {STORE_URL} = process.env,{STORE_PASSWORD} = process.env,STORE_USER=process.env.STORE_USER||'admin';
assert.ok(process.env.NODE_ENV==='test'&&process.env.APODS_MANAGED_BIRTH_DISPOSABLE==='confirmed'&&STORE_URL&&STORE_PASSWORD,
  'explicit disposable materialization proof only');
assert.ok(['127.0.0.1','localhost','[::1]'].includes(new URL(STORE_URL).hostname),'loopback disposable store only');
const auth=`Basic ${Buffer.from(`${STORE_USER}:${STORE_PASSWORD}`).toString('base64')}`;
const fetchStore=(p:string,init:RequestInit={})=>fetch(new URL(p,STORE_URL),{...init,headers:{Authorization:auth,...init.headers}});
const verifyOnly=process.argv.includes('verify'),evidencePath=process.env.MANAGED_PROVIDER_EVIDENCE;
assert.ok(evidencePath&&path.isAbsolute(evidencePath),'explicit disposable evidence file required');
if(!verifyOnly){
await fetchStore(`$/datasets/${DATASET}`,{method:'DELETE'});
const created=await fetchStore('$/datasets',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({dbName:DATASET,dbType:'tdb2'})});
assert.ok([200,201,204].includes(created.status));
let ready=false;for(let i=0;i<100;i++){if((await fetchStore(`$/datasets/${DATASET}`)).status===200){ready=true;break;}await sleep(50);}
assert.ok(ready,'disposable dataset not ready');
}
const {CollectionReadAccessMiddleware}=require('../middlewares/collection-read-access.mts');

const broker=new ServiceBroker({nodeID:'managed-allocator-proof',middlewares:[CollectionReadAccessMiddleware({baseUrl:BASE}),WebAclMiddleware({baseUrl:BASE})],cacher:'Memory',logger:{type:'Console',options:{level:'warn'}}});
broker.createService({name:'api',actions:{addRoute(){return undefined;},removeRoute(){return undefined;}}});
let outboxEvents=0;broker.createService({name:'managed-fixture-observer',events:{'activitypub.outbox.posted':{handler(){outboxEvents+=1;}}}});
const actorActions=require(path.join(path.dirname(require.resolve('@semapps/activitypub')),'services/activitypub/subservices/actor.js')).default.actions;
const keyActions=require(path.join(path.dirname(require.resolve('@semapps/crypto')),'keys/key-container.js')).default.actions;
broker.createService({name:'activitypub.actor',actions:{get:actorActions.get}});
if(proveDelivery){
 const activitySchema=require(path.join(path.dirname(require.resolve('@semapps/activitypub')),'services/activitypub/subservices/activity.js')).default;
 broker.createService({name:'activitypub.activity',actions:{getRecipients:activitySchema.actions.getRecipients}});
}
const collectionSchema=require(path.join(path.dirname(require.resolve('@semapps/activitypub')),'services/activitypub/subservices/collection/index.js')).default;
broker.createService({name:'activitypub.collection',settings:{podProvider:true},actions:{get:collectionSchema.actions.get},methods:{getCollectionDataset:collectionSchema.methods.getCollectionDataset}});
broker.createService({name:'keys.container',actions:{get:keyActions.get}});
if(proveDelivery){
 const keys=require('@semapps/crypto').KeysService.actions,webid=require('@semapps/webid').WebIdService;
 const dereference=webid.mixins.find((x:{methods?:Record<string,unknown>})=>x.methods?.handleAfterGet);
 assert.ok(dereference);
 broker.createService({name:'webid',mixins:[dereference],settings:{podProvider:true,accept:'application/ld+json',dereferencePlan:webid.settings.dereferencePlan},actions:{get:webid.actions.get}});
 broker.createService({name:'keys',actions:{getOrCreateWebIdKeys:keys.getOrCreateWebIdKeys,findPrivateKeyUri:keys.findPrivateKeyUri,createKeyForActor:{handler(){throw Error('Disposable transport fixture must not create an implicit RSA key');}}}});
}

broker.createService({name:'auth.account',actions:{findByWebId:{handler:(ctx:{params:{webId:unknown}})=>ctx.params.webId===owner?{webId:owner,username:DATASET,group:false}:null}}});
broker.createService({mixins:[JsonLdService],settings:{baseUri:BASE,cachedContextFiles:[{uri:AS,file:path.resolve(import.meta.dirname,'../config/context-as.json')},{uri:'https://w3id.org/fep/171b',file:path.resolve(import.meta.dirname,'../tests/fixtures/fep-171b-conversation-context.json')},{uri:'https://w3id.org/security/multikey/v1',file:path.resolve(import.meta.dirname,'../tests/fixtures/w3c-multikey-v1-context.json')}]}});
broker.createService({mixins:[OntologiesService],settings:{ontologies:[as,dc,pair,sec,mediaTerms]}});
broker.createService({mixins:[TripleStoreService],settings:{url:STORE_URL,user:STORE_USER,password:STORE_PASSWORD,mainDataset:DATASET}});
broker.createService({mixins:[WebAclService],settings:{baseUrl:BASE,podProvider:true}});
assert.equal(ProviderLdpService.settings.baseUrl,BASE);
assert.equal(ProviderLdpService.settings.podProvider,true);
assert.equal(ProviderLdpService.settings.resourcesWithContainerPath,false);
assert.deepEqual(ProviderLdpService.settings.defaultContainerOptions,{permissions:{},newResourcesPermissions:{}});
broker.createService(ProviderLdpService);
broker.createService({mixins:[StorageService],settings:{baseUrl:BASE}});
const meta=(webId:string,cache=false)=>({meta:{dataset:DATASET,webId,$cache:cache}});
const call=(name:string,params:Record<string,unknown>,webId='system',cache=false)=>broker.call(name,params,meta(webId,cache));
try{
 await broker.start();
 if(verifyOnly){
   for(const p of ['/as/actor','/as/object','/as/activity','/as/collection','/managed-private-staging'])await call('ldp.registry.register',{path:p,name:p,permissions:{},newResourcesPermissions:{}});
   const expected=JSON.parse(await readFile(evidencePath,'utf8'));
   const viewer={meta:{webId:'anon',dataset:'caller-wrong-dataset'},call:(name:string,params:Record<string,unknown>,opts?:{meta?:Record<string,unknown>;timeout?:number;retries?:number})=>broker.call(name,params,opts)};
   const restored=await readDisposableManagedBirthCollection(viewer,expected.history,BASE);
   assert.ok(restored);assert.equal(restored.rawSha,expected.rawSha);
   assert.deepEqual(restored.collection.orderedItems,[expected.add]);
   const restoredAdd=JSON.parse(restored.rawAdd),inner=restoredAdd.object;
   const {proof} = restoredAdd,publicKey=await call('keys.container.get',{resourceUri:proof.verificationMethod,webId:'anon',accept:'application/ld+json'},'anon',false);
   const pkm=publicKey.publicKeyMultibase??publicKey['sec:publicKeyMultibase']??publicKey['https://w3id.org/security#publicKeyMultibase'];
   const publicMaterial=typeof pkm==='string'?pkm:pkm['@value'];
   const multi=require('@digitalbazaar/ed25519-multikey'),base58=require('base58-universal');
   const suite=require('@digitalbazaar/eddsa-jcs-2022-cryptosuite').createVerifyCryptosuite();
   const verifier=await multi.from({'@context':'https://w3id.org/security/multikey/v1',type:'Multikey',controller:owner,id:proof.verificationMethod,publicKeyMultibase:publicMaterial});
   for(const signed of [restoredAdd,inner]){const document=structuredClone(signed),proofData=document.proof;delete document.proof;
     assert.equal(await verifier.verifier().verify({data:await suite.createVerifyData({cryptosuite:suite,document,proof:structuredClone(proofData)}),signature:base58.decode(proofData.proofValue.slice(1))}),true);}
   assert.equal((await call('ldp.resource.get',{resourceUri:expected.root,webId:'anon',accept:'application/ld+json',jsonContext:[AS,'https://w3id.org/fep/171b']},'anon',false)).contextHistory,expected.history);
   const outbox=await call('triplestore.query',{query:`SELECT ?item WHERE { <${owner}/outbox> <${AS}#items> ?item . VALUES ?item { <${expected.create}> <${expected.add}> } }`,dataset:DATASET,webId:'system',accept:'application/sparql-results+json'});
   assert.equal(outbox.length,2);
   console.log('ok actual replaced provider store/fresh broker scoped collection, exact raw SHA and both public-key proofs, root context and exact outbox membership survive');
   if(process.env.APODS_MANAGED_SOURCE_HANDOFF_DISPOSABLE==='confirmed'&&!proveReceipt)await (await import('./proof-managed-source-handoff.mts')).proveManagedRootSourceHandoff(broker,{owner,dataset:DATASET,baseUrl:BASE,root:expected.root,create:expected.create},true);
 if(proveForeign)await (await import('./proof-managed-foreign-admission.mts')).proveManagedForeignAdmission(broker,{owner,dataset:DATASET,baseUrl:BASE,storage:owner+'/data'},true);
 if(proveReceipt)await (await import('./proof-managed-source-receipt-cas.mts')).proveManagedRootSourceReceiptCas(broker,{owner,dataset:DATASET,baseUrl:BASE,root:expected.root,create:expected.create},true);
   if(proveDelivery){
     await proveManagedDeliveryBoundary(broker,{owner,dataset:DATASET,baseUrl:BASE,storage:owner+'/data',rawAdd:restored.rawAdd},true);
     await proveManagedFollowerDeliveryBoundary(broker,{owner,dataset:DATASET,baseUrl:BASE,storage:owner+'/data',rawAdd:restored.rawAdd},true);
   }
 }else{
 const storage=await createStorageRoot({meta:{dataset:DATASET},call:(name:string,params:Record<string,unknown>)=>call(name,params)},DATASET,{baseUrl:BASE,pathName:StorageService.settings.pathName});
 assert.equal(storage,`${owner}/data`);
 assert.equal(await call('solid-storage.getUrl',{webId:owner}),storage);
 for(const p of ['/as/actor','/as/object','/as/activity','/as/collection']){
   const registration=await call('ldp.registry.register',{path:p,name:p,permissions:{},newResourcesPermissions:{}});
   const container=await call('ldp.registry.getUri',{path:p,webId:owner});
   assert.equal(container,storage+p);
   await call('ldp.container.createAndAttach',{containerUri:container,options:registration,webId:owner},owner);
   assert.equal(await call('ldp.container.exist',{containerUri:container}),true);
 }
 const pair=await Promise.all(['/as/object','/as/activity'].map(p=>call('ldp.resource.generateId',{containerUri:storage+p},owner)));
 assert.notEqual(pair[0],pair[1]);for(const id of pair){assert.match(id,new RegExp(`^${storage}/[0-9a-f-]{36}$`));assert.equal(await call('ldp.resource.exist',{resourceUri:id,webId:'system'}),false);}
 console.log('ok actual ProviderLdpService, native storage lookup and generateId: distinct unpublished /data UUIDs for registered logical object/activity containers');
 const rights={user:{uri:owner,read:true,write:true,append:true,control:true}};
 const privateContainer=`${storage}/managed-private-staging`;
 await call('ldp.registry.register',{path:'/managed-private-staging',name:'managed-private-staging',permissions:{...rights,default:rights},newResourcesPermissions:rights});
 await call('webacl.resource.addRights',{resourceUri:privateContainer,newRights:{...rights,default:rights}});
 await call('ldp.container.create',{containerUri:privateContainer,options:{permissions:{...rights,default:rights}},webId:'system'});
 const draft=await call('ldp.resource.generateId',{containerUri:privateContainer},owner);
 await call('webacl.resource.addRights',{resourceUri:draft,newRights:rights});
 await call('ldp.container.post',{containerUri:privateContainer,forcedResourceUri:draft,resource:{'@context':AS,type:'Note',attributedTo:owner,to:owner,content:'Disposable private production-settings draft'},contentType:'application/ld+json',webId:owner},owner);
 let tagged:Record<string,unknown>|undefined;
 for(let i=0;i<30;i++){tagged=await call('ldp.resource.get',{resourceUri:draft,webId:owner,accept:'application/ld+json',jsonContext:AS},owner);if(tagged&&Object.keys(tagged).some(k=>k.endsWith('created')))break;await sleep(100);}
 assert.ok(tagged?.['http://purl.org/dc/terms/created']&&tagged?.['http://purl.org/dc/terms/modified']);
 assert.deepEqual(tagged?.['http://purl.org/dc/terms/creator'],{id:owner});
 const denied=await call('webacl.resource.hasRights',{resourceUri:draft,rights:{read:true},webId:'anon'},'anon',true);
 assert.equal(denied.read,false);
 try{await call('ldp.resource.get',{resourceUri:draft,webId:'anon',accept:'application/ld+json',jsonContext:AS},'anon',true);assert.fail('private draft exposed');}catch(e){assert.ok([401,403,404].includes(Number((e as {code?:unknown}).code)));}
 console.log('ok actual ProviderLdpService owner-private draft stays denied to warm anonymous rights and root/Create remain absent');
 const SEC='https://w3id.org/security#',MK='https://w3id.org/security/multikey/v1';
 const grant=(uri:string,r:Record<string,unknown>)=>call('webacl.resource.addRights',{resourceUri:uri,newRights:r});
 await grant(owner,{anon:{read:true},...rights});
 assert.equal(await call('ldp.container.post',{containerUri:`${storage}/as/actor`,forcedResourceUri:owner,resource:{'@context':AS,type:'Person',inbox:`${owner}/inbox`,outbox:`${owner}/outbox`},contentType:'application/ld+json',webId:'system'}),owner);
 const key=await require('@semapps/crypto').KeysService.actions.generateEd25519Key.handler();
 const pub=`${owner}/public-key/managed-fixture`,priv=`${owner}/key/managed-fixture`;
 const keyBase={'@type':key['@type'],[`${SEC}owner`]:{'@id':owner},[`${SEC}controller`]:{'@id':owner},[`${SEC}publicKeyMultibase`]:{'@value':key.publicKeyMultibase,'@type':`${SEC}multibase`}};
 await call('triplestore.insert',{resource:{'@id':pub,...keyBase},contentType:'application/ld+json',dataset:DATASET,webId:'system'});
 await call('triplestore.insert',{resource:{'@id':priv,...keyBase,[`${SEC}secretKeyMultibase`]:{'@value':key.secretKeyMultibase,'@type':`${SEC}multibase`},'http://www.w3.org/2000/01/rdf-schema#seeAlso':{'@id':pub}},contentType:'application/ld+json',dataset:DATASET,webId:'system'});
 await grant(pub,{anon:{read:true}});await grant(priv,{user:{uri:owner,read:true}});
 await call('triplestore.update',{query:`INSERT DATA { <${owner}> <${SEC}assertionMethod> <${pub}> . <${owner}/outbox> a <${AS}#Collection>,<${AS}#OrderedCollection> . }`,dataset:DATASET,webId:'system'});
 const native={meta:{webId:owner},call:(name:string,params:Record<string,unknown>,opts?:{meta?:Record<string,unknown>;timeout?:number;retries?:number})=>broker.call(name,params,opts)};
 const allocation=await allocateManagedBirthWithProvider(native,{explicitOwnerChoice:true},BASE);
 assert.ok(allocation,'actual coordinator allocator + reservation');
 const {ids,epoch}=allocation;
 assert.match(ids.root,new RegExp(`^${storage}/[0-9a-f-]{36}$`));
 assert.match(ids.create,new RegExp(`^${storage}/[0-9a-f-]{36}$`));
 assert.equal(ids.storageRoot,storage);
 assert.ok(ids.rootAddId.startsWith(`${storage}/managed-add-`));
 assert.ok(ids.draftRoot.startsWith(`${storage}/managed-draft-note-`));
 for(const [uri,map] of [[ids.draftRoot,{type:'Note',attributedTo:owner,to:owner,content:'Explicitly reviewed native draft'}],[ids.draftCreate,{type:'Create',actor:owner,to:owner,object:ids.draftRoot}]] as const){
   await grant(uri,rights);
   assert.equal(await call('ldp.container.post',{containerUri:privateContainer,forcedResourceUri:uri,resource:{'@context':AS,...map},contentType:'application/ld+json',webId:owner},owner),uri);
 }
 const readInput={rootUri:ids.root,activityUri:ids.create,expectedEpoch:epoch};
 let digest:string|null=null;
 for(let i=0;i<30;i++){digest=await observeManagedBirthDraftDigest(native,readInput,BASE);if(digest)break;await sleep(100);}
 assert.ok(digest,'actual DocumentTagger exact draft tags become readable');
 const review={...readInput,expectedDraftDigest:digest};
 assert.equal(await confirmManagedBirthDraftReview(native,{...review,explicitPublishChoice:true},BASE),true);
 console.log('ok actual native allocator-bound reservation, precisely tagged private drafts and same-store review');
 const proof=await signReviewedManagedBirthBundle(native,review,BASE);
 assert.ok(proof.ok,proof.ok?'':proof.error);
 assert.equal(proof.activity.id,ids.create);assert.equal(proof.add.id,ids.rootAddId);
 assert.deepEqual(proof.add.object,proof.activity);
 const multi=require('@digitalbazaar/ed25519-multikey'),base58=require('base58-universal');
 const suite=require('@digitalbazaar/eddsa-jcs-2022-cryptosuite').createVerifyCryptosuite();
 const verifier=await multi.from({'@context':MK,type:'Multikey',controller:owner,id:pub,publicKeyMultibase:key.publicKeyMultibase});
 for(const signed of [proof.activity,proof.add]){
   const document=structuredClone(signed),proofData=document.proof;delete document.proof;
   assert.equal(await verifier.verifier().verify({data:await suite.createVerifyData({cryptosuite:suite,document,proof:structuredClone(proofData)}),signature:base58.decode(proofData.proofValue.slice(1))}),true);
 }
 assert.equal(await call('ldp.resource.exist',{resourceUri:ids.root,webId:'system'}),false);
 assert.equal(await call('ldp.resource.exist',{resourceUri:ids.create,webId:'system'}),false);
 assert.equal(await call('ldp.resource.exist',{resourceUri:ids.rootAddId,webId:'system'}),false);
 console.log('ok actual true provider reviewed birth signs exact nested Create and owner Add with existing persisted key; independently verified both, no final publication');
 const revoked=`<${pub}> <${SEC}revoked> "2000-01-01T00:00:00Z"^^<http://www.w3.org/2001/XMLSchema#dateTime> .`;
 const revokeAtCommit={...native,call:async(name:string,params:Record<string,unknown>,opts?:{meta?:Record<string,unknown>;timeout?:number;retries?:number})=>{
   if(name==='triplestore.update'&&typeof params.query==='string'&&params.query.includes('BirthMaterialization')){
     await call('triplestore.update',{query:`INSERT DATA { ${revoked} }`,dataset:DATASET,webId:'system'});
   }
   return native.call(name,params,opts);
 }};
 const assertUnpublished=async()=>{
   const scopes=await call('triplestore.query',{query:`SELECT ?p WHERE { GRAPH <urn:apods:managed-conversation:v2> { <${ids.scopeId}> ?p ?o . } }`,dataset:DATASET,webId:'system',accept:'application/sparql-results+json'});assert.deepEqual(scopes,[]);
   return Promise.all([ids.root,ids.create,ids.rootAddId,ids.posts,ids.replies,ids.managedHistory].map(async uri=>{
   assert.equal(await call('ldp.resource.exist',{resourceUri:uri,webId:'system'}),false);
   const rows=await call('triplestore.query',{query:`SELECT ?a WHERE { GRAPH <http://semapps.org/webacl> { ?a <http://www.w3.org/ns/auth/acl#accessTo> <${uri}> } }`,dataset:DATASET,webId:'system',accept:'application/sparql-results+json'});
   assert.deepEqual(rows,[]);
 }));};
 assert.equal(await qualifyManagedBirthMaterialization(revokeAtCommit,review,BASE),null);
 await assertUnpublished();
 await call('triplestore.update',{query:`DELETE DATA { ${revoked} }`,dataset:DATASET,webId:'system'});
 // Current private key access must still belong solely to the native owner
 // at the store commit, not merely when the proof was constructed.
 const keyAclAtCommit={...native,call:async(name:string,params:Record<string,unknown>,opts?:{meta?:Record<string,unknown>;timeout?:number;retries?:number})=>{
   if(name==='triplestore.update'&&typeof params.query==='string'&&params.query.includes('BirthMaterialization'))
     await call('webacl.resource.removeRights',{resourceUri:priv,rights:{user:{uri:owner,read:true}},webId:'system'});
   return native.call(name,params,opts);
 }};
 assert.equal(await qualifyManagedBirthMaterialization(keyAclAtCommit,review,BASE),null);
 await assertUnpublished();
 await call('webacl.resource.addRights',{resourceUri:priv,additionalRights:{user:{uri:owner,read:true}},webId:'system'});
 await call('webacl.cache.invalidateResourceRights',{uri:priv,specificUriOnly:true});
 const dcModified='http://purl.org/dc/terms/modified',dateType='http://www.w3.org/2001/XMLSchema#dateTime';
 const reviewedDraft=await call('ldp.resource.get',{resourceUri:ids.draftRoot,webId:owner,accept:'application/ld+json',jsonContext:AS},owner);
 const originalModified=reviewedDraft[dcModified]['@value'];
 const setModified=(value:string)=>call('triplestore.update',{query:`DELETE { <${ids.draftRoot}> <${dcModified}> ?old } INSERT { <${ids.draftRoot}> <${dcModified}> ${JSON.stringify(value)}^^<${dateType}> } WHERE { <${ids.draftRoot}> <${dcModified}> ?old }`,dataset:DATASET,webId:'system'});
 const metadataAtCommit={...native,call:async(name:string,params:Record<string,unknown>,opts?:{meta?:Record<string,unknown>;timeout?:number;retries?:number})=>{
   if(name==='triplestore.update'&&typeof params.query==='string'&&params.query.includes('BirthMaterialization'))await setModified('2099-01-01T00:00:00Z');
   return native.call(name,params,opts);
 }};
 assert.equal(await qualifyManagedBirthMaterialization(metadataAtCommit,review,BASE),null);
 await assertUnpublished();
 await setModified(originalModified);
 assert.equal(await observeManagedBirthDraftDigest(native,readInput,BASE),digest);
 console.log('ok final same-commit key revocation/private key ACL and exact reviewed draft metadata change deny ALL root/Create/Add/collections/ACL');
 // Warm unauthorized ACL or resource read before publication.
 for(const uri of [ids.root,ids.create,ids.rootAddId,ids.posts,ids.replies,ids.managedHistory]){
   try{const denied=await call('webacl.resource.hasRights',{resourceUri:uri,rights:{read:true},webId:'anon'},'anon',true);assert.equal(denied.read,false);}catch(e){assert.ok([401,403,404].includes(Number((e as {code?:unknown}).code)));}
 }
 let lost=false,releaseWinner:()=>void=()=>undefined;
 const winnerCommitted=new Promise<void>(resolve=>{releaseWinner=resolve;});
 const lostAck={...native,call:async(name:string,params:Record<string,unknown>,opts?:{meta?:Record<string,unknown>;timeout?:number;retries?:number})=>{
   const value=await native.call(name,params,opts);
   if(!lost&&name==='triplestore.update'&&typeof params.query==='string'&&params.query.includes('BirthMaterialization')){
     try{
       const committed=await call('triplestore.query',{query:`SELECT ?state WHERE { GRAPH <urn:apods:managed-conversation:v2> { <${ids.birthReceiptId}> <urn:apods:managed-conversation:v2:state> ?state } }`,dataset:DATASET,webId:'system',accept:'application/sparql-results+json'});
       assert.equal(committed[0]?.state?.value,'materialized','lost ACK must follow actual committed state');
       lost=true;
     }finally{releaseWinner();}
     throw Error('disposable commit ack lost');
   }
   return value;
 }};
 const competitor={...native,call:async(name:string,params:Record<string,unknown>,opts?:{meta?:Record<string,unknown>;timeout?:number;retries?:number})=>{
   if(name==='triplestore.update'&&typeof params.query==='string'&&params.query.includes('BirthMaterialization')){
     const controller=new AbortController();
     try{await Promise.race([winnerCommitted,sleep(3000,undefined,{signal:controller.signal}).then(()=>{if(!lost)throw Error('durable winner did not commit');})]);}finally{controller.abort();}
   }
   return native.call(name,params,opts);
 }};
 const [publishedA,publishedB]=await Promise.all([qualifyManagedBirthMaterialization(lostAck,review,BASE),qualifyManagedBirthMaterialization(competitor,review,BASE)]);
 assert.ok(lost&&publishedA&&publishedB,'atomic exact durable publication readback');
 assert.equal(publishedA.raw,publishedB.raw);assert.equal(publishedA.sha,publishedB.sha);
 assert.equal((await qualifyManagedBirthMaterialization(native,review,BASE)).raw,publishedA.raw);
 const pubMap=publishedA.add,inner=publishedA.activity;
 assert.deepEqual(pubMap.object,inner);
 for(const signed of [pubMap,inner]){
   const document=structuredClone(signed),proofData=document.proof;delete document.proof;
   assert.equal(await verifier.verifier().verify({data:await suite.createVerifyData({cryptosuite:suite,document,proof:structuredClone(proofData)}),signature:base58.decode(proofData.proofValue.slice(1))}),true);
 }
 console.log('ok actual atomic materialization concurrent + lost acknowledgement exact same durable raw owner Add and inner signature');
 for(const uri of [ids.root,ids.create,ids.rootAddId,ids.posts,ids.replies,ids.managedHistory]){
   const freshRights=await call('webacl.resource.hasRights',{resourceUri:uri,rights:{read:true,write:true,append:true,control:true},webId:'anon'},'anon',false);
   assert.deepEqual(freshRights,{read:true,write:false,append:false,control:false});
   const readback=await call('ldp.resource.get',{resourceUri:uri,webId:'anon',accept:'application/ld+json',jsonContext:[AS,'https://w3id.org/fep/171b']},'anon',false);
   assert.equal(readback.id,uri);
   if(uri===ids.root){assert.equal(readback.contextHistory,ids.managedHistory);assert.equal(readback.replies,ids.replies);assert.equal(readback.context,ids.posts);}
   if(uri===ids.managedHistory){assert.equal(readback.attributedTo,owner);assert.equal(readback.collectionOf,'Activity');assert.equal(readback.items,ids.rootAddId);}
 }
 console.log('ok actual anonymous fresh LDP/WebACL reads all final resources, no anonymous write/append/control, exact managed root pointer, owner/collectionOf, first Add; raw proof separate from RDF projection');
 const viewer={meta:{webId:'anon',dataset:'caller-wrong-dataset'},call:(name:string,params:Record<string,unknown>,opts?:{meta?:Record<string,unknown>;timeout?:number;retries?:number})=>broker.call(name,params,opts)};
 const scoped=await readDisposableManagedBirthCollection(viewer,ids.managedHistory,BASE);
 assert.ok(scoped,'scoped reader returns managed collection + exact raw Add');
 assert.equal(scoped.rawSha,publishedA.sha);assert.equal(scoped.rawAdd,publishedA.raw);
 assert.deepEqual(scoped.collection.orderedItems,[ids.rootAddId]);assert.equal(scoped.collection.attributedTo,owner);
 assert.equal(scoped.collection.collectionOf,'Activity');
 assert.equal((await readDisposableManagedBirthCollection({...viewer,meta:{webId:`${BASE}independent-reader`}},ids.managedHistory,BASE))?.rawSha,publishedA.sha);
 const ordinaryFormatter=await call('activitypub.collection.get',{resourceUri:ids.managedHistory,webId:'anon',jsonContext:[AS,'https://w3id.org/fep/171b']},'anon',false);
 assert.equal(ordinaryFormatter.attributedTo,undefined);assert.equal(ordinaryFormatter.collectionOf,undefined);
 console.log('ok scoped exact reader exposes required owner + collectionOf + ordered Add/raw proof; actual generic formatter omits owner/collectionOf as expected');
 // Current root ACL changes while managed collection remains warm-public.
 await call('webacl.resource.removeRights',{resourceUri:ids.root,rights:{anon:{read:true}}});
 assert.equal(await readDisposableManagedBirthCollection(viewer,ids.managedHistory,BASE),null);
 await call('webacl.resource.addRights',{resourceUri:ids.root,additionalRights:{anon:{read:true}}});
 assert.equal((await readDisposableManagedBirthCollection(viewer,ids.managedHistory,BASE))?.rawSha,publishedA.sha);
 // Explicit existing per-resource cache invalidation, not a distributed fence.
 for(const uri of [ids.root,ids.create,ids.rootAddId,ids.posts,ids.replies,ids.managedHistory]){
   await call('webacl.cache.invalidateResourceRights',{uri,specificUriOnly:true});
   await call('ldp.cache.invalidateResource',{resourceUri:uri,dataset:DATASET});
   const warm=await call('webacl.resource.hasRights',{resourceUri:uri,rights:{read:true},webId:'anon'},'anon',true);
   assert.equal(warm.read,true);
 }
 assert.equal((await call('ldp.resource.get',{resourceUri:ids.root,webId:'anon',accept:'application/ld+json',jsonContext:[AS,'https://w3id.org/fep/171b']},'anon',true)).contextHistory,ids.managedHistory);
 // Stored raw receipt is private and exact. A conflicting digest denies
 // rather than returning a cached previously verified raw body.
 const receipt=`${ids.birthReceiptId}:materialization`,shaPred='urn:apods:managed-conversation:v2:rawSha';
 await call('triplestore.update',{query:`DELETE { GRAPH <urn:apods:managed-conversation:v2> { <${receipt}> <${shaPred}> ?sha } } INSERT { GRAPH <urn:apods:managed-conversation:v2> { <${receipt}> <${shaPred}> "${'0'.repeat(64)}" } } WHERE { GRAPH <urn:apods:managed-conversation:v2> { <${receipt}> <${shaPred}> ?sha } }`,dataset:DATASET,webId:'system'});
 assert.equal(await readDisposableManagedBirthCollection(viewer,ids.managedHistory,BASE),null);
 await call('triplestore.update',{query:`DELETE { GRAPH <urn:apods:managed-conversation:v2> { <${receipt}> <${shaPred}> ?sha } } INSERT { GRAPH <urn:apods:managed-conversation:v2> { <${receipt}> <${shaPred}> "${publishedA.sha}" } } WHERE { GRAPH <urn:apods:managed-conversation:v2> { <${receipt}> <${shaPred}> ?sha } }`,dataset:DATASET,webId:'system'});
 assert.equal((await readDisposableManagedBirthCollection(viewer,ids.managedHistory,BASE))?.rawSha,publishedA.sha);
 assert.equal(outboxEvents,0,'proof-only transaction has no active outbox event or delivery caller');
 console.log('ok warm negative-to-public convergence via exact existing cache invalidation; scoped fresh reader denies root ACL withdrawal despite warm public collection and conflicting raw receipt; no active outbox event');
 await writeFile(evidencePath,JSON.stringify({root:ids.root,create:ids.create,add:ids.rootAddId,history:ids.managedHistory,rawSha:publishedA.sha}),{mode:0o600});
if(process.env.APODS_MANAGED_SOURCE_HANDOFF_DISPOSABLE==='confirmed')await (await import('./proof-managed-source-handoff.mts')).proveManagedRootSourceHandoff(broker,{owner,dataset:DATASET,baseUrl:BASE,root:ids.root,create:ids.create});
 if(proveForeign)await (await import('./proof-managed-foreign-admission.mts')).proveManagedForeignAdmission(broker,{owner,dataset:DATASET,baseUrl:BASE,storage});
 if(proveReceipt)await (await import('./proof-managed-source-receipt-cas.mts')).proveManagedRootSourceReceiptCas(broker,{owner,dataset:DATASET,baseUrl:BASE,root:ids.root,create:ids.create});
 if(proveDelivery){
   await proveManagedDeliveryBoundary(broker,{owner,dataset:DATASET,baseUrl:BASE,storage,rawAdd:publishedA.raw});
   await proveManagedFollowerDeliveryBoundary(broker,{owner,dataset:DATASET,baseUrl:BASE,storage,rawAdd:publishedA.raw});
 }
 }



}finally{await broker.stop();}
