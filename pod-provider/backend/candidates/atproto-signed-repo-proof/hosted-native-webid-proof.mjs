/** Disposable integrated native WebID proof. The retained Pod, SPARQL transport,
 * Solid storage-root method, WebID, controlled-container, LDP resource/container
 * and JSON-LD/SPARQL handlers are real lock-installed implementations.
 * Registry/context lookups and event delivery remain explicit fixture boundaries.
 * No alternate signup, dataset creation, raw SPARQL write, activation or public RPC.
 */
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import mode from '../../utils/paper-release-mode.mts';
import {createStorageRoot} from '../../services/utils/solid-storage-root.mts';
const require=createRequire(import.meta.url);
const handler=(schema,name)=>{
  const action=schema.actions[name];
  const fn=typeof action==='function'?action:action?.handler;
  assert.equal(typeof fn,'function','Missing native action '+name);
  return fn;
};
export async function proveHostedNativeWebId({claim,access,fixtureOnly}){
  // The surrounding disposable harness intentionally replaces the environment
  // with a signed production-mode hosted-staging configuration. Require
  // its explicit fixture admission without re-enabling test env switches.
  assert.equal(fixtureOnly,true);
  assert.equal(process.env.NODE_ENV,'production');
  assert.equal(mode.isHostedStaging(),true);
  const dataset=claim.accountData.username,owner=claim.expectedWebId;
  assert.match(dataset,/^claimtest-[a-z0-9]{8,24}$/u);
  assert.equal(new URL(owner).pathname,'/'+dataset);
  assert.equal(access.settings.mainDataset,dataset);
  const baseUrl=new URL(owner).origin+'/',storageUri=owner+'/data';
  const {TripleStoreService}=require('@semapps/triplestore');
  const {WebIdService}=require('@semapps/webid');
  const {LdpResourceService,LdpContainerService,ControlledContainerMixin}=require('@semapps/ldp');
  const {JsonLdParserService}=require('@semapps/jsonld');
  const jsonRequire=createRequire(require.resolve('@semapps/jsonld'));
  const jsonld=jsonRequire('jsonld');
  const {JsonLdParser}=jsonRequire('jsonld-streaming-parser');
  const denyLoader=async()=>{throw Error('Remote JSON-LD contexts not admitted in disposable WebID proof');};
  const jsonService={jsonld,jsonLdParser:new JsonLdParser({documentLoader:{load:denyLoader}})};
  const localContext={id:'@id',type:'@type',foaf:'http://xmlns.com/foaf/0.1/',
    solid:'http://www.w3.org/ns/solid/terms#',ldp:'http://www.w3.org/ns/ldp#',
    'solid:oidcIssuer':{'@id':'http://www.w3.org/ns/solid/terms#oidcIssuer','@type':'@id'}};
  const logger={info(){},warn(){}};
  const store={settings:access.settings,fetch:access.fetch,logger,
    generateSparqlQuery:TripleStoreService.methods.generateSparqlQuery};
  await TripleStoreService.started.call(store);
  const events=[],calls=[];
  const allowedUri=uri=>uri===owner||uri===storageUri;
  const localBroker={call:(action,params,opts)=>call(action,params,opts),
    getLocalService:()=>undefined};
  const resource={...LdpResourceService.methods,settings:{...LdpResourceService.settings,baseUrl,podProvider:true},
    broker:localBroker,logger,actions:{getTypes:(params,{parentCtx}={})=>call('ldp.resource.getTypes',params,{meta:parentCtx?.meta})}};
  const container={settings:{...LdpContainerService.settings,baseUrl,podProvider:true},logger,broker:localBroker};
  const webid={settings:{...WebIdService.settings,baseUrl,podProvider:true,accept:'application/ld+json'},
    actions:{create:(params)=>call('webid.create',params),get:(params)=>call('webid.get',params)}};
  const solid={baseUrl,pathName:'data'};
  const storageActions=new Set(['query','update','insert','tripleExist']);
  function context(params,meta={}){
    return {params,meta:{...meta,dataset},broker:localBroker,
      call:(action,next,opts)=>call(action,next,{meta:{...meta,...opts?.meta}}),
      emit:(name,payload,opts)=>{events.push({name,payload,meta:opts?.meta});}};
  }
  // This is a closed fixture dispatcher for actual handler execution, not a
  // replacement provider broker, public service, or configurable SPARQL API.
  async function call(action,params={},opts={}){
    assert(calls.length<100,'Unbounded native handler dispatch');calls.push(action);
    assert(!opts.meta?.dataset||opts.meta.dataset===dataset,'Cross-dataset metadata refused');
    if(params.dataset!==undefined)assert.equal(params.dataset,dataset);
    if(params.webId!==undefined)assert(['system',owner,'anon'].includes(params.webId),'Wrong native actor');
    await claim.current();
    const ctx=context(params,opts.meta);
    if(action==='triplestore.dataset.exist')return access.exists(params.dataset);
    if(action.startsWith('triplestore.')&&storageActions.has(action.slice('triplestore.'.length))){
      return handler(TripleStoreService,action.slice('triplestore.'.length)).call(store,ctx);
    }
    if(action==='jsonld.context.get')return structuredClone(localContext);
    if(action==='ontologies.getRdfPrefixes')return '';
    if(action==='jsonld.parser.toQuads')return handler(JsonLdParserService,'toQuads').call(jsonService,ctx);
    if(action==='jsonld.parser.toRDF'||action==='jsonld.parser.frame'){
      ctx.params={...params,options:{...params.options,documentLoader:denyLoader}};
      return handler(JsonLdParserService,action.slice('jsonld.parser.'.length)).call(jsonService,ctx);
    }
    if(action==='ldp.remote.isRemote'){assert(allowedUri(params.resourceUri));return false;}
    if(action==='ldp.registry.getByUri'){assert(allowedUri(params.resourceUri));return {};}
    if(action==='ldp.container.create'){
      assert.equal(params.containerUri,storageUri);
      return handler(LdpContainerService,'create').call(container,ctx);
    }
    if(action==='ldp.resource.create'){
      assert.equal(params.resource?.['@id'],owner);
      return handler(LdpResourceService,'create').call(resource,ctx);
    }
    if(['ldp.resource.get','ldp.resource.exist','ldp.resource.getTypes'].includes(action)){
      assert(allowedUri(params.resourceUri));
      // Match native Moleculer parameter defaults when directly exercising a handler.
      if(action==='ldp.resource.exist'&&ctx.params.acceptTombstones===undefined)ctx.params={...ctx.params,acceptTombstones:true};
      return handler(LdpResourceService,action.slice('ldp.resource.'.length)).call(resource,ctx);
    }
    if(action==='webid.create')return handler(ControlledContainerMixin,'create').call(webid,ctx);
    if(action==='webid.get')return handler(WebIdService,'get').call(webid,ctx);
    throw Error('Unexpected native WebID action: '+action);
  }
  const ask=query=>call('triplestore.query',{query,webId:'system',accept:'application/json'});
  // Do not overwrite or silently adopt an existing WebID/root. The caller
  // must reconcile ambiguous prior writes instead of rerunning creation.
  assert.equal(await ask('ASK { <'+owner+'> ?p ?o }'),false);
  assert.equal(await ask('ASK { <'+storageUri+'> ?p ?o }'),false);
  const createdRoot=await createStorageRoot(context({username:dataset}),dataset,solid);
  assert.equal(createdRoot,storageUri);
  assert.equal(await ask('ASK { <'+storageUri+'> a <http://www.w3.org/ns/ldp#Container> }'),true);
  const webId=await handler(WebIdService,'createWebId').call(webid,context({
    nick:dataset,email:claim.accountData.email,name:'Paper hosted WebID proof','solid:oidcIssuer':new URL(owner).origin
  }));
  assert.equal(webId,owner);
  assert.equal(await call('ldp.resource.exist',{resourceUri:owner,webId:'system',acceptTombstones:false}),true);
  assert((await call('ldp.resource.getTypes',{resourceUri:owner})).includes('http://xmlns.com/foaf/0.1/Person'));
  assert.equal(await ask('ASK { <'+owner+'> a <http://xmlns.com/foaf/0.1/Person> ; <http://xmlns.com/foaf/0.1/nick> "'+dataset+'" }'),true);
  assert.equal(await ask('ASK { <'+owner+'> <http://www.w3.org/ns/solid/terms#oidcIssuer> <'+new URL(owner).origin+'> }'),true);
  assert.equal(events.filter(e=>e.name==='ldp.container.created').length,1);
  assert.equal(events.filter(e=>e.name==='ldp.resource.created').length,1);
  assert.equal(events.filter(e=>e.name==='webid.created').length,1);
  assert.equal(events.find(e=>e.name==='webid.created').meta?.dataset,null);
  assert.equal(events.find(e=>e.name==='webid.created').meta?.webId,null);
  assert(!calls.some(c=>c==='triplestore.dataset.create'||c==='dataset-provisioning.ensureSecureDataset'));
  await claim.current();
  // Reject mutation of any other Pod even if a malformed downstream call
  // supplies a different dataset explicitly. No write reaches transport.
  await assert.rejects(call('triplestore.update',{dataset:'settings',query:'CLEAR ALL',webId:'system'}));
  return webId;
}
