/** Nonactivated service-local SemApps transport, scoped to one current
 * native identity claim. Never install it as a general SPARQL route.
 * The real SemApps service still owns query generation, ACL user semantics
 * and response parsing; this layer owns fixed scope, TLS and I/O limits.
 */
import https from 'node:https';
import {createRequire} from 'node:module';
import fetchPackage from 'node-fetch';
import {loadHostedStorageRoleConfig} from './hosted-storage-role-config.mjs';
import transportLoader from '../../utils/paper-hosted-helper-transport.mts';
import {makePrivateResolver} from './hosted-private-resolver.mjs';
const require=createRequire(import.meta.url);
const {Parser}=createRequire(require.resolve('@semapps/triplestore'))('sparqljs');
const {Response}=fetchPackage;
const MAX_REQUEST=262144,MAX_RESPONSE=2097152;
// SemApps negotiates application/json (and application/ld+json) to this
// exact pair for Fuseki: graph JSON-LD or SPARQL result JSON. Do not accept
// arbitrary lists, q-values, wildcards, or caller-supplied header parameters.
const SEMAPPS_JSON_ACCEPT='application/ld+json, application/sparql-results+json';
const ACCEPT_TYPES=new Set(['application/sparql-results+json','application/json',
  'application/ld+json','application/rdf+xml','text/turtle','application/n-triples',
  SEMAPPS_JSON_ACCEPT]);
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const USER=/^claimtest-[a-z0-9]{8,24}$/u;
function refused(){return Object.assign(Error('Native Pod storage requires reconciliation'),{code:'HOSTED_NATIVE_POD_REFUSED',retryable:false});}
function deny(){throw refused();}
function checkedQuery(body,write){
  if(typeof body!=='string'||Buffer.byteLength(body)>MAX_REQUEST||body.length<1)deny();
  // Reuse SemApps' parser. Explicitly refuse federated query/LOAD or
  // destructive dataset-wide operations; ordinary native bootstrap LDP
  // INSERT/DELETE and local graph queries are the only supported subset.
  const ast=new Parser().parse(body);
  if(write?ast.type!=='update':ast.type!=='query')deny();
  const stack=[ast];let visited=0;
  while(stack.length){
    const node=stack.pop();
    if(++visited>50000)deny();
    if(!node||typeof node!=='object')continue;
    if(node.type==='service'||node.from!==undefined||node.using!==undefined||['load','clear','drop','create','copy','move','add'].includes(node.type)||
       ['load','clear','drop','create','copy','move','add'].includes(node.updateType))deny();
    for(const value of Object.values(node))if(value&&typeof value==='object')stack.push(value);
  }
  if(write&&(!Array.isArray(ast.updates)||ast.updates.length<1||ast.updates.length>16||
    ast.updates.some(u=>!['insert','delete','insertdelete','deletewhere'].includes(u.updateType))))deny();
}
export function openHostedNativePodData({claim,env=process.env}={}){
  // The service-owned one-shot identity scope is the authority, not
  // a public reservation ID or browser-supplied storage generation.
  if(typeof claim?.currentStorage!=='function'||!UUID.test(claim.reservationId||''))deny();
  const config=loadHostedStorageRoleConfig('native-pod-data',env);
  const transport=transportLoader.loadHostedNativePodTransport(config,env);
  const owner=claim.expectedWebId,origin=config.authorization.providerOrigin;
  if(typeof owner!=='string'||!owner.startsWith(origin+'/'))deny();
  const dataset=owner.slice(origin.length+1);
  if(!USER.test(dataset)||claim.accountData?.username!==dataset)deny();
  const scope=Object.freeze({reservationId:claim.reservationId,ownerWebId:owner,
    storageServiceId:config.authorization.storageServiceId,storageGenerationId:config.authorization.storageGenerationId});
  const resolve=makePrivateResolver({unavailable:refused});
  let active=0,closed=false;
  const current=async()=>{
    if(closed)deny();transport.assertCurrent();
    if(await claim.currentStorage(scope)!==true)deny();
    if(closed)deny();transport.assertCurrent();
  };
  async function request(url,{method='POST',body,headers}={}){
    if(closed||active>=4)deny();
    active++;
    try{
      const readUrl=transport.origin+'/'+dataset+'/query',writeUrl=transport.origin+'/'+dataset+'/update';
      if(method!=='POST'||(url!==readUrl&&url!==writeUrl)||!headers||typeof headers!=='object')deny();
      const write=url===writeUrl,h=Object.fromEntries(Object.entries(headers).map(([key,value])=>[key.toLowerCase(),value]));
      if(h['content-type']!==(write?'application/sparql-update':'application/sparql-query')||
        ![owner,'system',...(write?[]:['anon'])].includes(h['x-semappsuser']))deny();
      const accept=h.accept??'application/sparql-results+json';
      if(typeof accept!=='string'||!ACCEPT_TYPES.has(accept))deny();
      checkedQuery(body,write);
      await current();const address=await resolve(transport.domain);await current();
      return await new Promise((resolveResponse,reject)=>{
        let settled=false,timer;
        const finish=(error,value)=>{
          if(settled)return;settled=true;clearTimeout(timer);
          if(error)reject(refused());else resolveResponse(value);
        };
        const req=https.request({...transport.tls,host:address,port:transport.port,agent:false,
          path:'/'+dataset+'/'+(write?'update':'query'),method:'POST',maxHeaderSize:8192,
          headers:{host:transport.domain+':'+transport.port,authorization:config.credential,
            'X-SemappsUser':h['x-semappsuser'],'content-type':h['content-type'],accept,
            'accept-encoding':'identity','content-length':Buffer.byteLength(body),connection:'close',
            'cache-control':'no-store'}},async res=>{
          try{
            if(!res.socket.authorized)deny();transport.assertPeer(res.socket.getPeerCertificate());
            if((write?![200,204].includes(res.statusCode):res.statusCode!==200)||
               (res.headers['content-encoding']&&res.headers['content-encoding']!=='identity'))deny();
            const chunks=[];let size=0;
            for await(const chunk of res){size+=chunk.length;if(size>MAX_RESPONSE)deny();chunks.push(chunk);}
            if(!res.complete)deny();
            const contentType=res.headers['content-type'];
            if(!write&&(typeof contentType!=='string'||contentType.length>128||
              !/^(application\/(sparql-results\+json|json|ld\+json|rdf\+xml|n-triples)|text\/turtle)(?:;|$)/iu.test(contentType)))deny();
            await current();
            if(settled)deny();
            finish(null,new Response(res.statusCode===204?null:Buffer.concat(chunks,size),
              {status:res.statusCode,headers:contentType?{'content-type':contentType}:{}}));
          }catch{res.destroy();finish(refused());}
        });
        timer=setTimeout(()=>{req.destroy();finish(refused());},6000);
        req.once('error',()=>finish(refused()));
        // Do not emit credentials, headers or mutation bytes before the
        // exact certificate handshake and latest SQL generation check.
        req.once('socket',socket=>socket.once('secureConnect',async()=>{
          try{
            if(!socket.authorized)deny();transport.assertPeer(socket.getPeerCertificate());
            await current();
            if(settled||req.destroyed||socket.destroyed)deny();
            req.end(body);
          }catch{req.destroy();finish(refused());}
        }));
      });
    }catch{deny();}finally{active--;}
  }
  return Object.freeze({
    settings:Object.freeze({url:transport.origin,mainDataset:dataset,mirror:null,dataset:false}),
    fetch:request,
    assertCurrent:current,
    async exists(value){
      if(value!==dataset)deny();
      const response=await request(transport.origin+'/'+dataset+'/query',{body:'ASK {}',headers:{
        'content-type':'application/sparql-query','X-SemappsUser':'system',accept:'application/sparql-results+json'}});
      if((await response.json()).boolean!==true)deny();return true;
    },
    async close(){closed=true;}
  });
}
