/** Nonactivated protected RDF runtime. Same existing fenced SPARQL and
 * typed readback, separate signed storage role and pinned TLS. No arbitrary
 * SPARQL, HTTP action, account activation or projection ACK authority.
 */
import https from 'node:https';
import {loadHostedStorageRoleConfig} from './hosted-storage-role-config.mjs';
import transportLoader from '../../utils/paper-hosted-helper-transport.mts';
import {makePrivateResolver} from './hosted-private-resolver.mjs';
import {buildFencedRepoProjectionSparql} from './fuseki-fence.mjs';
import {buildProtectedBindingReadQuery,verifyProtectedBindingTerms} from './protected-rdf-attestor.mjs';
const MAX=16384;
const DID=/^did:plc:[a-z2-7]{24}$/u,CID=/^bafyre[a-z2-7]{53}$/u,TID=/^[234567abcdefghij][234567abcdefghijklmnopqrstuvwxyz]{12}$/u;
function refused(){return Object.assign(Error('Protected RDF runtime requires reconciliation'),{code:'HOSTED_PROTECTED_RDF_REFUSED',retryable:false});}
function deny(){throw refused();}

function checkedScope(p,origin){
  if(!p||typeof p.accountId!=='string'||!p.accountId.startsWith(origin+'/')||
    !/^claimtest-[a-z0-9]{8,24}$/u.test(p.accountId.slice(origin.length+1))||
    !DID.test(p.did||'')||!CID.test(p.commitCid||'')||!CID.test(p.rootCid||'')||
    p.commitCid===p.rootCid||!TID.test(p.rev||'')||typeof p.leaseEpoch!=='string'||
    !/^[1-9][0-9]{0,18}$/u.test(p.leaseEpoch)||BigInt(p.leaseEpoch)>9223372036854775807n)deny();
  return Object.freeze({accountId:p.accountId,did:p.did,commitCid:p.commitCid,
    rootCid:p.rootCid,rev:p.rev,leaseEpoch:p.leaseEpoch});
}

export function openHostedProtectedRdf({role,assertScopeCurrent,env=process.env}={}){
  if(typeof assertScopeCurrent!=='function')deny();
  if(!['projector','attestor'].includes(role))deny();
  const config=loadHostedStorageRoleConfig(role,env),transport=transportLoader.loadHostedProtectedRdfTransport(config,env);
  const resolve=makePrivateResolver({unavailable:refused});
  let active=0,closed=false;
  const current=async p=>{
    if(closed)deny();transport.assertCurrent();
    if(await assertScopeCurrent(p)!==true)deny();
    if(closed)deny();transport.assertCurrent();
  };
  async function request(p,write,body){
    if(write&&role!=='projector'||Buffer.byteLength(body)>MAX)deny();
    await current(p);
    const address=await resolve(transport.domain);
    await current(p);
    return new Promise((resolveRequest,reject)=>{
      let settled=false,timer;
      const finish=(error,value)=>{
        if(settled)return;settled=true;clearTimeout(timer);
        if(error)reject(refused());else resolveRequest(value);
      };
      const req=https.request({...transport.tls,host:address,port:transport.port,agent:false,
        path:'/protected-proof/'+(write?'update':'query'),method:'POST',maxHeaderSize:8192,
        headers:{host:transport.domain+':'+transport.port,authorization:config.credential,
          'content-type':write?'application/sparql-update':'application/sparql-query',
          accept:'application/sparql-results+json','accept-encoding':'identity',
          'content-length':Buffer.byteLength(body),'cache-control':'no-store',connection:'close'}},async res=>{
        try{
          if(!res.socket.authorized)deny();transport.assertPeer(res.socket.getPeerCertificate());
          if((write?![200,204].includes(res.statusCode):res.statusCode!==200)||
            (res.headers['content-encoding']&&!['identity'].includes(res.headers['content-encoding'])))deny();
          if(!write&&!/^application\/sparql-results\+json(?:;|$)/iu.test(res.headers['content-type']||''))deny();
          let size=0;const chunks=[];
          for await(const chunk of res){size+=chunk.length;if(size>MAX)deny();chunks.push(chunk);}
          if(!res.complete)deny();
          await current(p);
          if(settled)deny();
          if(write){finish(null,true);return;}
          const data=JSON.parse(Buffer.concat(chunks,size).toString('utf8'));
          if(!Array.isArray(data?.results?.bindings))deny();
          finish(null,data.results.bindings);
        }catch(error){res.destroy();finish(error);}
      });
      timer=setTimeout(()=>{req.destroy();finish(refused());},6000);
      req.once('error',error=>finish(error));
      // As in the native Pod transport, withhold credentials and request
      // bytes until the pinned peer and current SQL scope are verified.
      req.once('socket',socket=>socket.once('secureConnect',async()=>{
        try{
          if(!socket.authorized)deny();transport.assertPeer(socket.getPeerCertificate());
          await current(p);
          if(settled||req.destroyed||socket.destroyed)deny();
          req.end(body);
        }catch{req.destroy();finish(refused());}
      }));
    });
  }
  const run=async(input,work)=>{
    if(active>=4||closed)deny();
    active++;
    try{const p=checkedScope(input,config.authorization.providerOrigin);return await work(p);}
    catch{deny();}finally{active--;}
  };
  const read=p=>request(p,false,buildProtectedBindingReadQuery(p.did));
  const common={async close(){closed=true;},async verifyGenesis(input){
    return run(input,async p=>Object.freeze({rdfSha256:verifyProtectedBindingTerms(await read(p),p).toString('hex'),
      accountId:p.accountId,did:p.did,leaseEpoch:p.leaseEpoch}));
  }};
  if(role==='attestor')return Object.freeze(common);
  return Object.freeze({...common,async projectGenesis(input){
    return run(input,async p=>{
      // Existing missing-subject initializer and monotone fence. Both
      // writes use exact verified owner and generation, never client RDF.
      const resourceUri='urn:paper:bootstrap:'+p.did,webId=p.accountId;
      await request(p,true,'PREFIX apods: <http://activitypods.org/ns/core#> INSERT { <'+resourceUri+'> '+
        'a apods:AtprotoIdentityBinding; apods:canonicalAccountId '+JSON.stringify(webId)+'; '+
        'apods:webId <'+webId+'>; apods:activityPubActorId <'+webId+'>; apods:atprotoDid '+JSON.stringify(p.did)+'; '+
        'apods:atprotoManaged true; apods:atprotoSource "local"; apods:status "active" } '+
        'WHERE { FILTER NOT EXISTS { <'+resourceUri+'> ?p ?o } }');
      await request(p,true,buildFencedRepoProjectionSparql({resourceUri,accountId:webId,did:p.did,
        rootCid:p.rootCid,rev:p.rev,fence:p.leaseEpoch}));
      // A successful transport is not an independent attestation or SQL ACK.
      return Object.freeze({outcome:'projection_dispatched',accountId:webId,did:p.did,leaseEpoch:p.leaseEpoch});
    });
  }});
}
