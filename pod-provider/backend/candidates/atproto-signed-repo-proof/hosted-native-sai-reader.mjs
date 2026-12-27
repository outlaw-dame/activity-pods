/** Nonactivated native SAI readback transport. The hosted attestor owns
 * canonical SQL admission; storage independently enforces its read permit.
 * This service-local factory is not an HTTP route or general SPARQL client.
 */
import https from 'node:https';
import {loadHostedStorageRoleConfig} from './hosted-storage-role-config.mjs';
import transportLoader from '../../utils/paper-hosted-helper-transport.mts';
import {makePrivateResolver} from './hosted-private-resolver.mjs';
import {fixedNativeSaiReadQuery} from './native-sai-pg-consent-attestor.mjs';

const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][a-f0-9]{3}-[0-9a-f]{12}$/u;
const DATASET=/^claimtest-[a-z0-9]{8,24}$/u;
const MAX_RESPONSE=262144,MAX_REQUEST=16384,MAX_ROWS=65;
const KEYS=['assertCurrent','dataset','operationId','ownerWebId','query','registrationUri','reservationId','storageGenerationId','storageServiceId'];
function refused(){return Object.assign(Error('Native SAI reader requires reconciliation'),{code:'HOSTED_NATIVE_SAI_READ_REFUSED',retryable:false});}
function deny(){throw refused();}
export function openHostedNativeSaiReader({appClientId,env=process.env}={}){
  const config=loadHostedStorageRoleConfig('native-sai-reader',env);
  const transport=transportLoader.loadHostedNativeSaiReaderTransport(config,env);
  const auth=config.authorization;
  if(appClientId!==auth.appUri)deny();
  const resolve=makePrivateResolver({unavailable:refused});
  let active=0,closed=false;
  async function readNativeSai(input){
    if(closed||active>=2)deny();
    active++;
    try{
      if(!input||Object.getPrototypeOf(input)!==Object.prototype||Object.keys(input).sort().join()!==KEYS.join())deny();
      // Snapshot the operation once; never read mutable caller fields after
      // an asynchronous admission or transport boundary.
      const {dataset,ownerWebId,reservationId,operationId,registrationUri,storageServiceId,storageGenerationId,assertCurrent}=input;
      if(typeof dataset!=='string'||!DATASET.test(dataset)||ownerWebId!==auth.providerOrigin+'/'+dataset||
        !UUID.test(reservationId||'')||!UUID.test(operationId||'')||
        storageServiceId!==auth.storageServiceId||storageGenerationId!==auth.storageGenerationId||
        typeof registrationUri!=='string'||registrationUri.length>2048||!registrationUri.startsWith(ownerWebId+'/')||
        typeof assertCurrent!=='function')deny();
      const registration=new URL(registrationUri);
      if(registration.href!==registrationUri||registration.origin!==auth.providerOrigin||
        registration.username||registration.password||registration.search||registration.hash)deny();
      const query=fixedNativeSaiReadQuery(ownerWebId,auth.appUri);
      if(input.query!==query||Buffer.byteLength(query)>MAX_REQUEST)deny();
      const current=async()=>{
        if(closed)deny();transport.assertCurrent();
        if(await assertCurrent()!==true||closed)deny();
        transport.assertCurrent();
      };
      await current();const address=await resolve(transport.domain);await current();
      return await new Promise((resolveResponse,reject)=>{
        let settled=false,timer;
        const finish=(error,value)=>{
          if(settled)return;settled=true;clearTimeout(timer);
          if(error)reject(refused());else resolveResponse(value);
        };
        const req=https.request({...transport.tls,host:address,port:transport.port,agent:false,
          path:'/'+dataset+'/query',method:'POST',maxHeaderSize:8192,
          headers:{host:transport.domain+':'+transport.port,authorization:config.credential,
            'X-SemappsUser':'system','X-Paper-Storage-Service':storageServiceId,'X-Paper-Storage-Generation':storageGenerationId,
            'X-Paper-Reservation':reservationId,'content-type':'application/sparql-query',accept:'application/sparql-results+json',
            'accept-encoding':'identity','content-length':Buffer.byteLength(query),connection:'close','cache-control':'no-store'}},async res=>{
          try{
            if(!res.socket.authorized)deny();transport.assertPeer(res.socket.getPeerCertificate());
            if(res.statusCode!==200||res.headers['x-paper-native-protocol']!=='1'||
              res.headers['x-paper-storage-service']!==storageServiceId||res.headers['x-paper-storage-generation']!==storageGenerationId||
              !/^application\/sparql-results\+json(?:;|$)/iu.test(res.headers['content-type']||'')||
              (res.headers['content-encoding']&&res.headers['content-encoding']!=='identity'))deny();
            let size=0;const chunks=[];
            for await(const chunk of res){size+=chunk.length;if(size>MAX_RESPONSE)deny();chunks.push(chunk);}
            if(!res.complete)deny();
            const bytes=Buffer.concat(chunks,size),raw=bytes.toString('utf8');
            if(!Buffer.from(raw).equals(bytes))deny();
            const rows=JSON.parse(raw)?.results?.bindings;
            if(!Array.isArray(rows)||rows.length>MAX_ROWS)deny();
            await current();if(settled)deny();finish(null,rows);
          }catch{res.destroy();finish(refused());}
        });
        timer=setTimeout(()=>{req.destroy();finish(refused());},6000);
        req.once('error',()=>finish(refused()));
        req.once('socket',socket=>socket.once('secureConnect',async()=>{
          try{
            if(!socket.authorized)deny();transport.assertPeer(socket.getPeerCertificate());
            await current();if(settled||req.destroyed||socket.destroyed)deny();req.end(query);
          }catch{req.destroy();finish(refused());}
        }));
      });
    }catch{deny();}finally{active--;}
  }
  return Object.freeze({readNativeSai,async close(){closed=true;}});
}
