/** Shared disposable reference PLC server and existing provider signing
 * handlers. This fixture owns ephemeral keys; it is NOT hosted key custody.
 * No caller-chosen endpoint, public directory, or credential is accepted.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import {once} from 'node:events';
import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';
import {execFileSync} from 'node:child_process';
import {publicKeyPemFromMultibase} from './provider-authority.mjs';
const require=createRequire(import.meta.url);
const {submitPlcGenesis}=require('../../utils/atproto-plc-submission.mts');
const {AtprotoPlcBuilderService:builder}=require('../../services/core/atproto-plc-builder.service.mts');
const {SigningService:signingSchema}=require('../../services/signing.service.mts');
export const referenceRevision='29f1a70ee9f6f80a25946cac103b2f745e371334';

export async function openReferencePlcFixture(env=process.env){
  assert.equal(env.NODE_ENV,'test');
  assert.equal(env.PAPER_LOCAL_PLC_DISPOSABLE,'confirmed');
  assert.equal(env.ATPROTO_REPO_PROOF_DISPOSABLE,'confirmed');
  const reference=env.PAPER_LOCAL_PLC_REFERENCE,configPath=env.PAPER_LOCAL_PLC_CONFIG;
  assert(reference?.startsWith('/')&&configPath?.startsWith('/'));
  assert.equal(execFileSync('git',['-C',reference,'rev-parse','HEAD'],{encoding:'utf8',env,timeout:5000}).trim(),referenceRevision);
  const config=JSON.parse(await fs.readFile(configPath,'utf8'));
  const url=new URL(config.databaseUrl);
  assert.equal(url.protocol,'postgres:');assert.equal(url.hostname,'127.0.0.1');
  assert.equal(url.port,'5549');assert.equal(url.pathname,'/paper_local_plc');
  assert.equal(url.username,'paper_local_plc');assert.equal(url.search,'');assert.equal(url.hash,'');
  const {PlcServer,PgDatabase}=await import(pathToFileURL(reference+'/packages/server/dist/index.js'));
  const db=PgDatabase.create({url:config.databaseUrl});
  let plc,server,closed=false;
  try{
    await db.migrateToLatestOrThrow();
    plc=PlcServer.create({db});
    server=http.createServer(plc.app);
    server.listen(0,'127.0.0.1');await once(server,'listening');
    const origin='http://127.0.0.1:'+server.address().port;
    return Object.freeze({db,origin,databaseUrl:config.databaseUrl,async close(){
      if(closed)return;closed=true;
      server.closeAllConnections();
      try{await new Promise((resolve,reject)=>server.close(err=>err?reject(err):resolve()));}
      finally{await plc.destroy();}
    }});
  }catch(error){
    if(server?.listening){server.closeAllConnections();await new Promise(resolve=>server.close(resolve));}
    if(plc)await plc.destroy();else await db.destroy();
    throw error;
  }
}

export async function buildReferenceProviderIdentity({accountId,handle,pdsEndpoint}){
  const makeKey=()=>{
    const pair=crypto.generateKeyPairSync('ec',{namedCurve:'secp256k1'});
    return {privateKeyPem:pair.privateKey.export({type:'pkcs8',format:'pem'}),
      publicKeyPem:pair.publicKey.export({type:'spki',format:'pem'})};
  };
  const commit=makeKey(),rotation=makeKey(),token=crypto.randomBytes(32).toString('base64url');
  const binding={canonicalAccountId:accountId,atSigningKeyRef:'fixture-commit',atRotationKeyRef:'fixture-rotation'};
  const signing={...signingSchema.methods,settings:{auth:{bearerToken:token}}};
  let keyReads=0;
  async function signCall(action,params,options={}){
    assert.equal(params.canonicalAccountId,accountId);
    const handler=signingSchema.actions[action.replace('signing.','')]?.handler;
    assert.equal(typeof handler,'function');
    return handler.call(signing,{params,meta:options.meta,async call(name,input){
      if(name==='identitybindings.getByCanonicalAccountId'){
        assert.equal(input.canonicalAccountId,accountId);return binding;
      }
      assert.equal(name,'keys.getAtprotoKeyPair');
      assert(['fixture-commit','fixture-rotation'].includes(input.keyRef));keyReads++;
      return input.keyRef==='fixture-commit'?commit:rotation;
    }});
  }
  await assert.rejects(signCall('signing.getAtprotoPublicKey',{canonicalAccountId:accountId,purpose:'rotation'}),
    error=>error.type==='AUTH_FAILED');
  assert.equal(keyReads,0);
  const signingMeta={meta:{$headers:{authorization:'Bearer '+token}}};
  const operation=await builder.actions.buildAndSign.handler.call({_signingCallMeta:()=>signingMeta},{
    params:{canonicalAccountId:accountId,handle,pdsEndpoint},call:signCall});
  const publicKey=await signCall('signing.getAtprotoPublicKey',{canonicalAccountId:accountId,purpose:'commit'},signingMeta);
  binding.atprotoDid=operation.did;
  return Object.freeze({operation,commitPublicKeyPem:commit.publicKeyPem,
    commitMultibase:publicKey.publicKeyMultibase,
    async signCommit(bytes,rev){
      const result=await signCall('signing.signAtprotoCommit',{canonicalAccountId:accountId,
        did:operation.did,rev,unsignedCommitBytesBase64:bytes.toString('base64')},signingMeta);
      return Buffer.from(result.signatureBase64Url,'base64url');
    },
    async assertWrongDidDenied(rev){
      await assert.rejects(signCall('signing.signAtprotoCommit',{canonicalAccountId:accountId,
        did:'did:plc:'+'z'.repeat(24),rev,unsignedCommitBytesBase64:'AA=='},signingMeta),
        error=>error.type==='INVALID_INPUT');
    },
    async submit(runtime,signedOp=operation.signedOp){
      return submitPlcGenesis({directory:runtime.origin,did:operation.did,signedOp,timeoutMs:5000});
    },
    async read(runtime){
      const response=await fetch(runtime.origin+'/'+operation.did,{redirect:'error',signal:AbortSignal.timeout(3500)});
      assert.equal(response.status,200);
      let length=0;const chunks=[];
      for await(const chunk of response.body){
        length+=chunk.byteLength;
        if(length>16384){await response.body.cancel().catch(()=>{});throw Error('Reference PLC response too large');}
        chunks.push(Buffer.from(chunk));
      }
      const doc=JSON.parse(Buffer.concat(chunks,length).toString('utf8'));
      assert.equal(doc.id,operation.did);assert.deepEqual(doc.alsoKnownAs,['at://'+handle]);
      const keys=doc.verificationMethod.filter(x=>x.id===operation.did+'#atproto');
      const endpoints=doc.service.filter(x=>x.id==='#atproto_pds'||x.id===operation.did+'#atproto_pds');
      assert.equal(keys.length,1);assert.equal(keys[0].controller,operation.did);assert.equal(keys[0].type,'Multikey');
      assert.equal(keys[0].publicKeyMultibase,publicKey.publicKeyMultibase);
      assert.equal(endpoints.length,1);assert.equal(endpoints[0].type,'AtprotoPersonalDataServer');
      assert.equal(endpoints[0].serviceEndpoint,pdsEndpoint);
      const publicKeyPem=publicKeyPemFromMultibase(keys[0].publicKeyMultibase);
      assert.equal(publicKeyPem,commit.publicKeyPem);
      return Object.freeze({did:operation.did,handle,pdsOrigin:pdsEndpoint,publicKeyPem,
        operationSha256:crypto.createHash('sha256').update(Buffer.from(operation.signedOpCborBase64,'base64')).digest('hex')});
    }});
}
