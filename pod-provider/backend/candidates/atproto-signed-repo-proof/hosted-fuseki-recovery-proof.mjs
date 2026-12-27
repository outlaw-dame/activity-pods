/** Disposable integration only: actual PostgreSQL + actual persistent Jena
 * through a private, pinned HTTPS test proxy. The proxy deliberately loses
 * a successful creation response. It is not a deployable reverse proxy.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import https from 'node:https';
import dns from 'node:dns/promises';
import os from 'node:os';
import fs from 'node:fs/promises';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';
import { setTimeout as sleep } from 'node:timers/promises';
import { openHostedDatasetProvisioner,openHostedDatasetAdminServer } from './account-reservation-authority.mjs';
import {proveHostedProviderChannel} from './hosted-provider-peer-proof.mjs';
import helperConfig from '../../utils/paper-hosted-helper-config.mts';
import {createHostedDatasetRequest,verifyHostedDatasetResponse,makeHostedDatasetProtocol} from './hosted-dataset-protocol.mjs';
import { isPrivateFusekiAddress } from './hosted-fuseki-provisioning.mjs';

const DOMAIN='paper-fuseki.railway.internal';
const UPSTREAM='http://127.0.0.1:3041';
const basic=(name,password)=>'Basic '+Buffer.from(name+':'+password).toString('base64');

export async function proveHostedFusekiRecovery({savedEnv,directory,operator,configFor,ticket,root,proof}) {
  assert.equal(savedEnv.PAPER_HOSTED_FUSEKI_FIXTURE,'confirmed');
  assert.equal(savedEnv.NODE_ENV,'test');
  assert(savedEnv.PAPER_HOSTED_FUSEKI_SECRET_FILE?.startsWith(savedEnv.RUNNER_TEMP+'/'));
  const secrets=JSON.parse(await fs.readFile(savedEnv.PAPER_HOSTED_FUSEKI_SECRET_FILE,'utf8'));
  assert.match(secrets.admin,/^[a-f0-9]{64}$/u);
  assert.match(secrets.data,/^[a-f0-9]{64}$/u);
  assert.notEqual(secrets.admin,secrets.data);
  const dataset=proof.dataset;
  assert.match(dataset,/^claimtest-[a-z0-9]{8,24}$/u);
  const {default:template}=await import('@semapps/triplestore/dist/templates/secure-dataset.ttl.js');
  const assembler=template.replaceAll('{dataset}',dataset);
  const address=Object.values(os.networkInterfaces()).flat().find(x=>x&&!x.internal&&x.family==='IPv4'&&isPrivateFusekiAddress(x.address))?.address;
  assert(address);
  const records=await dns.lookup(DOMAIN,{all:true});
  assert(records.length && records.every(r=>r.address===address));
  const file=name=>path.join(directory,'fuseki-'+name);
  const openssl=args=>execFileSync('openssl',args,{env:savedEnv,stdio:'ignore',timeout:10000});
  const digest=pem=>crypto.createHash('sha256').update(new crypto.X509Certificate(pem).raw).digest('hex');
  openssl(['req','-x509','-newkey','ed25519','-nodes','-days','1','-subj','/CN=Disposable Fuseki CA',
    '-addext','basicConstraints=critical,CA:TRUE','-keyout',file('ca.key'),'-out',file('ca.pem')]);
  openssl(['req','-new','-newkey','ed25519','-nodes','-subj','/CN='+DOMAIN,
    '-keyout',file('server.key'),'-out',file('server.csr')]);
  await fs.writeFile(file('server.ext'),'basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:'+DOMAIN+'\nextendedKeyUsage=serverAuth\n');
  openssl(['x509','-req','-in',file('server.csr'),'-CA',file('ca.pem'),'-CAkey',file('ca.key'),
    '-set_serial','1','-days','1','-extfile',file('server.ext'),'-out',file('server.pem')]);
  await fs.chmod(file('ca.pem'),0o600);
  const ca=await fs.readFile(file('ca.pem')),cert=await fs.readFile(file('server.pem'));
  let posts=0, successfulPosts=0, reads=0, upstreamFailure=false;
  const server=https.createServer({key:await fs.readFile(file('server.key')),cert,
    maxHeaderSize:8192,requestTimeout:8000,headersTimeout:5000},async(req,res)=>{
    try {
      const create=req.method==='POST'&&req.url==='/$/datasets';
      const inspect=req.method==='GET'&&req.url==='/$/datasets/'+dataset;
      if ((!create&&!inspect)||req.headers.authorization!==basic('hosted-provisioner',secrets.admin))
        throw Error('Unexpected proof route or identity');
      let size=0;const chunks=[];
      for await(const chunk of req){size+=chunk.length;if(size>16384)throw Error('Oversized proof request');chunks.push(chunk);}
      const body=Buffer.concat(chunks,size);
      if(create){posts++;assert.equal(body.toString(),assembler);}else{reads++;assert.equal(size,0);}
      const reply=await fetch(UPSTREAM+req.url,{method:req.method,redirect:'manual',
        headers:{authorization:req.headers.authorization,accept:'application/json',
          ...(create?{'content-type':'text/turtle'}:{})},
        ...(create?{body}:{}),signal:AbortSignal.timeout(5000)});
      const bytes=Buffer.from(await reply.arrayBuffer());
      assert(bytes.length<=16384);
      if(create&&[200,201,204].includes(reply.status)){
        successfulPosts++;
        // Jena has acknowledged the real mutation; the client must not
        // receive that acknowledgment. Reopening the adapter cannot retry it.
        res.destroy();return;
      }
      res.writeHead(reply.status,{'content-type':reply.headers.get('content-type')||'application/octet-stream',
        'content-length':bytes.length,connection:'close'});res.end(bytes);
    }catch{upstreamFailure=true;res.destroy();}
  });
  server.maxConnections=16;
  server.on('tlsClientError',()=>{});
  const adapters=[];
  const children=[];
  const trust=operator.publicKey.export({type:'spki',format:'der'}).toString('base64');
  const openChild=async()=>{
    const child=spawn(process.execPath,[fileURLToPath(new URL('./hosted-fuseki-recovery-child.mjs',import.meta.url)),trust],
      {env:{...process.env},stdio:['ignore','ignore','ignore','ipc']});
    const exited=once(child,'exit');
    // Attach error handling immediately. A failed spawn must not leave an
    // unhandled error or unresolved IPC request.
    exited.catch(()=>{});
    const awaitMessage=async type=>{
      let timer;
      try {
        const value=await Promise.race([once(child,'message').then(([msg])=>msg),
          exited.then(()=>{throw Error('Proof child exited');}),
          new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('Proof child deadline')),20000);})]);
        assert.equal(value.type,type);return value;
      } finally {clearTimeout(timer);}
    };
    const stop=async()=>{
      if(child.exitCode===null && child.signalCode===null){child.kill('SIGKILL');await exited;}
    };
    children.push(stop);
    assert.equal((await awaitMessage('ready')).ok,true);
    return {pid:child.pid,stop,async provision(ticket){
      const pending=awaitMessage('result');
      child.send({type:'provision',ticket});
      const reply=await pending;
      if(!reply.ok){const error=Error('Proof child refused');error.code=reply.code;throw error;}
      return reply.value;
    }};
  };
  const query=async (principal,verb,body)=> {
    const response=await fetch(UPSTREAM+'/'+dataset+'/'+verb,{method:'POST',redirect:'manual',
      headers:{authorization:basic('admin',secrets.data),'X-SemappsUser':principal,
        'content-type':verb==='query'?'application/sparql-query':'application/sparql-update',
        accept:'application/sparql-results+json'},body,signal:AbortSignal.timeout(5000)});
    return {status:response.status,body:await response.text()};
  };
  const marker='<urn:paper:disposable-recovery:'+crypto.randomUUID()+'> <urn:paper:probe> true';
  const readMarker=async()=>{
    const system=await query('system','query','ASK WHERE { '+marker+' }');
    assert.equal(system.status,200);assert.equal(JSON.parse(system.body).boolean,true);
    const anon=await query('anon','query','ASK WHERE { '+marker+' }');
    assert.equal(anon.status,200);assert.equal(JSON.parse(anon.body).boolean,false);
  };
  const verifyLedger=async()=>{
    const r=await root.query('SELECT state,reservation_id,owner_webid,signed_ticket_sha256 FROM paper_dataset_admin_proof.claims WHERE dataset=$1',[dataset]);
    assert.equal(r.rowCount,1);assert.equal(r.rows[0].state,'pending');
    assert.equal(r.rows[0].reservation_id,proof.reservationId);
    assert.equal(r.rows[0].owner_webid,proof.ownerWebid);
    assert.deepEqual(r.rows[0].signed_ticket_sha256,proof.sha256);
  };
  try {
    await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,address,resolve);});
    const base=await configFor('dataset-admin');
    const payload=JSON.parse(Buffer.from(JSON.parse(base.authorization).payload,'base64url').toString());
    Object.assign(payload,{v:3,fuseki:'https://'+DOMAIN+':'+server.address().port,
      fusekiTls:{caSha256:digest(ca),certSha256:digest(cert)}});
    const bytes=Buffer.from(JSON.stringify(payload));
    const envelope=JSON.stringify({payload:bytes.toString('base64url'),
      signature:crypto.sign(null,bytes,operator.privateKey).toString('base64url')});
    const config=JSON.parse(base.config);
    Object.assign(config,{fusekiAdminPassword:secrets.admin,podDataPassword:secrets.data});
    await fs.writeFile(process.env.PAPER_HELPER_AUTHORIZATION_FILE,envelope,{mode:0o600});
    await fs.writeFile(process.env.PAPER_HELPER_CONFIG_FILE,JSON.stringify(config),{mode:0o600});
    process.env.PAPER_HELPER_TRANSPORT_FILE=file('ca.pem');
    const a=await openHostedDatasetProvisioner();adapters.push(a);
    const b=await openHostedDatasetProvisioner();adapters.push(b);
    // Disposable message authentication only. No deployed peer key or
    // network listener is inferred from this test. Real scoped SQL and
    // Fuseki transports still independently enforce the mutation authority.
    const admitted=helperConfig.loadHostedHelperConfig('dataset-admin');
    const options={secret:crypto.randomBytes(32).toString('base64url'),
      publicKey:admitted.credentials.claimIssuerPublicKey,providerOrigin:admitted.authorization.origins.provider};
    const handlers=[a,b].map(provisioner=>makeHostedDatasetProtocol({...options,provisioner,admit:admitted.assertCurrent}));
    const requests=[0,1].map(()=>createHostedDatasetRequest({...options,ticket}));
    const beforeInvalid=reads;
    await assert.rejects(handlers[0]({...requests[0],mac:'A'.repeat(43)}));
    assert.equal(reads,beforeInvalid);assert.equal(posts,0);
    const outcomes=await Promise.allSettled(handlers.map((handler,i)=>handler(requests[i])));
    assert.equal(posts,1);assert.equal(successfulPosts,1);assert.equal(upstreamFailure,false);
    assert(outcomes.some(x=>x.status==='rejected'&&x.reason?.code==='HOSTED_DATASET_RPC_RECONCILIATION_REQUIRED'));
    for(let i=0;i<outcomes.length;i++){
      const result=outcomes[i];
      if(result.status==='fulfilled'){
        assert.equal(verifyHostedDatasetResponse({...options,request:requests[i],response:result.value}).outcome,'reconcile_required');
        assert.throws(()=>verifyHostedDatasetResponse({...options,request:requests[1-i],response:result.value}));
      }
    }
    await verifyLedger();
    const written=await query('system','update','INSERT DATA { '+marker+' }');
    assert([200,204].includes(written.status));
    await readMarker();
    const denied=await fetch(UPSTREAM+'/$/datasets/'+dataset,{headers:{authorization:basic('admin',secrets.data)},
      redirect:'manual',signal:AbortSignal.timeout(5000)});
    assert([401,403].includes(denied.status));await denied.body?.cancel();
    await a.close();await b.close();
    // Real persistent storage restart; no new provisioning credential,
    // claim or SQL row. Only readback after opening fresh service pools.
    execFileSync('docker',['compose','-p','paper-hosted-fuseki','-f','pod-provider/docker-compose-fuseki-isolation.yml','restart','fuseki_isolation'],
      {env:savedEnv,stdio:'ignore',timeout:20000});
    let ready=false;
    for(let i=0;i<30;i++){
      try{const ping=await fetch(UPSTREAM+'/$/ping',{signal:AbortSignal.timeout(1000)});await ping.body?.cancel();if(ping.ok){ready=true;break;}}catch{/* bounded startup polling */}
      await sleep(300);
    }
    assert(ready,'Persistent Jena restart did not become ready');
    await readMarker();
    const restarted=await openChild();
    assert.deepEqual(await restarted.provision(ticket),{outcome:'reconcile_required',observation:'present_active'});
    const previousPid=restarted.pid;
    // Kill the actual administrator process, not merely its SQL pool.
    await restarted.stop();
    const freshProcess=await openChild();
    assert.notEqual(freshProcess.pid,previousPid);
    assert.deepEqual(await freshProcess.provision(ticket),{outcome:'reconcile_required',observation:'present_active'});
    assert.equal(posts,1);assert.equal(successfulPosts,1);
    await verifyLedger();
    const recoveredHandler=makeHostedDatasetProtocol({...options,provisioner:freshProcess,admit:admitted.assertCurrent});
    const recoveredRequest=createHostedDatasetRequest({...options,ticket});
    const recoveredResponse=await recoveredHandler(recoveredRequest);
    assert.deepEqual(verifyHostedDatasetResponse({...options,request:recoveredRequest,response:recoveredResponse}),
      {outcome:'reconcile_required',observation:'present_active'});
    assert.throws(()=>verifyHostedDatasetResponse({...options,request:requests[0],response:recoveredResponse}));
    assert.equal(posts,1);
    await proveHostedProviderChannel({channel:'dataset',directory,operator,publicKey:options.publicKey,secret:options.secret,
      openServer:openHostedDatasetAdminServer,exercise:async({client,wrongPeer,withdraw,restore})=>{
        const prior=reads;
        await assert.rejects(wrongPeer.call('provision',ticket));assert.equal(reads,prior);
        assert.deepEqual(await client.call('provision',ticket),{outcome:'reconcile_required',observation:'present_active'});
        assert.equal(posts,1);await verifyLedger();
        await withdraw();const count=reads;
        await assert.rejects(client.call('provision',ticket));assert.equal(reads,count);
        await restore();
        assert.deepEqual(await client.call('provision',ticket),{outcome:'reconcile_required',observation:'present_active'});
        assert.equal(posts,1);
      }});
    const before=reads;
    await fs.unlink(process.env.PAPER_HELPER_AUTHORIZATION_FILE);
    await assert.rejects(recoveredHandler(recoveredRequest));
    await assert.rejects(freshProcess.provision(ticket));
    assert.equal(reads,before);assert.equal(posts,1);
    // Restore the fixture's signed file for the enclosing proof cleanup.
    await fs.writeFile(process.env.PAPER_HELPER_AUTHORIZATION_FILE,envelope,{mode:0o600});
    console.log('HOSTED_FUSEKI_RECOVERY '+JSON.stringify({realPg18:true,realJena:true,privatePinnedHttps:true,
      committedAckLost:true,onePostAcrossPools:true,persistentRestart:true,webAclReadDenied:true,
      ordinaryAdminDenied:true,pendingLedgerPreserved:true,authorizationWithdrawalDenied:true,
      independentAdministratorProcessRestart:true,authenticatedDatasetMessageContract:true,
      responseReplayDenied:true,invalidMacNoStorageRead:true,providerAdminMutualTls:true,alternateProviderDenied:true,
      peerWithdrawalDenied:true,independentCreationProvenance:false,productionReleased:false}));
  }finally{
    await Promise.allSettled(children.map(stop=>stop()));
    await Promise.allSettled(adapters.map(x=>x.close()));
    server.closeAllConnections();
    await new Promise(resolve=>server.close(resolve));
  }
}
