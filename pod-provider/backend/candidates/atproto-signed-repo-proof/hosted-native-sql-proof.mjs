/** Disposable real PG18 + real pinned Jena native TLS proof.
 * No live infrastructure. The test-only lost-ack seam is after the actual
 * transport returns, not a claim that a packet was lost on the wire.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import dns from 'node:dns/promises';
import os from 'node:os';
import https from 'node:https';
import {setTimeout as sleep} from 'node:timers/promises';
import {openHostedDatasetProvisioner,openHostedDatasetClaimAuthority} from './account-reservation-authority.mjs';
import {makeHostedDatasetProvisioner,makeHostedFusekiRequest,isPrivateFusekiAddress} from './hosted-fuseki-provisioning.mjs';
import {verifyScopedDatasetClaimMaterial} from './dataset-claim-codec.mjs';
import {verifyNativeLocalEvent} from './dataset-native-local-event.mjs';
import helperConfig from '../../utils/paper-hosted-helper-config.mts';
import transportLoader from '../../utils/paper-hosted-helper-transport.mts';
import {openHostedNativePodData} from './hosted-native-pod-data.mjs';
import {fixedNativeSaiReadQuery} from './native-sai-pg-consent-attestor.mjs';
import {openHostedNativeSaiReader} from './hosted-native-sai-reader.mjs';

const DOMAIN='paper-fuseki.railway.internal';
const IMAGE='paper-fuseki-hosted-native:ci';
const hash=bytes=>crypto.createHash('sha256').update(bytes).digest('hex');
const pin=pem=>hash(new crypto.X509Certificate(pem).raw);
export async function proveHostedNativeSql({savedEnv,directory,operator,configFor,ticket,publicKey,root,continueWithNativePod,appUri}) {
  assert.equal(savedEnv.NODE_ENV,'test');
  assert.equal(savedEnv.PAPER_HOSTED_NATIVE_SQL_FIXTURE,'confirmed');
  assert(savedEnv.RUNNER_TEMP?.startsWith('/'));
  assert(directory.startsWith(savedEnv.RUNNER_TEMP+'/'));
  const id=crypto.randomBytes(8).toString('hex'),name='paper-native-sql-'+id,volume=name;
  const dir=await fs.mkdtemp(path.join(directory,'native-sql-'));
  const file=n=>path.join(dir,n);
  const admin=crypto.randomBytes(32).toString('hex'),data=crypto.randomBytes(32).toString('hex');
  const tlsPassword=crypto.randomBytes(32).toString('hex'),saiReader=crypto.randomBytes(32).toString('hex');
  const generation=crypto.randomUUID(),service=crypto.randomUUID();
  const {default:template}=await import('@semapps/triplestore/dist/templates/secure-dataset.ttl.js');
  const origin=ticket.claim.ownerWebid.slice(0,-ticket.claim.dataset.length-1);
  const material=verifyScopedDatasetClaimMaterial(ticket,publicKey,origin);
  const spki=publicKey.export({type:'spki',format:'der'});
  const saiQuery=fixedNativeSaiReadQuery(material.proof.ownerWebid,appUri);
  const scope={serviceId:service,generationId:generation,templateSha256:hash(template)};
  const openssl=(...args)=>execFileSync('openssl',args,{env:{...savedEnv,PAPER_NATIVE_TEST_P12:tlsPassword},
    stdio:'ignore',timeout:15000});
  const docker=(...args)=>execFileSync('docker',args,{env:savedEnv,encoding:'utf8',
    timeout:30000,stdio:['ignore','pipe','pipe']}).trim();
  const remove=()=>{try{docker('rm','-f',name);}catch{/* disposable cleanup */}};
  const resources=[];
  const previousEnv={...process.env};
  try {
    openssl('req','-x509','-newkey','rsa:2048','-nodes','-days','1','-keyout',file('ca.key'),'-out',file('ca.pem'),
      '-subj','/CN=Disposable native SQL CA','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign');
    openssl('req','-new','-newkey','rsa:2048','-nodes','-keyout',file('server.key'),'-out',file('server.csr'),'-subj','/CN='+DOMAIN);
    await fs.writeFile(file('server.ext'),'basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:'+DOMAIN+'\nextendedKeyUsage=serverAuth\n');
    openssl('x509','-req','-in',file('server.csr'),'-CA',file('ca.pem'),'-CAkey',file('ca.key'),'-set_serial','1',
      '-days','1','-extfile',file('server.ext'),'-out',file('server.pem'));
    openssl('pkcs12','-export','-inkey',file('server.key'),'-in',file('server.pem'),'-certfile',file('ca.pem'),
      '-out',file('server.p12'),'-passout','env:PAPER_NATIVE_TEST_P12');
    const ca=await fs.readFile(file('ca.pem')),cert=await fs.readFile(file('server.pem'));
    const bundle=(await fs.readFile(file('server.p12'))).toString('base64');
    await fs.chmod(file('ca.pem'),0o600);await fs.unlink(file('ca.key'));await fs.unlink(file('server.key'));
    const addresses=await dns.lookup(DOMAIN,{all:true});
    const local=new Set(Object.values(os.networkInterfaces()).flat().filter(x=>x&&!x.internal&&x.family==='IPv4').map(x=>x.address));
    assert(addresses.length>0&&addresses.every(x=>x.family===4&&local.has(x.address)&&isPrivateFusekiAddress(x.address)));
    const runnerIp=addresses[0].address;
    assert(addresses.every(x=>x.address===runnerIp));
    docker('volume','create',volume);
    const storageEnv={PAPER_FUSEKI_MODE:'hosted-rehearsal',PAPER_FUSEKI_GENERATION_ID:generation,
      PAPER_FUSEKI_PROVISIONER_PASSWORD:admin,PAPER_FUSEKI_DATA_PASSWORD:data,
      PAPER_FUSEKI_TLS_PASSWORD:tlsPassword,PAPER_FUSEKI_TLS_PKCS12_B64:bundle,
      PAPER_NATIVE_GATE_MODE:'hosted-native-claim-candidate',PAPER_NATIVE_PROVIDER_ORIGIN:origin,
      PAPER_NATIVE_STORAGE_SERVICE_ID:service,PAPER_NATIVE_ISSUER_SPKI_B64:spki.toString('base64'),
      PAPER_NATIVE_ISSUER_SHA256:hash(spki),PAPER_NATIVE_TEMPLATE_B64:Buffer.from(template).toString('base64'),
      PAPER_NATIVE_TEMPLATE_SHA256:scope.templateSha256,
      PAPER_NATIVE_SAI_READ_PASSWORD:saiReader,PAPER_NATIVE_SAI_READ_DATASET:material.proof.dataset,
      PAPER_NATIVE_SAI_READ_RESERVATION:material.proof.reservationId,PAPER_NATIVE_SAI_READ_QUERY_SHA256:hash(saiQuery),
      PAPER_NATIVE_SAI_READ_EXPIRES:String(Math.floor(Date.now()/1000)+590)};
    const start=()=>{
      docker('run','-d','--name',name,'--network','bridge','-p',runnerIp+':3443:3443',
        '--mount','type=volume,src='+volume+',dst=/fuseki,volume-nocopy',
        '--tmpfs','/dev/shm:rw,nosuid,nodev,noexec,size=1m,mode=1777',
        '--memory','1536m','--pids-limit','512',
        ...Object.entries(storageEnv).flatMap(([k,v])=>['-e',k+'='+v]),IMAGE);
    };
    const ready=async()=>{
      for(let i=0;i<50;i++){
        if(docker('inspect','-f','{{.State.Running}}',name)!=='true')throw Error('Native storage stopped');
        try {
          const status=await new Promise((resolve,reject)=>{
            const request=https.get({host:runnerIp,port:3443,path:'/$/ping',servername:DOMAIN,ca,
              rejectUnauthorized:true,agent:false},res=>{res.resume();res.once('end',()=>resolve(res.statusCode));});
            request.once('error',reject);request.setTimeout(1000,()=>request.destroy(Error('Readiness timeout')));
          });
          if(status===200)return;
        } catch{/* bounded startup polling */}
        await sleep(250);
      }
      throw Error('Native storage startup deadline');
    };
    start();await ready();
    const base=await configFor('dataset-admin');
    const payload=JSON.parse(Buffer.from(JSON.parse(base.authorization).payload,'base64url').toString());
    Object.assign(payload,{v:5,fuseki:'https://'+DOMAIN+':3443',
      fusekiTls:{caSha256:pin(ca),certSha256:pin(cert)},nativeStorage:scope});
    const sign=value=>{const bytes=Buffer.from(JSON.stringify(value));return JSON.stringify({
      payload:bytes.toString('base64url'),signature:crypto.sign(null,bytes,operator.privateKey).toString('base64url')});};
    const authFile=process.env.PAPER_HELPER_AUTHORIZATION_FILE,configFile=process.env.PAPER_HELPER_CONFIG_FILE;
    const write=(file,body)=>fs.writeFile(file,body,{mode:0o600});
    const envelope=sign(payload);
    const configRaw=JSON.stringify({...JSON.parse(base.config),fusekiAdminPassword:admin,podDataPassword:data});
    await write(configFile,configRaw);process.env.PAPER_HELPER_TRANSPORT_FILE=file('ca.pem');
    const currentConfig=()=>helperConfig.loadHostedHelperConfig('dataset-admin');
    const dataset=material.proof.dataset;
    const ledger=async()=>{
      const result=await root.query('SELECT state,reservation_id,owner_webid,signed_ticket_sha256,signed_ticket_payload,signed_ticket_signature FROM paper_dataset_admin_proof.claims WHERE dataset=$1',[dataset]);
      return result.rows;
    };
    // Refuse wrong role, identical IDs, bad digest, unsigned modification,
    // and template drift before consuming the real reservation.
    for(const patch of [{nativeStorage:{...scope,generationId:service}},
      {nativeStorage:{...scope,serviceId:payload.railwayServiceId}},
      {nativeStorage:{...scope,templateSha256:'not-a-digest'}},
      {role:'coordinator'},{nativeStorage:{...scope,extra:true}}]){
      await write(authFile,sign({...payload,...patch}));
      assert.throws(currentConfig);
    }
    await write(authFile,sign({...payload,nativeStorage:{...scope,templateSha256:'0'.repeat(64)}}));
    await assert.rejects(openHostedDatasetProvisioner());
    assert.deepEqual(await ledger(),[]);
    await write(authFile,envelope);
    const config=currentConfig();
    assert.deepEqual(config.authorization.nativeStorage,scope);
    const transport=transportLoader.loadHostedFusekiTransport(config);
    // Actual OS DNS and pinned TLS, not a replacement storage client.
    const request=makeHostedFusekiRequest({config,transport,template});
    const a=await openHostedDatasetClaimAuthority(),b=await openHostedDatasetClaimAuthority();
    resources.push(a,b);
    let posts=0,ackLost=0;
    const open=authority=>makeHostedDatasetProvisioner({config,authority,template,closeAuthority:authority.close,
      request:async input=>{
        if(input.assembler===undefined)return request(input);
        posts++;
        const result=await request(input);
        assert.equal(result,'acknowledged');
        ackLost++;throw Error('Disposable coordinator acknowledgment loss');
      }});
    const first=open(a),second=open(b);
    const results=await Promise.allSettled([first.provision(ticket),second.provision(ticket)]);
    assert.equal(posts,1);assert.equal(ackLost,1);
    assert(results.some(x=>x.status==='rejected'&&x.reason?.code==='HOSTED_DATASET_RECONCILIATION_REQUIRED'));
    for(const x of results)if(x.status==='fulfilled')assert.equal(x.value.outcome,'reconcile_required');
    const expectedRow={state:'pending',reservation_id:material.proof.reservationId,owner_webid:material.proof.ownerWebid,
      signed_ticket_sha256:material.proof.sha256,signed_ticket_payload:material.payload,signed_ticket_signature:material.signature};
    assert.deepEqual(await ledger(),[expectedRow]);
    assert.equal(docker('exec',name,'test','-f','/fuseki/native-intent/registered-'+material.proof.reservationId),'');
    const nativeSlot=docker('exec',name,'cat','/fuseki/native-intent/dataset-'+dataset);
    const fields=JSON.parse(nativeSlot);
    assert.deepEqual(fields,[1,'paper.dataset.creation-intent.v1',service,generation,
      material.proof.sha256.toString('hex'),hash(template.replaceAll('{dataset}',dataset)),
      material.payload.toString('base64url'),ticket.signature]);
    await first.close();await second.close();
    const journalBefore=docker('exec',name,'ls','-1','/fuseki/native-intent');
    remove();start();await ready();
    const reopened=await openHostedDatasetProvisioner();resources.push(reopened);
    assert.deepEqual(await reopened.provision(ticket),{outcome:'reconcile_required',observation:'present_active'});
    assert.equal(posts,1);assert.deepEqual(await ledger(),[expectedRow]);
    await fs.unlink(authFile);
    await assert.rejects(reopened.provision(ticket));assert.equal(posts,1);
    await write(authFile,envelope);
    assert.deepEqual(await reopened.provision(ticket),{outcome:'reconcile_required',observation:'present_active'});
    assert.equal(posts,1);
    assert.equal(docker('exec',name,'ls','-1','/fuseki/native-intent'),journalBefore);
    await reopened.close();
    // Capture the original exact local records after restart. This verifies
    // a native event/seal, not an independently administered storage commit.
    const id=material.proof.reservationId;
    const readRecord=prefix=>Buffer.from(docker('exec',name,'base64','/fuseki/native-intent/'+prefix+'-'+id),'base64');
    const expected={providerOrigin:origin,storageServiceId:service,storageGenerationId:generation,
      assemblerSha256:hash(template.replaceAll('{dataset}',dataset))};
    const localEvidence=verifyNativeLocalEvent({event:readRecord('event'),seal:readRecord('sealed'),
      registration:readRecord('registered'),ticket,issuerPublicKey:publicKey,expected});
    assert.equal(localEvidence.storageCommitIndependentlyObserved,false);
    assert.equal(localEvidence.canonicalCompletionAuthorized,false);
    console.log('HOSTED_NATIVE_SQL_DISPATCH '+JSON.stringify({realPg18:true,realJena:true,signedV5:true,
      pinnedPrivateTls:true,exactNativeScope:true,onePostAcrossPools:true,coordinatorAckLost:true,
      actualNativeIntentBound:true,persistentRestart:true,authorizationWithdrawalDenied:true,pendingLedger:true,
      independentCreationProvenance:false,productionReleased:false}));
    const evidence=Object.freeze({localEvidence,expected:Object.freeze(expected)});
    if(typeof continueWithNativePod!=='function')throw Error('Same-reservation native continuation required');
    // Retain the actual original Jena process and volume while the same
    // reservation advances. Restore provider configuration before calling
    // the continuation, never leak helper credentials into that role.
    for(const key of Object.keys(process.env))delete process.env[key];
    Object.assign(process.env,previousEnv);
    // Exact native data endpoint, using the ordinary Pod credential rather
    // than the administrator. This harness-only readiness probe is not
    // a provider-facing SPARQL capability and never accepts a query/URL.
    const probeNativePod=async(owner)=>{
      if(owner!==material.proof.ownerWebid)throw Error('Native Pod owner mismatch');
      return new Promise((resolve,reject)=>{
        let settled=false,timer;
        const finish=(error,value)=>{if(settled)return;settled=true;clearTimeout(timer);if(error)reject(Error('Native Pod readiness refused'));else resolve(value);};
        const req=https.request({host:runnerIp,port:3443,servername:DOMAIN,ca,rejectUnauthorized:true,agent:false,
          // The helper's authorization has been removed; validate the
          // pinned certificate directly with the fixture's retained CA.
          checkServerIdentity:(hostname,peer)=>{
            if(hostname!==DOMAIN||!peer.raw||pin(peer.raw)!==pin(cert))return Error('Native TLS peer mismatch');
            return undefined;
          },
          path:'/'+dataset+'/query',method:'POST',maxHeaderSize:8192,
          headers:{host:DOMAIN+':3443',authorization:'Basic '+Buffer.from('admin:'+data).toString('base64'),
            'X-SemappsUser':'system','content-type':'application/sparql-query',accept:'application/sparql-results+json',
            'accept-encoding':'identity','content-length':6,connection:'close'}},async res=>{
          try{
            if(!res.socket.authorized||pin(res.socket.getPeerCertificate().raw)!==pin(cert)||res.statusCode!==200||
              !/^application\/sparql-results\+json(?:;|$)/iu.test(res.headers['content-type']||'')||
              (res.headers['content-encoding']&&res.headers['content-encoding']!=='identity'))throw Error();
            const chunks=[];let size=0;
            for await(const chunk of res){size+=chunk.length;if(size>512)throw Error();chunks.push(chunk);}
            if(!res.complete||JSON.parse(Buffer.concat(chunks,size).toString('utf8')).boolean!==true)throw Error();
            finish(null,true);
          }catch{res.destroy();finish(Error());}
        });
        timer=setTimeout(()=>{req.destroy();finish(Error());},3000);
        req.once('error',()=>finish(Error()));
        req.once('socket',socket=>socket.once('secureConnect',()=>{
          try{
            if(!socket.authorized||pin(socket.getPeerCertificate().raw)!==pin(cert)||settled)throw Error();
            req.end('ASK {}');
          }catch{req.destroy();finish(Error());}
        }));
      });
    };
    // Separate credential, actual native store, no generic query capability.
    const saiPath='/'+dataset+'/query';
    const saiHeaders={authorization:'Basic '+Buffer.from('hosted-native-sai-reader:'+saiReader).toString('base64'),
      'content-type':'application/sparql-query','accept':'application/sparql-results+json',
      'X-SemappsUser':'system','X-Paper-Storage-Service':service,'X-Paper-Storage-Generation':generation,
      'X-Paper-Reservation':material.proof.reservationId,'accept-encoding':'identity',connection:'close'};
    const saiRequest=({route=saiPath,body=saiQuery,method='POST',headers={}}={})=>new Promise((resolve,reject)=>{
      let settled=false,timer;
      const finish=(error,value)=>{if(settled)return;settled=true;clearTimeout(timer);if(error)reject(Error('Scoped native SAI proof request failed'));else resolve(value);};
      const req=https.request({host:runnerIp,port:3443,path:route,method,servername:DOMAIN,ca,rejectUnauthorized:true,agent:false,
        headers:{...saiHeaders,'content-length':Buffer.byteLength(body),...headers}},async res=>{
        try{
          if(!res.socket.authorized||pin(res.socket.getPeerCertificate().raw)!==pin(cert))throw Error();
          const chunks=[];let size=0;
          for await(const chunk of res){size+=chunk.length;if(size>65536)throw Error();chunks.push(chunk);}
          if(!res.complete)throw Error();
          finish(null,{status:res.statusCode,headers:res.headers,body:Buffer.concat(chunks,size).toString('utf8')});
        }catch{res.destroy();finish(Error());}
      });
      timer=setTimeout(()=>{req.destroy();finish(Error());},6000);
      req.once('error',()=>finish(Error()));
      req.once('socket',socket=>socket.once('secureConnect',()=>{
        try{if(!socket.authorized||pin(socket.getPeerCertificate().raw)!==pin(cert)||settled)throw Error();req.end(body);}
        catch{req.destroy();finish(Error());}
      }));
    });
    const readSaiFixture=async()=>{
      const res=await saiRequest();
      assert.equal(res.status,200,'Scoped SAI query did not pass the native evaluator');
      assert.equal(res.headers['x-paper-storage-service'],service);
      assert.equal(res.headers['x-paper-storage-generation'],generation);
      assert.match(res.headers['content-type'],/^application\/sparql-results\+json(?:;|$)/iu);
      return JSON.parse(res.body).results.bindings;
    };
    for(const options of [{body:'ASK {}'},{body:saiQuery+' '},{route:'/claimtest-otheruser/query'},
      {route:saiPath+'?query=ASK%20%7B%7D'},{route:'/'+dataset+'/update',body:'DELETE WHERE { ?s ?p ?o }'},
      {route:'/$/datasets/'+dataset,method:'GET',body:''},{route:saiPath,method:'GET',body:''},
      {headers:{'X-Paper-Reservation':crypto.randomUUID()}},{headers:{'X-Paper-Storage-Generation':crypto.randomUUID()}},
      {headers:{'X-SemappsUser':material.proof.ownerWebid}},{headers:{'X-SemappsUser':['system','system']}}]){
      assert([400,401,403,404,405].includes((await saiRequest(options)).status),'Unexpected native reader authority');
    }
    assert.deepEqual(await readSaiFixture(),[]);
    const originalEvent=readRecord('event'),originalSeal=readRecord('sealed');
    const nativePod=Object.freeze({dataset,ownerWebId:material.proof.ownerWebid,
      storageServiceId:service,storageGenerationId:generation,storageOrigin:'https://'+DOMAIN+':3443',
      caFile:file('ca.pem'),caSha256:pin(ca),certSha256:pin(cert),
      probeNativePod,readSaiFixture,
      async withSaiReader(claim,exercise){
        // Operator signs a separate, application-bound role. The native
        // writer credential never enters this reader's configuration.
        const baseText=await fs.readFile(process.env.PAPER_STAGING_AUTHORIZATION_FILE,'utf8');
        const basePayload=JSON.parse(Buffer.from(JSON.parse(baseText).payload,'base64url'));
        const now=Math.floor(Date.now()/1000),authFile=file('native-sai-reader-auth.json'),credentialFile=file('native-sai-reader-credential.json');
        const rolePayload={v:1,mode:'hosted-native-sai-reader',role:'native-sai-reader',providerBaseSha256:hash(baseText),
          storageOrigin:'https://'+DOMAIN+':3443',storageServiceId:service,storageGenerationId:generation,
          caSha256:pin(ca),certSha256:pin(cert),credentialSha256:hash(saiReader),appUri,
          notBefore:Math.max(basePayload.notBefore,now-1),expiresAt:Math.min(basePayload.expiresAt,now+300)};
        const env={...process.env,PAPER_NATIVE_SAI_READER_AUTHORIZATION_FILE:authFile,
          PAPER_NATIVE_SAI_READER_CREDENTIAL_FILE:credentialFile,PAPER_NATIVE_SAI_READER_CA_FILE:file('ca.pem')};
        await write(authFile,sign(rolePayload));await write(credentialFile,JSON.stringify({password:saiReader}));
        // This disposable harness owns the process; expose only the same
        // three reader file paths to the real no-argument runtime factory.
        const readerKeys=['PAPER_NATIVE_SAI_READER_AUTHORIZATION_FILE','PAPER_NATIVE_SAI_READER_CREDENTIAL_FILE','PAPER_NATIVE_SAI_READER_CA_FILE'];
        const previous=Object.fromEntries(readerKeys.map(key=>[key,process.env[key]]));
        for(const key of readerKeys)process.env[key]=env[key];
        let reader;
        try{
          assert.throws(()=>openHostedNativeSaiReader({appClientId:appUri+'/other',env}));
          await write(authFile,sign({...rolePayload,appUri:'https://other.invalid/app'}));
          assert.throws(()=>openHostedNativeSaiReader({appClientId:'https://other.invalid/app',env}));
          await write(authFile,sign(rolePayload));
          reader=openHostedNativeSaiReader({appClientId:appUri,env});
          const scope={dataset,ownerWebId:material.proof.ownerWebid,reservationId:material.proof.reservationId,
            operationId:crypto.randomUUID(),registrationUri:material.proof.ownerWebid+'/data/fixture-sai-registration',
            storageServiceId:service,storageGenerationId:generation,query:saiQuery,
            assertCurrent:()=>claim.currentStorage({reservationId:material.proof.reservationId,ownerWebId:material.proof.ownerWebid,
              storageServiceId:service,storageGenerationId:generation})};
          return await exercise(reader,Object.freeze(scope),async()=>write(authFile,sign({...rolePayload,expiresAt:now-1})));
        }finally{
          for(const key of readerKeys){if(previous[key]===undefined)delete process.env[key];else process.env[key]=previous[key];}
          await reader?.close();await fs.rm(credentialFile,{force:true});await fs.rm(authFile,{force:true});
        }
      },
      async withDataScope(claim,exercise,patch={}){
        // Harness signs a data-only grant against the actual provider
        // document. The password and operator key never leave this closure.
        const baseText=await fs.readFile(process.env.PAPER_STAGING_AUTHORIZATION_FILE,'utf8');
        const basePayload=JSON.parse(Buffer.from(JSON.parse(baseText).payload,'base64url'));
        const now=Math.floor(Date.now()/1000);
        const dataAuth=file('native-data-auth.json'),dataCredential=file('native-data-credential.json');
        const rolePayload={v:1,mode:'hosted-native-pod-data',role:'native-pod-data',providerBaseSha256:hash(baseText),
          storageOrigin:'https://'+DOMAIN+':3443',storageServiceId:service,storageGenerationId:generation,
          caSha256:pin(ca),certSha256:pin(cert),credentialSha256:hash(data),notBefore:Math.max(basePayload.notBefore,now-1),
          expiresAt:Math.min(basePayload.expiresAt,now+300),...patch};
        const env={...process.env,PAPER_NATIVE_POD_AUTHORIZATION_FILE:dataAuth,
          PAPER_NATIVE_POD_CREDENTIAL_FILE:dataCredential,PAPER_NATIVE_POD_CA_FILE:file('ca.pem')};
        const authText=sign(rolePayload);
        await write(dataAuth,authText);await write(dataCredential,JSON.stringify({password:data}));
        let access;
        try{
          access=openHostedNativePodData({claim,env});
          return await exercise(access,async()=>{await write(dataAuth,sign({...rolePayload,storageGenerationId:crypto.randomUUID()}));},
            ()=>write(dataAuth,authText));
        }finally{await access?.close();}
      },
      async assertOriginalVolume(){
        assert.equal(docker('inspect','-f','{{.State.Running}}',name),'true');
        assert.equal(docker('exec',name,'ls','-1','/fuseki/native-intent'),journalBefore);
        assert.deepEqual(readRecord('event'),originalEvent);
        assert.deepEqual(readRecord('sealed'),originalSeal);
      }});
    await nativePod.assertOriginalVolume();
    assert.equal(await nativePod.probeNativePod(nativePod.ownerWebId),true);
    await assert.rejects(nativePod.probeNativePod(origin+'/claimtest-otheruser'));
    await continueWithNativePod(evidence,nativePod);
    await nativePod.assertOriginalVolume();
    console.log('HOSTED_NATIVE_POD_CONTINUITY originalVolume=true exactCreationEvent=true exactSeal=true sameReservation=true retainedThroughEnrollment=true actualNativePodQuery=true productionReleased=false');
    return evidence;
  } finally {
    await Promise.allSettled(resources.map(r=>r.close()));
    remove();try{docker('volume','rm',volume);}catch{/* disposable cleanup */}
    await fs.rm(dir,{recursive:true,force:true});
    for(const key of Object.keys(process.env))delete process.env[key];
    Object.assign(process.env,previousEnv);
  }
}
