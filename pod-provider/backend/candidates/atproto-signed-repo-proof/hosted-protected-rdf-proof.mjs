/** Disposable same-reservation protected Jena proof. Real signed genesis,
 * private TLS, separate role credentials, typed RDF and restart. The PG
 * lease/ACK use actual scoped SQL; native SAI evidence and DID are fixtures.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import dns from 'node:dns/promises';
import https from 'node:https';
import {execFileSync} from 'node:child_process';
import {setTimeout as sleep} from 'node:timers/promises';
import {openHostedProtectedRdf} from './hosted-protected-rdf-runtime.mjs';
import {isPrivateAddress} from './hosted-private-resolver.mjs';

const domain='paper-protected-rdf.railway.internal',port=3444;
const hash=v=>crypto.createHash('sha256').update(v).digest('hex');
const pin=v=>hash(new crypto.X509Certificate(v).raw);
export async function proveHostedProtectedRdf({directory,operator,savedEnv,scope,authority}){
  assert.equal(savedEnv.PAPER_HOSTED_NATIVE_SQL_FIXTURE,'confirmed');
  assert.equal(savedEnv.NODE_ENV,'test');
  assert.equal(typeof authority?.projectorCurrent,'function');assert.equal(typeof authority?.attestorCurrent,'function');assert.equal(typeof authority?.project,'function');assert.equal(typeof authority?.attest,'function');
  assert(directory.startsWith(savedEnv.RUNNER_TEMP+'/'));
  const dir=await fs.mkdtemp(path.join(directory,'protected-rdf-')),file=n=>path.join(dir,n);
  const name='paper-protected-'+crypto.randomBytes(8).toString('hex'),volume=name;
  const projector=crypto.randomBytes(32).toString('hex'),attestor=crypto.randomBytes(32).toString('hex');
  const password=crypto.randomBytes(32).toString('hex'),generation=crypto.randomUUID(),service=crypto.randomUUID();
  const docker=(...args)=>execFileSync('docker',args,{env:savedEnv,encoding:'utf8',
    timeout:30000,stdio:['ignore','pipe','pipe']}).trim();
  const remove=()=>{try{docker('rm','-f',name);}catch{/* disposable cleanup */}};
  const ssl=(...args)=>execFileSync('openssl',args,{env:{...savedEnv,PAPER_PROTECTED_P12:password},stdio:'ignore',timeout:15000});
  const resources=[];
  try{
    ssl('req','-x509','-newkey','rsa:2048','-nodes','-days','1','-keyout',file('ca.key'),'-out',file('ca.pem'),
      '-subj','/CN=Disposable protected RDF CA','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign');
    ssl('req','-new','-newkey','rsa:2048','-nodes','-keyout',file('server.key'),'-out',file('server.csr'),'-subj','/CN='+domain);
    await fs.writeFile(file('ext'),'basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:'+domain+'\nextendedKeyUsage=serverAuth\n');
    ssl('x509','-req','-in',file('server.csr'),'-CA',file('ca.pem'),'-CAkey',file('ca.key'),'-set_serial','1',
      '-days','1','-extfile',file('ext'),'-out',file('server.pem'));
    ssl('pkcs12','-export','-inkey',file('server.key'),'-in',file('server.pem'),'-certfile',file('ca.pem'),
      '-out',file('server.p12'),'-passout','env:PAPER_PROTECTED_P12');
    const ca=await fs.readFile(file('ca.pem')),cert=await fs.readFile(file('server.pem'));
    await fs.chmod(file('ca.pem'),0o600);await fs.unlink(file('ca.key'));await fs.unlink(file('server.key'));
    const addresses=await dns.lookup(domain,{all:true});
    const local=new Set(Object.values(os.networkInterfaces()).flat().filter(x=>x&&!x.internal&&x.family==='IPv4').map(x=>x.address));
    assert(addresses.length>0&&addresses.every(x=>x.family===4&&local.has(x.address)&&isPrivateAddress(x.address)));
    const ip=addresses[0].address;assert(addresses.every(x=>x.address===ip));
    docker('volume','create',volume);
    const env={PAPER_FUSEKI_MODE:'hosted-protected-rdf-rehearsal',PAPER_FUSEKI_GENERATION_ID:generation,
      PAPER_FUSEKI_PROJECTOR_PASSWORD:projector,PAPER_FUSEKI_ATTESTOR_PASSWORD:attestor,
      PAPER_FUSEKI_TLS_PASSWORD:password,PAPER_FUSEKI_TLS_PKCS12_B64:(await fs.readFile(file('server.p12'))).toString('base64')};
    const start=(overrides={})=>docker('run','-d','--name',name,'--network','bridge','-p',ip+':'+port+':3443',
      '--mount','type=volume,src='+volume+',dst=/fuseki,volume-nocopy',
      '--tmpfs','/dev/shm:rw,nosuid,nodev,noexec,size=1m,mode=1777','--memory','1536m','--pids-limit','512',
      ...Object.entries({...env,...overrides}).flatMap(([k,v])=>['-e',k+'='+v]),'paper-fuseki-hosted:ci');
    const basic=(u,p)=>'Basic '+Buffer.from(u+':'+p).toString('base64');
    const raw=(route,{method='GET',credential,type,body}={})=>new Promise((resolve,reject)=>{
      const request=https.request({host:ip,port,servername:domain,ca,rejectUnauthorized:true,agent:false,
        path:route,method,headers:{...(credential?{authorization:credential}:{}),...(type?{'content-type':type}:{}),
          'X-SemappsUser':'system'}},res=>{res.resume();res.once('end',()=>resolve(res.statusCode));});
      request.once('error',reject);request.setTimeout(3000,()=>request.destroy(Error('Proof request timeout')));request.end(body);
    });
    const ready=async()=>{
      for(let i=0;i<50;i++){
        if(docker('inspect','-f','{{.State.Running}}',name)!=='true'){
          const exit=docker('inspect','-f','{{.State.ExitCode}}',name);
          let diagnostic=docker('logs','--tail','20',name);
          for(const secret of [projector,attestor,password,env.PAPER_FUSEKI_TLS_PKCS12_B64])diagnostic=diagnostic.replaceAll(secret,'[redacted]');
          throw Error('Protected RDF storage stopped ('+exit+'): '+diagnostic.slice(-2000));
        }
        try{if(await raw('/$/ping')===200)return;}catch{/* bounded readiness polling */}
        await sleep(250);
      }throw Error('Protected RDF startup deadline');
    };
    start();await ready();
    const base=await fs.readFile(process.env.PAPER_STAGING_AUTHORIZATION_FILE,'utf8');
    const basePayload=JSON.parse(Buffer.from(JSON.parse(base).payload,'base64url'));
    const now=Math.floor(Date.now()/1000);
    const sign=p=>{const bytes=Buffer.from(JSON.stringify(p));return JSON.stringify({payload:bytes.toString('base64url'),
      signature:crypto.sign(null,bytes,operator.privateKey).toString('base64url')});};
    const roleEnv={};
    const configs={};
    for(const [role,secret] of [['projector',projector],['attestor',attestor]]){
      const payload={v:1,mode:'hosted-protected-rdf',role,providerBaseSha256:hash(base),
        storageOrigin:'https://'+domain+':'+port,storageServiceId:service,storageGenerationId:generation,
        caSha256:pin(ca),certSha256:pin(cert),credentialSha256:hash(secret),
        notBefore:now-1,expiresAt:Math.min(basePayload.expiresAt,now+300)};
      configs[role]=payload;
      const authorizationFile=file(role+'-auth.json'),credentialFile=file(role+'-credential.json');
      await fs.writeFile(authorizationFile,sign(payload),{mode:0o600});
      await fs.writeFile(credentialFile,JSON.stringify({password:secret}),{mode:0o600});
      roleEnv[role]={...process.env,PAPER_PROTECTED_RDF_AUTHORIZATION_FILE:authorizationFile,
        PAPER_PROTECTED_RDF_CREDENTIAL_FILE:credentialFile,PAPER_PROTECTED_RDF_CA_FILE:file('ca.pem')};
    }
    // Both principals recheck the actual restricted PG lease and current
    // independently attested consent before and after every network call.
    let allowed=true;
    const current=role=>async p=>allowed&&await authority[role+'Current'](p)===true;
    const open=role=>openHostedProtectedRdf({role,assertScopeCurrent:current(role),env:roleEnv[role]});
    const writer=open('projector'),reader=open('attestor');resources.push(writer,reader);
    assert.throws(()=>openHostedProtectedRdf({role:'projector',assertScopeCurrent:current('projector'),env:roleEnv.attestor}));
    assert.equal(reader.projectGenesis,undefined);
    const p={...scope};
    await assert.rejects(reader.verifyGenesis(p));
    // Withdraw admission at the post-handshake check. No initializer may
    // have reached the store, even though DNS and initial admission passed.
    let dispatchChecks=0;
    const revokedWriter=openHostedProtectedRdf({role:'projector',env:roleEnv.projector,
      assertScopeCurrent:async input=>++dispatchChecks<3&&await authority.projectorCurrent(input)===true});
    resources.push(revokedWriter);
    await assert.rejects(revokedWriter.projectGenesis(p));
    assert.equal(dispatchChecks,3);
    const absent=await new Promise((resolve,reject)=>{
      const body='ASK { <urn:paper:bootstrap:'+p.did+'> ?p ?o }';
      const request=https.request({host:ip,port,servername:domain,ca,rejectUnauthorized:true,agent:false,
        path:'/protected-proof/query',method:'POST',headers:{authorization:basic('hosted-attestor',attestor),
          'content-type':'application/sparql-query',accept:'application/sparql-results+json',
          'content-length':Buffer.byteLength(body)}},res=>{
        let data='';res.setEncoding('utf8');res.on('data',chunk=>{
          data+=chunk;if(data.length>16384)res.destroy(Error('Oversized proof response'));
        });res.once('error',reject);res.once('end',()=>{
          try{assert.equal(res.statusCode,200);assert.equal(res.complete,true);resolve(JSON.parse(data).boolean);}
          catch(error){reject(error);}
        });
      });request.once('error',reject);request.setTimeout(3000,()=>request.destroy(Error('Proof request timeout')));request.end(body);
    });
    assert.equal(absent,false);
    const openForWorker=role=>options=>{
      assert.equal(options.role,role);
      return openHostedProtectedRdf({...options,env:roleEnv[role]});
    };
    assert.equal((await authority.project(openForWorker('projector'))).outcome,'projection_dispatched');
    const receipt=await reader.verifyGenesis(p);assert.match(receipt.rdfSha256,/^[a-f0-9]{64}$/u);
    // Wrong/stale epochs cannot reach Jena through the real SQL lease.
    const stale={...p,leaseEpoch:String(BigInt(p.leaseEpoch)+1n)};
    await assert.rejects(writer.projectGenesis(stale));
    await assert.rejects(reader.verifyGenesis(stale));
    assert.deepEqual(await reader.verifyGenesis(p),receipt);
    const ask='ASK { ?s ?p ?o }',update='DELETE WHERE { ?s ?p ?o }';
    const denied=status=>assert([401,403,404,405].includes(status),'Unexpected protected storage access: '+status);
    for(const credential of [undefined,basic('admin',projector),basic('hosted-provisioner',projector),basic('hosted-attestor',projector)]){
      denied(await raw('/protected-proof/query',{method:'POST',type:'application/sparql-query',body:ask,credential}));
    }
    denied(await raw('/protected-proof/update',{method:'POST',type:'application/sparql-update',body:update,credential:basic('hosted-attestor',attestor)}));
    for(const route of ['/$/datasets','/$/server','/protected-proof','/protected-proof/data','/protected-proof/sparql','/claimtest-otheruser/query'])
      denied(await raw(route,{credential:basic('hosted-projector',projector)}));
    assert.deepEqual(await reader.verifyGenesis(p),receipt);
    allowed=false;await assert.rejects(writer.projectGenesis(p));await assert.rejects(reader.verifyGenesis(p));allowed=true;
    const authPath=roleEnv.attestor.PAPER_PROTECTED_RDF_AUTHORIZATION_FILE;
    await fs.writeFile(authPath,sign({...configs.attestor,certSha256:'0'.repeat(64)}),{mode:0o600});
    await assert.rejects(reader.verifyGenesis(p));
    const wrong=open('attestor');resources.push(wrong);await assert.rejects(wrong.verifyGenesis(p));
    await fs.writeFile(authPath,sign(configs.attestor),{mode:0o600});
    assert.deepEqual(await reader.verifyGenesis(p),receipt);
    remove();start();await ready();
    assert.deepEqual(await reader.verifyGenesis(p),receipt);
    const attested=await authority.attest(openForWorker('attestor'));
    assert.equal(attested.outcome,'projection_attested');assert.equal(attested.rdfSha256,receipt.rdfSha256);
    assert.equal(attested.leaseEpoch,p.leaseEpoch);
    await assert.rejects(writer.projectGenesis(p));await assert.rejects(reader.verifyGenesis(p));
    remove();start({PAPER_FUSEKI_GENERATION_ID:crypto.randomUUID()});assert.equal(docker('wait',name),'64');
    remove();
    docker('run','--rm','--network','none','--mount','type=volume,src='+volume+',dst=/fuseki,volume-nocopy',
      '--entrypoint','/bin/sh','paper-fuseki-hosted:ci','-ec','printf "# altered\\n" >> /fuseki/config.ttl');
    start();assert.equal(docker('wait',name),'64');remove();
    console.log('HOSTED_PROTECTED_RDF_RUNTIME realJena=true pinnedTls=true actualSignedGenesis=true separateReaderWriter=true ordinaryAndAdminDenied=true staleFenceDenied=true persistentRestart=true authorizationWithdrawalDenied=true preDispatchWithdrawalNoWrite=true generationMismatchDenied=true restrictedLeaseAndAck=true syntheticNativeSaiAndDid=true productionReleased=false');
    return {receipt,leaseEpoch:p.leaseEpoch};
  }finally{
    for(const resource of resources)await resource.close();
    remove();try{docker('volume','rm',volume);}catch{/* runner cleanup */}
    await fs.rm(dir,{recursive:true,force:true});
  }
}
