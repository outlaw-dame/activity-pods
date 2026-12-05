// Disposable actual container acceptance. Never uses operator secrets.
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import https from 'node:https';
import tls from 'node:tls';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {setTimeout as sleep} from 'node:timers/promises';
import transportLoader from '../utils/paper-hosted-helper-transport.js';
import {makeHostedFusekiRequest} from '../candidates/atproto-signed-repo-proof/hosted-fuseki-provisioning.mjs';
const image='paper-fuseki-hosted:ci',name='paper-hosted-role-proof',volume='paper-hosted-role-volume';
const admin=crypto.randomBytes(32).toString('hex'),data=crypto.randomBytes(32).toString('hex');
const generation=crypto.randomUUID(),dataset='claimtest-'+crypto.randomBytes(6).toString('hex');
const domain='paper-fuseki.railway.internal';
const tlsPassword=crypto.randomBytes(32).toString('hex');
const tlsDir=fs.mkdtempSync(path.join(os.tmpdir(),'paper-fuseki-tls-'));
const file=n=>path.join(tlsDir,n);
const openssl=(...args)=>execFileSync('openssl',args,{stdio:'ignore',timeout:15000,
  env:{...process.env,PAPER_FIXTURE_P12_PASSWORD:tlsPassword}});
openssl('req','-x509','-newkey','rsa:2048','-nodes','-days','1','-keyout',file('ca.key'),'-out',file('ca.pem'),
  '-subj','/CN=Disposable Fuseki TLS CA','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign');
openssl('req','-new','-newkey','rsa:2048','-nodes','-keyout',file('server.key'),'-out',file('server.csr'),'-subj','/CN='+domain);
fs.writeFileSync(file('server.ext'),'basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:'+domain+'\nextendedKeyUsage=serverAuth\n');
openssl('x509','-req','-in',file('server.csr'),'-CA',file('ca.pem'),'-CAkey',file('ca.key'),'-set_serial','1',
  '-days','1','-extfile',file('server.ext'),'-out',file('server.pem'));
openssl('pkcs12','-export','-inkey',file('server.key'),'-in',file('server.pem'),'-certfile',file('ca.pem'),
  '-out',file('server.p12'),'-passout','env:PAPER_FIXTURE_P12_PASSWORD');
const ca=fs.readFileSync(file('ca.pem')),cert=fs.readFileSync(file('server.pem'));
const pin=crypto.createHash('sha256').update(new crypto.X509Certificate(cert).raw).digest('hex');
const bundle=fs.readFileSync(file('server.p12')).toString('base64');
fs.unlinkSync(file('ca.key'));fs.unlinkSync(file('server.key'));fs.chmodSync(file('ca.pem'),0o600);
const {default:template}=await import('@semapps/triplestore/dist/templates/secure-dataset.ttl.js');
const docker=(...args)=>execFileSync('docker',args,{encoding:'utf8',timeout:30000,stdio:['ignore','pipe','pipe']}).trim();
const remove=()=>{try{docker('rm','-f',name);}catch{/* disposable cleanup */}};
const baseEnv={PAPER_FUSEKI_MODE:'hosted-rehearsal',PAPER_FUSEKI_GENERATION_ID:generation,
  PAPER_FUSEKI_PROVISIONER_PASSWORD:admin,PAPER_FUSEKI_DATA_PASSWORD:data,
  PAPER_FUSEKI_TLS_PASSWORD:tlsPassword,PAPER_FUSEKI_TLS_PKCS12_B64:bundle};
function start(overrides={}){
  const env={...baseEnv,...overrides};
  docker('run','-d','--name',name,'--network','bridge','-p','127.0.0.1::3443',
    '--mount','type=volume,src='+volume+',dst=/fuseki,volume-nocopy',
    '--tmpfs','/dev/shm:rw,nosuid,nodev,noexec,size=1m,mode=1777',
    '--memory','1536m','--pids-limit','512',
    ...Object.entries(env).flatMap(([k,v])=>['-e',k+'='+v]),image);
}
async function ready(){
  const port=docker('port',name,'3443/tcp').split(':').pop();
  const url='https://127.0.0.1:'+port;
  for(let i=0;i<60;i++){
    try{if((await req(url,'/$/ping')).status===200)return url;}catch{/* bounded readiness retry */}
    if(docker('inspect','-f','{{.State.Running}}',name)!=='true')throw Error('Storage stopped before ready');
    await sleep(500);
  }
  throw Error('Storage readiness deadline');
}
const basic=(u,p)=>'Basic '+Buffer.from(u+':'+p).toString('base64');
async function req(url,route,{credential,method='GET',type,body,principal,tlsOverrides={}}={}){
  const target=new URL(url);
  return new Promise((resolve,reject)=>{
    const request=https.request({host:target.hostname,port:Number(target.port),path:route,method,agent:false,
      ca,servername:domain,minVersion:'TLSv1.2',rejectUnauthorized:true,
      checkServerIdentity(host,peer){
        const error=tls.checkServerIdentity(domain,peer);
        if(error)return error;
        if(host!==domain||crypto.createHash('sha256').update(peer.raw).digest('hex')!==pin)
          return Error('Pinned peer mismatch');
      },...tlsOverrides,
      headers:{...(credential?{authorization:credential}:{}),...(type?{'content-type':type}:{}),
        ...(principal?{'X-SemappsUser':principal}:{}),accept:'application/sparql-results+json, application/json'}},res=>{
      const parts=[];let size=0;
      res.on('data',chunk=>{size+=chunk.length;if(size>16384){request.destroy(Error('Oversized proof response'));return;}parts.push(chunk);});
      res.once('error',reject);
      res.once('end',()=>resolve({status:res.statusCode,body:Buffer.concat(parts).toString('utf8')}));
    });
    request.once('error',reject);
    request.setTimeout(5000,()=>request.destroy(Error('Proof request deadline')));
    request.end(body);
  });
}
const a=basic('hosted-provisioner',admin),d=basic('admin',data);
const denied=r=>assert([401,403,404].includes(r.status),'Expected access denial: '+r.status);
const marker='<urn:paper:isolated:'+crypto.randomUUID()+'> <urn:paper:proof> true';
const query=(url,credential,principal)=>req(url,'/'+dataset+'/query',{credential,principal,method:'POST',
  type:'application/sparql-query',body:'ASK WHERE { '+marker+' }'});
async function verify(url,credential=d){
  assert.equal((await req(url,'/$/ping')).status,200);
  for(const path of ['/$/status','/$/datasets','/$/datasets/'+dataset,'/$/server','/$/stats',
    '/%24/datasets','/$/datasets/'+dataset+'/','/'+dataset,'/'+dataset+'/data',
    '/'+dataset+'/get','/settings/query','/protected-proof/query']){
    denied(await req(url,path,{credential}));
  }
  denied(await req(url,'/$/datasets',{credential,method:'POST',type:'text/turtle',body:template.replaceAll('{dataset}',dataset)}));
  denied(await req(url,'/$/datasets/'+dataset,{credential,method:'DELETE'}));
  denied(await req(url,'/'+dataset+'/query',{method:'POST',type:'application/sparql-query',body:'ASK {}'}));
  const sys=await query(url,credential,'system'),anon=await query(url,credential,'anon');
  assert.equal(sys.status,200);assert.equal(JSON.parse(sys.body).boolean,true);
  assert.equal(anon.status,200);assert.equal(JSON.parse(anon.body).boolean,false);
}
try{
  docker('volume','create',volume);
  start();let url=await ready();
  await assert.rejects(req(url,'/$/ping',{tlsOverrides:{ca:undefined}}));
  await assert.rejects(req(url,'/$/ping',{tlsOverrides:{servername:'wrong.railway.internal'}}));
  await assert.rejects(req(url,'/$/ping',{tlsOverrides:{checkServerIdentity:()=>Error('Wrong certificate pin')}}));
  await assert.rejects(fetch(url.replace('https:','http:')+'/$/ping',{signal:AbortSignal.timeout(2000)}));
  // There is no additional plaintext listener, even inside the container.
  assert.throws(()=>docker('exec',name,'wget','-q','-T','2','-O','/dev/null','http://127.0.0.1:3030/$/ping'));
  assert.equal(docker('exec',name,'stat','-c','%a','/dev/shm/paper-fuseki/server.p12'),'600');
  // Reuse the existing real storage transport and private resolver in the
  // actual native TLS proof. Only the outer signed config and private DNS
  // are synthetic fixture inputs; no replacement TLS or HTTP client.
  const address=docker('inspect','-f','{{(index .NetworkSettings.Networks "bridge").IPAddress}}',name);
  const config={authorization:{role:'dataset-admin',fuseki:'https://'+domain+':3443',
    fusekiTls:{caSha256:crypto.createHash('sha256').update(new crypto.X509Certificate(ca).raw).digest('hex'),certSha256:pin}},
    credentials:{fusekiAdminUsername:'hosted-provisioner',fusekiAdminPassword:admin},assertCurrent(){return true;}};
  const transport=transportLoader.loadHostedFusekiTransport(config,{PAPER_HELPER_TRANSPORT_FILE:file('ca.pem')});
  const lookup=async()=>[{address,family:4}];
  const storage=makeHostedFusekiRequest({config,transport,lookup});
  const assertClaimCurrent=async()=>true;
  assert.equal(await storage({dataset,assertClaimCurrent}),'not_found');
  assert.equal(await storage({dataset,assembler:template.replaceAll('{dataset}',dataset),assertClaimCurrent}),'acknowledged');
  assert.equal(await storage({dataset,assertClaimCurrent}),'present_active');
  const wrong={...config,authorization:{...config.authorization,fusekiTls:{...config.authorization.fusekiTls,certSha256:'0'.repeat(64)}}};
  const wrongTransport=transportLoader.loadHostedFusekiTransport(wrong,{PAPER_HELPER_TRANSPORT_FILE:file('ca.pem')});
  await assert.rejects(makeHostedFusekiRequest({config:wrong,transport:wrongTransport,lookup})({dataset,assertClaimCurrent}));
  const write=await req(url,'/'+dataset+'/update',{credential:d,method:'POST',type:'application/sparql-update',
    principal:'system',body:'INSERT DATA { '+marker+' }'});
  assert([200,204].includes(write.status));
  await verify(url);
  assert.equal((await req(url,'/$/datasets/'+dataset,{credential:a})).status,200);
  // Secret file is on tmpfs, not a regular persistent volume file.
  assert.equal(docker('exec',name,'readlink','/fuseki/shiro.ini'),'/dev/shm/paper-fuseki/shiro.ini');
  assert.equal(docker('exec',name,'stat','-c','%a','/dev/shm/paper-fuseki/shiro.ini'),'600');
  remove();
  const replacement=crypto.randomBytes(32).toString('hex');
  start({PAPER_FUSEKI_DATA_PASSWORD:replacement});url=await ready();
  denied(await query(url,d,'system'));
  await verify(url,basic('admin',replacement));
  remove();
  for(const overrides of [{PAPER_FUSEKI_GENERATION_ID:crypto.randomUUID()},
    {PAPER_FUSEKI_PROVISIONER_PASSWORD:data},{ADMIN_PASSWORD:admin},{PAPER_FUSEKI_DATA_PASSWORD:'bad, admins'},
    {PAPER_FUSEKI_TLS_PKCS12_B64:'invalid'},{PAPER_FUSEKI_TLS_PASSWORD:data},{JVM_ARGS:'-Xmx64m'},
    {JAVA_TOOL_OPTIONS:'-Dtest=true'}]){
    start(overrides);
    assert.equal(docker('wait',name),'64');remove();
  }
  console.log('HOSTED_FUSEKI_ROLE_IMAGE realJena=true separateAdminData=true ordinaryAdminDenied=true persistentRestart=true credentialRotation=true generationMismatchDenied=true nativeTls=true actualHostedTransport=true hostnameAndPinDenied=true plaintextDenied=true storageNativeCreationProvenance=false productionReleased=false');
}finally{
  remove();try{docker('volume','rm',volume);}catch{/* runner cleanup */}
  fs.rmSync(tlsDir,{recursive:true,force:true});
}
