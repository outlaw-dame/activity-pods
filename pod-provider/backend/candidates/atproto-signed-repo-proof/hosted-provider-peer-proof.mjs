/** Disposable two-endpoint signed mTLS proof. No private operator key or
 * privileged helper configuration enters the provider subprocess.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import {execFileSync,spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {once} from 'node:events';

const hash=bytes=>crypto.createHash('sha256').update(bytes).digest('hex');
const pin=pem=>hash(new crypto.X509Certificate(pem).raw);
const write=(file,body)=>fs.writeFile(file,body,{mode:0o600});
export async function proveHostedProviderChannel({channel,directory,operator,publicKey,secret,openServer,exercise}){
  const role=channel==='coordinator'?'coordinator':'dataset-admin';
  const saved={...process.env};
  assert.equal(saved.PAPER_RELEASE_MODE,'hosted-staging-helper');
  assert.equal(saved.RAILWAY_PRIVATE_DOMAIN,'paper-'+role+'.railway.internal');
  const dir=await fs.mkdtemp(path.join(directory,'peer-'+channel+'-'));
  const file=name=>path.join(dir,name);
  const helperBase=await fs.readFile(saved.PAPER_HELPER_AUTHORIZATION_FILE,'utf8');
  const base=JSON.parse(Buffer.from(JSON.parse(helperBase).payload,'base64url').toString());
  const sign=value=>{const bytes=Buffer.from(JSON.stringify(value));return JSON.stringify({
    payload:bytes.toString('base64url'),signature:crypto.sign(null,bytes,operator.privateKey).toString('base64url')});};
  const providerDomain='paper-provider.railway.internal',providerService=crypto.randomUUID();
  const providerBase=sign({v:2,mode:'hosted-staging',railwayProjectId:base.railwayProjectId,
    railwayEnvironmentId:base.railwayEnvironmentId,origins:base.origins,postgres:base.postgres,
    fuseki:base.fuseki.replace(/^https:/,'http:'),postgresCaSha256:base.postgresCaSha256,
    notBefore:base.notBefore,expiresAt:base.expiresAt});
  await write(file('provider-base.json'),providerBase);
  const openssl=args=>execFileSync('openssl',args,{env:{PATH:'/usr/bin:/bin'},stdio:'ignore',timeout:10000});
  openssl(['req','-x509','-newkey','ed25519','-nodes','-days','1','-subj','/CN=Disposable peer CA',
    '-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign',
    '-keyout',file('ca.key'),'-out',file('ca.pem')]);
  const caPem=await fs.readFile(file('ca.pem'),'utf8');
  async function leaf(name,domain,usage,serial){
    openssl(['req','-new','-newkey','ed25519','-nodes','-subj','/CN='+domain,'-keyout',file(name+'.key'),'-out',file(name+'.csr')]);
    await write(file(name+'.ext'),'basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:'+domain+'\nextendedKeyUsage='+usage+'\n');
    openssl(['x509','-req','-in',file(name+'.csr'),'-CA',file('ca.pem'),'-CAkey',file('ca.key'),
      '-set_serial',String(serial),'-days','1','-extfile',file(name+'.ext'),'-out',file(name+'.pem')]);
    return {certPem:await fs.readFile(file(name+'.pem'),'utf8'),keyPem:await fs.readFile(file(name+'.key'),'utf8')};
  }
  const helper=await leaf('helper',base.privateDomain,'serverAuth',1);
  const provider=await leaf('provider',providerDomain,'clientAuth',2);
  const alternate=await leaf('alternate',providerDomain,'clientAuth',3);
  await fs.unlink(file('ca.key'));
  const current=Math.floor(Date.now()/1000);
  const link={v:1,mode:'hosted-staging-peer',channel,projectId:base.railwayProjectId,environmentId:base.railwayEnvironmentId,
    providerOrigin:base.origins.provider,provider:{role:'provider',serviceId:providerService,domain:providerDomain,
      certSha256:pin(provider.certPem),baseSha256:hash(providerBase)},
    helper:{role,serviceId:base.railwayServiceId,domain:base.privateDomain,certSha256:pin(helper.certPem),baseSha256:hash(helperBase)},
    caSha256:pin(caPem),claimIssuerKeySha256:base.claimIssuerKeySha256,
    macSha256:hash(Buffer.from(secret,'base64url')),notBefore:current,expiresAt:Math.min(base.expiresAt,current+300)};
  const authorization=sign(link);
  const common={caPem,macKey:secret,claimIssuerPublicKeyPem:publicKey.export({type:'spki',format:'pem'})};
  const helperFile=file('helper-channel.json'),providerFile=file('provider-channel.json'),altFile=file('alternate-channel.json');
  const helperContents=JSON.stringify({...common,...helper,authorization});
  await write(helperFile,helperContents);
  await write(providerFile,JSON.stringify({...common,...provider,authorization}));
  await write(altFile,JSON.stringify({...common,...alternate,authorization:sign({...link,provider:{...link.provider,certSha256:pin(alternate.certPem)}})}));
  const env={NODE_ENV:'production',PAPER_RELEASE_MODE:'hosted-staging',
    PAPER_STAGING_AUTHORIZATION_FILE:file('provider-base.json'),RAILWAY_PROJECT_ID:base.railwayProjectId,
    RAILWAY_ENVIRONMENT_ID:base.railwayEnvironmentId,RAILWAY_SERVICE_ID:providerService,RAILWAY_PRIVATE_DOMAIN:providerDomain,
    SEMAPPS_HOME_URL:base.origins.provider+'/',SEMAPPS_FRONTEND_URL:base.origins.frontend+'/',
    APODS_ATPROTO_PLC_DIRECTORY_URL:base.origins.plc};
  const envKey=channel==='coordinator'?'PAPER_PROVIDER_COORDINATOR_CHANNEL_FILE':'PAPER_PROVIDER_DATASET_CHANNEL_FILE';
  const trust=operator.publicKey.export({type:'spki',format:'der'}).toString('base64');
  const children=[];
  async function openChild(channelFile){
    const child=spawn(process.execPath,[fileURLToPath(new URL('./hosted-provider-peer-child.mjs',import.meta.url)),trust,channel],
      {env:{...env,[envKey]:channelFile},stdio:['ignore','ignore','ignore','ipc']});
    const exited=once(child,'exit');exited.catch(()=>{});
    const stop=async()=>{if(child.exitCode===null&&child.signalCode===null){child.kill('SIGKILL');await exited;}};
    children.push(stop);
    async function receive(type){
      let timer;
      const message=await Promise.race([once(child,'message').then(([m])=>m),exited.then(()=>{throw Error('Provider child exited');}),
        new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('Provider proof timeout')),20000);})]).finally(()=>clearTimeout(timer));
      assert.equal(message.type,type);return message;
    }
    assert.equal((await receive('ready')).ok,true);
    return {async call(operation,input){
      const pending=receive('result');child.send({operation,input});
      const response=await pending;
      if(!response.ok)throw Error('Provider RPC refused');
      return response.value;
    }};
  }
  let server;
  try{
    process.env.PAPER_HOSTED_PEER_CHANNEL_FILE=helperFile;
    server=await openServer();
    const client=await openChild(providerFile),wrongPeer=await openChild(altFile);
    await exercise({client,wrongPeer,withdraw:()=>fs.unlink(helperFile),
      restore:()=>write(helperFile,helperContents)});
  }finally{
    await Promise.allSettled(children.map(stop=>stop()));
    await server?.close();
    delete process.env.PAPER_HOSTED_PEER_CHANNEL_FILE;
    if(saved.PAPER_HOSTED_PEER_CHANNEL_FILE!==undefined)process.env.PAPER_HOSTED_PEER_CHANNEL_FILE=saved.PAPER_HOSTED_PEER_CHANNEL_FILE;
    await fs.rm(dir,{recursive:true,force:true});
  }
}
