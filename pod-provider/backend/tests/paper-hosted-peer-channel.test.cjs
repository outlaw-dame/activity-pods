'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const {execFileSync}=require('node:child_process');
const mode=require('../utils/paper-release-mode.mts').default;
const {privateKey,publicKey}=crypto.generateKeyPairSync('ed25519');
const trust=[publicKey.export({type:'spki',format:'der'}).toString('base64')];
const hash=x=>crypto.createHash('sha256').update(x).digest('hex');
const sign=value=>{const bytes=Buffer.from(JSON.stringify(value));return JSON.stringify({payload:bytes.toString('base64url'),signature:crypto.sign(null,bytes,privateKey).toString('base64url')});};
const seconds=Math.floor(Date.now()/1000),now=()=>seconds*1000;
const projectId=crypto.randomUUID(),environmentId=crypto.randomUUID();
const origins={provider:'https://paper-provider.up.railway.app',frontend:'https://paper-frontend.up.railway.app',callback:'https://paper-callback.up.railway.app',plc:'https://paper-plc.up.railway.app'};
const provider={role:'provider',serviceId:crypto.randomUUID(),domain:'paper-provider.railway.internal',certSha256:'a'.repeat(64)};
const common={railwayProjectId:projectId,railwayEnvironmentId:environmentId,origins,
  postgres:{host:'postgres.railway.internal',database:'paper'},postgresCaSha256:'b'.repeat(64),notBefore:seconds-60,expiresAt:seconds+600};
const baseEnv={NODE_ENV:'production',RAILWAY_PROJECT_ID:projectId,RAILWAY_ENVIRONMENT_ID:environmentId};
const providerEnv={...baseEnv,PAPER_RELEASE_MODE:'hosted-staging',RAILWAY_SERVICE_ID:provider.serviceId,
  RAILWAY_PRIVATE_DOMAIN:provider.domain,SEMAPPS_HOME_URL:origins.provider+'/',SEMAPPS_FRONTEND_URL:origins.frontend+'/',APODS_ATPROTO_PLC_DIRECTORY_URL:origins.plc};
const providerAuth=sign({...common,v:2,mode:'hosted-staging',fuseki:'http://fuseki.railway.internal:3030'});
const claimIssuerKeySha256='c'.repeat(64);
function fixture(channel){
  const role=channel==='coordinator'?'coordinator':'dataset-admin';
  const helper={role,serviceId:crypto.randomUUID(),domain:'paper-'+role+'.railway.internal',certSha256:'d'.repeat(64)};
  const helperEnv={...baseEnv,PAPER_RELEASE_MODE:'hosted-staging-helper',RAILWAY_SERVICE_ID:helper.serviceId,RAILWAY_PRIVATE_DOMAIN:helper.domain};
  const helperAuth=sign({...common,mode:'hosted-staging-helper',role,railwayServiceId:helper.serviceId,privateDomain:helper.domain,claimIssuerKeySha256,
    ...(channel==='coordinator'?{v:2,fuseki:'http://fuseki.railway.internal:3030',transport:{coordinatorDomain:helper.domain,issuerDomain:'paper-issuer.railway.internal',coordinatorCertSha256:'e'.repeat(64),issuerCertSha256:'f'.repeat(64),caSha256:'1'.repeat(64)}}:
    {v:3,fuseki:'https://fuseki.railway.internal:3030',fusekiTls:{caSha256:'2'.repeat(64),certSha256:'3'.repeat(64)}})});
  const link={v:1,mode:'hosted-staging-peer',channel,projectId,environmentId,providerOrigin:origins.provider,
    provider:{...provider,baseSha256:hash(providerAuth)},helper:{...helper,baseSha256:hash(helperAuth)},
    caSha256:'4'.repeat(64),claimIssuerKeySha256,macSha256:'5'.repeat(64),notBefore:seconds-1,expiresAt:seconds+300};
  return {role,helperEnv,helperAuth,link};
}
const denied={code:'HOSTED_STAGING_AUTHORIZATION_REFUSED'};
for(const channel of ['coordinator','dataset'])test(channel+' signed peer authorization binds both independently verified roles',()=>{
  const {role,helperEnv,helperAuth,link}=fixture(channel);
  const verify=(value,local='provider',env=local==='provider'?providerEnv:helperEnv,base=local==='provider'?providerAuth:helperAuth)=>
    mode.verifyHostedPeerAuthorization(sign(value),base,channel,local,{env,trustedKeys:trust,now});
  assert.deepEqual(verify(link),link);assert.deepEqual(verify(link,role),link);
  assert(Object.isFrozen(verify(link).helper));
  for(const update of [{channel:channel==='coordinator'?'dataset':'coordinator'},{environmentId:crypto.randomUUID()},
    {expiresAt:seconds+601},{notBefore:seconds+1},{caSha256:common.postgresCaSha256},
    {helper:{...link.helper,domain:provider.domain}},{provider:{...link.provider,baseSha256:'0'.repeat(64)}},
    {helper:{...link.helper,certSha256:link.provider.certSha256}},{extra:true}])
    assert.throws(()=>verify({...link,...update}),denied);
  assert.throws(()=>verify(link,'provider',{...providerEnv,RAILWAY_SERVICE_ID:crypto.randomUUID()}),denied);
  assert.throws(()=>verify(link,role,{...helperEnv,RAILWAY_PRIVATE_DOMAIN:'other.railway.internal'}),denied);
  assert.throws(()=>verify(link,role,helperEnv,helperAuth+'\n'),denied);
  assert.throws(()=>verify({...link,helper:{...link.helper,baseSha256:'0'.repeat(64)}},role),denied);
  assert.throws(()=>verify({...link,claimIssuerKeySha256:'9'.repeat(64)},role),denied);
  assert.throws(()=>verify(link,'issuer'),denied);
});

test('offline peer signer validates both signed base documents before producing an authorization',()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'paper-peer-signer-'));
  try{
    const {role,helperEnv,helperAuth,link}=fixture('coordinator');
    const write=(name,content)=>{const file=path.join(dir,name);fs.writeFileSync(file,content,{mode:0o600});return file;};
    const payloadFile=write('peer.json',JSON.stringify(link)),providerFile=write('provider.json',providerAuth),helperFile=write('helper.json',helperAuth);
    const args=[path.join(__dirname,'../scripts/sign-staging-authorization.cjs'),'sign-peer',
      '--payload-file',payloadFile,'--provider-base',providerFile,'--helper-base',helperFile];
    const run=()=>execFileSync(process.execPath,args,{input:privateKey.export({type:'pkcs8',format:'pem'}),stdio:['pipe','pipe','pipe']}).toString().trim();
    const signed=run();
    assert.deepEqual(mode.verifyHostedPeerAuthorization(signed,providerAuth,'coordinator','provider',{env:providerEnv,trustedKeys:trust,now}),link);
    assert.deepEqual(mode.verifyHostedPeerAuthorization(signed,helperAuth,'coordinator',role,{env:helperEnv,trustedKeys:trust,now}),link);
    fs.writeFileSync(helperFile,helperAuth+'\n');
    assert.throws(run);
    fs.writeFileSync(helperFile,helperAuth);
    fs.chmodSync(payloadFile,0o644);
    assert.throws(run);
  }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
