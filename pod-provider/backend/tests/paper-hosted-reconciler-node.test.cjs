'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {execFileSync}=require('node:child_process');
const path=require('node:path');
const mode=require('../utils/paper-release-mode.mts').default;
const operator=crypto.generateKeyPairSync('ed25519');
const trust=operator.publicKey.export({type:'spki',format:'der'}).toString('base64');
const now=Math.floor(Date.now()/1000),hex='a'.repeat(64);
const scope={appScope:hex,reservationId:crypto.randomUUID(),ticketSha256:'b'.repeat(64)};
const payload={v:4,mode:'hosted-staging-helper',role:'dataset-reconciler',
  railwayProjectId:crypto.randomUUID(),railwayEnvironmentId:crypto.randomUUID(),railwayServiceId:crypto.randomUUID(),
  privateDomain:'paper-dataset-reconciler.railway.internal',origins:{
    provider:'https://provider.up.railway.app',frontend:'https://frontend.up.railway.app',
    callback:'https://callback.up.railway.app',plc:'https://plc.up.railway.app'},
  postgres:{host:'postgres.railway.internal',database:'paper'},fuseki:'http://fuseki.railway.internal:3030',
  postgresCaSha256:hex,claimIssuerKeySha256:hex,notBefore:now-1,expiresAt:now+300,reconciliation:scope};
const env={NODE_ENV:'production',PAPER_RELEASE_MODE:'hosted-staging-helper',
  RAILWAY_PROJECT_ID:payload.railwayProjectId,RAILWAY_ENVIRONMENT_ID:payload.railwayEnvironmentId,
  RAILWAY_SERVICE_ID:payload.railwayServiceId,RAILWAY_PRIVATE_DOMAIN:payload.privateDomain};
function sign(p){const bytes=Buffer.from(JSON.stringify(p));return JSON.stringify({payload:bytes.toString('base64url'),signature:crypto.sign(null,bytes,operator.privateKey).toString('base64url')});}
const verify=(p=payload,role='dataset-reconciler',extra={})=>mode.verifyHostedHelperAuthorization(sign(p),role,{env:{...env,...extra},trustedKeys:[trust],now:()=>now*1000});
test('V4 is short-lived, exact and role-exclusive',()=>{
  const result=verify();assert.deepEqual(result.reconciliation,scope);assert(Object.isFrozen(result.reconciliation));
  for(const update of [{expiresAt:now+901},{expiresAt:now},{notBefore:now+1},
    {reconciliation:{...scope,ticketSha256:'bad'}},{reconciliation:{...scope,extra:true}}])
    assert.throws(()=>verify({...payload,...update}));
  for(const role of ['issuer','coordinator','dataset-admin'])assert.throws(()=>verify({...payload,role},role));
  const legacy={...payload,v:1};delete legacy.reconciliation;
  assert.throws(()=>verify(legacy));
  for(const extra of [{PAPER_HELPER_TRANSPORT_FILE:'/x'},{PAPER_HOSTED_PEER_CHANNEL_FILE:'/x'},{PGPASSWORD:'x'}])
    assert.throws(()=>verify(payload,'dataset-reconciler',extra));
});
test('offline signer supports exact V4 scope and refuses long or mixed authorization',()=>{
  const args=[path.join(__dirname,'../scripts/sign-staging-authorization.cjs'),'sign-helper',
    '--role',payload.role,'--service',payload.railwayServiceId,'--private-domain',payload.privateDomain,
    '--project',payload.railwayProjectId,'--environment',payload.railwayEnvironmentId,
    '--provider',payload.origins.provider,'--frontend',payload.origins.frontend,'--callback',payload.origins.callback,
    '--plc',payload.origins.plc,'--pg-host',payload.postgres.host,'--pg-database',payload.postgres.database,
    '--fuseki',payload.fuseki,'--pg-ca-sha256',hex,'--claim-key-sha256',hex,
    '--app-scope',scope.appScope,'--reservation-id',scope.reservationId,'--ticket-sha256',scope.ticketSha256];
  const run=extra=>execFileSync(process.execPath,[...args,...extra],{input:operator.privateKey.export({type:'pkcs8',format:'pem'}),stdio:['pipe','pipe','pipe']}).toString().trim();
  const result=mode.verifyHostedHelperAuthorization(run(['--minutes','5']),payload.role,{env,trustedKeys:[trust]});
  assert.deepEqual(result.reconciliation,scope);assert.equal(result.expiresAt-result.notBefore,300);
  assert.throws(()=>run(['--minutes','16']));assert.throws(()=>run(['--days','1']));
});
