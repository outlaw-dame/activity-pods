import {test} from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import releaseMode from '../../utils/paper-release-mode.mts';
import {signScopedDatasetClaim,verifyScopedDatasetClaim} from './dataset-claim-codec.mjs';
import {inspectPortableDatasetCreationReceipt,inspectPortableS3ObjectLock,inspectAuthorizedDatasetCreationReceipt} from '../oauth-portable-s3-custody-readonly.mjs';
const origin='https://paper-provider.up.railway.app',now=Date.now(),issued=now-600000,committed=issued+1000,day=86400000;
const issuer=crypto.generateKeyPairSync('ed25519'),witness=crypto.generateKeyPairSync('ed25519');
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const id=crypto.randomUUID(),dataset='claimtest-abcdefgh';
const ticket=signScopedDatasetClaim({version:1,issuer:origin+'/provider',audience:'urn:activitypods:dataset-admin:v1',
  dataset,ownerWebid:origin+'/'+dataset,reservationId:id,nonce:id,issuedAtMs:issued,expiresAtMs:issued+60000},issuer.privateKey,origin,issued);
const receipt={v:1,kind:'paper.dataset.creation.v1',providerOrigin:origin,dataset,ownerWebid:origin+'/'+dataset,reservationId:id,
  ticketSha256:verifyScopedDatasetClaim(ticket,issuer.publicKey,origin,issued).sha256.toString('hex'),assemblerSha256:'a'.repeat(64),
  storageServiceId:crypto.randomUUID(),storageGenerationId:crypto.randomUUID(),storageEventId:crypto.randomUUID(),
  storageEventSha256:'b'.repeat(64),committedAtMs:committed};
function sign(value,key=witness.privateKey){
  const bytes=Buffer.concat([Buffer.from('paper:dataset-creation-evidence:v1\0'),Buffer.from(JSON.stringify(Object.keys(receipt).map(k=>value[k])))]);
  return Buffer.from(JSON.stringify({receipt:value,signature:crypto.sign(null,bytes,key).toString('base64url')}));
}
const bytes=sign(receipt),expected={providerOrigin:origin,assemblerSha256:receipt.assemblerSha256,storageServiceId:receipt.storageServiceId,
  storageGenerationId:receipt.storageGenerationId,witnessKeySha256:sha(witness.publicKey.export({type:'spki',format:'der'})),receiptSha256:sha(bytes)};
const key='paper/dataset-witness/creation/v1/'+sha('paper:dataset-archive:provider:v1\0'+origin)+'/'+receipt.storageServiceId+'/'+receipt.storageGenerationId+'/'+id;
const versionId='immutable-version-1';
const names=['GetBucketVersioningCommand','GetObjectLockConfigurationCommand','ListObjectVersionsCommand','HeadObjectCommand','GetObjectRetentionCommand','GetObjectCommand'];
const commands=Object.fromEntries(names.map(n=>[n,class {constructor(input){this.name=n;this.input=input;}}]));
function fixture(body=bytes,mutate=()=>{}){
  const values={
    GetBucketVersioningCommand:{Status:'Enabled'},
    GetObjectLockConfigurationCommand:{ObjectLockConfiguration:{ObjectLockEnabled:'Enabled',Rule:{DefaultRetention:{Mode:'COMPLIANCE',Days:430}}}},
    ListObjectVersionsCommand:{IsTruncated:false,Versions:[{Key:key,VersionId:versionId,IsLatest:true,Size:body.length}],DeleteMarkers:[]},
    HeadObjectCommand:{VersionId:versionId,ContentLength:body.length},
    GetObjectRetentionCommand:{Retention:{Mode:'COMPLIANCE',RetainUntilDate:new Date(now+500*day)}},
    GetObjectCommand:{VersionId:versionId,Body:body}
  };
  mutate(values);
  const calls=[];
  const reader={async send(command,{abortSignal}){
    assert(abortSignal instanceof AbortSignal);calls.push(command);
    assert(Object.hasOwn(values,command.name));return values[command.name];
  }};
  return {calls,options:{ticket,issuerPublicKey:issuer.publicKey,witnessPublicKey:witness.publicKey,
    expected:{...expected},versionId,provider:'storj',endpoint:'https://gateway.storjshare.io/',reader,commands,bucket:'paper-disposable-test',clock:()=>now}};
}
test('exact independently pinned dataset receipt version and signature, no completion or custody certification',async()=>{
  const {calls,options}=fixture();
  const result=await inspectPortableDatasetCreationReceipt(options);
  assert.equal(result.receiptVerified,true);assert.equal(result.releaseAccepted,false);
  assert.equal(result.operatorIndependenceVerified,false);assert.equal(result.storageCommitIndependentlyObserved,false);
  assert.equal(result.canonicalCompletionAuthorized,false);assert.equal(result.evidence.reservationId,id);
  assert.equal(result.evidence.outcome,'historical_receipt_verified');assert.equal(result.payloadSha256,expected.receiptSha256);
  assert(calls.every(c=>c.input.Bucket==='paper-disposable-test'&&names.includes(c.name)));
  assert.equal(calls.find(c=>c.name==='GetObjectCommand').input.VersionId,versionId);
  assert(calls.filter(c=>c.input.Key).every(c=>c.input.Key===key));
  await assert.rejects(inspectPortableS3ObjectLock({...options,sample:{key,versionId,sha256:expected.receiptSha256}}),
    {code:'PORTABLE_WORM_SAMPLE_INVALID'});
});
test('reject wrong scope or live claim before network and never read arbitrary keys',async()=>{
  for(const update of [{versionId:'null'},{versionId:''},{expected:{...expected,extra:'bad'}},
    {expected:{...expected,storageGenerationId:'bad'}},{witnessPublicKey:issuer.publicKey},
    {clock:()=>issued+1000}]){
    const {options,calls}=fixture();
    await assert.rejects(inspectPortableDatasetCreationReceipt({...options,...update}));
    assert.equal(calls.length,0);
  }
  const {options,calls}=fixture();
  await assert.rejects(inspectPortableDatasetCreationReceipt({...options,expected:{...expected,storageGenerationId:crypto.randomUUID()}}));
  assert.equal(calls.some(c=>c.name==='GetObjectCommand'),false);
});
test('reject hidden/replaced versions, weak retention, digest substitution and forged signatures',async()=>{
  for(const mutate of [
    v=>{v.ListObjectVersionsCommand.DeleteMarkers=[{Key:key}]},
    v=>{v.ListObjectVersionsCommand.Versions[0].IsLatest=false},
    v=>{v.ListObjectVersionsCommand.IsTruncated=true},
    v=>{v.ListObjectVersionsCommand.CommonPrefixes=[{Prefix:key}]},
    v=>{v.GetObjectLockConfigurationCommand.ObjectLockConfiguration.Rule.DefaultRetention={Mode:'COMPLIANCE',Years:'2'}},
    v=>{v.GetObjectLockConfigurationCommand.ObjectLockConfiguration.Rule.DefaultRetention={Mode:'COMPLIANCE',Days:400,Years:2}},
    v=>{v.GetObjectRetentionCommand.Retention.Mode='GOVERNANCE'},
    v=>{v.GetObjectRetentionCommand.Retention.RetainUntilDate=new Date(now+day)},
    v=>{v.GetObjectCommand.VersionId='different'},
    v=>{v.GetObjectCommand.DeleteMarker=true},
    v=>{v.GetObjectCommand.ContentLength=1},
    v=>{v.HeadObjectCommand.ContentLength++}
  ])await assert.rejects(inspectPortableDatasetCreationReceipt(fixture(bytes,mutate).options));
  await assert.rejects(inspectPortableDatasetCreationReceipt({...fixture().options,expected:{...expected,receiptSha256:'c'.repeat(64)}}));
  const forged=sign(receipt,issuer.privateKey);
  await assert.rejects(inspectPortableDatasetCreationReceipt({...fixture(forged).options,expected:{...expected,receiptSha256:sha(forged)}}));
  const alternate=sign({...receipt,storageEventId:crypto.randomUUID()});
  await assert.rejects(inspectPortableDatasetCreationReceipt(fixture(alternate).options));
});
test('bounded stream rejects overflow and cancels the underlying body',async()=>{
  let destroyed=false,returned=false;
  const body={destroy(){destroyed=true;},[Symbol.asyncIterator](){return {
    async next(){return {done:false,value:Buffer.alloc(4097)};},
    async return(){returned=true;return {done:true};}
  };}};
  const {options}=fixture(bytes,v=>{v.GetObjectCommand.Body=body;});
  await assert.rejects(inspectPortableDatasetCreationReceipt(options),{code:'PORTABLE_WORM_BODY_UNSAFE'});
  assert(destroyed);assert(returned);
});
test('readback stream shares the bounded SDK deadline and rejects a stalled body',async()=>{
  let destroyed=false;
  const body={destroy(){destroyed=true;},[Symbol.asyncIterator](){return {
    next(){return new Promise(()=>{});},return(){return Promise.resolve({done:true});}
  };}};
  const {options}=fixture(bytes,v=>{v.GetObjectCommand.Body=body;});
  // Keep the event loop alive for the real AbortSignal timeout.
  const timer=setInterval(()=>{},1000);
  try{await assert.rejects(inspectPortableDatasetCreationReceipt(options),{code:'PORTABLE_WORM_REMOTE_UNAVAILABLE'});}
  finally{clearInterval(timer);}
  assert(destroyed);
});

test('caller mutations during readback cannot substitute the independent digest or claim',async()=>{
  const {options}=fixture();
  const original=options.reader.send;
  const mutableTicket={claim:{...ticket.claim},signature:ticket.signature};
  options.ticket=mutableTicket;
  let first=true;
  options.reader.send=async function(command,opts){
    if(first){first=false;options.expected.receiptSha256='0'.repeat(64);mutableTicket.claim.dataset='claimtest-substituted';}
    return original.call(this,command,opts);
  };
  const result=await inspectPortableDatasetCreationReceipt(options);
  assert.equal(result.evidence.reservationId,id);assert.equal(result.payloadSha256,expected.receiptSha256);
});

test('signed exact archive observation binds V4 scope, independent event and current owner-only files',async()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'paper-archive-auth-'));
  const operator=crypto.generateKeyPairSync('ed25519');
  const spki=operator.publicKey.export({type:'spki',format:'der'}).toString('base64');
  const envelope=value=>{const raw=Buffer.from(JSON.stringify(value));return JSON.stringify({
    payload:raw.toString('base64url'),signature:crypto.sign(null,raw,operator.privateKey).toString('base64url')});};
  const baseFile=path.join(dir,'base.json'),authorizationFile=path.join(dir,'archive.json');
  const seconds=Math.floor(now/1000);
  const base={v:4,mode:'hosted-staging-helper',role:'dataset-reconciler',railwayProjectId:crypto.randomUUID(),
    railwayEnvironmentId:crypto.randomUUID(),railwayServiceId:crypto.randomUUID(),privateDomain:'reader.railway.internal',
    origins:{provider:origin,frontend:'https://paper-ui.up.railway.app',callback:'https://paper-callback.up.railway.app',
      plc:'https://paper-plc.up.railway.app'},postgres:{host:'postgres.railway.internal',database:'paper'},
    fuseki:'http://fuseki.railway.internal:3030',postgresCaSha256:'e'.repeat(64),
    claimIssuerKeySha256:sha(issuer.publicKey.export({type:'spki',format:'der'})),
    reconciliation:{appScope:'f'.repeat(64),reservationId:id,ticketSha256:receipt.ticketSha256},
    notBefore:seconds-5,expiresAt:seconds+600};
  const env={NODE_ENV:'production',PAPER_RELEASE_MODE:'hosted-staging-helper',PAPER_HELPER_AUTHORIZATION_FILE:baseFile,
    RAILWAY_PROJECT_ID:base.railwayProjectId,RAILWAY_ENVIRONMENT_ID:base.railwayEnvironmentId,
    RAILWAY_SERVICE_ID:base.railwayServiceId,RAILWAY_PRIVATE_DOMAIN:base.privateDomain};
  const baseText=envelope(base);
  const auth={v:1,mode:'hosted-dataset-archive-observation',reconcilerBaseSha256:sha(baseText),
    reservationId:id,ticketSha256:receipt.ticketSha256,storageServiceId:receipt.storageServiceId,
    storageGenerationId:receipt.storageGenerationId,assemblerSha256:receipt.assemblerSha256,
    witnessKeySha256:expected.witnessKeySha256,receiptSha256:expected.receiptSha256,
    storageEventSha256:receipt.storageEventSha256,archive:{provider:'storj',endpoint:'https://gateway.storjshare.io/',
      bucket:'paper-disposable-test',versionId,minRetentionDays:400,minRemainingDays:30},
    notBefore:seconds-1,expiresAt:seconds+60};
  const write=value=>fs.writeFileSync(authorizationFile,envelope(value),{mode:0o600});
  releaseMode._resetForTests({trustedKeys:[spki]});
  try{
    fs.writeFileSync(baseFile,baseText,{mode:0o600});write(auth);
    const make=()=>{const f=fixture();return {calls:f.calls,options:{authorizationFile,baseFile,ticket,
      issuerPublicKey:issuer.publicKey,witnessPublicKey:witness.publicKey,reader:f.options.reader,commands,env,clock:()=>now}};};
    const result=await inspectAuthorizedDatasetCreationReceipt(make().options);
    assert.equal(result.operatorArchiveAuthorizationVerified,true);
    assert.equal(result.storageCommitIndependentlyObserved,false);
    for(const change of [{reconcilerBaseSha256:'0'.repeat(64)},{reservationId:crypto.randomUUID()},
      {ticketSha256:'0'.repeat(64)},{expiresAt:base.expiresAt+1},{notBefore:seconds+1},
      {witnessKeySha256:base.claimIssuerKeySha256},{witnessKeySha256:sha(operator.publicKey.export({type:'spki',format:'der'}))},
      {archive:{...auth.archive,versionId:'null'}},{archive:{...auth.archive,endpoint:'https://wrong.example/'}}]){
      write({...auth,...change});const f=make();
      await assert.rejects(inspectAuthorizedDatasetCreationReceipt(f.options));assert.equal(f.calls.length,0);
    }
    write({...auth,storageEventSha256:'0'.repeat(64)});
    await assert.rejects(inspectAuthorizedDatasetCreationReceipt(make().options),{code:'PORTABLE_WORM_AUTHORIZATION_REFUSED'});
    write(auth);const f=make();const original=f.options.reader.send;
    f.options.reader.send=async function(command,options){
      const value=await original.call(this,command,options);
      fs.unlinkSync(authorizationFile);return value;
    };
    await assert.rejects(inspectAuthorizedDatasetCreationReceipt(f.options));
    assert(f.calls.every(c=>['GetBucketVersioningCommand','GetObjectLockConfigurationCommand'].includes(c.name)));
    write(auth);fs.chmodSync(authorizationFile,0o644);const bad=make();
    await assert.rejects(inspectAuthorizedDatasetCreationReceipt(bad.options));assert.equal(bad.calls.length,0);
  }finally{releaseMode._resetForTests();fs.rmSync(dir,{recursive:true,force:true});}
});
