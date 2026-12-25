/** Real claim adapter command-path tests, synthetic independent S3 transport. */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawn} from 'node:child_process';
import {storageCheckpointAttemptJournalInput} from '../../../independent-authority/storage-checkpoint-attempt-journal.mjs';
import {Buffer} from 'node:buffer';
import {pinStorageCheckpointClaim,storageCheckpointClaimBytes} from './storage-checkpoint-claim-codec.mjs';
import {createDisposableImmutableCheckpointClaim,storageCheckpointClaimAuthorizationInput,storageCheckpointClaimRecoveryInput} from '../../../independent-authority/storage-checkpoint-immutable-claim.mjs';
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
export function makeImmutableClaimTransport({subject,kind,bytes,operator,notBeforeMs,expiresAtMs}){
  const {key}=pinStorageCheckpointClaim({subject,kind,bytes});
  const bucket='paper-immutable-claim-fixture',provider='storj',endpoint='https://gateway.storjshare.io/';
  const operatorKeySha256=sha(operator.publicKey.export({type:'spki',format:'der'}));
  const authorizationInput=storageCheckpointClaimAuthorizationInput({subject,kind,bytes,
    provider,endpoint,bucket,operatorKeySha256,notBeforeMs,expiresAtMs});
  const authorizationSignature=crypto.sign(null,authorizationInput,operator.privateKey);
  const names=['GetBucketVersioningCommand','GetObjectLockConfigurationCommand','ListObjectVersionsCommand','HeadObjectCommand',
    'GetObjectRetentionCommand','GetObjectCommand','PutObjectCommand'];
  const commands=Object.fromEntries(names.map(name=>[name,class{constructor(input){this.input=input;this.name=name;}}]));
  let stored=null,fault='',puts=0,reads=0;
  const versionId='claim-version-1',until=new Date(Date.now()+450*86400000);
  const reader={config:{maxAttempts:async()=>1},async send(c,{abortSignal}){
    reads++;assert.equal(abortSignal.aborted,false);assert.equal(c.input.Bucket,bucket);
    if(c.name==='GetBucketVersioningCommand')return {Status:'Enabled'};
    if(c.name==='GetObjectLockConfigurationCommand')return {ObjectLockConfiguration:{ObjectLockEnabled:'Enabled',Rule:{DefaultRetention:{Mode:fault==='unsafe-policy'?'GOVERNANCE':'COMPLIANCE',Days:450}}}};
    if(c.name==='ListObjectVersionsCommand'){
      assert.equal(c.input.Prefix,key);assert.equal(c.input.MaxKeys,10);
      const v={Key:fault==='other-key'?key+'/other':key,VersionId:fault==='rewound'?'old':versionId,IsLatest:true,Size:bytes.length};
      return {IsTruncated:fault==='truncated',Versions:stored===null||fault==='missing'?[]:fault==='fork'?[v,{...v,VersionId:'second'}]:[v],
        DeleteMarkers:fault==='deleted'?[{Key:key}]:[]};
    }
    assert.equal(c.input.Key,key);
    if(c.name==='HeadObjectCommand')return {VersionId:versionId,ContentLength:bytes.length};
    assert.equal(c.input.VersionId,versionId);
    if(c.name==='GetObjectRetentionCommand')return {Retention:{Mode:fault==='governance'?'GOVERNANCE':'COMPLIANCE',RetainUntilDate:until}};
    if(c.name==='GetObjectCommand')return {VersionId:versionId,ContentLength:bytes.length,Body:fault==='tamper'?Buffer.alloc(bytes.length,1):Buffer.from(stored)};
    throw Error('unexpected read');
  }};
  const writer={config:{maxAttempts:async()=>fault==='retry'?2:1},async send(c,{abortSignal}){
    assert.equal(abortSignal.aborted,false);assert.equal(c.name,'PutObjectCommand');assert.equal(c.input.Key,key);
    assert.equal(c.input.Bucket,bucket);assert.equal(c.input.IfNoneMatch,'*');assert.deepEqual(c.input.Body,bytes);
    assert.equal(c.input.ContentMD5,crypto.createHash('md5').update(bytes).digest('base64'));puts++;
    if(stored!==null)throw Object.assign(Error('conditional conflict'),{$metadata:{httpStatusCode:412}});
    if(fault==='before-put')throw Error('lost before put');
    stored=Buffer.from(c.input.Body);
    if(fault==='lost-ack')throw Error('lost after put');
    return {VersionId:versionId,$metadata:{httpStatusCode:200}};
  }};
  const directory=fs.mkdtempSync(path.join(os.tmpdir(),'paper-claim-attempt-'));
  fs.chmodSync(directory,0o700);
  const st=fs.statSync(directory,{bigint:true}),device=st.dev.toString(),inode=st.ino.toString();
  const journalInput=storageCheckpointAttemptJournalInput({key,authorizationSha256:sha(Buffer.concat([authorizationInput,authorizationSignature])),directory,device,inode});
  const attemptJournal={directory,device,inode,signature:crypto.sign(null,journalInput,operator.privateKey)};
  const config={subject,kind,expectedBytes:bytes,operatorPublicKey:operator.publicKey,operatorKeySha256,attemptJournal,
    authorizationSignature,notBeforeMs,expiresAtMs,provider,endpoint,bucket,reader,writer,commands,fixtureOnly:true};
  const recoverySignature=crypto.sign(null,storageCheckpointClaimRecoveryInput({authorizationInput,authorizationSignature,
    retainedVersionId:versionId}),operator.privateKey);
  return {config,versionId,open:overrides=>createDisposableImmutableCheckpointClaim({...config,
    ...(overrides?.writer===null?{recoverySignature,attemptJournal:null}:{}),...overrides}),
    recoveryConfig(){assert.ok(stored!==null);return {...config,writer:null,attemptJournal:null,retainedVersionId:versionId,recoverySignature};},
    setFault:v=>{fault=v;},puts:()=>puts,reads:()=>reads,cleanup:()=>fs.rmSync(directory,{recursive:true,force:true})};
}
// Exercise the actual O_EXCL/fsync boundary in independent Node processes.
async function proveJournalProcesses({subject,bytes,operator,notBeforeMs,expiresAtMs}){
  const f=makeImmutableClaimTransport({subject,kind:'initialization',bytes,operator,notBeforeMs,expiresAtMs});
  const cfg=f.config,dir=cfg.attemptJournal.directory;
  const {key}=pinStorageCheckpointClaim({subject,kind:'initialization',bytes});
  const authorizationInput=storageCheckpointClaimAuthorizationInput({subject,kind:'initialization',bytes,
    provider:cfg.provider,endpoint:cfg.endpoint,bucket:cfg.bucket,operatorKeySha256:cfg.operatorKeySha256,notBeforeMs,expiresAtMs});
  const authorizationSha256=sha(Buffer.concat([authorizationInput,cfg.authorizationSignature]));
  const assignment={key,authorizationSha256,directory:dir,device:cfg.attemptJournal.device,inode:cfg.attemptJournal.inode};
  const publicKey=operator.publicKey.export({type:'spki',format:'der'}).toString('base64');
  const moduleUrl=new URL('../../../independent-authority/storage-checkpoint-attempt-journal.mjs',import.meta.url).href;
  const source=`import fs from 'node:fs';import crypto from 'node:crypto';
    import {createDisposableCheckpointAttemptJournal} from ${JSON.stringify(moduleUrl)};
    const v=JSON.parse(fs.readFileSync(0,'utf8'));
    try{const journal=createDisposableCheckpointAttemptJournal({...v.assignment,
      operatorPublicKey:crypto.createPublicKey({key:Buffer.from(v.publicKey,'base64'),format:'der',type:'spki'}),
      signature:Buffer.from(v.signature,'base64')});
      if(journal.consume()!==true)process.exit(3);process.stdout.write('winner');
    }catch(e){if(e.code!=='STORAGE_CHECKPOINT_ATTEMPT_JOURNAL_REFUSED')process.exit(4);process.stdout.write('refused');}`;
  function child(a=assignment,sig=cfg.attemptJournal.signature){
    return new Promise((resolve,reject)=>{
      const cp=spawn(process.execPath,['--input-type=module','--eval',source],{stdio:['pipe','pipe','pipe']});
      let out='',err='';
      const timer=setTimeout(()=>{cp.kill('SIGKILL');reject(Error('journal child deadline'));},10000);
      cp.stdout.on('data',v=>{out+=v;});cp.stderr.on('data',v=>{err+=v;});
      cp.stdin.on('error',()=>{});cp.on('error',e=>{clearTimeout(timer);reject(e);});
      cp.on('close',code=>{clearTimeout(timer);if(code!==0)reject(Error('journal child failed '+err));else resolve(out);});
      cp.stdin.end(JSON.stringify({assignment:a,publicKey,signature:sig.toString('base64')}));
    });
  }
  try{
    const results=await Promise.all([child(),child()]);
    assert.deepEqual(results.sort(),['refused','winner']);
    const files=fs.readdirSync(dir);assert.equal(files.length,1);
    const marker=path.join(dir,files[0]);
    assert.equal(fs.statSync(marker).mode&0o777,0o600);
    assert.equal(JSON.parse(fs.readFileSync(marker,'utf8'))[1],key);
    assert.equal(await child(),'refused');
    const reissued={...assignment,authorizationSha256:'f'.repeat(64)};
    const reissuedSig=crypto.sign(null,storageCheckpointAttemptJournalInput(reissued),operator.privateKey);
    assert.equal(await child(reissued,reissuedSig),'refused');
    // Disposable fault injection: never remove or replace evidence in the adapter.
    fs.truncateSync(marker,0);assert.equal(await child(),'refused');
    fs.unlinkSync(marker);fs.symlinkSync('/dev/null',marker);
    assert.equal(await child(),'refused');
    fs.chmodSync(dir,0o755);assert.equal(await child(),'refused');fs.chmodSync(dir,0o700);
    const moved=dir+'-old';
    fs.renameSync(dir,moved);
    try{fs.mkdirSync(dir,{mode:0o700});assert.equal(await child(),'refused');}
    finally{fs.rmSync(dir,{recursive:true,force:true});fs.renameSync(moved,dir);}
  }finally{f.cleanup();}
  console.log('CHECKPOINT_ATTEMPT_JOURNAL actualFilesystem=true separateProcesses=true oneWinner=true restartRefused=true reissuedGrantRefused=true partialSlotRefused=true symlinkRefused=true unsafeModeRefused=true replacedDirectoryRefused=true independentCustody=false powerLossVerified=false');
}
export async function proveImmutableCheckpointClaims({subject,operator,notBeforeMs,expiresAtMs}){
  const bytes=storageCheckpointClaimBytes({subject,kind:'initialization',payloadSha256:'a'.repeat(64),approvalSha256:'b'.repeat(64)});
  await proveJournalProcesses({subject,bytes,operator,notBeforeMs,expiresAtMs});
  const fixtures=[];
  const make=()=>{const f=makeImmutableClaimTransport({subject,kind:'initialization',bytes,operator,notBeforeMs,expiresAtMs});fixtures.push(f);return f;};
  try{
  const x=make(),a=x.open(),b=x.open();
  const wrong={...subject,storageServiceId:crypto.randomUUID()},denied={code:'STORAGE_CHECKPOINT_IMMUTABLE_CLAIM_REFUSED'};
  await assert.rejects(a.read(wrong),denied);await assert.rejects(a.consumeIfAbsent(wrong,bytes),denied);
  await assert.rejects(a.consumeIfAbsent(subject,Buffer.alloc(bytes.length,1)),denied);
  assert.equal(x.reads(),0);assert.equal(x.puts(),0);
  assert.throws(()=>x.open({authorizationSignature:Buffer.alloc(64)})); // constructor may reject invalid config
  const outcomes=await Promise.allSettled([a.consumeIfAbsent(subject,bytes),b.consumeIfAbsent(subject,bytes)]);
  assert.equal(outcomes.filter(v=>v.status==='fulfilled'&&v.value.created).length,1);
  assert.equal(x.puts(),1);assert.deepEqual(await a.read(subject),bytes);
  x.setFault('missing');await assert.rejects(x.open().consumeIfAbsent(subject,bytes),denied);assert.equal(x.puts(),1);x.setFault('');
  assert.throws(()=>x.open({attemptJournal:{...x.config.attemptJournal,inode:'1'}}));
  assert.throws(()=>x.open({attemptJournal:null}));
  assert.throws(()=>x.open({writer:null}));
  assert.throws(()=>x.open({writer:null,retainedVersionId:x.versionId,recoverySignature:Buffer.alloc(64)}));
  assert.throws(()=>x.open({writer:null,retainedVersionId:'substituted-version'}));
  const recovery=x.open({writer:null,retainedVersionId:x.versionId});
  assert.equal(recovery.consumeIfAbsent,undefined);assert.deepEqual(await recovery.read(subject),bytes);
  for(const f of ['missing','rewound','fork','deleted','truncated','other-key','governance','tamper','unsafe-policy']){
    x.setFault(f);await assert.rejects(recovery.read(subject),denied);
  }
  x.setFault('');assert.deepEqual(await recovery.read(subject),bytes);
  const lost=make(),l=lost.open();lost.setFault('lost-ack');
  await assert.rejects(l.consumeIfAbsent(subject,bytes),denied);lost.setFault('');
  assert.deepEqual(await l.read(subject),bytes);await assert.rejects(l.consumeIfAbsent(subject,bytes),denied);assert.equal(lost.puts(),1);
  const absent=make(),z=absent.open();absent.setFault('before-put');
  await assert.rejects(z.consumeIfAbsent(subject,bytes),denied);absent.setFault('');
  await assert.rejects(z.consumeIfAbsent(subject,bytes),denied);
  await assert.rejects(absent.open().consumeIfAbsent(subject,bytes),denied);assert.equal(absent.puts(),1);
  const corrupt=make(),poisoned=corrupt.open();
  corrupt.setFault('truncated');await assert.rejects(poisoned.read(subject),denied);
  corrupt.setFault('');assert.equal(await poisoned.read(subject),null);
  await assert.rejects(poisoned.consumeIfAbsent(subject,bytes),denied);assert.equal(corrupt.puts(),0);
  const interrupted=make(),controller=new globalThis.AbortController();
  const slowReader={...interrupted.config.reader,async send(c,options){
    if(c.name==='ListObjectVersionsCommand'){controller.abort();return {IsTruncated:false,Versions:[]};}
    return interrupted.config.reader.send(c,options);
  }};
  await assert.rejects(interrupted.open({reader:slowReader}).consumeIfAbsent(subject,bytes,controller.signal),denied);
  assert.equal(interrupted.puts(),0);
  const unsafe=make();unsafe.setFault('retry');await assert.rejects(unsafe.open().consumeIfAbsent(subject,bytes),denied);assert.equal(unsafe.puts(),0);
  const clock=Date.now;
  try{Date.now=()=>expiresAtMs+1000;assert.deepEqual(await recovery.read(subject),bytes);
    const expired=make();await assert.rejects(expired.open().consumeIfAbsent(subject,bytes),denied);assert.equal(expired.puts(),0);
  }finally{Date.now=clock;}
  const aborted=new globalThis.AbortController();aborted.abort();
  await assert.rejects(unsafe.open().read(subject,aborted.signal),denied);
  console.log('IMMUTABLE_CHECKPOINT_CLAIM actualAdapter=true exactSubject=true crossSubjectRefused=true exactBytes=true durableJournalRaceOneWinner=true restartAttemptRefused=true pinnedRecovery=true signedVersionPinRequired=true expiredReadOnlyRecovery=true expiredWriteRefused=true lostAckNoWinner=true noRetry=true archiveFaultsRefused=true ambiguousHistoryWriteBlocked=true inFlightAbortNoWrite=true syntheticS3=true independentCustody=false');
  }finally{for(const f of fixtures)f.cleanup();}
}
