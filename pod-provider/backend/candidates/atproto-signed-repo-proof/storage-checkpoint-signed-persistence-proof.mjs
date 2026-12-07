/** Actual separate PG18 persistence + real Ed25519; S3 is simulated. */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {writeDisposableRecoveryManifest} from './storage-checkpoint-recovery-manifest-fixture.mjs';
import {createDisposablePinnedCheckpointRecovery} from '../../../independent-authority/storage-checkpoint-recovery-manifest.mjs';
import {Buffer} from 'node:buffer';
import {provisionDisposableStorageCheckpoint,storageCheckpointProvisionInput,storageCheckpointInitializationClaimBytes} from '../../../independent-authority/storage-transition-checkpoint-provisioning.mjs';
import {makeImmutableClaimTransport,proveImmutableCheckpointClaims} from './storage-checkpoint-immutable-claim-proof.mjs';
import {storageCheckpointClaimBytes} from './storage-checkpoint-claim-codec.mjs';
import {makeDisposableInitializationClaim} from './storage-checkpoint-initialization-fixture.mjs';
import {publishDisposableStorageCheckpointCommitment,storageCheckpointPublicationInput} from '../../../independent-authority/storage-checkpoint-commitment-publication.mjs';
import {makeDisposableCheckpointCommitment} from './storage-checkpoint-commitment-fixture.mjs';
import {createDisposableStorageCheckpointAuthority} from '../../../independent-authority/storage-transition-current-authority.mjs';
import {pinStorageTransition,STORAGE_TRANSITION_CURRENT_DOMAIN} from './storage-transition-receipt.mjs';
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const pin=k=>sha(k.export({type:'spki',format:'der'}));
export async function proveSignedCheckpointPersistence({subject,store,readOnly,mutateFixture}){
  const witness=crypto.generateKeyPairSync('ed25519'),operator=crypto.generateKeyPairSync('ed25519');
  const authority=crypto.generateKeyPairSync('ed25519');
  const authorityKeySha256=pin(authority.publicKey);
  const now=Date.now(),notBeforeMs=now-1000,expiresAtMs=now+120000;
  const base={...subject,previousGenerationId:crypto.randomUUID(),previousCheckpointSha256:sha(Buffer.from('prior')),
    candidateGenerationId:crypto.randomUUID(),operationId:crypto.randomUUID(),proposalSha256:sha(Buffer.from('proposal')),
    operatorKeySha256:pin(operator.publicKey),witnessKeySha256:pin(witness.publicKey)};
  const receipt=[1,'paper.storage.transition-reserved.v1',...Object.values(base),now-5000];
  const signature=crypto.sign(null,Buffer.concat([Buffer.from('paper:storage-transition-reservation:v1\0'),Buffer.from(JSON.stringify(receipt))]),witness.privateKey);
  const raw=Buffer.from(JSON.stringify({receipt,signature:signature.toString('base64url')}));
  const expected={...base,receiptSha256:sha(raw)};
  const {key}=pinStorageTransition(expected,witness.publicKey);
  const versionId='disposable-version-1',provider='storj',endpoint='https://gateway.storjshare.io/',bucket='paper-worm-disposable';
  const checkpointBytes=Buffer.from(JSON.stringify({expected,versionId,provider,endpoint,bucket,authorityKeySha256}));
  const signGrant=(bytes,nb=notBeforeMs,ex=expiresAtMs)=>crypto.sign(null,
    storageCheckpointProvisionInput({checkpointBytes:bytes,authorityKeySha256,notBeforeMs:nb,expiresAtMs:ex}),operator.privateKey);
  const grantSignature=signGrant(checkpointBytes);
  const names=['GetBucketVersioningCommand','GetObjectLockConfigurationCommand','ListObjectVersionsCommand','HeadObjectCommand','GetObjectRetentionCommand','GetObjectCommand'];
  const commands=Object.fromEntries(names.map(name=>[name,class{constructor(input){this.input=input;this.name=name;}}]));
  let fault='';
  const archiveReader={async send(c,{abortSignal}){
    assert.equal(abortSignal.aborted,false);assert.equal(c.input.Bucket,bucket);
    if(c.name==='GetBucketVersioningCommand')return {Status:'Enabled'};
    if(c.name==='GetObjectLockConfigurationCommand')return {ObjectLockConfiguration:{ObjectLockEnabled:'Enabled',Rule:{DefaultRetention:{Mode:'COMPLIANCE',Days:450}}}};
    if(c.name==='ListObjectVersionsCommand'){
      assert.equal(c.input.Prefix,key);const v={Key:key,VersionId:versionId,IsLatest:true,Size:raw.length};
      return {IsTruncated:false,Versions:fault==='fork'?[v,{...v,VersionId:'other',IsLatest:false}]:[v]};
    }
    assert.equal(c.input.Key,key);
    if(c.name==='HeadObjectCommand')return {VersionId:versionId,ContentLength:raw.length};
    assert.equal(c.input.VersionId,versionId);
    if(c.name==='GetObjectRetentionCommand')return {Retention:{Mode:'COMPLIANCE',RetainUntilDate:new Date(now+450*86400000)}};
    if(c.name==='GetObjectCommand')return {VersionId:versionId,ContentLength:raw.length,Body:Buffer.from(raw)};
    throw Error('Unexpected command');
  }};
  const options={expected,witnessPublicKey:witness.publicKey,operatorPublicKey:operator.publicKey,
    authorityPublicKey:authority.publicKey,authorityKeySha256,versionId,provider,endpoint,bucket,
    reader:archiveReader,commands,grantSignature,notBeforeMs,expiresAtMs,fixtureOnly:true};
  const refused={code:'STORAGE_CHECKPOINT_PROVISION_REFUSED'};
  assert.equal(await store.read(subject),null);
  let attempts=0,actualCreated=false;
  const wrapped={read:store.read,async createIfAbsent(s,b,signal){
    attempts++;
    const result=await store.createIfAbsent(s,b,signal);
    actualCreated=result.created===true;
    throw Error('disposable lost acknowledgement after actual committed statement');
  }};
  await proveImmutableCheckpointClaims({subject,operator,notBeforeMs,expiresAtMs});
  const initBytes=storageCheckpointInitializationClaimBytes({subject,checkpointBytes,
    grantInput:storageCheckpointProvisionInput({checkpointBytes,authorityKeySha256,notBeforeMs,expiresAtMs}),grantSignature});
  const initTransport=makeImmutableClaimTransport({subject,kind:'initialization',bytes:initBytes,operator,notBeforeMs,expiresAtMs});
  try{
  const initializationClaim=initTransport.open();
  const provision={...options,checkpointStore:wrapped,initializationClaim};
  await assert.rejects(provisionDisposableStorageCheckpoint({...provision,grantSignature:Buffer.alloc(64)}),refused);
  const old={notBeforeMs:now-3000,expiresAtMs:now-1000};
  const historicalSignature=signGrant(checkpointBytes,old.notBeforeMs,old.expiresAtMs);
  await assert.rejects(provisionDisposableStorageCheckpoint({...provision,...old,grantSignature:historicalSignature}),refused);
  fault='fork';await assert.rejects(provisionDisposableStorageCheckpoint(provision),refused);fault='';
  assert.equal(attempts,0);assert.equal(await store.read(subject),null);
  const result=await provisionDisposableStorageCheckpoint(provision);
  assert.equal(result.checkpointMatched,true);assert.equal(result.generationActivated,false);assert.equal(attempts,1);
  assert.equal(actualCreated,true);
  assert.deepEqual(await store.read(subject),checkpointBytes);
  assert.equal((await provisionDisposableStorageCheckpoint(provision)).attemptedCreate,false);assert.equal(attempts,1);
  assert.equal(readOnly.createIfAbsent,undefined);
  const commitment=await makeDisposableCheckpointCommitment({readCheckpoint:readOnly.read,checkpointBytes,subject,options,unpublished:true});
  const publicationArchive={...commitment.config.commitmentArchive,writer:commitment.writer};
  const publicationSignature=crypto.sign(null,storageCheckpointPublicationInput({key:commitment.key,
    commitmentSha256:commitment.config.commitmentSha256,provider:publicationArchive.provider,
    endpoint:publicationArchive.endpoint,bucket:publicationArchive.bucket,notBeforeMs,expiresAtMs}),operator.privateKey);
  const publicationBytes=storageCheckpointClaimBytes({subject,kind:'publication',payloadSha256:commitment.config.commitmentSha256,
    approvalSha256:sha(Buffer.concat([storageCheckpointPublicationInput({key:commitment.key,
      commitmentSha256:commitment.config.commitmentSha256,provider:publicationArchive.provider,endpoint:publicationArchive.endpoint,
      bucket:publicationArchive.bucket,notBeforeMs,expiresAtMs}),publicationSignature]))});
  const publicationTransport=makeImmutableClaimTransport({subject,kind:'publication',bytes:publicationBytes,operator,notBeforeMs,expiresAtMs});
  try{
  const publicationClaim=publicationTransport.open();
  const publish={...options,...commitment.config,readCheckpoint:readOnly.read,initializationClaim: initTransport.open({writer:null,retainedVersionId:initTransport.versionId}),
    publicationClaim,commitmentBytes:commitment.raw,publicationSignature,publicationArchive};
  const publicationRefused={code:'STORAGE_CHECKPOINT_PUBLICATION_REFUSED'};
  await assert.rejects(publishDisposableStorageCheckpointCommitment({...publish,publicationSignature:Buffer.alloc(64)}),publicationRefused);
  await assert.rejects(publishDisposableStorageCheckpointCommitment({...publish,publicationArchive:{...publicationArchive,bucket:'wrong-bucket'}}),publicationRefused);
  assert.equal(commitment.getPuts(),0);assert.equal(publicationTransport.puts(),0);
  const lostClaim=makeDisposableInitializationClaim(subject,{loseAck:true});
  const abandoned=makeDisposableInitializationClaim(subject);
  const isolated=await makeDisposableCheckpointCommitment({readCheckpoint:readOnly.read,checkpointBytes,subject,options,unpublished:true});
  const isolatedArchive={...isolated.config.commitmentArchive,writer:isolated.writer};
  const isolatedSignature=crypto.sign(null,storageCheckpointPublicationInput({key:isolated.key,
    commitmentSha256:isolated.config.commitmentSha256,provider:isolatedArchive.provider,
    endpoint:isolatedArchive.endpoint,bucket:isolatedArchive.bucket,notBeforeMs,expiresAtMs}),operator.privateKey);
  const isolatedPublish={...publish,...isolated.config,commitmentBytes:isolated.raw,publicationArchive:isolatedArchive,
    publicationSignature:isolatedSignature};
  await assert.rejects(publishDisposableStorageCheckpointCommitment({...isolatedPublish,publicationClaim:lostClaim.claim}),publicationRefused);
  await assert.rejects(publishDisposableStorageCheckpointCommitment({...isolatedPublish,publicationClaim:lostClaim.claim}),publicationRefused);
  assert.equal(lostClaim.count(),1);assert.equal(isolated.getPuts(),0);
  isolated.setPutFault('missing');
  await assert.rejects(publishDisposableStorageCheckpointCommitment({...isolatedPublish,publicationClaim:abandoned.claim}),publicationRefused);
  await assert.rejects(publishDisposableStorageCheckpointCommitment({...isolatedPublish,publicationClaim:abandoned.claim}),publicationRefused);
  assert.equal(abandoned.count(),1);assert.equal(isolated.getPuts(),1);
  // These are separate simulated archive/claim instances, not repaired production subjects.
  commitment.setPutFault('lost-ack');
  const published=await publishDisposableStorageCheckpointCommitment(publish);
  assert.equal(published.commitmentMatched,true);assert.equal(published.attemptedPut,true);assert.equal(published.releaseAccepted,false);
  assert.equal(published.versionId,publicationArchive.versionId);assert.equal(commitment.getPuts(),1);
  assert.equal((await publishDisposableStorageCheckpointCommitment(publish)).attemptedPut,false);
  assert.equal(commitment.getPuts(),1);assert.equal(publicationTransport.puts(),1);
  commitment.setFault('missing');
  await assert.rejects(publishDisposableStorageCheckpointCommitment(publish),publicationRefused);
  commitment.setFault('');assert.equal(commitment.getPuts(),1);
  console.log('CHECKPOINT_COMMITMENT_PUBLICATION actualPg18Readback=true actualEd25519=true separatePublicationGrant=true conditionalPut=true lostAckReadback=true consumedClaimRepublishRefused=true lostPublicationClaimAckRefused=true missingPutRetryRefused=true syntheticS3=true independentCustody=false');
  const recoverySigner=crypto.generateKeyPairSync('ed25519');
  const recoveryDir=fs.mkdtempSync(path.join(os.tmpdir(),'paper-checkpoint-recovery-'));
  try{
    const {recoveryOptions,manifest,manifestFile,recoveryManifest}=writeDisposableRecoveryManifest({directory:recoveryDir,recoverySigner,
      options:{subject,checkpointBytes,witnessPublicKey:witness.publicKey,operatorPublicKey:operator.publicKey,
        grantSignature,notBeforeMs,expiresAtMs,commitmentPublicKey:commitment.config.commitmentPublicKey,
        commitmentSha256:commitment.config.commitmentSha256,commitmentArchive:commitment.config.commitmentArchive,
        publicationSignature,initialization:initTransport.recoveryConfig(),publication:publicationTransport.recoveryConfig()}});
    const cfg={...recoveryOptions,...recoveryManifest,readCheckpoint:readOnly.read};
    const refusal={code:'STORAGE_CHECKPOINT_RECOVERY_REFUSED'};
    const recovered=createDisposablePinnedCheckpointRecovery(cfg);
    assert.equal(recovered.consumeIfAbsent,undefined);
    assert.equal((await recovered.verify(subject)).claimsMatched,true);
    assert.equal((await createDisposablePinnedCheckpointRecovery(cfg).verify(subject)).releaseAccepted,false);
    await assert.rejects(recovered.verify({...subject,storageServiceId:crypto.randomUUID()}),refusal);
    assert.throws(()=>createDisposablePinnedCheckpointRecovery({...cfg,manifestSha256:'f'.repeat(64)}),refusal);
    assert.throws(()=>createDisposablePinnedCheckpointRecovery({...cfg,grantSignature:Buffer.alloc(64)}),refusal);
    assert.throws(()=>createDisposablePinnedCheckpointRecovery({...cfg,publicationSignature:Buffer.alloc(64)}),refusal);
    assert.throws(()=>createDisposablePinnedCheckpointRecovery({...cfg,recoveryPublicKey:operator.publicKey,recoveryKeySha256:pin(operator.publicKey)}),refusal);
    assert.throws(()=>createDisposablePinnedCheckpointRecovery({...cfg,publication:{...cfg.publication,retainedVersionId:'other'}}),refusal);
    assert.throws(()=>createDisposablePinnedCheckpointRecovery({...cfg,initialization:{...cfg.initialization,writer:initTransport.config.writer}}),refusal);
    initTransport.setFault('missing');await assert.rejects(recovered.verify(subject),refusal);initTransport.setFault('');
    publicationTransport.setFault('rewound');await assert.rejects(recovered.verify(subject),refusal);publicationTransport.setFault('');
    commitment.setFault('missing');await assert.rejects(recovered.verify(subject),refusal);commitment.setFault('');
    try{await mutateFixture(null);await assert.rejects(recovered.verify(subject),refusal);}
    finally{await mutateFixture(checkpointBytes);}
    fs.chmodSync(manifestFile,0o644);await assert.rejects(recovered.verify(subject),refusal);fs.chmodSync(manifestFile,0o600);
    fs.writeFileSync(manifestFile,Buffer.from('changed'));await assert.rejects(recovered.verify(subject),refusal);
    fs.writeFileSync(manifestFile,manifest);
    let rowReads=0;
    const changedDuringRead=createDisposablePinnedCheckpointRecovery({...cfg,readCheckpoint:async(s,signal)=>{
      const row=await readOnly.read(s,signal);
      if(++rowReads===2)fs.writeFileSync(manifestFile,Buffer.from('changed during read'));
      return row;
    }});
    await assert.rejects(changedDuringRead.verify(subject),refusal);assert.equal(rowReads,2);
    fs.writeFileSync(manifestFile,manifest);
    const cancelled=new globalThis.AbortController();
    const interrupted=createDisposablePinnedCheckpointRecovery({...cfg,readCheckpoint:async()=>{
      cancelled.abort();return checkpointBytes;
    }});
    await assert.rejects(interrupted.verify(subject,cancelled.signal),refusal);
    const retainedPath=manifestFile+'.retained';fs.renameSync(manifestFile,retainedPath);
    try{fs.symlinkSync(retainedPath,manifestFile);await assert.rejects(recovered.verify(subject),refusal);}
    finally{fs.unlinkSync(manifestFile);fs.renameSync(retainedPath,manifestFile);}
    const historicalClock=Date.now;
    try{Date.now=()=>expiresAtMs+1000;assert.equal((await recovered.verify(subject)).checkpointMatched,true);}
    finally{Date.now=historicalClock;}
    assert.equal(initTransport.puts(),1);assert.equal(publicationTransport.puts(),1);assert.equal(commitment.getPuts(),1);
    console.log('CHECKPOINT_RECOVERY_MANIFEST actualFile=true actualPg18=true actualEd25519=true distinctRecoveryKey=true signedExactPins=true readOnly=true crossSubjectRefused=true missingClaimRefused=true rewoundClaimRefused=true missingCommitmentRefused=true missingRowRefused=true changedFileRefused=true inFlightFileChangeRefused=true cancellationRefused=true symlinkRefused=true unsafeModeRefused=true expiredHistoricalRead=true noWrites=true syntheticS3=true independentCustody=false');
  let signCalls=0;
  const config={...options,...subject,...commitment.config,recoveryManifest,readCheckpoint:readOnly.read,
    signBytes:async input=>{signCalls++;return crypto.sign(null,input,authority.privateKey);}};
  const challenge=()=>Object.freeze({kind:'paper.storage.transition-current.challenge.v3',...subject,
    nonce:crypto.randomBytes(32).toString('base64url')});
  const responseRefused={code:'STORAGE_CHECKPOINT_AUTHORITY_REFUSED'};
  const otherBytes=Buffer.from(JSON.stringify({...JSON.parse(checkpointBytes.toString('utf8')),versionId:'other-version'}));
  const wrong=createDisposableStorageCheckpointAuthority({...config,grantSignature:signGrant(otherBytes)});
  await assert.rejects(wrong.respond(challenge()),responseRefused);
  assert.throws(()=>createDisposableStorageCheckpointAuthority({...config,grantSignature:undefined}));
  const future={notBeforeMs:now+60000,expiresAtMs:now+120000};
  const futureApproval=createDisposableStorageCheckpointAuthority({...config,...future,
    grantSignature:signGrant(checkpointBytes,future.notBeforeMs,future.expiresAtMs)});
  await assert.rejects(futureApproval.respond(challenge()),responseRefused);
  const predatesReceipt={notBeforeMs:now-10000,expiresAtMs:now-6000};
  const impossibleApproval=createDisposableStorageCheckpointAuthority({...config,...predatesReceipt,
    grantSignature:signGrant(checkpointBytes,predatesReceipt.notBeforeMs,predatesReceipt.expiresAtMs)});
  await assert.rejects(impossibleApproval.respond(challenge()),responseRefused);
  const wrongOperator=crypto.generateKeyPairSync('ed25519');
  const wrongKey=createDisposableStorageCheckpointAuthority({...config,operatorPublicKey:wrongOperator.publicKey});
  await assert.rejects(wrongKey.respond(challenge()),responseRefused);
  assert.throws(()=>createDisposableStorageCheckpointAuthority({...config,commitmentPublicKey:operator.publicKey,commitmentKeySha256:pin(operator.publicKey)}));
  assert.throws(()=>createDisposableStorageCheckpointAuthority({...config,commitmentArchive:{...config.commitmentArchive,reader:archiveReader}}));
  assert.throws(()=>createDisposableStorageCheckpointAuthority({...config,commitmentSha256:undefined}));
  const earlyOptions={...options,notBeforeMs:now-10000,expiresAtMs,grantSignature:signGrant(checkpointBytes,now-10000,expiresAtMs)};
  const early=await makeDisposableCheckpointCommitment({readCheckpoint:readOnly.read,checkpointBytes,subject,options:earlyOptions,observationTime:now-6000});
  await assert.rejects(createDisposableStorageCheckpointAuthority({...config,...earlyOptions,...early.config}).respond(challenge()),responseRefused);
  assert.equal(signCalls,0);
  assert.throws(()=>createDisposableStorageCheckpointAuthority({...config,recoveryManifest:undefined}));
  initTransport.setFault('missing');await assert.rejects(createDisposableStorageCheckpointAuthority(config).respond(challenge()),responseRefused);initTransport.setFault('');
  publicationTransport.setFault('rewound');await assert.rejects(createDisposableStorageCheckpointAuthority(config).respond(challenge()),responseRefused);publicationTransport.setFault('');
  assert.equal(signCalls,0);
  const respond=async cfg=>{
    const request=challenge(),reply=await createDisposableStorageCheckpointAuthority(cfg).respond(request);
    assert.equal(reply.releaseAccepted,false);
    assert.equal(crypto.verify(null,Buffer.concat([Buffer.from(STORAGE_TRANSITION_CURRENT_DOMAIN),reply.body]),authority.publicKey,reply.signature),true);
    const body=JSON.parse(reply.body.toString('utf8'));
    assert.equal(body[19],request.nonce);assert.equal(body[9],expected.operationId);
    assert.equal(body[21],commitment.config.commitmentSha256);assert.equal(body[22],recoveryManifest.manifestSha256);
  };
  await respond(config);
  await assert.rejects(createDisposableStorageCheckpointAuthority({...config,...old,grantSignature:historicalSignature}).respond(challenge()),responseRefused);
  // Simulate wall-clock progression without waiting for the grant to expire.
  const clock=Date.now;
  try{Date.now=()=>expiresAtMs+1000;await respond(config);}finally{Date.now=clock;}
  const beforeRollback=signCalls;
  try{
    await mutateFixture(null);
    await assert.rejects(provisionDisposableStorageCheckpoint(provision),refused);
    assert.equal(attempts,1);assert.equal(await store.read(subject),null);
    await assert.rejects(createDisposableStorageCheckpointAuthority(config).respond(challenge()),responseRefused);
    await mutateFixture(otherBytes);
    await assert.rejects(createDisposableStorageCheckpointAuthority(config).respond(challenge()),responseRefused);
  }finally{await mutateFixture(checkpointBytes);}
  assert.equal(signCalls,beforeRollback);
  for(const f of ['missing','fork','deleted','rewound','governance','tampered']){
    commitment.setFault(f);await assert.rejects(createDisposableStorageCheckpointAuthority(config).respond(challenge()),responseRefused);
  }
  commitment.setFault('');
  fault='fork';await assert.rejects(createDisposableStorageCheckpointAuthority(config).respond(challenge()),responseRefused);fault='';
  assert.equal(signCalls,2);
  let withdrawals=0;
  const withdrawing=createDisposableStorageCheckpointAuthority({...config,signBytes:async input=>{
    withdrawals++;publicationTransport.setFault('missing');return crypto.sign(null,input,authority.privateKey);
  }});
  try{await assert.rejects(withdrawing.respond(challenge()),responseRefused);assert.equal(withdrawals,1);}
  finally{publicationTransport.setFault('');}
  const removingManifest=createDisposableStorageCheckpointAuthority({...config,signBytes:async input=>{
    withdrawals++;fs.unlinkSync(manifestFile);return crypto.sign(null,input,authority.privateKey);
  }});
  try{await assert.rejects(removingManifest.respond(challenge()),responseRefused);assert.equal(withdrawals,2);}
  finally{if(!fs.existsSync(manifestFile))fs.writeFileSync(manifestFile,manifest,{mode:0o600,flag:'wx'});}
  await respond(config);assert.equal(signCalls,3);
  // A competing request cannot enter the shared private database session
  // while an admitted challenge is waiting at the signing boundary.
  let entered,release,overlapReads=0,overlapSigns=0;
  const signingEntered=new Promise(resolve=>{entered=resolve;});
  const signingRelease=new Promise(resolve=>{release=resolve;});
  const single=createDisposableStorageCheckpointAuthority({...config,readCheckpoint:async(s,signal)=>{
    overlapReads++;return readOnly.read(s,signal);
  },signBytes:async input=>{overlapSigns++;entered();await signingRelease;return crypto.sign(null,input,authority.privateKey);}});
  const first=single.respond(challenge());
  try{
    await Promise.race([signingEntered,first.then(()=>assert.fail('first response escaped held signer'))]);
    const before=overlapReads;
    await assert.rejects(single.respond(challenge()),responseRefused);
    assert.equal(overlapReads,before);assert.equal(overlapSigns,1);
  }finally{release();}
  assert.equal((await first).releaseAccepted,false);
  assert.equal((await single.respond(challenge())).releaseAccepted,false);
  assert.equal(overlapSigns,2);
  const alreadyCancelled=new globalThis.AbortController();alreadyCancelled.abort();
  const beforeCancelled=overlapReads;
  await assert.rejects(single.respond(challenge(),alreadyCancelled.signal),responseRefused);
  assert.equal(overlapReads,beforeCancelled);
  assert.deepEqual(await readOnly.read(subject),checkpointBytes);
  console.log('SIGNED_CHECKPOINT_PERSISTENCE actualPg18=true actualEd25519=true lostAckAfterCommit=true exactIdempotentReadback=true independentApprovalRequired=true otherApprovedValueRefused=true wrongOperatorRefused=true expiredWriteRefused=true historicalReadOnlyApproval=true exactRetainedGrantRequired=true currentV3RecoveryRequired=true claimWithdrawalDuringSignRefused=true manifestWithdrawalDuringSignRefused=true concurrentChallengeRefusedBeforeRead=true healthyAfterOverlap=true cancelledBeforeRead=true actualMissingAndConflictingRowRefused=true consumedClaimReseedRefused=true commitmentHistoryRefused=true commitmentPredatingReceiptRefused=true distinctCommitmentKeyRequired=true futureApprovalRefused=true approvalPredatingReceiptRefused=true syntheticS3=true independentCustody=false generationActivated=false');
  }finally{fs.rmSync(recoveryDir,{recursive:true,force:true});}
  }finally{publicationTransport.cleanup();}
  }finally{initTransport.cleanup();}
}
