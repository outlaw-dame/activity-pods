/** Disposable transport fixture. Cryptography and SQL row are real;
 * S3 responses and independent operator roles are simulated. */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {provisionDisposableStorageCheckpoint,storageCheckpointProvisionInput,storageCheckpointInitializationClaimBytes} from '../../../independent-authority/storage-transition-checkpoint-provisioning.mjs';
import {writeDisposableRecoveryManifest} from './storage-checkpoint-recovery-manifest-fixture.mjs';
import {makeImmutableClaimTransport} from './storage-checkpoint-immutable-claim-proof.mjs';
import {storageCheckpointClaimBytes} from './storage-checkpoint-claim-codec.mjs';
import {storageCheckpointPublicationInput} from '../../../independent-authority/storage-checkpoint-commitment-publication.mjs';
import {makeDisposableInitializationClaim} from './storage-checkpoint-initialization-fixture.mjs';
import {makeDisposableCheckpointCommitment} from './storage-checkpoint-commitment-fixture.mjs';
import {createDisposableStorageCheckpointAuthority} from '../../../independent-authority/storage-transition-current-authority.mjs';
import {reconcileStorageTransitionCurrent} from './storage-transition-current-checkpoint.mjs';
import {pinStorageTransition,verifyStorageTransitionReceipt,STORAGE_TRANSITION_CURRENT_DOMAIN} from './storage-transition-receipt.mjs';
import {inspectPortableStorageTransitionReceipt,inspectPortableS3ObjectLock} from '../oauth-portable-s3-custody-readonly.mjs';
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const keyPin=k=>sha(k.export({type:'spki',format:'der'}));
export async function proveStorageTransitionArchive(winner,{client,mutator,restore}){
  const [providerOrigin,storageServiceId,previousGenerationId,checkpoint,candidateGenerationId,operationId,proposal]=winner;
  const witness=crypto.generateKeyPairSync('ed25519'),operator=crypto.generateKeyPairSync('ed25519');
  const now=Date.now();
  const base={providerOrigin,storageServiceId,previousGenerationId,previousCheckpointSha256:checkpoint.toString('hex'),
    candidateGenerationId,operationId,proposalSha256:proposal.toString('hex'),
    operatorKeySha256:keyPin(operator.publicKey),witnessKeySha256:keyPin(witness.publicKey)};
  const record=[1,'paper.storage.transition-reserved.v1',...Object.values(base),now];
  const encode=(r,key=witness.privateKey)=>Buffer.from(JSON.stringify({receipt:r,
    signature:crypto.sign(null,Buffer.concat([Buffer.from('paper:storage-transition-reservation:v1\0'),Buffer.from(JSON.stringify(r))]),key).toString('base64url')}));
  const raw=encode(record),expected={...base,receiptSha256:sha(raw)};
  const {key}=pinStorageTransition(expected,witness.publicKey);
  const verify=(bytes=raw,pins=expected)=>verifyStorageTransitionReceipt({raw:bytes,expected:pins,witnessPublicKey:witness.publicKey,now});
  assert.equal(verify().generationActivated,false);
  // Valid signatures cannot substitute any independently pinned field.
  for(let i=2;i<=10;i++){
    const altered=[...record];altered[i]='substituted';
    const signed=encode(altered);
    assert.throws(()=>verify(signed,{...expected,receiptSha256:sha(signed)}));
  }
  const future=encode([...record.slice(0,11),now+1]);
  assert.throws(()=>verify(future,{...expected,receiptSha256:sha(future)}));
  const wrong=encode(record,operator.privateKey);
  assert.throws(()=>verify(wrong,{...expected,receiptSha256:sha(wrong)}));
  assert.throws(()=>verify(raw,{...expected,operatorKeySha256:expected.witnessKeySha256}));
  assert.throws(()=>verify(Buffer.concat([raw,Buffer.from('\n')])));
  assert.equal(pinStorageTransition({...expected,operationId:crypto.randomUUID()},witness.publicKey).key,key);
  const names=['GetBucketVersioningCommand','GetObjectLockConfigurationCommand','ListObjectVersionsCommand','HeadObjectCommand','GetObjectRetentionCommand','GetObjectCommand'];
  const commands=Object.fromEntries(names.map(name=>[name,class{constructor(input){this.input=input;this.name=name;}}]));
  const versionId='disposable-version-1',until=new Date(now+450*86400000);
  let fault='',headCalls=0;
  const reader={async send(c,{abortSignal}){
    assert.equal(abortSignal.aborted,false);
    assert.equal(c.input.Bucket,'paper-worm-disposable');
    if(c.name==='GetBucketVersioningCommand')return {Status:'Enabled'};
    if(c.name==='GetObjectLockConfigurationCommand')return {ObjectLockConfiguration:{ObjectLockEnabled:'Enabled',Rule:{DefaultRetention:{Mode:'COMPLIANCE',Days:450}}}};
    if(c.name==='ListObjectVersionsCommand'){
      assert.equal(c.input.Prefix,key);
      const v={Key:key,VersionId:versionId,IsLatest:true,Size:raw.length};
      return {IsTruncated:false,Versions:fault==='fork'?[v,{...v,VersionId:'other',IsLatest:false}]:[v],
        DeleteMarkers:fault==='deleted'?[{Key:key,VersionId:'delete'}]:[]};
    }
    assert.equal(c.input.Key,key);
    if(c.name==='HeadObjectCommand'){
      headCalls++;
      return {VersionId:fault==='changed'&&headCalls===2?'other':versionId,ContentLength:raw.length};
    }
    assert.equal(c.input.VersionId,versionId);
    if(c.name==='GetObjectRetentionCommand')return {Retention:{Mode:fault==='governance'?'GOVERNANCE':'COMPLIANCE',RetainUntilDate:until}};
    if(c.name==='GetObjectCommand')return {VersionId:versionId,ContentLength:raw.length,
      Body:fault==='tamper'?Buffer.alloc(raw.length,1):Buffer.from(raw)};
    throw Error('Unexpected archive command');
  }};
  const options={expected,witnessPublicKey:witness.publicKey,versionId,provider:'storj',endpoint:'https://gateway.storjshare.io/',
    reader,commands,bucket:'paper-worm-disposable',clock:()=>now};
  const bound=await inspectPortableStorageTransitionReceipt(options);
  assert.equal(bound.receiptVerified,true);
  assert.equal(bound.evidence.operationId,operationId);
  assert.equal(bound.evidence.previousCheckpointSha256,checkpoint.toString('hex'));
  assert.equal(bound.latestHeadVerified,false);
  assert.equal(bound.evidence.independentHighWaterVerified,false);
  for(const f of ['fork','deleted','changed','governance','tamper']){
    fault=f;headCalls=0;await assert.rejects(inspectPortableStorageTransitionReceipt(options));
  }
  fault='';headCalls=0;
  // The fixture authority owns its checkpoint independently of the SQL
  // row being queried. Only synthetic custody is demonstrated here.
  const authority=crypto.generateKeyPairSync('ed25519');
  const directory=await fs.mkdtemp(path.join(os.tmpdir(),'paper-transition-checkpoint-'));
  const file=path.join(directory,'first-transition.json');
  try{
  const authorityKeySha256=keyPin(authority.publicKey);
  const checkpointBytes=Buffer.from(JSON.stringify({expected,versionId,provider:options.provider,
    endpoint:options.endpoint,bucket:options.bucket,authorityKeySha256}));
  // Independent CAS is simulated, not a durability or custody claim.
  const notBeforeMs=Date.now()-1000,expiresAtMs=notBeforeMs+120000;
  const grantSignature=crypto.sign(null,storageCheckpointProvisionInput({
    checkpointBytes,authorityKeySha256,notBeforeMs,expiresAtMs}),operator.privateKey);
  let storedCheckpoint=null,createCalls=0,createdCount=0,createFault='';
  const checkpointStore={
    async read(subject){assert.deepEqual(subject,{providerOrigin,storageServiceId});return storedCheckpoint===null?null:Buffer.from(storedCheckpoint);},
    async createIfAbsent(subject,bytes){
      assert.deepEqual(subject,{providerOrigin,storageServiceId});createCalls++;
      if(createFault==='missing')throw Error('lost before commit');
      if(storedCheckpoint===null){storedCheckpoint=Buffer.from(bytes);createdCount++;}
      if(createFault==='lost-ack')throw Error('lost after commit');
    }};
  const initialization=makeDisposableInitializationClaim({providerOrigin,storageServiceId});
  const provision={...options,initializationClaim:initialization.claim,operatorPublicKey:operator.publicKey,authorityPublicKey:authority.publicKey,
    authorityKeySha256,checkpointStore,grantSignature,notBeforeMs,expiresAtMs,fixtureOnly:true};
  const refused={code:'STORAGE_CHECKPOINT_PROVISION_REFUSED'};
  await assert.rejects(provisionDisposableStorageCheckpoint({...provision,grantSignature:Buffer.alloc(64)}),refused);
  await assert.rejects(provisionDisposableStorageCheckpoint({...provision,operatorPublicKey:witness.publicKey}),refused);
  await assert.rejects(provisionDisposableStorageCheckpoint({...provision,expiresAtMs:expiresAtMs+1}),refused);
  const expired={notBeforeMs:notBeforeMs-3000,expiresAtMs:notBeforeMs-1000};
  const expiredSignature=crypto.sign(null,storageCheckpointProvisionInput({checkpointBytes,authorityKeySha256,...expired}),operator.privateKey);
  await assert.rejects(provisionDisposableStorageCheckpoint({...provision,...expired,grantSignature:expiredSignature}),refused);
  const alternateAuthority=crypto.generateKeyPairSync('ed25519');
  await assert.rejects(provisionDisposableStorageCheckpoint({...provision,authorityPublicKey:alternateAuthority.publicKey,
    authorityKeySha256:keyPin(alternateAuthority.publicKey)}),refused);
  fault='fork';
  await assert.rejects(provisionDisposableStorageCheckpoint(provision),refused);
  fault='';
  assert.equal(createCalls,0);
  const abandoned=makeDisposableInitializationClaim({providerOrigin,storageServiceId});
  const abandonedProvision={...provision,initializationClaim:abandoned.claim};
  createFault='missing';
  await assert.rejects(provisionDisposableStorageCheckpoint(abandonedProvision),refused);
  assert.equal(createCalls,1);
  await assert.rejects(provisionDisposableStorageCheckpoint(abandonedProvision),refused);
  assert.equal(createCalls,1);
  assert.equal(abandoned.count(),1);
  const lostClaim=makeDisposableInitializationClaim({providerOrigin,storageServiceId},{loseAck:true});
  await assert.rejects(provisionDisposableStorageCheckpoint({...provision,initializationClaim:lostClaim.claim}),refused);
  await assert.rejects(provisionDisposableStorageCheckpoint({...provision,initializationClaim:lostClaim.claim}),refused);
  assert.equal(lostClaim.count(),1);assert.equal(createCalls,1);
  createFault='lost-ack';
  const provisioned=await provisionDisposableStorageCheckpoint(provision);
  assert.equal(provisioned.checkpointMatched,true);
  assert.equal(provisioned.generationActivated,false);
  assert.equal(provisioned.nonrewindableStoreVerified,false);
  assert.equal(createCalls,2);
  assert.equal((await provisionDisposableStorageCheckpoint(provision)).attemptedCreate,false);
  assert.equal(createCalls,2);
  storedCheckpoint=Buffer.from('competing storedCheckpoint');
  await assert.rejects(provisionDisposableStorageCheckpoint(provision),refused);
  assert.equal(createCalls,2);
  storedCheckpoint=null;createFault='';
  await assert.rejects(provisionDisposableStorageCheckpoint(provision),refused);
  assert.equal(createCalls,2);assert.equal(initialization.count(),1);
  // Separate isolated genesis fixture, not a recovery of the consumed claim.
  const fresh=makeDisposableInitializationClaim({providerOrigin,storageServiceId});
  const freshProvision={...provision,initializationClaim:fresh.claim};
  const previousCreatedCount=createdCount;
  const concurrent=await Promise.allSettled([provisionDisposableStorageCheckpoint(freshProvision),provisionDisposableStorageCheckpoint(freshProvision)]);
  assert.ok(concurrent.some(v=>v.status==='fulfilled'&&v.value.checkpointMatched&&v.value.releaseAccepted===false));
  assert.deepEqual(storedCheckpoint,checkpointBytes);
  assert.equal(createdCount,previousCreatedCount+1);assert.equal(fresh.count(),1);
  // Feed exact independently provisioned fixture bytes into the responder.
  await fs.writeFile(file,storedCheckpoint,{mode:0o600,flag:'wx'});
  console.log('STORAGE_CHECKPOINT_PROVISION actualEd25519=true exactOperatorGrant=true lostAckReconciled=true missingCommitRefused=true conflictingStateRefused=true concurrentClaimOneWinner=true abandonedClaimRefused=true lostClaimAckRefused=true consumedClaimReseedRefused=true oneSimulatedCreation=true expiredGrantRefused=true substitutedAuthorityGrantRefused=true syntheticCAS=true independentCustody=false generationActivated=false');
  const commitment=await makeDisposableCheckpointCommitment({readCheckpoint:async()=>fs.readFile(file),
    checkpointBytes,subject:{providerOrigin,storageServiceId},options:provision});
  const subject={providerOrigin,storageServiceId};
  const initBytes=storageCheckpointInitializationClaimBytes({subject,checkpointBytes,
    grantInput:storageCheckpointProvisionInput({checkpointBytes,authorityKeySha256,notBeforeMs,expiresAtMs}),grantSignature});
  const pubInput=storageCheckpointPublicationInput({key:commitment.key,commitmentSha256:commitment.config.commitmentSha256,
    provider:commitment.config.commitmentArchive.provider,endpoint:commitment.config.commitmentArchive.endpoint,
    bucket:commitment.config.commitmentArchive.bucket,notBeforeMs,expiresAtMs});
  const publicationSignature=crypto.sign(null,pubInput,operator.privateKey);
  const pubBytes=storageCheckpointClaimBytes({subject,kind:'publication',payloadSha256:commitment.config.commitmentSha256,
    approvalSha256:sha(Buffer.concat([pubInput,publicationSignature]))});
  const initTransport=makeImmutableClaimTransport({subject,kind:'initialization',bytes:initBytes,operator,notBeforeMs,expiresAtMs});
  try{
  const pubTransport=makeImmutableClaimTransport({subject,kind:'publication',bytes:pubBytes,operator,notBeforeMs,expiresAtMs});
  try{
  assert.equal((await initTransport.open().consumeIfAbsent(subject,initBytes)).created,true);
  assert.equal((await pubTransport.open().consumeIfAbsent(subject,pubBytes)).created,true);
  const {recoveryManifest}=writeDisposableRecoveryManifest({directory,recoverySigner:crypto.generateKeyPairSync('ed25519'),
    options:{subject,checkpointBytes,witnessPublicKey:witness.publicKey,operatorPublicKey:operator.publicKey,
      grantSignature,notBeforeMs,expiresAtMs,commitmentPublicKey:commitment.config.commitmentPublicKey,
      commitmentSha256:commitment.config.commitmentSha256,commitmentArchive:commitment.config.commitmentArchive,
      publicationSignature,initialization:initTransport.recoveryConfig(),publication:pubTransport.recoveryConfig()}});
  let signingFault='',signCalls=0;
  const configuration={...commitment.config,recoveryManifest,providerOrigin,storageServiceId,authorityPublicKey:authority.publicKey,
    authorityKeySha256:keyPin(authority.publicKey),witnessPublicKey:witness.publicKey,
    operatorPublicKey:operator.publicKey,grantSignature,notBeforeMs,expiresAtMs,
    provider:options.provider,endpoint:options.endpoint,bucket:options.bucket,reader,commands,fixtureOnly:true,
    readCheckpoint:async()=>fs.readFile(file),
    signBytes:async input=>{
      signCalls++;
      if(signingFault==='withdraw')await fs.unlink(file);
      if(signingFault==='mode-change')process.env.NODE_ENV='production';
      if(signingFault==='commitment-withdraw')commitment.setFault('missing');
      return crypto.sign(null,input,signingFault==='wrong-key'?operator.privateKey:authority.privateKey);
    }};
  let responder=createDisposableStorageCheckpointAuthority(configuration);
  let lastReply,challengeCount=0;
  const requestCheckpoint=async(challenge,signal)=>{
    assert.equal(signal.aborted,false);
    assert.deepEqual(Object.keys(challenge),['kind','providerOrigin','storageServiceId','nonce']);
    assert.equal(challenge.providerOrigin,providerOrigin);
    assert.equal(challenge.storageServiceId,storageServiceId);
    assert.match(challenge.nonce,/^[A-Za-z0-9_-]{43}$/u);
    challengeCount++;
    lastReply=await responder.respond(challenge,signal);
    return lastReply;
  };
  const current={client,archive:options,authorityPublicKey:authority.publicKey,authorityKeySha256:keyPin(authority.publicKey),commitmentSha256:commitment.config.commitmentSha256,recoveryManifestSha256:recoveryManifest.manifestSha256,requestCheckpoint};
  const mode=process.env.NODE_ENV;
  try{
    process.env.NODE_ENV='production';
    await assert.rejects(reconcileStorageTransitionCurrent(current),{code:'STORAGE_TRANSITION_CURRENT_REFUSED'});
    assert.equal(challengeCount,0);
  }finally{process.env.NODE_ENV=mode;}
  const verified=await reconcileStorageTransitionCurrent(current);
  assert.equal(verified.challengeResponseVerified,true);
  assert.equal(verified.localReservationMatched,true);
  assert.equal(verified.independentHighWaterVerified,false);
  assert.equal(verified.generationActivated,false);
  const old=lastReply;
  await assert.rejects(reconcileStorageTransitionCurrent({...current,requestCheckpoint:async()=>old}),{code:'STORAGE_TRANSITION_CURRENT_REFUSED'});
  await assert.rejects(reconcileStorageTransitionCurrent({...current,authorityPublicKey:witness.publicKey,
    authorityKeySha256:keyPin(witness.publicKey)}),{code:'STORAGE_TRANSITION_CURRENT_REFUSED'});
  for(const [index,value] of [[2,'2'],[3,'active'],[8,crypto.randomUUID()],[15,'other-version'],[18,'other-bucket'],[20,1],[21,'f'.repeat(64)],[22,'f'.repeat(64)],[0,2]]){
    await assert.rejects(reconcileStorageTransitionCurrent({...current,requestCheckpoint:async(challenge,signal)=>{
      const reply=await requestCheckpoint(challenge,signal),r=JSON.parse(reply.body);
      r[index]=value;const body=Buffer.from(JSON.stringify(r));
      return {body,signature:crypto.sign(null,Buffer.concat([Buffer.from(STORAGE_TRANSITION_CURRENT_DOMAIN),body]),authority.privateKey)};
    }}),{code:'STORAGE_TRANSITION_CURRENT_REFUSED'});
  }
  const ledger='paper_account_reservation_proof.storage_generation_transition_reservations';
  const clear=()=>mutator.query('DELETE FROM '+ledger+' WHERE storage_service_id=$1',[storageServiceId]);
  // Simulate owner restore of a pre-reservation DB, then a competing
  // proposal, with actual committed row changes in a disposable DB only.
  try{
    await clear();
    const prior=challengeCount;
    await assert.rejects(reconcileStorageTransitionCurrent(current),{code:'STORAGE_TRANSITION_CURRENT_REFUSED'});
    assert.equal(challengeCount,prior);
    await mutator.query('INSERT INTO '+ledger+'(provider_id,storage_service_id,previous_generation_id,previous_checkpoint_sha256,candidate_generation_id,operation_id,proposal_sha256) VALUES($1,$2,$3,$4,$5,$6,$7)',
      [providerOrigin,storageServiceId,previousGenerationId,checkpoint,crypto.randomUUID(),crypto.randomUUID(),crypto.randomBytes(32)]);
    await assert.rejects(reconcileStorageTransitionCurrent(current),{code:'STORAGE_TRANSITION_CURRENT_REFUSED'});
    assert.equal(challengeCount,prior);
  }finally{await clear();assert.equal(await restore(),true);}
  // A change while the independent response is being obtained is refused
  // by the second SQL read. No authorization is returned.
  try{
    await assert.rejects(reconcileStorageTransitionCurrent({...current,requestCheckpoint:async(challenge,signal)=>{
      const reply=await requestCheckpoint(challenge,signal);await clear();return reply;
    }}),{code:'STORAGE_TRANSITION_CURRENT_REFUSED'});
  }finally{await clear();assert.equal(await restore(),true);}
  assert.equal((await reconcileStorageTransitionCurrent(current)).localReservationMatched,true);
  // A new authority object has no in-memory checkpoint; it must reread
  // the independently supplied fixture file. Missing or changed state
  // never seeds itself from SQL or from a challenge.
  responder=createDisposableStorageCheckpointAuthority(configuration);
  assert.equal((await reconcileStorageTransitionCurrent(current)).localReservationMatched,true);
  const probe=Object.freeze({kind:'paper.storage.transition-current.challenge.v3',
    providerOrigin,storageServiceId,nonce:crypto.randomBytes(32).toString('base64url')});
  await assert.rejects(responder.respond({...probe,kind:'paper.storage.transition-current.challenge.v1'}));
  await assert.rejects(responder.respond({...probe,kind:'paper.storage.transition-current.challenge.v2'}));
  await assert.rejects(reconcileStorageTransitionCurrent({...current,recoveryManifestSha256:undefined}));
  await assert.rejects(reconcileStorageTransitionCurrent({...current,recoveryManifestSha256:'f'.repeat(64)}));
  await assert.rejects(reconcileStorageTransitionCurrent({...current,requestCheckpoint:async(challenge,signal)=>{
    const reply=await requestCheckpoint(challenge,signal),r=JSON.parse(reply.body);r[0]=2;r[1]='paper.storage.transition-current.v2';r.pop();
    const body=Buffer.from(JSON.stringify(r));return {body,signature:crypto.sign(null,Buffer.concat([Buffer.from('paper:storage-transition-current-checkpoint:v2\0'),body]),authority.privateKey)};
  }}));
  await assert.rejects(reconcileStorageTransitionCurrent({...current,commitmentSha256:undefined}));
  await assert.rejects(reconcileStorageTransitionCurrent({...current,commitmentSha256:'f'.repeat(64)}));
  const before=signCalls;
  for(const f of ['missing','fork','deleted','rewound','governance','tampered']){
    commitment.setFault(f);await assert.rejects(responder.respond(probe),{code:'STORAGE_CHECKPOINT_AUTHORITY_REFUSED'});
  }
  commitment.setFault('');assert.equal(signCalls,before);
  const wrongApproval=createDisposableStorageCheckpointAuthority({...configuration,grantSignature:Buffer.alloc(64)});
  await assert.rejects(wrongApproval.respond(probe),{code:'STORAGE_CHECKPOINT_AUTHORITY_REFUSED'});
  assert.throws(()=>createDisposableStorageCheckpointAuthority({...configuration,grantSignature:undefined}));
  const substitutedResponder=createDisposableStorageCheckpointAuthority({...configuration,
    authorityPublicKey:alternateAuthority.publicKey,authorityKeySha256:keyPin(alternateAuthority.publicKey),
    signBytes:async input=>{signCalls++;return crypto.sign(null,input,alternateAuthority.privateKey);}});
  await assert.rejects(substitutedResponder.respond(probe),{code:'STORAGE_CHECKPOINT_AUTHORITY_REFUSED'});
  const legacy=JSON.parse(checkpointBytes.toString('utf8'));
  delete legacy.authorityKeySha256;
  await fs.writeFile(file,JSON.stringify(legacy));
  await assert.rejects(responder.respond(probe),{code:'STORAGE_CHECKPOINT_AUTHORITY_REFUSED'});
  await fs.writeFile(file,checkpointBytes);
  await assert.rejects(responder.respond({...probe,operationId}));
  await assert.rejects(responder.respond({...probe,storageServiceId:crypto.randomUUID()}));
  await fs.unlink(file);
  await assert.rejects(responder.respond(probe));
  assert.equal(signCalls,before);
  await fs.writeFile(file,checkpointBytes,{mode:0o600,flag:'wx'});
  const originalClock=Date.now,clockStart=originalClock();let clockReads=0;
  try{
    Date.now=()=>++clockReads===1?clockStart:clockStart+12001;
    await assert.rejects(responder.respond(probe));
  }finally{Date.now=originalClock;}
  assert.equal(signCalls,before);
  signingFault='commitment-withdraw';
  await assert.rejects(responder.respond(probe));commitment.setFault('');
  signingFault='wrong-key';
  await assert.rejects(responder.respond(probe));
  signingFault='withdraw';
  await assert.rejects(responder.respond(probe));
  await fs.writeFile(file,checkpointBytes,{mode:0o600,flag:'wx'});
  signingFault='mode-change';
  try{
    await assert.rejects(responder.respond(probe),{code:'STORAGE_CHECKPOINT_AUTHORITY_REFUSED'});
  }finally{process.env.NODE_ENV=mode;}
  signingFault='';
  try{
    await assert.rejects(reconcileStorageTransitionCurrent({...current,requestCheckpoint:async(challenge,signal)=>{
      const reply=await requestCheckpoint(challenge,signal);
      process.env.NODE_ENV='production';return reply;
    }}),{code:'STORAGE_TRANSITION_CURRENT_REFUSED'});
  }finally{process.env.NODE_ENV=mode;}
  fault='fork';
  await assert.rejects(responder.respond(probe));
  fault='';
  assert.equal((await reconcileStorageTransitionCurrent(current)).localReservationMatched,true);
  console.log('STORAGE_CHECKPOINT_AUTHORITY actualEd25519=true persistentFixtureFile=true authorityRecreated=true missingStateRefused=true callerProposalRefused=true stateWithdrawalDuringSignRefused=true wrongSignerRefused=true fixtureGateWithdrawalRefused=true reconciliationGateWithdrawalRefused=true persistedAuthorityKeySubstitutionRefused=true legacyUnboundRecordRefused=true independentOperatorApprovalRefused=true archiveForkRefused=true independentCustody=false nonrewindableStore=false');
  }finally{pubTransport.cleanup();}
  }finally{initTransport.cleanup();}
  }finally{await fs.rm(directory,{recursive:true,force:true});}
  console.log('STORAGE_TRANSITION_CURRENT realPg18=true actualEd25519=true freshChallenge=true recoveryDigestBound=true v2DowngradeRefused=true replayRefused=true restoredMissingRowRefused=true substitutedRowRefused=true concurrentWithdrawalRefused=true distinctAuthority=true syntheticAuthority=true independentHighWater=false generationActivated=false');
  // Existing OAuth path may never interpret this namespace.
  await assert.rejects(inspectPortableS3ObjectLock({...options,sample:{key,versionId,sha256:sha(raw)}}));
  console.log('STORAGE_TRANSITION_ARCHIVE realSqlReservation=true actualEd25519=true exactVersion=true alternateProposalRefused=true forkRefused=true deleteMarkerRefused=true changedVersionRefused=true governanceRefused=true tamperRefused=true syntheticS3=true independentHighWater=false generationActivated=false');
}
