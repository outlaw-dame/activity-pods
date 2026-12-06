/** Real disposable PostgreSQL permit, synthetic read-only archive.
 * This proof does not observe a native storage commit or certify custody.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import {observeHostedArchivedClaim} from './hosted-archive-reconciliation.mjs';
const sha=value=>crypto.createHash('sha256').update(value).digest('hex');
export async function proveHostedArchiveReconciliation({directory,operator,baseText,ticket,ticketSha256,write,revoke,permit}){
  const witness=crypto.generateKeyPairSync('ed25519');
  const base=JSON.parse(Buffer.from(JSON.parse(baseText).payload,'base64url').toString('utf8'));
  const providerOrigin=base.origins.provider;
  const scope=base.reconciliation;
  const receipt={v:1,kind:'paper.dataset.creation.v1',providerOrigin,dataset:ticket.claim.dataset,
    ownerWebid:ticket.claim.ownerWebid,reservationId:scope.reservationId,ticketSha256,
    assemblerSha256:sha('synthetic assembler'),storageServiceId:crypto.randomUUID(),storageGenerationId:crypto.randomUUID(),
    storageEventId:crypto.randomUUID(),storageEventSha256:sha('synthetic event, not native evidence'),
    committedAtMs:ticket.claim.issuedAtMs+1};
  const raw=Buffer.from(JSON.stringify({receipt,signature:crypto.sign(null,Buffer.concat([
    Buffer.from('paper:dataset-creation-evidence:v1\0'),Buffer.from(JSON.stringify(Object.values(receipt)))
  ]),witness.privateKey).toString('base64url')}));
  const versionId='synthetic-exact-version',bucket='paper-disposable-test';
  const key='paper/dataset-witness/creation/v1/'+sha('paper:dataset-archive:provider:v1\0'+providerOrigin)+'/'+
    receipt.storageServiceId+'/'+receipt.storageGenerationId+'/'+scope.reservationId;
  const authorizationFile=path.join(directory,'archive-observation.json');
  const auth={v:1,mode:'hosted-dataset-archive-observation',reconcilerBaseSha256:sha(baseText),
    reservationId:scope.reservationId,ticketSha256,storageServiceId:receipt.storageServiceId,
    storageGenerationId:receipt.storageGenerationId,assemblerSha256:receipt.assemblerSha256,
    witnessKeySha256:sha(witness.publicKey.export({type:'spki',format:'der'})),
    receiptSha256:sha(raw),storageEventSha256:receipt.storageEventSha256,
    archive:{provider:'storj',endpoint:'https://gateway.storjshare.io/',bucket,versionId,
      minRetentionDays:400,minRemainingDays:30},notBefore:base.notBefore,expiresAt:base.expiresAt};
  const bytes=Buffer.from(JSON.stringify(auth));
  await write(authorizationFile,JSON.stringify({payload:bytes.toString('base64url'),
    signature:crypto.sign(null,bytes,operator.privateKey).toString('base64url')}));
  const values={
    GetBucketVersioningCommand:{Status:'Enabled'},
    GetObjectLockConfigurationCommand:{ObjectLockConfiguration:{ObjectLockEnabled:'Enabled',
      Rule:{DefaultRetention:{Mode:'COMPLIANCE',Days:430}}}},
    ListObjectVersionsCommand:{IsTruncated:false,Versions:[{Key:key,VersionId:versionId,IsLatest:true,Size:raw.length}],DeleteMarkers:[]},
    HeadObjectCommand:{VersionId:versionId,ContentLength:raw.length},
    GetObjectRetentionCommand:{Retention:{Mode:'COMPLIANCE',RetainUntilDate:new Date(Date.now()+500*86400000)}},
    GetObjectCommand:{VersionId:versionId,Body:raw}
  };
  const commands=Object.fromEntries(Object.keys(values).map(n=>[n,class{constructor(input){this.name=n;this.input=input;}}]));
  let calls=[],withdraw=false,withdrawArchive=false;
  const reader={async send(command,{abortSignal}){
    assert.equal(abortSignal.aborted,false);assert.equal(command.input.Bucket,bucket);
    assert(Object.hasOwn(values,command.name));calls.push(command.name);
    if(withdraw&&command.name==='GetBucketVersioningCommand')await revoke();
    if(withdrawArchive&&command.name==='GetObjectCommand')await fs.unlink(authorizationFile);
    return values[command.name];
  }};
  const observe=()=>observeHostedArchivedClaim({authorizationFile,witnessPublicKey:witness.publicKey,reader,commands});
  try{
    const result=await observe();
    assert.equal(result.sqlPendingPermitVerified,true);assert.equal(result.operatorArchiveAuthorizationVerified,true);
    assert.equal(result.storageCommitIndependentlyObserved,false);assert.equal(result.canonicalCompletionAuthorized,false);
    assert.equal(result.evidence.reservationId,scope.reservationId);
    assert(calls.includes('GetObjectCommand'));
    await revoke();calls=[];
    await assert.rejects(observe(),{code:'HOSTED_ARCHIVE_RECONCILIATION_REFUSED'});assert.equal(calls.length,0);
    await permit();withdraw=true;calls=[];
    await assert.rejects(observe(),{code:'HOSTED_ARCHIVE_RECONCILIATION_REFUSED'});
    assert(calls.includes('GetBucketVersioningCommand'));assert(!calls.includes('GetObjectCommand'));
    await permit();withdraw=false;calls=[];
    assert.equal((await observe()).sqlPendingPermitVerified,true);
    withdrawArchive=true;calls=[];
    await assert.rejects(observe(),{code:'HOSTED_ARCHIVE_RECONCILIATION_REFUSED'});
    assert(calls.includes('GetObjectCommand'));
    // A file withdrawal during the body read must not admit a later HEAD.
    assert.equal(calls.filter(n=>n==='HeadObjectCommand').length,1);
    calls=[];
    await assert.rejects(observe(),{code:'HOSTED_ARCHIVE_RECONCILIATION_REFUSED'});assert.equal(calls.length,0);
    console.log('HOSTED_ARCHIVE_SQL_OBSERVATION '+JSON.stringify({realPg18:true,exactRetainedTicket:true,
      permitBeforeAndAfterArchiveIO:true,permitWithdrawalDenied:true,authorizationWithdrawalDenied:true,
      inFlightArchiveAuthorizationWithdrawalDenied:true,
      syntheticArchive:true,independentStorageCommit:false,canonicalCompletion:false,productionReleased:false}));
  }finally{await fs.rm(authorizationFile,{force:true});}
}
