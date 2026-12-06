/** Disposable real PG18 reconciliation permit with synthetic local bytes.
 * Native container suite separately qualifies exact real Jena bytes.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import {fixtureSignedLocalObservation} from './dataset-local-observation-fixture.mjs';
import {observeHostedLocalEvidence} from './hosted-local-observation.mjs';
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
export async function proveHostedLocalObservation({directory,operator,baseText,ticket,ticketSha256,write,permit,revoke}){
  const observer=crypto.generateKeyPairSync('ed25519');
  const base=JSON.parse(Buffer.from(JSON.parse(baseText).payload,'base64url').toString('utf8'));
  const a={v:1,mode:'hosted-dataset-local-observation',reconcilerBaseSha256:sha(baseText),
    reservationId:base.reconciliation.reservationId,ticketSha256,
    storageServiceId:crypto.randomUUID(),storageGenerationId:crypto.randomUUID(),snapshotId:crypto.randomUUID(),
    challenge:crypto.randomBytes(32).toString('hex'),assemblerSha256:sha('synthetic assembler'),
    observerKeySha256:sha(observer.publicKey.export({type:'spki',format:'der'})),
    notBefore:base.notBefore,expiresAt:base.expiresAt};
  const authFile=path.join(directory,'local-observation.json');
  const signAuth=p=>{const bytes=Buffer.from(JSON.stringify(p));return JSON.stringify({payload:bytes.toString('base64url'),
    signature:crypto.sign(null,bytes,operator.privateKey).toString('base64url')});};
  const save=(p=a)=>write(authFile,signAuth(p));
  const registration=Buffer.from(JSON.stringify([1,'paper.dataset.local-registration.v1',a.storageServiceId,
    a.storageGenerationId,ticket.claim.dataset,a.reservationId,ticketSha256,a.assemblerSha256,sha('synthetic config'),sha('synthetic layout')]));
  const event=Buffer.from(JSON.stringify([1,'paper.dataset.local-creation-event.v1',base.origins.provider,
    ticket.claim.dataset,a.reservationId,ticketSha256,a.assemblerSha256,a.storageServiceId,a.storageGenerationId,
    crypto.randomUUID(),ticket.claim.issuedAtMs+1,sha(registration)]));
  const seal=Buffer.from(JSON.stringify([1,'paper.dataset.local-event-seal.v1',sha(event),ticket.claim.issuedAtMs+2]));
  const raw=fixtureSignedLocalObservation({event,seal,registration,ticket,authorization:{...a,providerOrigin:base.origins.provider,observationAuthorizationSha256:sha(signAuth(a))},
    observerPrivateKey:observer.privateKey,observedAtMs:Date.now()});
  const observe=(overrides={})=>observeHostedLocalEvidence({authorizationFile:authFile,raw,
    observerPublicKey:observer.publicKey,...overrides});
  try{
    await save();
    const result=await observe();
    assert.equal(result.sqlPendingPermitVerified,true);
    assert.equal(result.operatorObservationAuthorizationVerified,true);
    assert.equal(result.independentCustodyCertified,false);
    assert.equal(result.canonicalCompletionAuthorized,false);
    assert.equal(result.localEventSha256,sha(event));
    // Same scoped historical observation is idempotent, not a consuming
    // replay barrier. A fresh challenge must never accept the old signature.
    assert.deepEqual(await observe(),result);
    for(const change of [{challenge:crypto.randomBytes(32).toString('hex')},{snapshotId:crypto.randomUUID()},
      {reconcilerBaseSha256:sha('different base')},{observerKeySha256:base.claimIssuerKeySha256},
      {observerKeySha256:sha(operator.publicKey.export({type:'spki',format:'der'}))},
      {storageGenerationId:a.storageServiceId},{expiresAt:a.expiresAt-1},{expiresAt:Math.floor(Date.now()/1000)}]){
      await save({...a,...change});
      await assert.rejects(observe(),{code:'HOSTED_LOCAL_OBSERVATION_REFUSED'});
    }
    await save();
    // Re-encoding an otherwise valid operator envelope must fail closed.
    await write(authFile,JSON.stringify(JSON.parse(signAuth(a)),null,2));
    await assert.rejects(observe());
    await save();
    const altered=JSON.parse(raw);altered.signature='A'.repeat(86);
    await assert.rejects(observe({raw:Buffer.from(JSON.stringify(altered))}));
    await revoke();
    await assert.rejects(observe(),{code:'HOSTED_LOCAL_OBSERVATION_REFUSED'});
    await permit();assert.deepEqual(await observe(),result);
    await fs.unlink(authFile);
    await assert.rejects(observe(),{code:'HOSTED_LOCAL_OBSERVATION_REFUSED'});
    console.log('HOSTED_SIGNED_LOCAL_OBSERVATION realPg18=true expiredOriginalTicket=true operatorScope=true distinctObserverKey=true challengeReplayRefused=true withdrawnPermitRefused=true syntheticLocalBytes=true independentCustody=false canonicalCompletion=false');
  }finally{await fs.rm(authFile,{force:true});}
}
