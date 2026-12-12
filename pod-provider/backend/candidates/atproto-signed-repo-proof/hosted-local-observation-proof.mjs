/** Disposable real PG18 reconciliation permit with synthetic local bytes.
 * Native container suite separately qualifies exact real Jena bytes.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import {verifyScopedDatasetClaimMaterial} from './dataset-claim-codec.mjs';
import {fixtureSignedLocalObservation} from './dataset-local-observation-fixture.mjs';
import {observeHostedLocalEvidence,observeHostedSnapshotEvidence} from './hosted-local-observation.mjs';
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
export async function proveHostedLocalObservation({directory,operator,baseText,ticket,ticketSha256,issuerPublicKey,write,permit,revoke}){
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
  const captured=Date.now();
  const raw=fixtureSignedLocalObservation({event,seal,registration,ticket,authorization:{...a,providerOrigin:base.origins.provider,observationAuthorizationSha256:sha(signAuth(a))},
    observerPrivateKey:observer.privateKey,observedAtMs:Date.now()});
  const observe=(overrides={})=>observeHostedLocalEvidence({authorizationFile:authFile,raw,
    observerPublicKey:observer.publicKey,...overrides});
  const acquisitionFile=path.join(directory,'snapshot-acquisition.json'),acquirer=crypto.generateKeyPairSync('ed25519');
  const grant={v:1,mode:'hosted-dataset-snapshot-acquisition',observationAuthorizationSha256:sha(signAuth(a)),
    sourceVolumeIdentitySha256:sha('fixture source'),destinationIdentitySha256:sha('fixture destination'),
    acquirerKeySha256:sha(acquirer.publicKey.export({type:'spki',format:'der'})),notBefore:a.notBefore,expiresAt:a.expiresAt};
  const acquisitionText=signAuth(grant),ds=ticket.claim.dataset,r=a.reservationId;
  const material=verifyScopedDatasetClaimMaterial(ticket,issuerPublicKey,base.origins.provider,ticket.claim.expiresAtMs-1);
  const intent=Buffer.from(JSON.stringify([1,'paper.dataset.creation-intent.v1',a.storageServiceId,a.storageGenerationId,
    ticketSha256,a.assemblerSha256,material.payload.toString('base64url'),material.signature.toString('base64url')]));
  const files=new Map([
    ['configuration/'+ds+'.ttl',Buffer.from('synthetic config')],
    ['native-intent/generation',Buffer.from(a.storageServiceId+'\n'+a.storageGenerationId+'\n')],
    ['native-intent/dataset-'+ds,intent],['native-intent/reservation-'+r,intent],
    ['native-intent/configuration-'+r,Buffer.from('synthetic config')],['native-intent/layout-'+r,Buffer.from('synthetic layout')],
    ['native-intent/registered-'+r,registration],['native-intent/event-'+r,event],['native-intent/sealed-'+r,seal],
    ['databases/'+ds+'/Data-0001/SPO.dat',Buffer.from('data')],['databases/'+ds+'Acl/Data-0001/SPO.dat',Buffer.from('acl')]
  ]);
  const manifest=Buffer.from('paper.dataset.scoped-snapshot.v1\n'+[a.snapshotId,a.storageServiceId,a.storageGenerationId,ds,r,
    ticketSha256,a.assemblerSha256].join('\t')+'\n'+[...files.keys()].sort().map(n=>[n,files.get(n).length,sha(files.get(n))].join('\t')).join('\n')+'\n');
  const acquisition=[1,'paper.dataset.snapshot-acquisition.v1',sha(acquisitionText),sha(signAuth(a)),a.snapshotId,a.challenge,
    grant.sourceVolumeIdentitySha256,grant.destinationIdentitySha256,grant.acquirerKeySha256,sha(manifest),ticketSha256,captured,captured];
  const signature=crypto.sign(null,Buffer.concat([Buffer.from('paper:dataset-snapshot-acquisition:v1\0'),
    Buffer.from(JSON.stringify(acquisition))]),acquirer.privateKey).toString('base64url');
  const statement=Buffer.from(JSON.stringify({acquisition,signature}));
  const observeSnapshot=(overrides={})=>observeHostedSnapshotEvidence({authorizationFile:authFile,raw,observerPublicKey:observer.publicKey,
    acquisitionAuthorizationFile:acquisitionFile,manifest,statement,acquirerPublicKey:acquirer.publicKey,...overrides});
  try{
    await save();await write(acquisitionFile,acquisitionText);
    const bound=await observeSnapshot();
    assert.equal(bound.sqlPendingPermitVerified,true);assert.equal(bound.snapshotManifestSha256,sha(manifest));
    assert.equal(bound.originalLayoutSha256,sha('synthetic layout'));
    assert.equal(bound.scopedContentSha256,sha(JSON.stringify([ds,r,sha('synthetic layout'),
      [...files.keys()].sort().map(n=>[n,files.get(n).length,sha(files.get(n))])])));
    assert.equal(bound.canonicalCompletionAuthorized,false);assert.equal(bound.providerVolumeIdentityVerified,false);
    await assert.rejects(observeSnapshot({manifest:Buffer.concat([manifest,Buffer.from('\n')])}));
    await fs.unlink(acquisitionFile);await assert.rejects(observeSnapshot());await write(acquisitionFile,acquisitionText);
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
    await assert.rejects(observeSnapshot(),{code:'HOSTED_LOCAL_OBSERVATION_REFUSED'});
    await assert.rejects(observe(),{code:'HOSTED_LOCAL_OBSERVATION_REFUSED'});
    await permit();assert.deepEqual(await observe(),result);assert.deepEqual(await observeSnapshot(),bound);
    await fs.unlink(authFile);
    await assert.rejects(observe(),{code:'HOSTED_LOCAL_OBSERVATION_REFUSED'});
    console.log('HOSTED_SIGNED_LOCAL_OBSERVATION realPg18=true expiredOriginalTicket=true operatorScope=true distinctObserverKey=true challengeReplayRefused=true withdrawnPermitRefused=true syntheticLocalBytes=true signedAcquisitionBound=true acquisitionPermitWithdrawalRefused=true independentCustody=false canonicalCompletion=false');
  }finally{await fs.rm(authFile,{force:true});await fs.rm(acquisitionFile,{force:true});}
}
