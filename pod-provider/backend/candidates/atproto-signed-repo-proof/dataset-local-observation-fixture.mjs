/** Disposable fixture signer. Never include this in a hosted helper image.
 * The test key is not independently administered and signs only a local
 * observation, not an independent storage commit receipt.
 */
import crypto from 'node:crypto';
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
export function fixtureSignedLocalObservation({event,seal,registration,ticket,authorization,observerPrivateKey,observedAtMs}){
  const a=authorization;
  const observation=[1,'paper.dataset.local-observation.v1',a.reconcilerBaseSha256,a.providerOrigin,
    ticket.claim.dataset,a.reservationId,a.ticketSha256,a.assemblerSha256,a.storageServiceId,a.storageGenerationId,
    a.snapshotId,a.challenge,a.observerKeySha256,sha(event),sha(seal),sha(registration),a.observationAuthorizationSha256,observedAtMs];
  const signature=crypto.sign(null,Buffer.concat([Buffer.from('paper:dataset-local-observation:v1\0'),
    Buffer.from(JSON.stringify(observation))]),observerPrivateKey).toString('base64url');
  return Buffer.from(JSON.stringify({observation,signature,event:event.toString('base64url'),
    seal:seal.toString('base64url'),registration:registration.toString('base64url')}));
}
