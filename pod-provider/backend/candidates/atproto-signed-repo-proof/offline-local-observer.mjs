/** Offline local observation candidate. Not independent custody, not a
 * physical commit receipt. No SQL, HTTP, storage admin or archive client.
 */
import crypto from 'node:crypto';
import mode from '../../utils/paper-release-mode.mts';
import {recoverExpiredScopedDatasetClaim} from './dataset-claim-codec.mjs';
import {verifyNativeLocalEvent} from './dataset-native-local-event.mjs';
import {verifySignedLocalObservation} from './dataset-signed-local-observation.mjs';

const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
function deny(){throw Object.assign(Error('Offline local observation refused'),{code:'OFFLINE_LOCAL_OBSERVATION_REFUSED'});}
function decode(value,max){
  if(typeof value!=='string'||value.length>Math.ceil(max*4/3)+4||!/^([A-Za-z0-9+/]+={0,2})$/u.test(value))deny();
  const bytes=Buffer.from(value,'base64');
  if(!bytes.length||bytes.length>max||bytes.toString('base64')!==value)deny();
  return bytes;
}
export function verifyOfflineScope(baseText,observationText){
  // Derive the expected reconciler deployment identity from the signed base
  // solely to verify that document offline. This is not a local Railway
  // workload identity, nor admission to any reconciler or SQL role.
  try{
    if(typeof baseText!=='string'||Buffer.byteLength(baseText)>8192||
       typeof observationText!=='string'||Buffer.byteLength(observationText)>8192)deny();
    const base=JSON.parse(Buffer.from(JSON.parse(baseText).payload,'base64url').toString('utf8'));
    return mode.hostedLocalObservationAuthorization(observationText,baseText,{env:{
      NODE_ENV:'production',PAPER_RELEASE_MODE:'hosted-staging-helper',
      RAILWAY_PROJECT_ID:base.railwayProjectId,RAILWAY_ENVIRONMENT_ID:base.railwayEnvironmentId,
      RAILWAY_SERVICE_ID:base.railwayServiceId,RAILWAY_PRIVATE_DOMAIN:base.privateDomain
    }});
  }catch{deny();}
}
export function signOfflineLocalObservation({baseText,observationText,payload,signature,inspectorLine,
  issuerPublicKey,observerPrivateKey}={}){
  try{
    const a=verifyOfflineScope(baseText,observationText);
    if(!(observerPrivateKey instanceof crypto.KeyObject)||observerPrivateKey.type!=='private'||
       observerPrivateKey.asymmetricKeyType!=='ed25519'||
       !(issuerPublicKey instanceof crypto.KeyObject)||issuerPublicKey.type!=='public'||
       issuerPublicKey.asymmetricKeyType!=='ed25519')deny();
    const observerPublicKey=crypto.createPublicKey(observerPrivateKey);
    const pin=k=>sha(k.export({type:'spki',format:'der'}));
    if(pin(observerPublicKey)!==a.observerKeySha256||pin(issuerPublicKey)!==a.claimIssuerKeySha256||
       pin(observerPublicKey)===pin(issuerPublicKey))deny();
    const {ticket,proof}=recoverExpiredScopedDatasetClaim(payload,signature,issuerPublicKey,a.providerOrigin);
    if(proof.reservationId!==a.reservationId||proof.sha256.toString('hex')!==a.ticketSha256)deny();
    if(typeof inspectorLine!=='string'||Buffer.byteLength(inspectorLine)>16500)deny();
    const fields=inspectorLine.split(' ');
    if(fields.length!==4||fields[0]!=='PAPER_LOCAL_EVENT')deny();
    const [event,seal,registration]=fields.slice(1).map(s=>decode(s,4096));
    const observedAtMs=Date.now();
    verifyNativeLocalEvent({event,seal,registration,ticket,issuerPublicKey,expected:a,now:observedAtMs});
    const observation=[1,'paper.dataset.local-observation.v1',a.reconcilerBaseSha256,a.providerOrigin,
      proof.dataset,a.reservationId,a.ticketSha256,a.assemblerSha256,a.storageServiceId,a.storageGenerationId,
      a.snapshotId,a.challenge,a.observerKeySha256,sha(event),sha(seal),sha(registration),
      a.observationAuthorizationSha256,observedAtMs];
    const signed=crypto.sign(null,Buffer.concat([Buffer.from('paper:dataset-local-observation:v1\0'),
      Buffer.from(JSON.stringify(observation))]),observerPrivateKey).toString('base64url');
    const raw=Buffer.from(JSON.stringify({observation,signature:signed,event:event.toString('base64url'),
      seal:seal.toString('base64url'),registration:registration.toString('base64url')}));
    // Use the same verifier as reconciliation. Recheck live authorization
    // after signing; never return a raw generic signature or unverified bytes.
    const current=verifyOfflineScope(baseText,observationText);
    verifySignedLocalObservation({raw,ticket,issuerPublicKey,observerPublicKey,authorization:current});
    return raw;
  }catch{deny();}
}
