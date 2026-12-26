/** Nonactivated signed acquisition + local observation binding.
 * A separately pinned key authenticates the asserted volume identity;
 * this does not verify provider ownership, physical commit or custody.
 */
import crypto from 'node:crypto';
import mode from '../../utils/paper-release-mode.mts';
import {verifySignedLocalObservation} from './dataset-signed-local-observation.mjs';
import {verifyExpiredScopedDatasetClaim,verifyScopedDatasetClaimMaterial} from './dataset-claim-codec.mjs';
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const DOMAIN=Buffer.from('paper:dataset-snapshot-acquisition:v1\0');
const HEX=/^[a-f0-9]{64}$/u;
function deny(){throw Object.assign(Error('Snapshot acquisition binding refused'),{code:'DATASET_SNAPSHOT_ACQUISITION_REFUSED'});}
function bytes(raw,max){
  if(!Buffer.isBuffer(raw)||raw.length<1||raw.length>max)deny();
  return Buffer.from(raw);
}
function canonical(raw,max){
  const b=bytes(raw,max),v=JSON.parse(b.toString('utf8'));
  if(!b.equals(Buffer.from(JSON.stringify(v))))deny();
  return {b,v};
}
function pin(key){
  if(!(key instanceof crypto.KeyObject)||key.type!=='public'||key.asymmetricKeyType!=='ed25519')deny();
  return sha(key.export({type:'spki',format:'der'}));
}
function manifestIndex(raw,a,dataset){
  const b=bytes(raw,65536),text=b.toString('utf8'),lines=text.split('\n');
  if(!b.equals(Buffer.from(text))||lines[0]!=='paper.dataset.scoped-snapshot.v1'||
     lines.at(-1)!==''||lines.length<13||lines.length>403)deny();
  const scope=[a.snapshotId,a.storageServiceId,a.storageGenerationId,dataset,a.reservationId,a.ticketSha256,a.assemblerSha256];
  if(lines[1]!==scope.join('\t'))deny();
  const r=a.reservationId,required=new Set(['configuration/'+dataset+'.ttl',
    ...['generation','dataset-'+dataset,'reservation-'+r,'configuration-'+r,'layout-'+r,
      'registered-'+r,'event-'+r,'sealed-'+r].map(n=>'native-intent/'+n)]);
  const physical=new RegExp('^databases/'+dataset+'(?:Acl|Mirror)?/(?:tdb\\.(?:lock|cfg)|Data-0001/[A-Za-z0-9_-]{1,64}\\.[A-Za-z0-9]{1,8})$','u');
  const entries=new Map();let total=0,last='';
  for(const line of lines.slice(2,-1)){
    const f=line.split('\t');
    if(f.length!==3||f[0]<=last||!(/^(0|[1-9][0-9]{0,9})$/u).test(f[1])||!HEX.test(f[2])||
       (!required.delete(f[0])&&!physical.test(f[0])))deny();
    const length=Number(f[1]);total+=length;
    if(total>2*1024*1024*1024)deny();
    entries.set(f[0],{length,hash:f[2]});last=f[0];
  }
  if(required.size||!entries.has('databases/'+dataset+'/Data-0001/SPO.dat')||
     !entries.has('databases/'+dataset+'Acl/Data-0001/SPO.dat'))deny();
  return {hash:sha(b),entries,total};
}
export function verifySignedSnapshotAcquisition({baseText,observationText,acquisitionText,manifest,statement,
  rawObservation,ticket,issuerPublicKey,observerPublicKey,acquirerPublicKey,env=process.env,now=Date.now()}={}){
  try{
    if(!Number.isSafeInteger(now)||now<=0)deny();
    const grant=mode.hostedSnapshotAcquisitionAuthorization(acquisitionText,observationText,baseText,{env,now:()=>now});
    const a=grant.observation;
    if(pin(acquirerPublicKey)!==grant.acquirerKeySha256||pin(issuerPublicKey)!==a.claimIssuerKeySha256||
       pin(observerPublicKey)!==a.observerKeySha256)deny();
    const proof=verifyExpiredScopedDatasetClaim(ticket,issuerPublicKey,a.providerOrigin,now);
    if(proof.reservationId!==a.reservationId||proof.sha256.toString('hex')!==a.ticketSha256)deny();
    const m=manifestIndex(manifest,a,proof.dataset);
    const {b,v}=canonical(statement,4096);
    if(!v||Object.getPrototypeOf(v)!==Object.prototype||Object.keys(v).join(',')!=='acquisition,signature'||
       !Array.isArray(v.acquisition)||v.acquisition.length!==13)deny();
    const captured=v.acquisition[11],readback=v.acquisition[12];
    if(!Number.isSafeInteger(captured)||!Number.isSafeInteger(readback)||
       captured<ticket.claim.expiresAtMs||captured<grant.notBefore*1000||readback<captured||
       readback>=grant.expiresAt*1000||readback>now)deny();
    const expected=[1,'paper.dataset.snapshot-acquisition.v1',grant.acquisitionAuthorizationSha256,
      a.observationAuthorizationSha256,a.snapshotId,a.challenge,grant.sourceVolumeIdentitySha256,
      grant.destinationIdentitySha256,grant.acquirerKeySha256,m.hash,a.ticketSha256,captured,readback];
    if(JSON.stringify(v.acquisition)!==JSON.stringify(expected)||typeof v.signature!=='string'||
       !/^[A-Za-z0-9_-]{86}$/u.test(v.signature))deny();
    const signature=Buffer.from(v.signature,'base64url');
    if(signature.length!==64||signature.toString('base64url')!==v.signature||
       !crypto.verify(null,Buffer.concat([DOMAIN,Buffer.from(JSON.stringify(expected))]),acquirerPublicKey,signature))deny();
    const observationBytes=bytes(rawObservation,20000);
    const observation=verifySignedLocalObservation({raw:observationBytes,ticket,issuerPublicKey,observerPublicKey,authorization:a,now});
    if(observation.observerObservedAtMs<readback)deny();
    const local=JSON.parse(observationBytes.toString('utf8')),prefix='native-intent/';
    for(const [field,name] of [['event','event-'],['seal','sealed-'],['registration','registered-']]){
      const data=Buffer.from(local[field],'base64url'),entry=m.entries.get(prefix+name+a.reservationId);
      if(!entry||entry.length!==data.length||entry.hash!==sha(data))deny();
    }
    // Registration is authenticated by the original event and independent
    // observer signature. Reconstruct the exact historical slot bytes from
    // the issuer-verified ticket, never trust a second caller-supplied pin.
    const registration=JSON.parse(Buffer.from(local.registration,'base64url').toString('utf8'));
    const configSha256=registration[8],originalLayoutSha256=registration[9];
    const material=verifyScopedDatasetClaimMaterial(ticket,issuerPublicKey,a.providerOrigin,ticket.claim.expiresAtMs-1);
    const intent=Buffer.from(JSON.stringify([1,'paper.dataset.creation-intent.v1',a.storageServiceId,
      a.storageGenerationId,a.ticketSha256,a.assemblerSha256,material.payload.toString('base64url'),
      material.signature.toString('base64url')]));
    const exact=(name,raw)=>{
      const entry=m.entries.get(name);
      if(!entry||entry.length!==raw.length||entry.hash!==sha(raw))deny();
    };
    exact(prefix+'generation',Buffer.from(a.storageServiceId+'\n'+a.storageGenerationId+'\n'));
    exact(prefix+'dataset-'+proof.dataset,intent);
    exact(prefix+'reservation-'+a.reservationId,intent);
    const config=m.entries.get('configuration/'+proof.dataset+'.ttl');
    const staged=m.entries.get(prefix+'configuration-'+a.reservationId);
    const layout=m.entries.get(prefix+'layout-'+a.reservationId);
    if(!config||!staged||!layout||config.length<1||config.length>65536||
       layout.length<1||layout.length>65536||config.hash!==configSha256||
       staged.hash!==configSha256||staged.length!==config.length||layout.hash!==originalLayoutSha256)deny();
    // Stable across snapshot IDs and mount device identities. Exact same
    // canonical ordering as the read-only relocation diagnostic. This is
    // a scoped manifest digest, not a whole-volume or anti-rollback proof.
    const scopedContentSha256=sha(JSON.stringify([proof.dataset,a.reservationId,originalLayoutSha256,
      [...m.entries].map(([name,e])=>[name,e.length,e.hash])]));
    return Object.freeze({...observation,outcome:'signed_snapshot_acquisition_bound',
      acquisitionAuthorizationSha256:grant.acquisitionAuthorizationSha256,acquisitionStatementSha256:sha(b),
      snapshotManifestSha256:m.hash,scopedContentSha256,originalLayoutSha256,sourceVolumeIdentitySha256:grant.sourceVolumeIdentitySha256,
      destinationIdentitySha256:grant.destinationIdentitySha256,acquirerKeySha256:grant.acquirerKeySha256,
      capturedAtMs:captured,readbackAtMs:readback,manifestFileCount:m.entries.size,manifestLogicalBytes:m.total,
      providerVolumeIdentityVerified:false,independentCustodyCertified:false,
      storageCommitIndependentlyObserved:false,canonicalCompletionAuthorized:false,releaseAccepted:false});
  }catch{deny();}
}
