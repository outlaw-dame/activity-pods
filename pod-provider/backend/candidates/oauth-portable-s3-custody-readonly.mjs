/**
 * NONACTIVATED provider-neutral, strictly READ-ONLY S3 Object Lock
 * qualification. AWS STS/ExpectedBucketOwner is NOT simulated here.
 * No application grant/signature/access token may depend on this result.
 *
 * The provider's immutable S3 object versions are not, by themselves,
 * an independently operated monotonically advancing head.
 */
import {createHash,timingSafeEqual,KeyObject} from 'node:crypto';
import {Buffer} from 'node:buffer';
import {isIP} from 'node:net';
import {assertReceipt} from './oauth-s3-compliance-archive.mjs';
import {verifyExpiredScopedDatasetClaim} from './atproto-signed-repo-proof/dataset-claim-codec.mjs';
import {verifyDatasetCreationReceipt} from './atproto-signed-repo-proof/dataset-creation-evidence.mjs';
import releaseMode from '../utils/paper-release-mode.mts';
import {pinStorageTransition,verifyStorageTransitionReceipt} from './atproto-signed-repo-proof/storage-transition-receipt.mjs';
import {pinStorageCheckpointClaim} from './atproto-signed-repo-proof/storage-checkpoint-claim-codec.mjs';
import {pinStorageCheckpointCommitment,verifyStorageCheckpointCommitment} from './atproto-signed-repo-proof/storage-checkpoint-commitment.mjs';

const BUCKET=/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/u;
const HEX=/^[a-f0-9]{64}$/u;
const VERSION=/^.{1,512}$/u;
// Avoid control characters without relying on a control-character regexp.
function validVersion(value){
  return typeof value==='string'&&value!=='null'&&VERSION.test(value)&&
    !Array.from(value).some(ch=>{
      const code=ch.codePointAt(0);
      return code<=32||code===127;
    });
}
// Historical pre-deny objects must be qualified by the SAME independent
// exact-version/Object-Lock readback as epoch receipts. Do not accept
// arbitrary app keys or prefixes supplied by browser/client requests.
const KEY=/^paper\/oauth-witness\/(?:epochs\/v1\/[a-f0-9]{64}\/[0-9]{19}|pre-deny\/v1\/[a-f0-9]{64}\/[0-9]{19}\/[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})$/u;
// Explicitly reviewed independent dual-status generation receipt namespace.
const GENERATION_KEY=/^paper\/oauth-authority\/generations\/v1\/[a-f0-9]{64}\/[0-9]{19}$/u;
const DAY=86_400_000;
const MAX_READ=1024;
const MAX_DATASET_READ=4096;
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const OVERALL_MS=30000;
const CALL_MS=7000;
const REQUIRED=[
  'GetBucketVersioningCommand','GetObjectLockConfigurationCommand',
  'ListObjectVersionsCommand','HeadObjectCommand',
  'GetObjectRetentionCommand','GetObjectCommand'
];
function deny(code){
  const e=new Error('External S3-compatible immutable custody not qualified');
  e.code=code;throw e;
}
function validateEndpoint(provider,endpoint,approvedEndpoint=null){
  // Known providers receive hard-pinned vendor origins. A *different*
  // S3 implementation may be inspected only against an operator-pinned
  // exact HTTPS origin and still NEVER counts as trusted release custody.
  if(!['backblaze-b2','storj','custom-s3'].includes(provider))
    deny('PORTABLE_WORM_PROVIDER_UNSUPPORTED');
  if(typeof endpoint!=='string'||endpoint.length>256)
    deny('PORTABLE_WORM_ENDPOINT_UNSAFE');
  let u;
  try{u=new URL(endpoint);}catch{deny('PORTABLE_WORM_ENDPOINT_UNSAFE');}
  if(u.href!==endpoint||u.protocol!=='https:'||u.username||
      u.password||u.port||u.pathname!=='/'||u.search||u.hash)
    deny('PORTABLE_WORM_ENDPOINT_UNSAFE');
  if(provider==='storj'){
    if(u.hostname!=='gateway.storjshare.io')
      deny('PORTABLE_WORM_ENDPOINT_UNSAFE');
  }else if(provider==='backblaze-b2'){
    if(!/^s3\.[a-z0-9]+(?:-[a-z0-9]+)*\.backblazeb2\.com$/u.test(u.hostname))
      deny('PORTABLE_WORM_ENDPOINT_UNSAFE');
  }else{
    if(typeof approvedEndpoint!=='string'||approvedEndpoint!==endpoint)
      deny('PORTABLE_WORM_ENDPOINT_NOT_PINNED');
    // Restrict custom S3 endpoints to operator-reviewed public DNS names,
    // not IP literals, local-only DNS suffixes, IDN edge cases or wildcards.
    // The CLI is read-only. This is not a substitute for operator DNS/TLS
    // review, a signed manifest, or an independent immutable signer.
    if(isIP(u.hostname)!==0||
       !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/u.test(u.hostname)||
       /\.(?:local|localhost|internal|invalid|test|example|onion)$/u.test(u.hostname))
      deny('PORTABLE_WORM_ENDPOINT_UNSAFE');
  }
  return Object.freeze({provider,endpoint});
}
function makeClock(clock){
  if(typeof clock!=='function')deny('PORTABLE_WORM_CONFIGURATION_UNSAFE');
  const now=clock();
  if(!Number.isSafeInteger(now)||now<=0||now>Number.MAX_SAFE_INTEGER-3650*DAY)
    deny('PORTABLE_WORM_CLOCK_UNSAFE');
  return now;
}
function retentionDuration(retention){
  const r=retention?.ObjectLockConfiguration?.Rule?.DefaultRetention;
  if(r?.Mode!=='COMPLIANCE')return 0;
  const one=Number(r.Days!==undefined)+Number(r.Years!==undefined);
  const value=r.Days??r.Years;
  if(one!==1||!Number.isSafeInteger(value)||value<=0)return 0;
  const days=r.Days!==undefined?value:365*value;
  return Number.isSafeInteger(days)?days:0;
}
// Bound even an injected reader that ignores its abort signal. The actual
// pinned SDK is expected to honor cancellation and close the HTTP stream.
function waitFor(promise,signal){
  return new Promise((resolve,reject)=>{
    const abort=()=>reject(Object.assign(Error('Read deadline'),{code:'PORTABLE_WORM_REMOTE_UNAVAILABLE'}));
    if(signal.aborted){Promise.resolve(promise).catch(()=>{});abort();return;}
    signal.addEventListener('abort',abort,{once:true});
    Promise.resolve(promise).then(resolve,reject).finally(()=>signal.removeEventListener('abort',abort));
  });
}
function discardBody(body){
  try{if(typeof body?.destroy==='function')body.destroy();}catch{/* no remote error details */}
}
async function readBytes(body,maxRead,signal){
  if(signal.aborted){discardBody(body);deny('PORTABLE_WORM_REMOTE_UNAVAILABLE');}
  if(Buffer.isBuffer(body)||body instanceof Uint8Array){
    if(body.length<1||body.length>maxRead)deny('PORTABLE_WORM_BODY_UNSAFE');
    return Buffer.from(body);
  }
  if(!body||typeof body[Symbol.asyncIterator]!=='function')deny('PORTABLE_WORM_BODY_UNSAFE');
  const iterator=body[Symbol.asyncIterator](),parts=[];let size=0,finished=false;
  try{
    while(true){
      const part=await waitFor(iterator.next(),signal);
      if(part.done){finished=true;break;}
      if(!(part.value instanceof Uint8Array)||part.value.length===0)deny('PORTABLE_WORM_BODY_UNSAFE');
      size+=part.value.length;
      if(size>maxRead)deny('PORTABLE_WORM_BODY_UNSAFE');
      parts.push(Buffer.from(part.value));
    }
  }catch(e){
    if(e?.code?.startsWith('PORTABLE_WORM_'))throw e;
    deny('PORTABLE_WORM_REMOTE_UNAVAILABLE');
  }finally{
    if(!finished){
      discardBody(body);
      try{Promise.resolve(iterator.return?.()).catch(()=>{});}catch{/* bounded cleanup */}
    }
  }
  if(size<1)deny('PORTABLE_WORM_BODY_UNSAFE');
  return Buffer.concat(parts,size);
}
/**
 * Supports pinned Backblaze/Storj origins or an explicitly operator-pinned
 * custom S3 HTTPS origin. None supplies universal AWS STS/IAM identity.
 * Checks bucket versioning, COMPLIANCE default retention and, if supplied,
 * a historical exact-version receipt against an operator-pinned SHA256.
 *
 * Does NOT claim account isolation, delete/overwrite refusal, conditional
 * PutObject support, key-custody integrity, signed latest state or release.
 */
async function inspectPortable({
  provider,endpoint,approvedEndpoint=null,reader,commands,bucket,sample=null,
  minRetentionDays=400,minRemainingDays=30,clock=()=>Date.now(),abortSignal
}={},datasetEvidence=null,disposableCapability=false){
  validateEndpoint(provider,endpoint,approvedEndpoint);
  if(process.env.NODE_TLS_REJECT_UNAUTHORIZED==='0'||
     process.env.AWS_ENDPOINT_URL||process.env.AWS_ENDPOINT_URL_S3||
     process.env.AWS_CA_BUNDLE||process.env.NODE_EXTRA_CA_CERTS)
    deny('PORTABLE_WORM_TRANSPORT_UNSAFE');
  if(!reader||typeof reader.send!=='function'||!commands||
     REQUIRED.some(n=>typeof commands[n]!=='function')||
     !BUCKET.test(bucket||'')||
     !Number.isSafeInteger(minRetentionDays)||minRetentionDays<(disposableCapability?30:365)||
     minRetentionDays>3000||
     !Number.isSafeInteger(minRemainingDays)||minRemainingDays<1||
     minRemainingDays>minRetentionDays)
    deny('PORTABLE_WORM_CONFIGURATION_UNSAFE');
  // Snapshot the exact independent pin before any remote work, for both
  // namespaces. A mutated caller object cannot change the expected digest.
  if(sample!==null){
    if(typeof sample!=='object'||Array.isArray(sample)||
       typeof sample.key!=='string'||typeof sample.sha256!=='string'||
       (datasetEvidence===null?!(KEY.test(sample.key)||GENERATION_KEY.test(sample.key)):
         sample.key!==datasetEvidence.key)||!HEX.test(sample.sha256)||!validVersion(sample.versionId))
      deny('PORTABLE_WORM_SAMPLE_INVALID');
    sample=Object.freeze({key:sample.key,sha256:sample.sha256,versionId:sample.versionId});
  }
  const now=makeClock(clock),deadline=AbortSignal.timeout(OVERALL_MS);
  const overall=abortSignal===undefined?deadline:AbortSignal.any([deadline,abortSignal]);
  const maxRead=datasetEvidence===null?MAX_READ:MAX_DATASET_READ;
  const call=async(name,args={},signal=AbortSignal.any([overall,AbortSignal.timeout(CALL_MS)]))=>{
    try {
      if(signal.aborted)deny('PORTABLE_WORM_REMOTE_UNAVAILABLE');
      const pending=Promise.resolve(reader.send(new commands[name]({Bucket:bucket,...args}),{abortSignal:signal}));
      // If an adapter resolves late despite cancellation, do not leave its
      // body hanging open. Real SDK clients also receive the abort signal.
      if(name==='GetObjectCommand')pending.then(value=>{if(signal.aborted)discardBody(value?.Body);},()=>{});
      return await waitFor(pending,signal);
    }catch{deny('PORTABLE_WORM_REMOTE_UNAVAILABLE')}
  };
  async function policy(){
    const [v,l]=await Promise.all([
      call('GetBucketVersioningCommand'),
      call('GetObjectLockConfigurationCommand')
    ]);
    const days=retentionDuration(l);
    if(v?.Status!=='Enabled'||l?.ObjectLockConfiguration?.ObjectLockEnabled!=='Enabled'||
       days<minRetentionDays)
      deny('PORTABLE_WORM_BUCKET_NOT_COMPLIANT');
    return days;
  }
  const days=await policy();
  if(sample===null)return Object.freeze({
    provider,configurationObserved:true,receiptVerified:false,
    operatorIndependenceVerified:false,conditionalCreateOnlyVerified:false,
    latestHeadVerified:false,releaseAccepted:false,retentionDays:days
  });
  const history=await call('ListObjectVersionsCommand',{
    Prefix:sample.key,MaxKeys:10
  });
  // One version; no newer delete marker. A locked old version is not
  // the current credential generation if someone hides it.
  if(history?.IsTruncated!==false||!Array.isArray(history.Versions)||
     history.Versions.length!==1||
     !Array.isArray(history.DeleteMarkers??[])||
     (history.DeleteMarkers??[]).length!==0||
     !Array.isArray(history.CommonPrefixes??[])||(history.CommonPrefixes??[]).length!==0||
     history.Versions[0]?.Key!==sample.key||
     history.Versions[0]?.VersionId!==sample.versionId||
     history.Versions[0]?.IsLatest!==true||
     !Number.isSafeInteger(history.Versions[0]?.Size)||
     history.Versions[0].Size<32||history.Versions[0].Size>maxRead)
    deny('PORTABLE_WORM_VERSION_HISTORY_UNSAFE');
  const head=await call('HeadObjectCommand',{Key:sample.key});
  if(head?.VersionId!==sample.versionId||head?.DeleteMarker===true||
     head?.ContentLength!==history.Versions[0].Size)
    deny('PORTABLE_WORM_CURRENT_VERSION_UNSAFE');
  const r=await call('GetObjectRetentionCommand',{
    Key:sample.key,VersionId:sample.versionId
  });
  const until=r?.Retention?.RetainUntilDate instanceof Date?
    r.Retention.RetainUntilDate.getTime():
    Date.parse(r?.Retention?.RetainUntilDate);
  if(r?.Retention?.Mode!=='COMPLIANCE'||!Number.isFinite(until)||
     until<now+minRemainingDays*DAY)
    deny('PORTABLE_WORM_RETENTION_UNSAFE');
  const readSignal=AbortSignal.any([overall,AbortSignal.timeout(CALL_MS)]);
  const content=await call('GetObjectCommand',{
    Key:sample.key,VersionId:sample.versionId
  },readSignal);
  if(content?.VersionId!==sample.versionId||content?.DeleteMarker===true||
     (content?.ContentLength!==undefined&&content.ContentLength!==head.ContentLength)){
    discardBody(content?.Body);deny('PORTABLE_WORM_VERSION_CHANGED');
  }
  const bytes=await readBytes(content.Body,maxRead,readSignal);
  if(bytes.length!==head.ContentLength)
    deny('PORTABLE_WORM_BODY_UNSAFE');
  if(datasetEvidence===null){
    try{assertReceipt(sample.key,bytes)}catch{deny('PORTABLE_WORM_BODY_UNSAFE');}
  }
  const digest=createHash('sha256').update(bytes).digest();
  if(!timingSafeEqual(digest,Buffer.from(sample.sha256,'hex')))
    deny('PORTABLE_WORM_DIGEST_MISMATCH');
  let evidence;
  if(datasetEvidence!==null){
    const raw=bytes.toString('utf8');
    if(!Buffer.from(raw,'utf8').equals(bytes))deny('PORTABLE_WORM_BODY_UNSAFE');
    evidence=datasetEvidence.kind==='storage-transition'?
      verifyStorageTransitionReceipt({raw:bytes,expected:datasetEvidence.expected,
        witnessPublicKey:datasetEvidence.witnessPublicKey,now}):
      datasetEvidence.kind==='storage-checkpoint-commitment'?
      verifyStorageCheckpointCommitment({raw:bytes,expected:datasetEvidence.expected,
        commitmentPublicKey:datasetEvidence.commitmentPublicKey,now}):
      datasetEvidence.kind==='storage-checkpoint-claim'?
      pinStorageCheckpointClaim({subject:datasetEvidence.subject,kind:datasetEvidence.claimKind,bytes}):
      verifyDatasetCreationReceipt({raw,ticket:datasetEvidence.ticket,
        issuerPublicKey:datasetEvidence.issuerPublicKey,witnessPublicKey:datasetEvidence.witnessPublicKey,
        expected:datasetEvidence.expected,now});
  }
  const latest=await call('HeadObjectCommand',{Key:sample.key});
  if(latest?.VersionId!==sample.versionId||latest?.DeleteMarker===true||latest?.ContentLength!==bytes.length)
    deny('PORTABLE_WORM_VERSION_CHANGED');
  await policy();
  if(overall.aborted||until<makeClock(clock)+minRemainingDays*DAY)deny('PORTABLE_WORM_RETENTION_UNSAFE');
  return Object.freeze({
    provider,configurationObserved:true,receiptVerified:true,
    operatorIndependenceVerified:false,conditionalCreateOnlyVerified:false,
    latestHeadVerified:false,releaseAccepted:false,retentionDays:days,
    versionId:sample.versionId,payloadSha256:sample.sha256,retainUntilMs:until,
    ...(evidence===undefined?{}:{evidence,storageCommitIndependentlyObserved:false,canonicalCompletionAuthorized:false})
  });
}
// The original OAuth entrypoint still accepts ONLY the existing OAuth keys.
export function inspectPortableS3ObjectLock(options){return inspectPortable(options);}

// A separate, fixed 30-day capability-test policy, never used by a
// production evidence verifier. Limit to the same disposable bucket and
// first synthetic epoch shape accepted by the operator race tools.
export function inspectDisposableS3ObjectLock({provider,endpoint,approvedEndpoint=null,reader,commands,bucket,sample=null,clock,abortSignal}={}){
  if(!((provider==='storj'&&bucket==='paper-worm-disposable')||
     /^paper-worm-disposable-[a-z0-9](?:[a-z0-9-]{3,33}[a-z0-9])$/u.test(bucket||''))||
     (sample!==null&&!/^paper\/oauth-witness\/epochs\/v1\/[a-f0-9]{64}\/0000000000000000001$/u.test(sample?.key||'')))
    deny('PORTABLE_WORM_CONFIGURATION_UNSAFE');
  return inspectPortable({provider,endpoint,approvedEndpoint,reader,commands,bucket,sample,clock,abortSignal,
    minRetentionDays:30,minRemainingDays:2},null,true).then(result=>Object.freeze({...result,
      qualificationScope:'disposable-capability-only',productionArchiveRetentionVerified:false}));
}

// Fixed dataset namespace: no caller-controlled prefix/key or generic body
// verifier. This is an operator candidate, never an ordinary provider API.
// Expected digest/version and witness public key must come from independent
// custody; the injected SDK reader/transport itself is not certified here.
export async function inspectPortableDatasetCreationReceipt({ticket,issuerPublicKey,witnessPublicKey,expected,versionId,
  provider,endpoint,approvedEndpoint=null,reader,commands,bucket,minRetentionDays=400,minRemainingDays=30,
  clock=()=>Date.now()}={}){
  const now=makeClock(clock);
  if(!expected||Object.getPrototypeOf(expected)!==Object.prototype||
     Object.keys(expected).length!==6||!['providerOrigin','assemblerSha256','storageServiceId','storageGenerationId',
       'witnessKeySha256','receiptSha256'].every(k=>Object.hasOwn(expected,k))||
     !['assemblerSha256','witnessKeySha256','receiptSha256'].every(k=>typeof expected[k]==='string'&&HEX.test(expected[k]))||
     !['storageServiceId','storageGenerationId'].every(k=>typeof expected[k]==='string'&&UUID.test(expected[k]))||
     !validVersion(versionId))deny('PORTABLE_WORM_SAMPLE_INVALID');
  // Snapshot independently supplied material before network IO, including
  // the signed claim. Historical verification cannot revive the lease.
  const pinned=Object.freeze({...expected});
  const claim=verifyExpiredScopedDatasetClaim(ticket,issuerPublicKey,pinned.providerOrigin,now);
  const digestKey=key=>{
    if(!(key instanceof KeyObject)||key.type!=='public'||key.asymmetricKeyType!=='ed25519')deny('PORTABLE_WORM_SAMPLE_INVALID');
    return createHash('sha256').update(key.export({type:'spki',format:'der'})).digest('hex');
  };
  if(digestKey(witnessPublicKey)!==pinned.witnessKeySha256||digestKey(issuerPublicKey)===pinned.witnessKeySha256)
    deny('PORTABLE_WORM_SAMPLE_INVALID');
  const boundTicket=Object.freeze({claim:Object.freeze({...ticket.claim}),signature:ticket.signature});
  const scope=createHash('sha256').update('paper:dataset-archive:provider:v1\0').update(pinned.providerOrigin,'utf8').digest('hex');
  const key='paper/dataset-witness/creation/v1/'+scope+'/'+pinned.storageServiceId+'/'+pinned.storageGenerationId+'/'+claim.reservationId;
  const sample=Object.freeze({key,versionId,sha256:pinned.receiptSha256});
  return inspectPortable({provider,endpoint,approvedEndpoint,reader,commands,bucket,sample,minRetentionDays,minRemainingDays,clock},
    Object.freeze({key,ticket:boundTicket,issuerPublicKey,witnessPublicKey,expected:pinned}));
}
// Fixed first-transition namespace. Expected exact version, receipt digest,
// key and proposal pins must be retained independently of the inspected DB
// and archive. A historical receipt is not a fresh high-water response.
export async function inspectPortableStorageTransitionReceipt({expected,witnessPublicKey,versionId,
  provider,endpoint,approvedEndpoint=null,reader,commands,bucket,minRetentionDays=400,minRemainingDays=30,
  clock=()=>Date.now(),abortSignal}={}){
  const pinned=pinStorageTransition(expected,witnessPublicKey);
  if(!validVersion(versionId))deny('PORTABLE_WORM_SAMPLE_INVALID');
  const sample=Object.freeze({key:pinned.key,versionId,sha256:pinned.expected.receiptSha256});
  return inspectPortable({provider,endpoint,approvedEndpoint,reader,commands,bucket,sample,minRetentionDays,minRemainingDays,clock,abortSignal},
    Object.freeze({kind:'storage-transition',key:pinned.key,expected:pinned.expected,witnessPublicKey}));
}
// Fixed first-checkpoint commitment namespace, distinct from the reservation
// receipt. Exact digest/version and fourth key are independently pinned.
export async function inspectPortableStorageCheckpointCommitment({expected,commitmentPublicKey,commitmentSha256,versionId,
  provider,endpoint,approvedEndpoint=null,reader,commands,bucket,minRetentionDays=400,minRemainingDays=30,
  clock=()=>Date.now(),abortSignal}={}){
  const pinned=pinStorageCheckpointCommitment(expected,commitmentPublicKey);
  if(!validVersion(versionId)||typeof commitmentSha256!=='string'||!HEX.test(commitmentSha256)||commitmentSha256==='0'.repeat(64))
    deny('PORTABLE_WORM_SAMPLE_INVALID');
  const sample=Object.freeze({key:pinned.key,versionId,sha256:commitmentSha256});
  return inspectPortable({provider,endpoint,approvedEndpoint,reader,commands,bucket,sample,minRetentionDays,minRemainingDays,clock,abortSignal},
    Object.freeze({kind:'storage-checkpoint-commitment',key:pinned.key,expected:pinned.expected,commitmentPublicKey}));
}
// Fixed consumed-claim namespace; exact bytes are independently authorized.
export async function inspectPortableStorageCheckpointClaim({subject,kind,bytes,versionId,
  provider,endpoint,approvedEndpoint=null,reader,commands,bucket,abortSignal}={}){
  const pinned=pinStorageCheckpointClaim({subject,kind,bytes});
  if(!validVersion(versionId))deny('PORTABLE_WORM_SAMPLE_INVALID');
  const sample=Object.freeze({key:pinned.key,versionId,sha256:pinned.sha256});
  return inspectPortable({provider,endpoint,approvedEndpoint,reader,commands,bucket,sample,abortSignal},
    Object.freeze({kind:'storage-checkpoint-claim',key:pinned.key,subject:pinned.subject,claimKind:pinned.kind}));
}
// Operator-only candidate: every read is bounded by the exact separately
// signed V4 reconciliation authorization and current owner-private files.
// No environment-selected archive, arbitrary key, or caller-selected pins.
export async function inspectAuthorizedDatasetCreationReceipt({authorizationFile,baseFile,ticket,issuerPublicKey,
  witnessPublicKey,reader,commands,env=process.env,clock=()=>Date.now()}={}){
  const {readOwnerOnlyFile,hostedArchiveAuthorization}=releaseMode;
  const baseText=readOwnerOnlyFile(baseFile),authorizationText=readOwnerOnlyFile(authorizationFile);
  if(env.PAPER_HELPER_AUTHORIZATION_FILE!==baseFile)deny('PORTABLE_WORM_AUTHORIZATION_REFUSED');
  const admit=()=>{
    if(env.PAPER_HELPER_AUTHORIZATION_FILE!==baseFile||
       readOwnerOnlyFile(baseFile)!==baseText||readOwnerOnlyFile(authorizationFile)!==authorizationText)
      deny('PORTABLE_WORM_AUTHORIZATION_REFUSED');
    return hostedArchiveAuthorization(authorizationText,baseText,{env,now:clock});
  };
  const scope=admit(),a=scope.archive;
  if(!(issuerPublicKey instanceof KeyObject)||issuerPublicKey.type!=='public'||
     issuerPublicKey.asymmetricKeyType!=='ed25519'||
     createHash('sha256').update(issuerPublicKey.export({type:'spki',format:'der'})).digest('hex')!==scope.claimIssuerKeySha256)
    deny('PORTABLE_WORM_AUTHORIZATION_REFUSED');
  const claim=verifyExpiredScopedDatasetClaim(ticket,issuerPublicKey,scope.providerOrigin,makeClock(clock));
  if(claim.reservationId!==scope.reservationId||claim.sha256.toString('hex')!==scope.ticketSha256)
    deny('PORTABLE_WORM_AUTHORIZATION_REFUSED');
  const guardedReader={async send(command,options){
    admit();
    const result=await reader.send(command,options);
    try{admit();}catch(error){discardBody(result?.Body);throw error;}
    return result;
  }};
  const result=await inspectPortableDatasetCreationReceipt({ticket,issuerPublicKey,witnessPublicKey,
    expected:{providerOrigin:scope.providerOrigin,assemblerSha256:scope.assemblerSha256,
      storageServiceId:scope.storageServiceId,storageGenerationId:scope.storageGenerationId,
      witnessKeySha256:scope.witnessKeySha256,receiptSha256:scope.receiptSha256},
    versionId:a.versionId,provider:a.provider,endpoint:a.endpoint,
    approvedEndpoint:a.provider==='custom-s3'?a.endpoint:null,bucket:a.bucket,
    minRetentionDays:a.minRetentionDays,minRemainingDays:a.minRemainingDays,
    reader:guardedReader,commands,clock});
  admit();
  if(result.evidence.storageEventSha256!==scope.storageEventSha256)deny('PORTABLE_WORM_AUTHORIZATION_REFUSED');
  return Object.freeze({...result,operatorArchiveAuthorizationVerified:true});
}
export {validateEndpoint as validatePortableS3Endpoint};
