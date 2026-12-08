/**
 * NONACTIVATED external S3-compatible conditional-create acceptance probe.
 * Creates TWO competing attempts at ONE random synthetic receipt key.
 *
 * Irreversible retention: the winning version is expected to remain locked
 * for the explicitly selected profile (400-day archive-policy rehearsal
 * or 30-day disposable capability test). Use only a disposable bucket, under
 * a separately approved operator profile; this is NEVER an auth service.
 *
 * This tests conditional creation, not external signer independence,
 * comprehensive WORM deletion enforcement, or fresh monotonic authority.
 */
import crypto from 'node:crypto';
import {inspectPortableS3ObjectLock,inspectDisposableS3ObjectLock,validatePortableS3Endpoint} from
 './oauth-portable-s3-custody-readonly.mjs';
import {assertReceipt} from './oauth-s3-compliance-archive.mjs';

// Only Storj's exact existing test bucket may omit the random suffix.
// Other providers keep the prior strict disposable-bucket pattern.
const BUCKET=/^paper-worm-disposable-[a-z0-9](?:[a-z0-9-]{3,33}[a-z0-9])$/u;
function disposableBucket(provider,bucket){
 return (provider==='storj'&&bucket==='paper-worm-disposable')||
  BUCKET.test(bucket||'');
}
const HEX=/^[a-f0-9]{64}$/u;
const VERSION=/^\S{1,512}$/u;
const REQUIRED=['PutObjectCommand','GetBucketVersioningCommand',
 'GetObjectLockConfigurationCommand','ListObjectVersionsCommand',
 'HeadObjectCommand','GetObjectRetentionCommand','GetObjectCommand'];
const BASE='paper/oauth-witness/epochs/v1/';
const REVISION='0000000000000000001';
const DAY=86400000;
function observedTime(clock,minimumDays){
  const value=clock();
  if(!Number.isSafeInteger(value)||value<0||value>Number.MAX_SAFE_INTEGER-minimumDays*DAY)
    deny('PORTABLE_WORM_WRITE_CLOCK_UNSAFE');
  return value;
}

function deny(code){
  const error=new Error('Disposable S3 write-once acceptance refused');
  error.code=code;
  throw error;
}
// Bound even an adapter which ignores abort; late results cannot authorize.
async function bounded(action,ms=7000){
  const signal=globalThis.AbortSignal.timeout(ms);
  let abort;
  try{
    const deadline=new Promise((_,reject)=>{
      abort=()=>reject(Error('qualification deadline'));
      signal.addEventListener('abort',abort,{once:true});
    });
    const result=await Promise.race([deadline,Promise.resolve().then(()=>{
      if(signal.aborted)deny('PORTABLE_WORM_WRITE_AMBIGUOUS');
      return action(signal);
    })]);
    if(signal.aborted)deny('PORTABLE_WORM_WRITE_AMBIGUOUS');
    return result;
  }finally{if(abort)signal.removeEventListener('abort',abort);}
}
async function assertSingleAttempt(client){
  try{
    if(typeof client?.config?.maxAttempts!=='function'||await bounded(()=>client.config.maxAttempts(),1000)!==1)
      deny('PORTABLE_WORM_WRITE_RETRY_UNSAFE');
  }catch{deny('PORTABLE_WORM_WRITE_RETRY_UNSAFE');}
}
function denyResponse(e){
  return (e?.name==='PreconditionFailed'&&e?.$metadata?.httpStatusCode===412)||
    (e?.name==='ConditionalRequestConflict'&&e?.$metadata?.httpStatusCode===409);
}
function syntheticReceipt(subject,hash){
  return Buffer.from(JSON.stringify({
    kind:'paper.witness.epoch.v1',subject,revision:'1',
    operationId:crypto.randomUUID(),eventSha256:hash
  }));
}
function validVersion(version){
  return typeof version==='string'&&VERSION.test(version)&&
    version!=='null'&&[...version].every(ch=>{
      const n=ch.codePointAt(0);
      return n>32&&n!==127;
    });
}
/**
 * Both PutObject calls are attempted exactly once, concurrently. There is
 * NO retry on lost acknowledgment. If either outcome is ambiguous, refuse,
 * even if an eventual read could identify one object version.
 *
 * We do not attempt DELETE or PUT ObjectRetention from this tool: the
 * separately administered security operator must run that adversarial
 * compliance procedure with a different principal and a sacrificial bucket.
 */
export async function probeDisposableS3ConditionalCreate({
  provider,endpoint,approvedEndpoint=null,bucket,writer,reader,commands,
  explicitBucketApproval,retentionProfile='archive-400d',clock=()=>Date.now()
}={}){
  const short=retentionProfile==='disposable-30d';
  const minimumDays=short?30:400;
  const inspect=short?inspectDisposableS3ObjectLock:inspectPortableS3ObjectLock;
  if(!['archive-400d','disposable-30d'].includes(retentionProfile)||
     process.env.PAPER_PORTABLE_WORM_WRITE_DISPOSABLE!=='confirmed'||
     !disposableBucket(provider,bucket)||
     explicitBucketApproval!==(short?'retain-disposable-30d:':'permanently-retain:')+bucket||
     !writer||!reader||writer===reader||
     typeof writer.send!=='function'||typeof reader.send!=='function'||
     !commands||REQUIRED.some(n=>typeof commands[n]!=='function')||
     typeof clock!=='function')
    deny('PORTABLE_WORM_WRITE_CONFIGURATION_UNSAFE');
  validatePortableS3Endpoint(provider,endpoint,approvedEndpoint);
  await Promise.all([assertSingleAttempt(reader),assertSingleAttempt(writer)]);
  // No mutating commands are issued before independent restricted reader
  // positively verifies bucket versioning, COMPLIANCE and required duration.
  const config={
    provider,endpoint,approvedEndpoint,bucket,reader,commands,
    clock
  };
  const before=await inspect(config);
  if(before.configurationObserved!==true||before.releaseAccepted!==false)
    deny('PORTABLE_WORM_WRITE_POLICY_UNVERIFIED');

  const subject=crypto.randomBytes(32).toString('hex');
  const key=BASE+subject+'/'+REVISION;
  const first=syntheticReceipt(subject,crypto.randomBytes(32).toString('hex'));
  const second=syntheticReceipt(subject,crypto.randomBytes(32).toString('hex'));
  if(first.equals(second))deny('PORTABLE_WORM_WRITE_CONFIGURATION_UNSAFE');
  assertReceipt(key,first);
  assertReceipt(key,second);
  // Prove the random key really is new before any irreversible operation.
  // Do not silently select another key when a listing is ambiguous.
  let history;
  try{history=await bounded(signal=>reader.send(new commands.ListObjectVersionsCommand({
    Bucket:bucket,Prefix:key,MaxKeys:10}),{abortSignal:signal}));}
  catch{deny('PORTABLE_WORM_WRITE_INITIAL_HISTORY_UNSAFE');}
  if(history?.IsTruncated!==false||!Array.isArray(history.Versions)||history.Versions.length!==0||
     !Array.isArray(history.DeleteMarkers??[])||(history.DeleteMarkers??[]).length!==0||
     !Array.isArray(history.CommonPrefixes??[])||(history.CommonPrefixes??[]).length!==0)
    deny('PORTABLE_WORM_WRITE_INITIAL_HISTORY_UNSAFE');
  await Promise.all([assertSingleAttempt(reader),assertSingleAttempt(writer)]);
  if(process.env.PAPER_PORTABLE_WORM_WRITE_DISPOSABLE!=='confirmed')deny('PORTABLE_WORM_WRITE_CONFIGURATION_UNSAFE');
  const admitted=()=>process.env.PAPER_PORTABLE_WORM_WRITE_DISPOSABLE==='confirmed';
  async function attempt(bytes){
    try{
      const result=await bounded(signal=>{
        if(!admitted())deny('PORTABLE_WORM_WRITE_CONFIGURATION_UNSAFE');
        return writer.send(new commands.PutObjectCommand({
        Bucket:bucket,Key:key,Body:bytes,IfNoneMatch:'*',
        ContentType:'application/octet-stream',
        ContentMD5:crypto.createHash('md5').update(bytes).digest('base64'),
        ChecksumSHA256:crypto.createHash('sha256').update(bytes).digest('base64')
      }),{abortSignal:signal});
      });
      if(![200,201].includes(result?.$metadata?.httpStatusCode)||
         !validVersion(result?.VersionId))
        deny('PORTABLE_WORM_WRITE_ACK_UNVERIFIED');
      return {type:'accepted',version:result.VersionId};
    }catch(error){
      if(error?.code?.startsWith('PORTABLE_WORM_WRITE_'))throw error;
      if(denyResponse(error))return {type:'conflict'};
      deny('PORTABLE_WORM_WRITE_AMBIGUOUS');
    }
  }
  // Measure from immediately before mutation, not from readback. A newly
  // created version must actually retain the selected full duration; a
  // historical remaining-life rule cannot qualify fresh writes. Floor to seconds for
  // S3 providers whose retention timestamps use second precision.
  const writeStartedAtMs=observedTime(clock,minimumDays);
  const requiredRetainUntilMs=Math.floor(writeStartedAtMs/1000)*1000+minimumDays*DAY;
  // One random key and at most TWO PutObject invocations, no retries.
  // Promise.allSettled waits for both requests, even if one is ambiguous.
  const results=await Promise.allSettled([attempt(first),attempt(second)]);
  if(results.some(x=>x.status!=='fulfilled'))
    deny('PORTABLE_WORM_WRITE_AMBIGUOUS');
  const firstResult=results[0].value,secondResult=results[1].value;
  const approved=firstResult.type==='accepted'&&secondResult.type==='conflict'?
    {bytes:first,version:firstResult.version}:
    secondResult.type==='accepted'&&firstResult.type==='conflict'?
      {bytes:second,version:secondResult.version}:null;
  if(!approved)deny('PORTABLE_WORM_WRITE_CONDITIONAL_NOT_PROVEN');
  const sha256=crypto.createHash('sha256').update(approved.bytes).digest('hex');
  if(!HEX.test(sha256))deny('PORTABLE_WORM_WRITE_BODY_UNVERIFIED');
  const certified=await inspect({
    ...config,sample:{key,versionId:approved.version,sha256}
  });
  if(!admitted()||certified.receiptVerified!==true||certified.versionId!==approved.version||
     certified.payloadSha256!==sha256||certified.retentionDays<minimumDays||
     certified.releaseAccepted!==false)
    deny('PORTABLE_WORM_WRITE_READBACK_UNVERIFIED');
  const readbackAtMs=observedTime(clock,minimumDays);
  if(readbackAtMs<writeStartedAtMs)deny('PORTABLE_WORM_WRITE_CLOCK_UNSAFE');
  if(!Number.isSafeInteger(certified.retainUntilMs)||certified.retainUntilMs<requiredRetainUntilMs)
    deny('PORTABLE_WORM_WRITE_FRESH_RETENTION_UNSAFE');

  return Object.freeze({
    schema:short?'paper.portable-s3.disposable-conditional-create-observation.v1':'paper.portable-s3.conditional-create-observation.v1',
    ...(short?{qualificationScope:'disposable-capability-only',productionArchiveRetentionVerified:false}:{}),
    provider,bucket,key,versionId:approved.version,payloadSha256:sha256,
    observedConditionalConflict:true,
    observedOneVersionReadback:true,
    confirmedObjectRetention:true,
    writeStartedAtMs,readbackAtMs,retainUntilMs:certified.retainUntilMs,
    freshRetentionMinimumDays:minimumDays,
    independentlyAdministered:false,
    hostileDeleteRetentionVerified:false,
    monotonicLatestHeadVerified:false,
    releaseAccepted:false
  });
}
