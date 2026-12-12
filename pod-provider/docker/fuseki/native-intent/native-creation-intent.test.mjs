import {test} from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawn,execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {signScopedDatasetClaim,verifyScopedDatasetClaimMaterial} from '../../../backend/candidates/atproto-signed-repo-proof/dataset-claim-codec.mjs';

import {encodeNativeDatasetClaim} from '../../../backend/candidates/atproto-signed-repo-proof/dataset-native-claim-wire.mjs';

const source=path.dirname(fileURLToPath(import.meta.url));
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const origin='https://paper-provider.up.railway.app';
const service=crypto.randomUUID(),generation=crypto.randomUUID();
const issuer=crypto.generateKeyPairSync('ed25519');
const spki=issuer.publicKey.export({type:'spki',format:'der'});
const template=Buffer.from('fixed {dataset} assembler {dataset} \n');
const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'paper-native-intent-'));
const classes=path.join(tmp,'classes');
fs.mkdirSync(classes);
try {
  execFileSync('javac',['--release','17','-Xlint:all','-Werror','-d',classes,
    path.join(source,'NativeCreationIntent.java'),path.join(source,'NativeCreationIntentProof.java')],
    {timeout:30000,stdio:'pipe'});
}catch(error){fs.rmSync(tmp,{recursive:true,force:true});throw error;}
function journal(){
  const root=fs.mkdtempSync(path.join(tmp,'journal-'));
  fs.writeFileSync(path.join(root,'generation'),service+'\n'+generation+'\n',{mode:0o600,flag:'wx'});
  return root;
}
function ticket({dataset='claimtest-abcdefgh',reservationId=crypto.randomUUID(),issuedAtMs=Date.now()-1000,
  nonce=reservationId,signer=issuer.privateKey}={}){
  const claim={version:1,issuer:origin+'/provider',audience:'urn:activitypods:dataset-admin:v1',
    dataset,ownerWebid:origin+'/'+dataset,reservationId,nonce,issuedAtMs,expiresAtMs:issuedAtMs+120000};
  return signScopedDatasetClaim(claim,signer,origin,issuedAtMs);
}
function args(root,t,changes={}){
  const c=t.claim;
  const a=[root,origin,service,generation,spki.toString('base64'),sha(spki),template.toString('base64'),sha(template),
    c.dataset,c.ownerWebid,c.reservationId,c.nonce,String(c.issuedAtMs),String(c.expiresAtMs),t.signature,
    Buffer.from(template.toString().replaceAll('{dataset}',c.dataset)).toString('base64')];
  for(const [index,value] of Object.entries(changes))a[Number(index)]=value;
  return ['-cp',classes,'org.activitypods.paper.storage.NativeCreationIntentProof',...a];
}
function runProcess(command,argv,timeout=10000){
  return new Promise((resolve,reject)=>{
    const child=spawn(command,argv,{stdio:['ignore','pipe','pipe'],timeout});
    let out='',err='';
    child.stdout.on('data',x=>{out+=x;if(out.length>1024)child.kill('SIGKILL');});
    child.stderr.on('data',x=>{err+=x;if(err.length>1024)child.kill('SIGKILL');});
    child.once('error',reject);
    child.once('close',(code,signal)=>resolve({code,signal,out:out.trim(),err:err.trim()}));
  });
}
function run(root,t,changes={}){return runProcess('java',args(root,t,changes));}
const denied=result=>{assert.equal(result.signal,null);assert.equal(result.code,64);assert.equal(result.out,'');};
function files(root){return fs.readdirSync(root).sort();}
test('Node Ed25519 ticket and exact assembler match Java durable slots; abrupt process exit cannot replay',async()=>{
  const root=journal(),t=ticket(),c=t.claim;
  const material=verifyScopedDatasetClaimMaterial(t,issuer.publicKey,origin);
  const assemblerHash=sha(Buffer.from(template.toString().replaceAll('{dataset}',c.dataset)));
  const first=await run(root,t);
  assert.equal(first.code,0);assert.equal(first.out,material.proof.sha256.toString('hex')+' '+assemblerHash);
  const r=path.join(root,'reservation-'+c.reservationId),d=path.join(root,'dataset-'+c.dataset);
  const raw=fs.readFileSync(r);
  assert.deepEqual(raw,fs.readFileSync(d));
  assert.deepEqual(JSON.parse(raw),[1,'paper.dataset.creation-intent.v1',service,generation,
    material.proof.sha256.toString('hex'),assemblerHash,material.payload.toString('base64url'),t.signature]);
  assert.equal(fs.statSync(r).mode&0o777,0o600);
  assert.equal(fs.statSync(d).mode&0o777,0o600);
  denied(await run(root,t));
  denied(await run(root,ticket({dataset:'claimtest-ijklmnop',reservationId:c.reservationId})));
  assert.deepEqual(raw,fs.readFileSync(r));
  assert.equal(fs.existsSync(path.join(root,'dataset-claimtest-ijklmnop')),false);
});
test('competing independent JVMs cannot admit the same reservation or dataset twice',async()=>{
  const root=journal(),t=ticket();
  const results=await Promise.all(Array.from({length:4},()=>run(root,t)));
  assert.equal(results.filter(x=>x.code===0).length,1);
  results.filter(x=>x.code!==0).forEach(denied);
  assert.equal(files(root).length,3);
  const other=journal(),tickets=Array.from({length:4},()=>ticket());
  const outcomes=await Promise.all(tickets.map(t=>run(other,t)));
  assert.equal(outcomes.filter(x=>x.code===0).length,1);
  outcomes.filter(x=>x.code!==0).forEach(denied);
  assert.equal(files(other).filter(n=>n.startsWith('dataset-')).length,1);
  assert.equal(files(other).filter(n=>n.startsWith('reservation-')).length,4);
});
test('invalid ticket, wrong pins, future/expired lease and changed assembler never reserve',async()=>{
  const root=journal(),t=ticket();
  const alternate=crypto.generateKeyPairSync('ed25519');
  for(const [claim,change] of [
    [ticket({signer:alternate.privateKey}),{}],
    [ticket({issuedAtMs:Date.now()-180000}),{}],
    [ticket({issuedAtMs:Date.now()+30000}),{}],
    [ticket({nonce:crypto.randomUUID()}),{}],
    [t,{5:'0'.repeat(64)}],[t,{7:'0'.repeat(64)}],
    [t,{9:origin+'/claimtest-othername'}],[t,{15:Buffer.from('bad assembler').toString('base64')}],
    [t,{14:'A'.repeat(86)}],[t,{3:crypto.randomUUID()}]
  ])denied(await run(root,claim,change));
  assert.deepEqual(files(root),['generation']);
});
test('partial reservation, symlink, unsafe directory and changed generation fail closed',async()=>{
  const root=journal(),t=ticket();
  const slot=path.join(root,'reservation-'+t.claim.reservationId);
  fs.writeFileSync(slot,'',{mode:0o600,flag:'wx'});
  denied(await run(root,t));
  assert.equal(fs.statSync(slot).size,0);
  assert.equal(files(root).length,2);
  const root2=journal(),t2=ticket();
  fs.symlinkSync(path.join(root2,'generation'),path.join(root2,'dataset-'+t2.claim.dataset));
  denied(await run(root2,t2));
  assert.equal(fs.readFileSync(path.join(root2,'generation'),'utf8'),service+'\n'+generation+'\n');
  denied(await run(root2,t2));
  const root3=journal();fs.chmodSync(root3,0o755);
  denied(await run(root3,ticket()));
  const root4=journal(),alias=path.join(tmp,'alias');
  fs.symlinkSync(root4,alias);denied(await run(alias,ticket()));
  fs.unlinkSync(path.join(root4,'generation'));fs.symlinkSync(path.join(root3,'generation'),path.join(root4,'generation'));
  denied(await run(root4,ticket()));
  assert.deepEqual(files(root4),['generation']);
});
function wire(t,changes={}){
  return encodeNativeDatasetClaim({ticket:t,issuerPublicKey:issuer.publicKey,providerOrigin:origin,
    issuerKeySha256:sha(spki),template:template.toString(),templateSha256:sha(template),...changes});
}
function wireArgs(root,w){
  return [root,origin,service,generation,spki.toString('base64'),sha(spki),
    template.toString('base64'),sha(template),w.headers['x-paper-claim-payload'],
    w.headers['x-paper-claim-signature'],Buffer.from(w.body).toString('base64')];
}
function runWire(root,w){
  return runProcess('java',['-cp',classes,'org.activitypods.paper.storage.NativeCreationIntentProof',...wireArgs(root,w)]);
}
test('exact canonical Node wire header and body admit only once in Java',async()=>{
  const root=journal(),t=ticket(),w=wire(t);
  assert(Object.isFrozen(w));assert(Object.isFrozen(w.headers));
  assert.equal(w.headers['content-length'],String(Buffer.byteLength(w.body)));
  const result=await runWire(root,w);
  assert.equal(result.code,0,result.err);
  assert.equal(result.out,w.ticketSha256+' '+w.assemblerSha256);
  denied(await runWire(root,w));
  for(const change of [{issuerKeySha256:'0'.repeat(64)},{templateSha256:'0'.repeat(64)},
    {providerOrigin:'https://wrong.example'},{template:'changed {dataset}'}])
    assert.throws(()=>wire(t,change),{code:'DATASET_NATIVE_CLAIM_WIRE_REFUSED'});
});
test('storage wire refuses malformed or alternate canonical payloads even if signed',async()=>{
  const root=journal(),w=wire(ticket()),payload=Buffer.from(w.headers['x-paper-claim-payload'],'base64url');
  const text=payload.toString('utf8');
  for(const bytes of [Buffer.from(text.replace('[1,','[1, ')),
    Buffer.from(text.replace('urn:activitypods:dataset-admin:v1','urn:other')),
    Buffer.from(text.replace(/,(\d+)\]$/u,',0$1]')),
    Buffer.concat([payload,Buffer.from('\n')]),Buffer.alloc(2049,65)]){
    const headers={...w.headers,'x-paper-claim-payload':bytes.toString('base64url'),
      'x-paper-claim-signature':crypto.sign(null,bytes,issuer.privateKey).toString('base64url')};
    denied(await runWire(root,{...w,headers}));
  }
  denied(await runWire(root,{...w,headers:{...w.headers,
    'x-paper-claim-payload':w.headers['x-paper-claim-payload']+'='}}));
  denied(await runWire(root,{...w,body:w.body+'changed'}));
  assert.deepEqual(files(root),['generation']);
});
const legacyImage='semapps/jena-fuseki-webacl@sha256:e6098e796b8594353bd157ec9017976d65538e542884d3287390197208076561';
const candidateImage='paper-fuseki-hosted:ci';
const selectedImage=process.env.PAPER_NATIVE_INTENT_IMAGE;
function imageArgs(image,root,w){
  return ['run','--rm','--network','none','--read-only','--cap-drop','ALL',
    '--security-opt','no-new-privileges','--user',process.getuid()+':'+process.getgid(),
    '--mount','type=bind,src='+classes+',dst=/proof/classes,readonly',
    '--mount','type=bind,src='+root+',dst=/proof/journal',
    '--tmpfs','/tmp:rw,nosuid,nodev,noexec,size=16m','--entrypoint','java',image,
    '-XX:-UsePerfData','-cp','/proof/classes','org.activitypods.paper.storage.NativeCreationIntentProof',
    ...wireArgs('/proof/journal',w)];
}
test('legacy pinned image is incompatible and creates no intent',
  {skip:selectedImage!==legacyImage},async()=>{
  const root=journal(),w=wire(ticket());
  const result=await runProcess('docker',imageArgs(legacyImage,root,w),30000);
  assert.notEqual(result.code,0);
  assert.match(result.err,/UnsupportedClassVersionError/u);
  assert.deepEqual(files(root),['generation']);
});
test('candidate image runtime supports exact native claim and mounted intent journal',
  {skip:selectedImage!==candidateImage},async()=>{
  const root=journal(),w=wire(ticket());
  const result=await runProcess('docker',imageArgs(candidateImage,root,w),30000);
  assert.equal(result.code,0,result.err);
  assert.equal(result.out,w.ticketSha256+' '+w.assemblerSha256);
  denied(await runProcess('docker',imageArgs(candidateImage,root,w),30000));
  assert.equal(files(root).length,3);
});
if(selectedImage!==undefined&&![legacyImage,candidateImage].includes(selectedImage))throw Error('Unexpected disposable proof image');

test.after(()=>fs.rmSync(tmp,{recursive:true,force:true}));
