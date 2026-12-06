import {test} from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {spawnSync} from 'node:child_process';
import mode from '../../utils/paper-release-mode.js';
import {signScopedDatasetClaim,verifyScopedDatasetClaimMaterial} from './dataset-claim-codec.mjs';
import {verifySignedLocalObservation} from './dataset-signed-local-observation.mjs';
import {verifyOfflineScope,signOfflineLocalObservation} from './offline-local-observer.mjs';
import {verifySignedSnapshotAcquisition} from './dataset-signed-snapshot-acquisition.mjs';
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const pin=k=>sha(k.export({type:'spki',format:'der'}));
const operator=crypto.generateKeyPairSync('ed25519'),issuer=crypto.generateKeyPairSync('ed25519'),observer=crypto.generateKeyPairSync('ed25519');
const trust=operator.publicKey.export({type:'spki',format:'der'}).toString('base64');
mode._resetForTests({trustedKeys:[trust]});
function fixture(){
  const now=Date.now(),seconds=Math.floor(now/1000),provider='https://paper-provider.up.railway.app';
  const reservationId=crypto.randomUUID(),dataset='claimtest-abcdefgh';
  const claim={version:1,issuer:provider+'/provider',audience:'urn:activitypods:dataset-admin:v1',dataset,
    ownerWebid:provider+'/'+dataset,reservationId,nonce:reservationId,issuedAtMs:now-6000,expiresAtMs:now-4000};
  const ticket=signScopedDatasetClaim(claim,issuer.privateKey,provider,claim.issuedAtMs);
  const m=verifyScopedDatasetClaimMaterial(ticket,issuer.publicKey,provider,claim.issuedAtMs);
  const sign=value=>{const bytes=Buffer.from(JSON.stringify(value));return JSON.stringify({
    payload:bytes.toString('base64url'),signature:crypto.sign(null,bytes,operator.privateKey).toString('base64url')});};
  const base={v:4,mode:'hosted-staging-helper',role:'dataset-reconciler',railwayProjectId:crypto.randomUUID(),
    railwayEnvironmentId:crypto.randomUUID(),railwayServiceId:crypto.randomUUID(),privateDomain:'reconcile.railway.internal',
    origins:{provider,frontend:'https://paper-front.up.railway.app',callback:'https://paper-callback.up.railway.app',plc:'https://paper-plc.up.railway.app'},
    postgres:{host:'postgres.railway.internal',database:'paper'},fuseki:'http://fuseki.railway.internal:3030',
    postgresCaSha256:sha('ca'),claimIssuerKeySha256:pin(issuer.publicKey),notBefore:seconds-5,expiresAt:seconds+120,
    reconciliation:{appScope:sha('app'),reservationId,ticketSha256:m.proof.sha256.toString('hex')}};
  const baseText=sign(base),a={v:1,mode:'hosted-dataset-local-observation',reconcilerBaseSha256:sha(baseText),
    reservationId,ticketSha256:base.reconciliation.ticketSha256,storageServiceId:crypto.randomUUID(),
    storageGenerationId:crypto.randomUUID(),snapshotId:crypto.randomUUID(),challenge:crypto.randomBytes(32).toString('hex'),
    assemblerSha256:sha('assembler'),observerKeySha256:pin(observer.publicKey),notBefore:seconds-4,expiresAt:seconds+90};
  const registration=Buffer.from(JSON.stringify([1,'paper.dataset.local-registration.v1',a.storageServiceId,
    a.storageGenerationId,dataset,reservationId,a.ticketSha256,a.assemblerSha256,sha('config'),sha('layout')]));
  const event=Buffer.from(JSON.stringify([1,'paper.dataset.local-creation-event.v1',provider,dataset,reservationId,
    a.ticketSha256,a.assemblerSha256,a.storageServiceId,a.storageGenerationId,crypto.randomUUID(),now-5999,sha(registration)]));
  const seal=Buffer.from(JSON.stringify([1,'paper.dataset.local-event-seal.v1',sha(event),now-5998]));
  const inspectorLine='PAPER_LOCAL_EVENT '+[event,seal,registration].map(b=>b.toString('base64')).join(' ');
  return {baseText,observationText:sign(a),payload:m.payload,signature:m.signature,inspectorLine,
    issuerPublicKey:issuer.publicKey,observerPrivateKey:observer.privateKey,ticket,a,sign};
}
test('offline signer accepts only original expired ticket and exact operator scope',()=>{
  const f=fixture(),raw=signOfflineLocalObservation(f),authorization=verifyOfflineScope(f.baseText,f.observationText);
  const result=verifySignedLocalObservation({raw,ticket:f.ticket,issuerPublicKey:issuer.publicKey,
    observerPublicKey:observer.publicKey,authorization});
  assert.equal(result.independentCustodyCertified,false);assert.equal(result.canonicalCompletionAuthorized,false);
  for(const change of [{observerPrivateKey:issuer.privateKey},{issuerPublicKey:observer.publicKey},
    {signature:Buffer.alloc(64)},{inspectorLine:f.inspectorLine+' '},{inspectorLine:'PAPER_LOCAL_EVENT x x x'},
    {observationText:f.sign({...f.a,observerKeySha256:pin(operator.publicKey)})},
    {observationText:f.sign({...f.a,storageGenerationId:crypto.randomUUID()})},
    {observationText:f.sign({...f.a,expiresAt:Math.floor(Date.now()/1000)})}])
    assert.throws(()=>signOfflineLocalObservation({...f,...change}),{code:'OFFLINE_LOCAL_OBSERVATION_REFUSED'});
  const changed=verifyOfflineScope(f.baseText,f.sign({...f.a,expiresAt:f.a.expiresAt-1}));
  assert.throws(()=>verifySignedLocalObservation({raw,ticket:f.ticket,issuerPublicKey:issuer.publicKey,
    observerPublicKey:observer.publicKey,authorization:changed}));
});
test('actual one-shot process refuses unsafe files, secret env and wrong keys',{skip:process.getuid()===0},()=>{
  const f=fixture(),root=fs.mkdtempSync(path.join(os.tmpdir(),'paper-offline-'));
  const input=path.join(root,'input'),keys=path.join(root,'keys');fs.mkdirSync(input,{mode:0o700});fs.mkdirSync(keys,{mode:0o700});
  const put=(dir,name,value)=>fs.writeFileSync(path.join(dir,name),value,{mode:0o600});
  const key=observer.privateKey.export({type:'pkcs8',format:'pem'});
  put(input,'base.json',f.baseText);put(input,'observation.json',f.observationText);
  put(input,'ticket.payload',f.payload);put(input,'ticket.signature',f.signature);
  put(input,'inspector.txt',f.inspectorLine+'\n');put(input,'issuer.pem',issuer.publicKey.export({type:'spki',format:'pem'}));
  put(keys,'observer.pem',key);
  const modeUrl=new URL('../../utils/paper-release-mode.js',import.meta.url).href;
  const runtimeUrl=new URL('./offline-local-observer-once.mjs',import.meta.url).href;
  // Only the disposable test process injects ephemeral operator trust.
  const source='import mode from '+JSON.stringify(modeUrl)+';mode._resetForTests({trustedKeys:[process.argv[1]]});'+
    'process.argv=[process.execPath,'+JSON.stringify(runtimeUrl)+',...process.argv.slice(2)];process.execArgv=[];await import('+JSON.stringify(runtimeUrl)+');';
  const run=(env={},dirs=[input,keys])=>spawnSync(process.execPath,['--input-type=module','-e',source,trust,...dirs],
    {env:{NODE_ENV:'production',...env},encoding:'utf8',timeout:10000,maxBuffer:25000});
  const denied=r=>{assert.equal(r.status,1,r.stderr);assert.equal(r.stdout,'');assert.equal(r.stderr,'Offline local observation refused\n');};
  try{
    const r=run();assert.equal(r.status,0,r.stderr);
    const authorization=verifyOfflineScope(f.baseText,f.observationText);
    assert.equal(verifySignedLocalObservation({raw:Buffer.from(r.stdout.trimEnd()),ticket:f.ticket,
      issuerPublicKey:issuer.publicKey,observerPublicKey:observer.publicKey,authorization}).canonicalCompletionAuthorized,false);
    if(process.env.PAPER_OFFLINE_OBSERVER_IMAGE!==undefined){
      const image='paper-offline-observer:ci';
      assert.equal(process.env.PAPER_OFFLINE_OBSERVER_IMAGE,image);
      const common=['run','--rm','--network','none','--read-only','--cap-drop','ALL',
        '--security-opt','no-new-privileges','--pids-limit','32','--memory','128m',
        '--user',process.getuid()+':'+process.getgid(),
        '--mount','type=bind,src='+input+',dst=/input,readonly',
        '--mount','type=bind,src='+keys+',dst=/keys,readonly'];
      const containerRun=args=>spawnSync('docker',args,{encoding:'utf8',timeout:30000,maxBuffer:25000});
      // Real default entrypoint has only the source-pinned trust. The
      // disposable operator key must never be accepted there.
      denied(containerRun([...common,image]));
      const base='/app/backend/';
      const runtime=base+'candidates/atproto-signed-repo-proof/offline-local-observer-once.mjs';
      const source='import mode from '+JSON.stringify(base+'utils/paper-release-mode.js')+
        ';mode._resetForTests({trustedKeys:[process.argv[1]]});process.argv=[process.execPath,'+
        JSON.stringify(runtime)+',"/input","/keys"];process.execArgv=[];await import('+JSON.stringify(runtime)+');';
      const result=containerRun([...common,'--entrypoint','/usr/bin/env',image,'-i','NODE_ENV=production',
        '/usr/local/bin/node','--input-type=module','-e',source,trust]);
      assert.equal(result.status,0,result.stderr);
      assert.equal(verifySignedLocalObservation({raw:Buffer.from(result.stdout.trimEnd()),ticket:f.ticket,
        issuerPublicKey:issuer.publicKey,observerPublicKey:observer.publicKey,authorization}).canonicalCompletionAuthorized,false);
      console.log('OFFLINE_OBSERVER_CONTAINER nonRoot=true networkNone=true rootReadOnly=true inputMountsReadOnly=true productionTrustRefusesFixture=true disposableTrustProof=true independentCustody=false');
    }
    denied(run({PGPASSWORD:'forbidden'}));denied(run({},[input,input]));
    const keyPath=path.join(keys,'observer.pem');fs.chmodSync(keyPath,0o644);denied(run());fs.chmodSync(keyPath,0o600);
    const alias=path.join(keys,'alias');fs.linkSync(keyPath,alias);denied(run());fs.unlinkSync(alias);
    fs.renameSync(keyPath,alias);fs.symlinkSync(alias,keyPath);denied(run());fs.unlinkSync(keyPath);fs.renameSync(alias,keyPath);
    put(keys,'observer.pem',issuer.privateKey.export({type:'pkcs8',format:'pem'}));denied(run());put(keys,'observer.pem',key);
    put(input,'inspector.txt',f.inspectorLine+'\n\n');denied(run());put(input,'inspector.txt',f.inspectorLine+'\n');
    fs.unlinkSync(path.join(input,'observation.json'));denied(run());
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('signed acquisition binds exact operator grant, manifest and observer evidence',()=>{
  const f=fixture(),a=verifyOfflineScope(f.baseText,f.observationText),acquirer=crypto.generateKeyPairSync('ed25519');
  const base=JSON.parse(Buffer.from(JSON.parse(f.baseText).payload,'base64url').toString('utf8'));
  const env={NODE_ENV:'production',PAPER_RELEASE_MODE:'hosted-staging-helper',
    RAILWAY_PROJECT_ID:base.railwayProjectId,RAILWAY_ENVIRONMENT_ID:base.railwayEnvironmentId,
    RAILWAY_SERVICE_ID:base.railwayServiceId,RAILWAY_PRIVATE_DOMAIN:base.privateDomain};
  const grant={v:1,mode:'hosted-dataset-snapshot-acquisition',observationAuthorizationSha256:a.observationAuthorizationSha256,
    sourceVolumeIdentitySha256:sha('disposable source'),destinationIdentitySha256:sha('disposable destination'),
    acquirerKeySha256:pin(acquirer.publicKey),notBefore:a.notBefore,expiresAt:a.expiresAt};
  const acquisitionText=f.sign(grant),captured=Date.now(),readback=captured;
  const rawObservation=signOfflineLocalObservation(f);
  const [event,seal,registration]=f.inspectorLine.split(' ').slice(1).map(x=>Buffer.from(x,'base64'));
  const ds=f.ticket.claim.dataset,r=a.reservationId;
  const intent=Buffer.from(JSON.stringify([1,'paper.dataset.creation-intent.v1',a.storageServiceId,a.storageGenerationId,
    a.ticketSha256,a.assemblerSha256,f.payload.toString('base64url'),f.signature.toString('base64url')]));
  // Synthetic bounded manifest; the separate actual Jena suite qualifies
  // physical content acquisition and destination readback.
  const files=new Map([
    ['configuration/'+ds+'.ttl',Buffer.from('config')],
    ['native-intent/generation',Buffer.from(a.storageServiceId+'\n'+a.storageGenerationId+'\n')],
    ['native-intent/dataset-'+ds,Buffer.from('intent')],
    ['native-intent/reservation-'+r,Buffer.from('intent')],
    ['native-intent/configuration-'+r,Buffer.from('config')],
    ['native-intent/layout-'+r,Buffer.from('layout')],
    ['native-intent/registered-'+r,registration],['native-intent/event-'+r,event],['native-intent/sealed-'+r,seal],
    ['databases/'+ds+'/Data-0001/SPO.dat',Buffer.from('data')],
    ['databases/'+ds+'Acl/Data-0001/SPO.dat',Buffer.from('acl')]
  ]);
  const manifestFor=()=>Buffer.from('paper.dataset.scoped-snapshot.v1\n'+[a.snapshotId,a.storageServiceId,
    a.storageGenerationId,ds,r,a.ticketSha256,a.assemblerSha256].join('\t')+'\n'+
    [...files.keys()].sort().map(name=>[name,files.get(name).length,sha(files.get(name))].join('\t')).join('\n')+'\n');
  const manifest=manifestFor();
  const statementFor=(m=manifest,changes={})=>{
    const fields=[1,'paper.dataset.snapshot-acquisition.v1',sha(acquisitionText),a.observationAuthorizationSha256,
      a.snapshotId,a.challenge,grant.sourceVolumeIdentitySha256,grant.destinationIdentitySha256,
      grant.acquirerKeySha256,sha(m),a.ticketSha256,captured,readback];
    for(const [i,value] of Object.entries(changes))fields[Number(i)]=value;
    const signature=crypto.sign(null,Buffer.concat([Buffer.from('paper:dataset-snapshot-acquisition:v1\0'),
      Buffer.from(JSON.stringify(fields))]),acquirer.privateKey).toString('base64url');
    return Buffer.from(JSON.stringify({acquisition:fields,signature}));
  };
  const input={baseText:f.baseText,observationText:f.observationText,acquisitionText,manifest,
    statement:statementFor(),rawObservation,ticket:f.ticket,issuerPublicKey:issuer.publicKey,
    observerPublicKey:observer.publicKey,acquirerPublicKey:acquirer.publicKey,env};
  const verify=(overrides={})=>verifySignedSnapshotAcquisition({...input,...overrides});
  const result=verify();assert.equal(result.snapshotManifestSha256,sha(manifest));
  assert.equal(result.providerVolumeIdentityVerified,false);assert.equal(result.canonicalCompletionAuthorized,false);
  assert.equal(result.independentCustodyCertified,false);
  for(const bad of [{acquirerPublicKey:observer.publicKey},{manifest:Buffer.concat([manifest,Buffer.from('\n')])},
    {acquisitionText:f.sign({...grant,expiresAt:grant.expiresAt-1})},
    {acquisitionText:f.sign({...grant,acquirerKeySha256:pin(operator.publicKey)})},
    {acquisitionText:f.sign({...grant,acquirerKeySha256:pin(issuer.publicKey)})},
    {acquisitionText:f.sign({...grant,acquirerKeySha256:pin(observer.publicKey)})},
    {acquisitionText:f.sign({...grant,destinationIdentitySha256:grant.sourceVolumeIdentitySha256})},
    {statement:statementFor(manifest,{6:sha('another volume')})},
    {statement:statementFor(manifest,{12:readback+60000})},
    {now:grant.expiresAt*1000}]){
    assert.throws(()=>verify(bad),{code:'DATASET_SNAPSHOT_ACQUISITION_REFUSED'});
  }
  assert.equal(result.originalLayoutSha256,sha('layout'));
  const expected=sha(JSON.stringify([ds,r,sha('layout'),[...files.keys()].sort().map(n=>[n,files.get(n).length,sha(files.get(n))])]));
  assert.equal(result.scopedContentSha256,expected);
  // Even a freshly signed statement cannot authorize contradictory
  // generation, exact historical slot, or registration-linked metadata.
  for(const name of ['native-intent/generation','native-intent/dataset-'+ds,'native-intent/reservation-'+r,
    'configuration/'+ds+'.ttl','native-intent/configuration-'+r,'native-intent/layout-'+r]){
    const previous=files.get(name);
    files.set(name,Buffer.concat([previous,Buffer.from('x')]));
    const changed=manifestFor();
    assert.throws(()=>verify({manifest:changed,statement:statementFor(changed)}),{code:'DATASET_SNAPSHOT_ACQUISITION_REFUSED'});
    files.set(name,previous);
  }
  files.set('native-intent/event-'+r,Buffer.from('different event'));
  const substituted=manifestFor();
  assert.throws(()=>verify({manifest:substituted,statement:statementFor(substituted)}));
  files.set('native-intent/event-'+r,event);files.set('databases/claimtest-unrelated/Data-0001/SPO.dat',Buffer.from('private'));
  const unrelated=manifestFor();
  assert.throws(()=>verify({manifest:unrelated,statement:statementFor(unrelated)}));
});
