/** Separate PostgreSQL server and actual independent client processes.
 * Same CI host; not an external custody, PITR or power-loss certificate.
 */
import assert from 'node:assert/strict';
import {Buffer} from 'node:buffer';
import {spawn} from 'node:child_process';
import fs from 'node:fs/promises';
import crypto from 'node:crypto';
import tls from '../../utils/paper-postgres-tls.mts';
import {openDisposableVerifiedCheckpointStore} from './storage-checkpoint-postgres-session.mjs';
import {proveSignedCheckpointPersistence} from './storage-checkpoint-signed-persistence-proof.mjs';
import pg from 'pg';
import {createDisposablePostgresCheckpointStore} from '../../../independent-authority/storage-checkpoint-postgres-store.mjs';
const subject=Object.freeze({providerOrigin:'https://paper-checkpoint-fixture.example/provider',
  storageServiceId:'4a4806d3-dca8-4fb1-8b5e-96bc88809f13'});
const makeBytes=marker=>Buffer.from(JSON.stringify({expected:{...subject,
  previousGenerationId:'1a4806d3-dca8-4fb1-8b5e-96bc88809f13',previousCheckpointSha256:'1'.repeat(64),
  candidateGenerationId:'2a4806d3-dca8-4fb1-8b5e-96bc88809f13',operationId:marker==='first'?'3a4806d3-dca8-4fb1-8b5e-96bc88809f13':'5a4806d3-dca8-4fb1-8b5e-96bc88809f13',
  proposalSha256:'2'.repeat(64),operatorKeySha256:'3'.repeat(64),witnessKeySha256:'4'.repeat(64),receiptSha256:'5'.repeat(64)},versionId:'disposable-version',
  provider:'storj',endpoint:'https://gateway.storjshare.io/',bucket:'fixture-only',authorityKeySha256:'a'.repeat(64)}));
const first=makeBytes('first'),second=makeBytes('second');
function gate(){
  assert.equal(process.env.NODE_ENV,'test');
  assert.equal(process.env.PAPER_INDEPENDENT_STORAGE_CHECKPOINT_FIXTURE,'confirmed');
}
function connect(user,password){
  return new pg.Client({host:'127.0.0.1',port:55432,database:'paper_independent_checkpoint_test',
    user,password,connectionTimeoutMillis:3000,statement_timeout:1000,query_timeout:1200,ssl:false});
}
async function clients(fn){
  const readClient=connect('paper_checkpoint_reader',process.env.PAPER_CHECKPOINT_READER_PASSWORD);
  const writeClient=connect('paper_checkpoint_writer',process.env.PAPER_CHECKPOINT_WRITER_PASSWORD);
  try{
    await readClient.connect();await writeClient.connect();
    const store=createDisposablePostgresCheckpointStore({subject,readClient,writeClient,fixtureOnly:true});
    return await fn(store,readClient,writeClient);
  }finally{await Promise.allSettled([readClient.end(),writeClient.end()]);}
}
function child(marker){
  return new Promise((resolve,reject)=>{
    const worker=spawn(process.execPath,[process.argv[1],'create',marker],{stdio:['ignore','pipe','pipe']});
    let out='',err='';
    const timer=setTimeout(()=>{worker.kill('SIGKILL');reject(Error('child deadline'));},10000);
    worker.stdout.on('data',v=>{out+=v;});
    worker.stderr.on('data',v=>{err+=v;});
    worker.on('error',e=>{clearTimeout(timer);reject(e);});
    worker.on('close',code=>{clearTimeout(timer);if(code!==0)reject(Error('child failed '+err));else resolve(JSON.parse(out));});
  });
}
gate();
const mode=process.argv[2];
if(mode==='create'){
  const marker=process.argv[3];
  assert.ok(['first','second'].includes(marker));
  await clients(async store=>console.log(JSON.stringify(await store.createIfAbsent(subject,makeBytes(marker)))));
}else if(mode==='recover'){
  await clients(async store=>{
    const retained=await store.read(subject);
    assert.ok(retained.equals(first)||retained.equals(second));
    assert.equal((await store.createIfAbsent(subject,retained.equals(first)?second:first)).created,false);
    assert.deepEqual(await store.read(subject),retained);
    console.log('INDEPENDENT_CHECKPOINT_RECOVERY actualPg18=true abruptServerRestart=true retainedWinner=true overwriteRefused=true rollbackResistance=false');
  });
}else if(mode==='signed'){
  const caPem=await fs.readFile(process.env.PAPER_CHECKPOINT_CA_FILE,'utf8');
  const caSha256=crypto.createHash('sha256').update(new crypto.X509Certificate(caPem).raw).digest('hex');
  const readerPassword=process.env.PAPER_CHECKPOINT_READER_PASSWORD;
  const writerPassword=process.env.PAPER_CHECKPOINT_WRITER_PASSWORD;
  const config={subject,caPem,caSha256,readerPassword,fixtureOnly:true};
  const refused={code:'STORAGE_CHECKPOINT_SESSION_REFUSED'};
  await assert.rejects(openDisposableVerifiedCheckpointStore({...config,caSha256:'0'.repeat(64)}),refused);
  await assert.rejects(openDisposableVerifiedCheckpointStore({...config,writerPassword:readerPassword}),refused);
  const oldTls=process.env.NODE_TLS_REJECT_UNAUTHORIZED;
  try{process.env.NODE_TLS_REJECT_UNAUTHORIZED='0';await assert.rejects(openDisposableVerifiedCheckpointStore(config),refused);}
  finally{if(oldTls===undefined)delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;else process.env.NODE_TLS_REJECT_UNAUTHORIZED=oldTls;}
  const unrelatedPem=await fs.readFile(process.env.PAPER_CHECKPOINT_WRONG_CA_FILE,'utf8');
  const unrelatedPin=crypto.createHash('sha256').update(new crypto.X509Certificate(unrelatedPem).raw).digest('hex');
  await assert.rejects(openDisposableVerifiedCheckpointStore({...config,caPem:unrelatedPem,caSha256:unrelatedPin}),refused);
  const wrongHost=new pg.Client({host:'wrong-checkpoint.railway.internal',port:55432,database:'paper_independent_checkpoint_test',
    user:'paper_checkpoint_reader',password:readerPassword,ssl:tls.pinnedPostgresTls(caPem,caSha256),connectionTimeoutMillis:3000});
  wrongHost.on('error',()=>{});
  try{await assert.rejects(wrongHost.connect(),e=>e.code==='ERR_TLS_CERT_ALTNAME_INVALID');}
  finally{await wrongHost.end();}
  const plaintext=connect('paper_checkpoint_reader',readerPassword);
  plaintext.on('error',()=>{});
  try{await assert.rejects(plaintext.connect(),e=>e.code==='28000');}finally{await plaintext.end();}
  const store=await openDisposableVerifiedCheckpointStore({...config,writerPassword});
  let readOnly;
  try{
    readOnly=await openDisposableVerifiedCheckpointStore(config);
    assert.equal(store.query,undefined);assert.equal(readOnly.query,undefined);
    assert.equal(readOnly.createIfAbsent,undefined);
    const admin=connect('paper_checkpoint_fixture_admin','fixture_admin_local_only');
    try{
      await admin.connect();
      const identity=await admin.query("SELECT current_database() AS db,current_user AS role");
      assert.deepEqual(identity.rows,[{db:'paper_independent_checkpoint_test',role:'paper_checkpoint_fixture_admin'}]);
      const mutateFixture=async bytes=>{
        await admin.query('DELETE FROM paper_checkpoint.first_transition WHERE provider_origin=$1 AND storage_service_id=$2',[subject.providerOrigin,subject.storageServiceId]);
        if(bytes!==null)await admin.query('INSERT INTO paper_checkpoint.first_transition(provider_origin,storage_service_id,checkpoint) VALUES($1,$2,$3)',[subject.providerOrigin,subject.storageServiceId,bytes]);
      };
      await proveSignedCheckpointPersistence({subject,store,readOnly,mutateFixture});
    }finally{await admin.end();}
    const reads=await Promise.allSettled([store.read(subject),store.read(subject)]);
    assert.equal(reads.filter(x=>x.status==='fulfilled').length,1);
    assert.equal(reads.filter(x=>x.status==='rejected').length,1);
    assert.ok((await store.read(subject)).length>32);
    const old=process.env.NODE_ENV;
    try{process.env.NODE_ENV='production';await assert.rejects(store.read(subject));}
    finally{process.env.NODE_ENV=old;}
    const inFlight=store.read(subject);
    const refusedAfterClose=assert.rejects(inFlight);
    const closing=store.close();
    assert.equal(store.close(),closing);
    await Promise.all([refusedAfterClose,closing]);
    await assert.rejects(store.read(subject));
    console.log('CHECKPOINT_VERIFIED_SESSIONS actualPg18=true pinnedCA=true tlsHostnameVerified=true wrongCARefused=true plaintextRefused=true privateAutocommitSessions=true rawQueryUnavailable=true unsafeTlsEnvironmentRefused=true concurrentReadRefused=true inFlightClosureRefused=true closedSessionRefused=true independentCustody=false');
  }finally{await Promise.allSettled([store.close(),readOnly?.close()]);}
}else if(mode==='race'){
  await clients(async(store,reader,writer)=>{
    assert.equal(await store.read(subject),null);
    const results=await Promise.all([child('first'),child('second')]);
    assert.equal(results.filter(x=>x.created).length,1);
    const winner=await store.read(subject);
    assert.deepEqual(winner,results[0].created?first:second);
    assert.equal((await store.createIfAbsent(subject,results[0].created?second:first)).created,false);
    assert.deepEqual(await store.read(subject),winner);
    const readOnly=createDisposablePostgresCheckpointStore({subject,readClient:reader,fixtureOnly:true});
    assert.equal(readOnly.createIfAbsent,undefined);
    await assert.rejects(store.read({...subject,storageServiceId:'9a4806d3-dca8-4fb1-8b5e-96bc88809f13'}));
    for(const query of [
      'UPDATE paper_checkpoint.first_transition SET checkpoint=checkpoint',
      'DELETE FROM paper_checkpoint.first_transition',
      'TRUNCATE paper_checkpoint.first_transition',
      'DROP TABLE paper_checkpoint.first_transition',
      'SELECT checkpoint FROM paper_checkpoint.first_transition'
    ])await assert.rejects(writer.query(query),{code:'42501'});
    await assert.rejects(reader.query('DELETE FROM paper_checkpoint.first_transition'),{code:'42501'});
    const direct='SELECT paper_checkpoint.create_first_checkpoint($1,$2,$3)';
    await assert.rejects(writer.query('INSERT INTO paper_checkpoint.first_transition(provider_origin,storage_service_id,checkpoint) VALUES($1,$2,$3)',
      [subject.providerOrigin,subject.storageServiceId,winner]),{code:'42501'});
    await assert.rejects(writer.query(direct,[subject.providerOrigin,'9a4806d3-dca8-4fb1-8b5e-96bc88809f13',winner]),{code:'42501'});
    await assert.rejects(reader.query(direct,[subject.providerOrigin,subject.storageServiceId,winner]),{code:'42501'});
    await assert.rejects(reader.query('INSERT INTO paper_checkpoint.first_transition(provider_origin,storage_service_id,checkpoint) VALUES($1,$2,$3)',
      [subject.providerOrigin,subject.storageServiceId,winner]),{code:'42501'});
    await assert.rejects(store.createIfAbsent(subject,Buffer.from(JSON.stringify({wrong:true}))),{code:'STORAGE_CHECKPOINT_STORE_REFUSED'});
    await writer.query("SET synchronous_commit='off'");
    await assert.rejects(writer.query(direct,[subject.providerOrigin,subject.storageServiceId,winner]),{code:'42501'});
    await assert.rejects(store.createIfAbsent(subject,winner),{code:'STORAGE_CHECKPOINT_STORE_REFUSED'});
    await writer.query("SET synchronous_commit='on'");
    await reader.query("SET synchronous_commit='off'");
    await assert.rejects(store.read(subject),{code:'STORAGE_CHECKPOINT_STORE_REFUSED'});
    await reader.query("SET synchronous_commit='on'");
    const before=process.env.NODE_ENV;
    try{process.env.NODE_ENV='production';await assert.rejects(store.read(subject));}
    finally{process.env.NODE_ENV=before;}
    assert.deepEqual(await store.read(subject),winner);
    console.log('INDEPENDENT_CHECKPOINT_STORE actualPg18=true separateProcesses=true oneWinner=true conflictingWriteRefused=true roleMutationDenied=true sqlCrossSubjectRefused=true rawTableWriteDenied=true rawUnsafeFunctionDenied=true malformedBytesRefused=true durabilitySettingRefused=true fixtureOnly=true independentCustody=false');
  });
}else throw Error('Unknown proof mode');
