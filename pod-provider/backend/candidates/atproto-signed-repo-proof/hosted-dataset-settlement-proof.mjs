/** Real PG18 SQL settlement candidate with real local native event bytes
 * and a deliberately SYNTHETIC independent qualification. The fixture does
 * not establish independent custody, storage-generation writer exclusion or
 * physical commit provenance. No live operator or runtime permit is created.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import {setTimeout as sleep} from 'node:timers/promises';
import {verifyDatasetCreationReceipt} from './dataset-creation-evidence.mjs';
import {verifyScopedDatasetClaim} from './dataset-claim-codec.mjs';
const sha=bytes=>crypto.createHash('sha256').update(bytes).digest();
const hex=bytes=>sha(bytes).toString('hex');
const SCHEMA='paper_account_reservation_proof';
export async function proveHostedQualifiedSettlement({root,restricted,provider,app,ticket,publicKey,nativeEvidence}){
  assert(nativeEvidence?.localEvidence);
  const {localEvidence,expected}=nativeEvidence;
  assert.equal(localEvidence.storageCommitIndependentlyObserved,false);
  assert.equal(localEvidence.canonicalCompletionAuthorized,false);
  const id=ticket.claim.reservationId;
  assert.equal(localEvidence.reservationId,id);
  // This synthetic receipt proves the codec/SQL binding only. In an actual
  // deployment a separately administered qualified witness must produce it.
  const witness=crypto.generateKeyPairSync('ed25519');
  const material=verifyScopedDatasetClaim(ticket,publicKey,expected.providerOrigin,localEvidence.observedAtMs);
  const receipt={v:1,kind:'paper.dataset.creation.v1',providerOrigin:expected.providerOrigin,
    dataset:ticket.claim.dataset,ownerWebid:ticket.claim.ownerWebid,reservationId:id,
    ticketSha256:material.sha256.toString('hex'),assemblerSha256:expected.assemblerSha256,
    storageServiceId:expected.storageServiceId,storageGenerationId:expected.storageGenerationId,
    storageEventId:localEvidence.storageEventId,storageEventSha256:localEvidence.localEventSha256,
    committedAtMs:localEvidence.observedAtMs};
  const bytes=Buffer.concat([Buffer.from('paper:dataset-creation-evidence:v1\0'),Buffer.from(JSON.stringify(Object.values(receipt)))]);
  const raw=JSON.stringify({receipt,signature:crypto.sign(null,bytes,witness.privateKey).toString('base64url')});
  const verified=verifyDatasetCreationReceipt({raw,ticket,issuerPublicKey:publicKey,witnessPublicKey:witness.publicKey,
    expected:{...expected,witnessKeySha256:hex(witness.publicKey.export({type:'spki',format:'der'})),receiptSha256:hex(raw)}});
  assert.equal(verified.outcome,'historical_receipt_verified');
  assert.equal(verified.reservationId,id);
  await root.query(await fs.readFile(new URL('./pg-hosted-dataset-settlement.sql',import.meta.url),'utf8'));
  const login='paper_dataset_settlement_fixture_login',password=crypto.randomBytes(32).toString('base64url');
  await root.query('CREATE ROLE '+login+" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '"+password+"'");
  await root.query('GRANT paper_dataset_settlement_writer TO '+login+' WITH INHERIT TRUE,SET FALSE,ADMIN FALSE');
  const first=restricted(login,password),second=restricted(login,password);
  const qualification=sha('SYNTHETIC_DISPOSABLE_ONLY:'+raw);
  const args=[provider,app,id,material.sha256,sha(raw),qualification];
  const operation=SCHEMA+'.hosted_settle_qualified_dataset';
  const invoke=async(pool=first,values=args)=>(await pool.query('SELECT '+operation+'($1,$2,$3,$4,$5,$6) AS settled',values)).rows[0].settled;
  const permitTable=SCHEMA+'.dataset_settlement_permits';
  const addPermit=async({commit=receipt.committedAtMs,expired=false}={})=>root.query(
    'INSERT INTO '+permitTable+'(login_name,provider_id,app_client_id,reservation_id,ticket_sha256,receipt_sha256,qualification_sha256,event_sha256,storage_service_id,storage_generation_id,storage_event_id,committed_at_ms,issued_at,valid_until) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,clock_timestamp()-$13::interval,clock_timestamp()+$14::interval)',
    [login,...args,Buffer.from(receipt.storageEventSha256,'hex'),receipt.storageServiceId,receipt.storageGenerationId,
      receipt.storageEventId,commit,expired?'2 minutes':'1 second',expired?'-1 minute':'10 minutes']);
  const revoke=()=>root.query('DELETE FROM '+permitTable+' WHERE reservation_id=$1',[id]);
  const state=async()=>(await root.query('SELECT c.state AS dataset_state,r.state AS reservation_state,r.lease_expires_at,a.state AS account_state,o.state AS journal_state,c.creation_receipt_sha256,c.creation_qualification_sha256,c.creation_event_sha256 FROM paper_dataset_admin_proof.claims c JOIN '+SCHEMA+'.reservations r USING(reservation_id) JOIN paper_account_candidate.accounts a ON a.account_id=r.v4_account_id JOIN paper_account_candidate.signup_operations o ON o.operation_id=r.v4_operation_id WHERE r.reservation_id=$1',[id])).rows[0];
  const before=await state();assert.equal(before.dataset_state,'pending');assert.equal(await invoke(),false);
  for(const stmt of ['SELECT * FROM '+permitTable,'DELETE FROM '+permitTable,
    "UPDATE paper_dataset_admin_proof.claims SET state='created'","UPDATE paper_account_candidate.accounts SET state='ready'",
    'SELECT * FROM '+SCHEMA+'.reservations','SET ROLE paper_dataset_settlement_writer'])
    await assert.rejects(first.query(stmt),{code:'42501'});
  // The local observer, ordinary coordinator and dataset admin are not
  // settlement authorities; only the function-only writer has EXECUTE.
  for(const role of ['paper_account_precompletion_worker','paper_account_hosted_issuer','paper_dataset_hosted_admin','paper_dataset_reconcile_reader']){
    const result=await root.query('SELECT has_function_privilege($1,$2,\'EXECUTE\') AS allowed',[role,operation+'(text,text,uuid,bytea,bytea,bytea)']);
    assert.equal(result.rows[0].allowed,false);
  }
  await addPermit();
  // Admission cannot resurrect an unexpired ticket. Test against the real
  // clock where the lease is still live; never edit the original lease.
  if(before.lease_expires_at.getTime()>Date.now()+500)assert.equal(await invoke(),false);
  const deadline=Date.now()+125000;
  while(!(await root.query('SELECT lease_expires_at<=clock_timestamp() AS expired FROM '+SCHEMA+'.reservations WHERE reservation_id=$1',[id])).rows[0].expired){
    assert(Date.now()<deadline,'Original real lease did not expire');await sleep(250);
  }
  for(const [i,v] of [[0,'https://wrong.invalid/provider'],[1,'a'.repeat(64)],[2,crypto.randomUUID()],
    [3,crypto.randomBytes(32)],[4,crypto.randomBytes(32)],[5,crypto.randomBytes(32)]]){
    const wrong=[...args];wrong[i]=v;assert.equal(await invoke(first,wrong),false);
  }
  await revoke();assert.equal(await invoke(),false);
  await addPermit({expired:true});assert.equal(await invoke(),false);await revoke();
  await addPermit({commit:ticket.claim.expiresAtMs});assert.equal(await invoke(),false);await revoke();
  await addPermit();
  await root.query('DELETE FROM '+SCHEMA+'.hosted_reservation_scopes WHERE login_name=$1 AND provider_id=$2 AND app_client_id=$3',
    ['paper_dataset_hosted_admin_login',provider,app]);
  try{assert.equal(await invoke(),false);}
  finally{await root.query('INSERT INTO '+SCHEMA+'.hosted_reservation_scopes VALUES($1,$2,$3,20)',['paper_dataset_hosted_admin_login',provider,app]);}
  // Separate physical sessions contend on the same permit/claim; a lost
  // reply is reconciliation-only, never a second settlement or new fence.
  const results=await Promise.all([invoke(first),invoke(second)]);
  assert.equal(results.filter(Boolean).length,1);
  assert.equal(await invoke(second),false);
  const after=await state();
  assert.equal(after.dataset_state,'created');assert.equal(after.reservation_state,'side_effects_started');
  assert.equal(after.account_state,'reserved');assert.equal(after.journal_state,'reconciliation_required');
  assert.equal(after.lease_expires_at.getTime(),before.lease_expires_at.getTime());
  assert.deepEqual(after.creation_receipt_sha256,args[4]);assert.deepEqual(after.creation_qualification_sha256,args[5]);
  assert.deepEqual(after.creation_event_sha256,Buffer.from(receipt.storageEventSha256,'hex'));
  console.log('HOSTED_QUALIFIED_DATASET_SETTLEMENT realPg18=true realNativeLocalEvent=true syntheticQualification=true oneSettlement=true permitAndScopeWithdrawalDenied=true noLeaseRenewal=true noAccountActivation=true independentCustodyCertified=false productionReleased=false');
  return Object.freeze({reservationId:id,receiptSha256:args[4].toString('hex'),qualificationSha256:args[5].toString('hex')});
}
