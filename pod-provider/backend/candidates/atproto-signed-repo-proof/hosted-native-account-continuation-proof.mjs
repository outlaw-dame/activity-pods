/** Real PostgreSQL/TLS, same settled native Jena reservation. Qualification
 * and provider grant in this integration harness are disposable fixtures.
 * The actual provider challenge path is separately tested using signatures.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import {createRequire} from 'node:module';
import {makeHostedNativeAccountWriter,hashNativeSignupPassword} from './hosted-native-account-continuation.mjs';
const require=createRequire(import.meta.url);
const schema='paper_account_reservation_proof';
export async function proveHostedNativeAccount({root,restricted,provider,app,grant,settlement}){
  await root.query(await fs.readFile(new URL('../../sql/paper-local-native-auth.sql',import.meta.url),'utf8'));
  const sql=await fs.readFile(new URL('./pg-hosted-native-signup.sql',import.meta.url),'utf8');
  // A preexisting fixture login must not inherit the hosted authority.
  const legacy='paper_native_account_login',password=crypto.randomBytes(32).toString('base64url');
  await root.query('CREATE ROLE '+legacy+" LOGIN PASSWORD '"+password+"'");
  await root.query('GRANT paper_private_auth_runtime TO '+legacy+' WITH INHERIT TRUE,SET FALSE,ADMIN FALSE');
  const migration=await root.connect();
  try{
    await assert.rejects(migration.query(sql),/Local private auth runtime still has members/);
  }finally{try{await migration.query('ROLLBACK');}finally{migration.release();}}
  await root.query('REVOKE paper_private_auth_runtime FROM '+legacy);
  await root.query(sql);
  const login='paper_hosted_native_signup_fixture_login',secret=crypto.randomBytes(32).toString('base64url');
  await root.query('CREATE ROLE '+login+" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '"+secret+"'");
  await root.query('GRANT paper_hosted_native_signup_writer TO '+login+' WITH INHERIT TRUE,SET FALSE,ADMIN FALSE');
  const first=restricted(login,secret),second=restricted(login,secret);
  const origin=provider.slice(0,-'/provider'.length);
  const make=pool=>makeHostedNativeAccountWriter({query:(sql,params)=>pool.query(sql,params),admit(){},
    providerOrigin:origin,appClientId:grant.appClientId});
  const one=make(first),two=make(second);
  const plain=crypto.randomBytes(32).toString('base64url');
  const hashedPassword=await hashNativeSignupPassword(plain);
  const bcrypt=createRequire(require.resolve('@semapps/auth'))('bcrypt');
  assert.equal(await bcrypt.compare(plain,hashedPassword),true);
  await assert.rejects(hashNativeSignupPassword('😀'.repeat(19)));
  const args={grant,settlement,username:grant.username,email:'native-'+crypto.randomUUID()+'@example.test',hashedPassword};
  const add=()=>root.query('INSERT INTO '+schema+'.hosted_reservation_scopes VALUES($1,$2,$3,20)',[login,provider,app]);
  const revoke=()=>root.query('DELETE FROM '+schema+'.hosted_reservation_scopes WHERE login_name=$1',[login]);
  const denied={code:'HOSTED_NATIVE_ACCOUNT_RECONCILIATION_REQUIRED'};
  const count=async()=>(await root.query("SELECT count(*)::int AS n FROM paper_private_auth.accounts WHERE data->>'signupReservationId'=$1",[settlement.reservationId])).rows[0].n;
  assert.equal(await count(),0);await assert.rejects(one.create(args),denied);await add();
  for(const delta of [{grant:{...grant,requestFingerprint:crypto.randomBytes(32).toString('hex')}},
    {grant:{...grant,idempotencyKey:crypto.randomUUID()}},{grant:{...grant,verifiedUser:false}},
    {settlement:{...settlement,reservationId:crypto.randomUUID()}},
    {settlement:{...settlement,receiptSha256:crypto.randomBytes(32).toString('hex')}},
    {settlement:{...settlement,qualificationSha256:crypto.randomBytes(32).toString('hex')}},
    {hashedPassword:'raw-not-bcrypt'},{username:'claimtest-otheruser'}])
    await assert.rejects(one.create({...args,...delta}),denied);
  assert.equal(await count(),0);
  // Neither generic private-account access nor other hosted roles may
  // insert native credentials, mutate the journal, or read passwords.
  for(const stmt of ['SELECT * FROM paper_private_auth.accounts',
    "INSERT INTO paper_private_auth.accounts VALUES(gen_random_uuid(),'{}')",
    "UPDATE paper_private_auth.accounts SET data='{}'",
    'DELETE FROM paper_private_auth.accounts','SELECT * FROM '+schema+'.reservations',
    "UPDATE paper_account_candidate.accounts SET state='ready'",'SET ROLE paper_hosted_native_signup_writer'])
    await assert.rejects(first.query(stmt),{code:'42501'});
  for(const role of ['paper_private_auth_runtime','paper_account_precompletion_worker','paper_account_hosted_issuer',
    'paper_dataset_hosted_admin','paper_dataset_reconcile_reader','paper_dataset_settlement_writer']){
    const r=await root.query('SELECT has_function_privilege($1,$2,\'EXECUTE\') AS allowed',[role,schema+'.hosted_create_native_account(text,text,bytea,bytea,uuid,bytea,bytea,text,text,text)']);
    assert.equal(r.rows[0].allowed,false);
  }
  // Force uniqueness conflict after all admission checks, then verify
  // the reservation did NOT acquire a false native completion marker.
  const collision=crypto.randomUUID();
  await root.query('INSERT INTO paper_private_auth.accounts(id,data) VALUES($1,$2)',[collision,{username:'different-fixture',email:args.email}]);
  await assert.rejects(one.create(args),denied);
  assert.equal(await count(),0);
  assert.equal((await root.query('SELECT native_account_id FROM '+schema+'.reservations WHERE reservation_id=$1',[settlement.reservationId])).rows[0].native_account_id,null);
  await root.query('DELETE FROM paper_private_auth.accounts WHERE id=$1',[collision]);
  await revoke();await assert.rejects(one.create(args),denied);await add();
  await root.query('DELETE FROM '+schema+'.hosted_reservation_scopes WHERE login_name=$1',['paper_account_hosted_issuer_login']);
  try{await assert.rejects(one.create(args),denied);assert.equal(await count(),0);}
  finally{await root.query('INSERT INTO '+schema+'.hosted_reservation_scopes VALUES($1,$2,$3,20)',['paper_account_hosted_issuer_login',provider,app]);}
  const results=await Promise.allSettled([one.create(args),two.create(args)]);
  assert.equal(results.filter(r=>r.status==='fulfilled').length,1);
  const outcome=results.find(r=>r.status==='fulfilled').value;
  assert.equal(outcome.outcome,'native_account_reserved');assert.equal(outcome.reservationId,settlement.reservationId);
  assert.equal(outcome.token,undefined);assert.equal(outcome.hashedPassword,undefined);
  await assert.rejects(two.create(args),denied);assert.equal(await count(),1);
  const joined=await root.query(`SELECT n.id,n.data,r.native_account_id,r.native_account_created_at,r.state AS reservation_state,
    a.state AS account_state,o.state AS journal_state,c.state AS dataset_state
    FROM paper_private_auth.accounts n JOIN paper_account_reservation_proof.reservations r ON r.native_account_id=n.id
    JOIN paper_account_candidate.accounts a ON a.account_id=r.v4_account_id
    JOIN paper_account_candidate.signup_operations o ON o.operation_id=r.v4_operation_id
    JOIN paper_dataset_admin_proof.claims c USING(reservation_id) WHERE r.reservation_id=$1`,[settlement.reservationId]);
  assert.equal(joined.rowCount,1);const row=joined.rows[0];
  assert.equal(row.id,row.native_account_id);assert.equal(outcome.accountUri,'urn:AuthAccount:'+row.id);
  assert(row.native_account_created_at instanceof Date);
  assert.equal(row.data.username,grant.username);assert.equal(row.data.email,args.email);
  assert.equal(row.data.signupReservationId,settlement.reservationId);
  assert.equal(await bcrypt.compare(plain,row.data.hashedPassword),true);
  assert.equal(row.data.webId,undefined);assert.equal(row.data.password,undefined);
  assert.equal(row.reservation_state,'side_effects_started');assert.equal(row.account_state,'reserved');
  assert.equal(row.journal_state,'reconciliation_required');assert.equal(row.dataset_state,'created');
  console.log('HOSTED_NATIVE_ACCOUNT_CONTINUATION realPg18=true verifiedTls=true sameSettledReservation=true realBcrypt=true oneNativeAccount=true conflictRollback=true replayDenied=true noToken=true noIdentityActivation=true syntheticQualification=true productionReleased=false');
}
