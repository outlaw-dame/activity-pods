/** Real PostgreSQL/TLS, same settled native Jena reservation. Qualification
 * and provider grant in this integration harness are disposable fixtures.
 * The actual provider challenge path is separately tested using signatures.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import {createRequire} from 'node:module';
import {createSignedRepoProofStore} from './store.mjs';
import {carFromBlocks,verifySignedEmptyRepo,makeTid} from './genesis.mjs';
import {openReferencePlcFixture,buildReferenceProviderIdentity} from './reference-plc-signing-fixture.mjs';
import {openHostedNativeSql} from './account-reservation-authority.mjs';
import {openHostedConsentIssuer} from './hosted-consent-issuer.mjs';
import {openHostedSaiAttestor,openHostedSaiAttestorForProof} from './hosted-native-sai-attestor.mjs';
import {makeHostedGenesisWorker,loadHostedGenesisWorkerConfig} from './hosted-genesis-worker-runtime.mjs';
import {makeHostedManagedIdentityVerifier,loadHostedManagedIdentityVerifierConfig,openHostedManagedIdentityVerifier,verifyManagedPlcGenesis} from './hosted-managed-identity-verifier.mjs';
import mode from '../../utils/paper-release-mode.mts';
import deployment from '../../utils/paper-deployment-scope.mts';
import {hashNativeSignupPassword} from './hosted-native-account-continuation.mjs';
import {proveHostedNativeWebId} from './hosted-native-webid-proof.mjs';
import {openHostedNativeProviderWriters,loadHostedNativeProviderConfig} from './hosted-native-provider-runtime.mjs';
const require=createRequire(import.meta.url);
const schema='paper_account_reservation_proof';
export async function proveHostedNativeAccount({root,restricted,provider,app,grant,settlement,withProviderConfig,proveProtectedRdf,plcFixtureEnv,nativePod}){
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
  const login='paper_hosted_native_signup_login',secret=crypto.randomBytes(32).toString('base64url');
  await root.query('CREATE ROLE '+login+" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '"+secret+"'");
  await root.query('GRANT paper_hosted_native_signup_writer TO '+login+' WITH INHERIT TRUE,SET FALSE,ADMIN FALSE');
  const first=restricted(login,secret);
  const origin=provider.slice(0,-'/provider'.length);
  assert.equal(nativePod.dataset,grant.username);
  assert.equal(nativePod.ownerWebId,origin+'/'+grant.username);
  const storedGeneration=(await root.query('SELECT creation_storage_service_id,creation_storage_generation_id FROM paper_dataset_admin_proof.claims WHERE reservation_id=$1 AND state=\'created\'',[settlement.reservationId])).rows[0];
  assert.equal(storedGeneration.creation_storage_service_id,nativePod.storageServiceId);
  assert.equal(storedGeneration.creation_storage_generation_id,nativePod.storageGenerationId);
  const assertNativePod=async()=>{
    await nativePod.assertOriginalVolume();
    assert.equal(await nativePod.probeNativePod(nativePod.ownerWebId),true);
  };
  await assertNativePod();
  await root.query(await fs.readFile(new URL('./pg-hosted-native-identity.sql',import.meta.url),'utf8'));
  await root.query(await fs.readFile(new URL('./pg-hosted-native-account-recovery.sql',import.meta.url),'utf8'));
  for(const file of ['paper-credential-epoch-authority-v1.sql','paper-credential-epoch-authority-v2-certified-head.sql',
    'paper-credential-epoch-authority-v3-native-bcrypt.sql'])
    await root.query(await fs.readFile(new URL('../../sql/'+file,import.meta.url),'utf8'));
  await root.query(await fs.readFile(new URL('./pg-hosted-native-credential-epoch.sql',import.meta.url),'utf8'));
  await root.query(await fs.readFile(new URL('../../sql/paper-account-postgres-candidate-v6-enrollment.sql',import.meta.url),'utf8'));
  await root.query(await fs.readFile(new URL('./pg-enrollment-handoff.sql',import.meta.url),'utf8'));
  await root.query(await fs.readFile(new URL('./pg-hosted-pending-owner-lookup.sql',import.meta.url),'utf8'));
  const binderMigration=await fs.readFile(new URL('./pg-hosted-enrollment-identity-bind.sql',import.meta.url),'utf8');
  await root.query('CREATE ROLE paper_legacy_enrollment_binder_fixture NOLOGIN');
  await root.query('GRANT paper_enrollment_identity_binder TO paper_legacy_enrollment_binder_fixture');
  const rejectedMigration=await root.connect();
  try{await assert.rejects(rejectedMigration.query(binderMigration),/Local enrollment roles still have members/);}
  finally{try{await rejectedMigration.query('ROLLBACK');}finally{rejectedMigration.release();}}
  await root.query('REVOKE paper_enrollment_identity_binder FROM paper_legacy_enrollment_binder_fixture');
  await root.query(binderMigration);
  await root.query(await fs.readFile(new URL('./pg-hosted-atomic-enrollment-issue.sql',import.meta.url),'utf8'));
  for(const file of ['paper-atproto-canonical-authority-v2-owner-consent.sql',
    'paper-atproto-canonical-authority-v3-bound-enrollment.sql','paper-provider-genesis-readback.sql','paper-provider-genesis-projection.sql'])
    await root.query(await fs.readFile(new URL('../../sql/'+file,import.meta.url),'utf8'));
  await root.query(await fs.readFile(new URL('./pg-hosted-postconsent-genesis.sql',import.meta.url),'utf8'));
  const importMigration=await fs.readFile(new URL('./pg-hosted-managed-identity-import.sql',import.meta.url),'utf8');
  await root.query('CREATE ROLE paper_legacy_identity_import_fixture NOLOGIN');
  await root.query('GRANT paper_atproto_authority_importer TO paper_legacy_identity_import_fixture');
  const legacyImport=await root.connect();
  try{await assert.rejects(legacyImport.query(importMigration),/Broad identity importer still has members/);}
  finally{try{await legacyImport.query('ROLLBACK');}finally{legacyImport.release();}}
  await root.query('REVOKE paper_atproto_authority_importer FROM paper_legacy_identity_import_fixture');
  await root.query(importMigration);
  await root.query(await fs.readFile(new URL('./pg-hosted-journal-bound-consent.sql',import.meta.url),'utf8'));
  await root.query(await fs.readFile(new URL('./pg-hosted-native-sai-attestation.sql',import.meta.url),'utf8'));
  const identityLogin='paper_hosted_native_identity_login',identityPassword=crypto.randomBytes(32).toString('base64url');
  await root.query('CREATE ROLE '+identityLogin+" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '"+identityPassword+"'");
  await root.query('GRANT paper_hosted_native_identity_writer TO '+identityLogin+' WITH INHERIT TRUE,SET FALSE,ADMIN FALSE');
  const identityFirst=restricted(identityLogin,identityPassword);
  await assert.rejects(identityFirst.query('SELECT * FROM '+schema+'.hosted_pending_native_owner($1,$2,$3,$4,$5,$6,$7,$8,$9)',[provider,app,grant.appClientId,settlement.reservationId,null,null,null,nativePod.ownerWebId,grant.username]),{code:'42501'});
  await withProviderConfig({signupPassword:secret,identityPassword},async({replaceConfig,restoreConfig})=>{
  const runtime=await openHostedNativeProviderWriters();
  let replica;
  const genesisConnections=[];
  let referencePlc;
  try{
  replica=await openHostedNativeProviderWriters();
  const one=runtime.accountWriter,two=replica.accountWriter;
  const identityOne=runtime.identityWriter,identityTwo=replica.identityWriter;
  // A role that acquires any ambient data privilege is refused before
  // dispatch. Restoring exact privilege allows fresh admission, not replay.
  await root.query('ALTER TABLE paper_private_auth.accounts DISABLE TRIGGER paper_native_epoch_guard');
  try{await assert.rejects(openHostedNativeProviderWriters());}
  finally{await root.query('ALTER TABLE paper_private_auth.accounts ENABLE TRIGGER paper_native_epoch_guard');}
  const config=loadHostedNativeProviderConfig();
  assert.equal(config.appClientId,grant.appClientId);
  await replaceConfig(value=>({...value,identityPostgresDsn:value.signupPostgresDsn}));
  await assert.rejects(openHostedNativeProviderWriters());assert.throws(()=>runtime.admit());await restoreConfig();
  await replaceConfig(value=>({...value,signupPostgresDsn:value.signupPostgresDsn+'?sslmode=disable'}));
  await assert.rejects(openHostedNativeProviderWriters());await restoreConfig();
  await root.query('GRANT USAGE ON SCHEMA paper_private_auth TO '+login);
  await root.query('GRANT SELECT(id) ON paper_private_auth.accounts TO '+login);
  try{await assert.rejects(openHostedNativeProviderWriters());}
  finally{await root.query('REVOKE SELECT(id) ON paper_private_auth.accounts FROM '+login);
    await root.query('REVOKE USAGE ON SCHEMA paper_private_auth FROM '+login);}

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
  await assert.rejects(one.recover(args),denied);
  await root.query('ALTER TABLE paper_private_auth.accounts DISABLE TRIGGER paper_native_epoch_guard');
  try{await assert.rejects(one.create(args),denied);assert.equal(await count(),0);}
  finally{await root.query('ALTER TABLE paper_private_auth.accounts ENABLE TRIGGER paper_native_epoch_guard');}
  // Test live privilege drift on a previously admitted pool, not merely
  // startup refusal. It must not write a credential row.
  await root.query('GRANT USAGE ON SCHEMA paper_private_auth TO '+login);
  await root.query('GRANT SELECT(id) ON paper_private_auth.accounts TO '+login);
  try{await assert.rejects(one.create(args),denied);assert.equal(await count(),0);}
  finally{await root.query('REVOKE SELECT(id) ON paper_private_auth.accounts FROM '+login);
    await root.query('REVOKE USAGE ON SCHEMA paper_private_auth FROM '+login);}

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
  // Carry the same reserved account through the exact one-shot native
  // identity handoff. The WebID value below is a SQL contract fixture,
  // NOT a claim that the native LDP/ActivityPub/PLC services were called.

  // Simulate the lost credential-create ACK: a new admitted replica can
  // recover exactly the persisted ID without writing or returning a hash.
  // The exact existing epoch trigger now guards pending native credentials
  // before owner enrollment as well as after WebID attachment. Even the
  // generic database-owner DML path cannot silently replace these fields.
  const replacement=await hashNativeSignupPassword(crypto.randomBytes(24).toString('base64url'));
  for(const change of [{hashedPassword:replacement},{resetPasswordToken:'not-authorized'},
    {email:'different-owner@example.test'},{deletedAt:new Date().toISOString()}]){
    await assert.rejects(root.query('UPDATE paper_private_auth.accounts SET data=data||$2::jsonb WHERE id=$1',
      [row.id,JSON.stringify(change)]),{code:'42501'});
  }
  await assert.rejects(root.query('DELETE FROM paper_private_auth.accounts WHERE id=$1',[row.id]),{code:'42501'});
  const untouched=await root.query('SELECT data FROM paper_private_auth.accounts WHERE id=$1',[row.id]);
  assert.deepEqual(untouched.rows[0].data,row.data);
  assert.equal((await root.query('SELECT count(*)::int AS n FROM paper_credential_epoch.owners')).rows[0].n,0);
  const recovered=await two.recover(args);
  assert.deepEqual(recovered,outcome);
  for(const delta of [{grant:{...grant,requestFingerprint:crypto.randomBytes(32).toString('hex')}},
    {grant:{...grant,idempotencyKey:crypto.randomUUID()}},{grant:{...grant,verifiedUser:false}},
    {settlement:{...settlement,receiptSha256:crypto.randomBytes(32).toString('hex')}},
    {settlement:{...settlement,qualificationSha256:crypto.randomBytes(32).toString('hex')}},
    {settlement:{...settlement,reservationId:crypto.randomUUID()}},{email:'other@example.test'}])
    await assert.rejects(two.recover({...args,...delta}),denied);
  await revoke();await assert.rejects(two.recover(args),denied);await add();
  const recoveredRow=await root.query('SELECT data FROM paper_private_auth.accounts WHERE id=$1',[row.id]);
  assert.deepEqual(recoveredRow.rows[0].data,row.data);
  assert.equal(await count(),1);
  const input={grant,native:recovered};
  const identityScope=()=>root.query('INSERT INTO '+schema+'.hosted_reservation_scopes VALUES($1,$2,$3,20)',[identityLogin,provider,app]);
  const withdrawIdentity=()=>root.query('DELETE FROM '+schema+'.hosted_reservation_scopes WHERE login_name=$1',[identityLogin]);
  await assert.rejects(identityOne.claim(input),denied);await identityScope();
  for(const delta of [{grant:{...grant,idempotencyKey:crypto.randomUUID()}},
    {grant:{...grant,requestFingerprint:crypto.randomBytes(32).toString('hex')}},
    {native:{...outcome,accountUri:'urn:AuthAccount:'+crypto.randomUUID()}},
    {native:{...outcome,reservationId:crypto.randomUUID()}}])
    await assert.rejects(identityOne.claim({...input,...delta}),denied);
  assert.equal((await root.query('SELECT native_identity_started_at FROM '+schema+'.reservations WHERE reservation_id=$1',[settlement.reservationId])).rows[0].native_identity_started_at,null);
  for(const stmt of ['SELECT * FROM paper_private_auth.accounts','DELETE FROM paper_private_auth.accounts',
    "UPDATE paper_private_auth.accounts SET data='{}'","UPDATE paper_account_candidate.accounts SET state='ready'",
    'SELECT * FROM '+schema+'.reservations','SET ROLE paper_hosted_native_identity_writer'])
    await assert.rejects(identityFirst.query(stmt),{code:'42501'});
  for(const role of ['paper_hosted_native_signup_writer','paper_private_auth_runtime','paper_dataset_settlement_writer',
    'paper_account_precompletion_worker','paper_account_hosted_issuer','paper_dataset_hosted_admin']){
    for(const fn of ['hosted_claim_native_identity(text,text,bytea,bytea,uuid,uuid)',
      'hosted_attach_native_webid(text,text,bytea,bytea,uuid,uuid,text)']){
      assert.equal((await root.query('SELECT has_function_privilege($1,$2,\'EXECUTE\') AS ok',[role,schema+'.'+fn])).rows[0].ok,false);
    }
  }
  const pendingInput={reservationId:settlement.reservationId,webId:origin+'/'+grant.username,username:grant.username};
  await assert.rejects(identityOne.lookupPendingOwner(pendingInput),denied);
  const claims=await Promise.allSettled([identityOne.claim(input),identityTwo.claim(input)]);
  assert.equal(claims.filter(x=>x.status==='fulfilled').length,1);
  const scoped=claims.find(x=>x.status==='fulfilled').value;
  assert.deepEqual(scoped.accountData,{'@id':outcome.accountUri,username:grant.username,email:args.email});
  assert.equal(scoped.expectedWebId,origin+'/'+grant.username);
  await assert.rejects(identityTwo.claim(input),denied);
  await assert.rejects(one.recover(args),denied);
  await scoped.current();
  await withdrawIdentity();await assert.rejects(scoped.current());await identityScope();
  await assert.rejects(scoped.attachWebId({accountUri:outcome.accountUri,webId:'https://other.invalid/'+grant.username}),denied);
  const wrongNative=await root.query("SELECT data->>'webId' AS webid FROM paper_private_auth.accounts WHERE id=$1",[row.id]);
  assert.equal(wrongNative.rows[0].webid,null);
  // Even privileged generic writes may not attach an unrelated WebID.
  await assert.rejects(root.query("UPDATE paper_private_auth.accounts SET data=jsonb_set(data,'{webId}',to_jsonb($2::text)) WHERE id=$1",
    [row.id,'https://wrong.invalid/'+grant.username]),{code:'42501'});
  await scoped.current();
  await assertNativePod();
  // Execute the lock-installed SemApps actions, not a second SPARQL
  // implementation. Only their transport and dataset existence lookup
  // are supplied by the service-owned native identity scope.
  const {TripleStoreService}=await import('@semapps/triplestore');
  const storageScope={reservationId:settlement.reservationId,ownerWebId:scoped.expectedWebId,
    storageServiceId:nativePod.storageServiceId,storageGenerationId:nativePod.storageGenerationId};
  assert.equal(await scoped.currentStorage(storageScope),true);
  await assert.rejects(scoped.currentStorage({...storageScope,storageGenerationId:crypto.randomUUID()}));
  await assert.rejects(scoped.currentStorage({...storageScope,reservationId:crypto.randomUUID()}));
  await nativePod.withDataScope(scoped,async(access,mutateAuthorization,restoreAuthorization)=>{
    const negotiatedAccept=[];
    const service={settings:access.settings,fetch(url,options){
      const headers=Object.fromEntries(Object.entries(options.headers).map(([k,v])=>[k.toLowerCase(),v]));
      if(headers['content-type']==='application/sparql-query')negotiatedAccept.push(headers.accept);
      return access.fetch(url,options);
    },logger:{info(){}}};
    const ctx=(query,dataset=grant.username,webId='system')=>({
      params:{query,dataset,webId,accept:'application/json'},meta:{},
      async call(action,params){assert.equal(action,'triplestore.dataset.exist');return access.exists(params.dataset);}
    });
    const ask=query=>TripleStoreService.actions.query.handler.call(service,ctx(query));
    const update=query=>TripleStoreService.actions.update.handler.call(service,ctx(query));
    const marker='urn:paper:native-storage-probe:'+settlement.reservationId;
    const triple='<'+marker+'> <urn:paper:native-storage-probe> "same-reservation" .';
    const read='ASK { '+triple+' }';
    assert.equal(await ask(read),false);
    // Prove the real lock-installed handler actually negotiates the pair;
    // arbitrary combined types and wildcard/header injection remain denied.
    assert.equal(negotiatedAccept.at(-1),'application/ld+json, application/sparql-results+json');
    for(const accept of ['*/*','application/json, text/html','application/ld+json, application/sparql-results+json;q=0.1','application/json\r\nX-Injected: yes']){
      await assert.rejects(access.fetch(nativePod.storageOrigin+'/'+grant.username+'/query',{body:'ASK {}',headers:{
        'Content-Type':'application/sparql-query','X-SemappsUser':'system',accept}}),{code:'HOSTED_NATIVE_POD_REFUSED',retryable:false});
    }
    await update('INSERT DATA { '+triple+' }');
    assert.equal(await ask(read),true);
    // Minimal synthetic SAI graph persisted via the actual native writer,
    // then independently read through the storage-enforced query permit.
    const i='http://www.w3.org/ns/solid/interop#',o=scoped.expectedWebId;
    const reg=o+'/data/fixture-sai-registration';
    const fixtureGraph='<'+o+'> <'+i+'hasRegistrySet> <'+o+'/data/fixture-sai-set> . '+
      '<'+o+'/data/fixture-sai-set> <'+i+'hasAgentRegistry> <'+o+'/data/fixture-sai-registry> . '+
      '<'+o+'/data/fixture-sai-registry> <'+i+'hasApplicationRegistration> <'+reg+'> . '+
      '<'+reg+'> <'+i+'registeredAgent> <'+grant.appClientId+'> .';
    try{
      await update('INSERT DATA { '+fixtureGraph+' }');
      const rows=await nativePod.readSaiFixture();
      assert.equal(rows.length,1);assert.equal(rows[0].registration.value,reg);
      await nativePod.withSaiReader(scoped,async(reader,scope,withdraw)=>{
        const actual=await reader.readNativeSai(scope);
        assert.deepEqual(actual,rows);
        for(const patch of [{query:'ASK {}'},{storageGenerationId:crypto.randomUUID()},
          {reservationId:crypto.randomUUID()},{ownerWebId:scope.ownerWebId+'-other'},
          {registrationUri:'https://other.invalid/registration'},{operationId:'invalid'}]){
          await assert.rejects(reader.readNativeSai({...scope,...patch}));
        }
        let checks=0;
        await assert.rejects(reader.readNativeSai({...scope,assertCurrent:async()=>++checks<3&&await scope.assertCurrent()}));
        assert.equal(checks,3);
        checks=0;
        await assert.rejects(reader.readNativeSai({...scope,assertCurrent:async()=>++checks<4&&await scope.assertCurrent()}));
        assert.equal(checks,4);
        await withdraw();await assert.rejects(reader.readNativeSai(scope));
      });
    }finally{await update('DELETE DATA { '+fixtureGraph+' }');}
    assert.deepEqual(await nativePod.readSaiFixture(),[]);
    console.log('HOSTED_NATIVE_SAI_READ_FILTER actualOriginalJena=true separateCredential=true exactQueryDigest=true crossDatasetDenied=true mutationDenied=true wrongGenerationDenied=true persistedFixtureGraph=true singleClaimOnly=true productionReleased=false');
    await assert.rejects(TripleStoreService.actions.query.handler.call(service,ctx('ASK {}','claimtest-otheruser')));
    await assert.rejects(TripleStoreService.actions.query.handler.call(service,ctx('ASK {}',grant.username,'https://other.invalid/user')));
    await assert.rejects(ask('ASK { SERVICE <https://other.invalid/sparql> { ?s ?p ?o } }'));
    await assert.rejects(ask('ASK FROM <https://other.invalid/graph> { ?s ?p ?o }'));
    await assert.rejects(update('LOAD <https://other.invalid/graph>'));
    await assert.rejects(update('CLEAR ALL'));
    await assert.rejects(access.fetch(nativePod.storageOrigin+'/$/datasets',{method:'POST',body:'ASK {}',headers:{
      'Content-Type':'application/sparql-query','X-SemappsUser':'system'}}));
    await withdrawIdentity();
    try{await assert.rejects(ask(read));await assert.rejects(update('DELETE DATA { '+triple+' }'));}
    finally{await identityScope();}
    assert.equal(await ask(read),true);
    await mutateAuthorization();
    try{await assert.rejects(ask(read));}finally{await restoreAuthorization();}
    assert.equal(await ask(read),true);
    await update('DELETE DATA { '+triple+' }');
    assert.equal(await ask(read),false);
  });
  await nativePod.withDataScope(scoped,async(access)=>{
    await assert.rejects(access.exists(grant.username));
  },{storageGenerationId:crypto.randomUUID()});
  console.log('HOSTED_NATIVE_SEMAPPS_TRANSPORT realPg18=true actualOriginalJena=true actualSemAppsQueryAndUpdate=true pinnedTls=true exactSettledGeneration=true wrongOwnerAndDatasetDenied=true externalSparqlDenied=true scopeAndAuthorizationWithdrawalDenied=true nativeWebIdNotYetExecuted=true nativeSaiStillFixture=true productionReleased=false');
  // Continue the same original native account. Execute actual Solid/WebID/LDP
  // handlers before attaching the WebID; no second dataset or handwritten RDF.
  const nativeWebId=await nativePod.withDataScope(scoped,access=>proveHostedNativeWebId({claim:scoped,access,
    fixtureOnly:plcFixtureEnv?.NODE_ENV==='test'&&plcFixtureEnv?.PAPER_HOSTED_NATIVE_SQL_FIXTURE==='confirmed'}));
  await nativePod.assertOriginalVolume();
  const bound=await scoped.attachWebId({accountUri:outcome.accountUri,webId:nativeWebId});
  console.log('HOSTED_NATIVE_WEBID_HANDLERS actualSolidRoot=true actualWebIdAction=true actualLdpCreateGet=true actualOriginalJena=true exactNativeAccount=true registryAndEventDeliveryFixtures=true nativeSaiStillFixture=true productionReleased=false');
  assert.equal(bound.webId,scoped.expectedWebId);await scoped.current();
  await assert.rejects(scoped.attachWebId({accountUri:outcome.accountUri,webId:scoped.expectedWebId}),denied);
  await assert.rejects(identityTwo.claim(input),denied);
  const attached=await root.query(`SELECT n.data,r.native_identity_started_at,r.native_webid_attached_at,
    r.state AS reservation_state,a.state AS account_state,o.state AS journal_state
    FROM paper_private_auth.accounts n JOIN paper_account_reservation_proof.reservations r ON r.native_account_id=n.id
    JOIN paper_account_candidate.accounts a ON a.account_id=r.v4_account_id
    JOIN paper_account_candidate.signup_operations o ON o.operation_id=r.v4_operation_id WHERE r.reservation_id=$1`,[settlement.reservationId]);
  assert.equal(attached.rowCount,1);const boundRow=attached.rows[0];
  assert(boundRow.native_identity_started_at instanceof Date);assert(boundRow.native_webid_attached_at instanceof Date);
  assert.equal(boundRow.data.webId,scoped.expectedWebId);assert.equal(boundRow.data.hashedPassword,hashedPassword);
  assert.equal(boundRow.reservation_state,'side_effects_started');assert.equal(boundRow.account_state,'reserved');
  assert.equal(boundRow.journal_state,'reconciliation_required');
  await assert.rejects(root.query("UPDATE paper_private_auth.accounts SET data=data-'webId' WHERE id=$1",[row.id]),{code:'42501'});
  await assert.rejects(root.query('UPDATE paper_private_auth.accounts SET data=data||$2::jsonb WHERE id=$1',
    [row.id,JSON.stringify({hashedPassword:replacement})]),{code:'42501'});
  await assert.rejects(root.query('DELETE FROM paper_private_auth.accounts WHERE id=$1',[row.id]),{code:'42501'});
  assert.equal((await root.query('SELECT count(*)::int AS n FROM paper_credential_epoch.owners')).rows[0].n,0);
  assert.equal((await root.query('SELECT count(*)::int AS n FROM paper_credential_epoch.native_writes')).rows[0].n,0);
  console.log('HOSTED_NATIVE_CREDENTIAL_EPOCH_GUARD realPg18=true existingGuard=true actualHostedOrigin=true preEnrollmentCredentialMutationDenied=true tombstoneDenied=true noEarlyEpochEnrollment=true independentHeadCertified=false productionReleased=false');
  await withdrawIdentity();await assert.rejects(scoped.current());
  await assert.rejects(two.recover(args),denied);
  console.log('HOSTED_NATIVE_ACCOUNT_RECOVERY realPg18=true verifiedTls=true exactCommittedRow=true wrongRequestDenied=true noHashReadback=true noRecreation=true consumedIdentityFenceDenied=true productionReleased=false');
  console.log('HOSTED_NATIVE_IDENTITY_ADMISSION realPg18=true verifiedTls=true sameNativeAccount=true oneIdentityDispatch=true exactWebIdBinding=true wrongOwnerDenied=true replayDenied=true scopeWithdrawalDenied=true actualNativeWebIdHandlerAttachment=true registryAndEventDeliveryFixtures=true noIdentityActivation=true productionReleased=false');
  // Same reserved native account, actual hosted lookup. The identity
  // binding below is synthetic, not an assertion that AP/PLC was executed.
  await identityScope();
  const expected={signupReservationId:settlement.reservationId,webId:pendingInput.webId,username:grant.username};
  assert.deepEqual(await identityOne.lookupPendingOwner(pendingInput),expected);
  for(const delta of [{reservationId:crypto.randomUUID()},{webId:'https://other.invalid/'+grant.username},
    {username:'claimtest-otheruser'},{operationId:crypto.randomUUID()}])
    await assert.rejects(identityTwo.lookupPendingOwner({...pendingInput,...delta}),denied);
  await withdrawIdentity();await assert.rejects(identityOne.lookupPendingOwner(pendingInput),denied);await identityScope();
  await revoke();await assert.rejects(identityTwo.lookupPendingOwner(pendingInput),denied);await add();
  const enrollmentLogin='paper_enrollment_runtime_login',enrollmentSecret=crypto.randomBytes(32).toString('base64url');
  await root.query('CREATE ROLE '+enrollmentLogin+" LOGIN PASSWORD '"+enrollmentSecret+"'");
  await root.query('GRANT paper_enrollment_runtime TO '+enrollmentLogin+' WITH INHERIT TRUE,SET FALSE,ADMIN FALSE');
  const enrollmentPool=restricted(enrollmentLogin,enrollmentSecret);
  const {createProviderEnrollmentHandoff}=require('../provider-enrollment-handoff');
  const {createProviderBrowserEnrollment}=require('../provider-browser-enrollment');
  const appOrigin=new URL(grant.appClientId).origin,returnUri=appOrigin+'/callback';
  // Register an actual signed PLC genesis through the same provider
  // builder and signing actions used by the existing local reference proof.
  // Key storage and the directory itself remain disposable, not live custody.
  const handle=grant.username+'.example.test';
  referencePlc=await openReferencePlcFixture(plcFixtureEnv);
  const identity=await buildReferenceProviderIdentity({accountId:pendingInput.webId,handle,pdsEndpoint:origin});
  const {did}=identity.operation;
  assert.deepEqual(await identity.submit(referencePlc),{kind:'confirmed'});
  assert.deepEqual(await identity.submit(referencePlc),{kind:'confirmed'});
  assert.equal((await referencePlc.db.opsForDid(did)).length,1);
  const plcEvidence=await identity.read(referencePlc);
  const savedEnv={...process.env};
  let signed;
  try{
    process.env.NODE_ENV='test';process.env.ATPROTO_REPO_PROOF_DISPOSABLE='confirmed';
    const repo=createSignedRepoProofStore({pool:root,fixtureOnly:true});
    const rev=makeTid();
    signed=await repo.bootstrap({accountId:pendingInput.webId,did,rev,
      publicKeyPem:plcEvidence.publicKeyPem,signer:bytes=>identity.signCommit(bytes,rev)});
    assert.equal(signed.verified,true);assert.equal(signed.did,did);
    await identity.assertWrongDidDenied(rev);
  }finally{
    for(const key of Object.keys(process.env))delete process.env[key];
    Object.assign(process.env,savedEnv);
  }
  await referencePlc.close();referencePlc=undefined;
  referencePlc=await openReferencePlcFixture(plcFixtureEnv);
  assert.deepEqual(await identity.read(referencePlc),plcEvidence);
  assert.equal((await referencePlc.db.opsForDid(did)).length,1);
  console.log('HOSTED_SAME_RESERVATION_PLC realReferenceDirectory=true actualProviderSigningHandlers=true actualDid=true sameNativeAccount=true actualSignedGenesis=true noDuplicateGenesis=true persistentDirectoryRestart=true fixtureKeyCustody=true productionReleased=false');
  const mandatoryRights=['apods:CreateGroup','apods:ManageMembers','apods:ReadGroups'];
  const {normalizeHostedManifest}=require('../hosted-sai-manifest');
  const {makeResolver}=require('../hosted-sai-document-resolver.mts');
  let manifestUnavailable=false,manifestChanged=false;
  const interop='http://www.w3.org/ns/solid/interop#',apods='http://activitypods.org/ns/core#';
  const iri=id=>({'@id':id});
  // Same actual JSON-LD document resolver as the candidate runtime. Only
  // HTTP transport is a disposable fixture; native SAI persistence remains
  // a separate proof. Every resolution observes the current document bytes.
  const resolveRequirements=makeResolver({appUri:grant.appClientId,returnUri,
    allowedShapeOrigins:[],allowedSpecialRights:mandatoryRights,trustedContexts:{}},
    async(uri,format,signal)=>{
      signal.throwIfAborted();
      if(manifestUnavailable)throw Error('fixture manifest unavailable');
      const group=grant.appClientId+'/required'+(manifestChanged?'/changed':'');
      if(uri===grant.appClientId&&format==='oidc')return JSON.stringify({
        '@context':'https://www.w3.org/ns/solid/oidc-context.jsonld',client_id:grant.appClientId,
        redirect_uris:[returnUri],token_endpoint_auth_method:'none'});
      if(uri===grant.appClientId&&format==='application')return JSON.stringify({
        '@id':grant.appClientId,'@type':[interop+'Application'],
        [interop+'hasAuthorizationCallbackEndpoint']:[iri(returnUri)],
        [interop+'hasAccessNeedGroup']:[iri(group)]});
      if(uri===group&&format==='application')return JSON.stringify({
        '@id':group,'@type':[interop+'AccessNeedGroup'],
        [interop+'accessNecessity']:[iri(interop+'AccessRequired')],
        [apods+'hasSpecialRights']:mandatoryRights.map(right=>iri(apods+right.slice(6)))});
      throw Error('unexpected disposable document request');
    });
  const approval=normalizeHostedManifest(await resolveRequirements(grant.appClientId),
    {appUri:grant.appClientId,returnUri});
  const requirements=approval.requirements;
  const identityInput={...pendingInput,did,handle,pds:origin,rootCid:signed.rootCid,rev:signed.rev};
  const bindInput={...identityInput,enrollment:{tokenHash:crypto.randomBytes(32),csrfHash:crypto.randomBytes(32),
    origin:appOrigin,returnUri,requirements}};
  // Mere service assertions, absent authority or pending projection cannot
  // bind a canonical identity. No transition or generation advance.
  await assert.rejects(identityOne.bindAndBeginEnrollment(bindInput),denied);
  // The same reference-directory evidence now reaches the canonical
  // identity table through the dedicated restricted TLS importer, not root.
  const importLogin='paper_atproto_authority_importer_login',importPassword=crypto.randomBytes(32).toString('base64url');
  await root.query('CREATE ROLE '+importLogin+" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '"+importPassword+"'");
  await root.query('GRANT paper_atproto_authority_importer TO '+importLogin+' WITH INHERIT TRUE,SET FALSE,ADMIN FALSE');
  const importScope=()=>root.query('INSERT INTO '+schema+'.hosted_reservation_scopes VALUES($1,$2,$3,20)',[importLogin,provider,app]);
  const withdrawImport=()=>root.query('DELETE FROM '+schema+'.hosted_reservation_scopes WHERE login_name=$1',[importLogin]);
  await importScope();
  // Real role config is owner-only and bound to the existing signed
  // provider/PG CA. The combined fixture exercises the verifier core
  // against the real reference directory; hosted HTTPS is tested separately.
  const verifierPath=process.env.PAPER_PROVIDER_NATIVE_CONFIG_FILE+'.importer';
  const importAuth=mode.hostedStagingAuthorization();
  const verifierConfig={appClientId:grant.appClientId,
    postgresDsn:'postgres://'+importLogin+':'+importPassword+'@'+importAuth.postgres.host+':5432/'+importAuth.postgres.database,
    handleDomain:'example.test',plcApprovedAddresses:['8.8.8.8']};
  process.env.PAPER_MANAGED_IDENTITY_VERIFIER_CONFIG_FILE=verifierPath;
  process.env.APODS_ATPROTO_HANDLE_DOMAIN=verifierConfig.handleDomain;
  const writeVerifierConfig=async(value)=>fs.writeFile(verifierPath,JSON.stringify(value),{mode:0o600});
  await writeVerifierConfig(verifierConfig);
  const loaded=loadHostedManagedIdentityVerifierConfig();
  const service=await openHostedManagedIdentityVerifier();genesisConnections.push(service);
  await assert.rejects(service.verifyAndImport('invalid'));
  await writeVerifierConfig({...verifierConfig,handleDomain:'other.example.test'});
  assert.throws(()=>loaded.assertCurrent());await assert.rejects(openHostedManagedIdentityVerifier());
  await writeVerifierConfig({...verifierConfig,postgresDsn:verifierConfig.postgresDsn.replace(importLogin,'paper_hosted_native_identity_login')});
  await assert.rejects(openHostedManagedIdentityVerifier());
  await writeVerifierConfig({...verifierConfig,plcApprovedAddresses:['127.0.0.1']});
  await assert.rejects(openHostedManagedIdentityVerifier());
  await writeVerifierConfig(verifierConfig);
  loaded.assertCurrent();
  const importConfig={authorization:loaded.authorization,assertCurrent:loaded.assertCurrent,postgres:loaded.settings['identity-importer']};
  const importer=await openHostedNativeSql(importConfig,'identity-importer');genesisConnections.push(importer);
  const importerReplica=await openHostedNativeSql(importConfig,'identity-importer');genesisConnections.push(importerReplica);
  const rawImporter=restricted(importLogin,importPassword);
  const importSql='SELECT paper_account_reservation_proof.hosted_import_managed_identity($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) AS ok';
  const importArgs=[provider,app,grant.appClientId,settlement.reservationId,pendingInput.webId,grant.username,did,
    signed.commitCid,signed.rootCid,signed.rev,Buffer.from(plcEvidence.operationSha256,'hex')];
  const importIdentity=async (connection,args)=>{const result=await connection.query(importSql,args);assert.equal(result.rowCount,1);return result.rows[0].ok;};
  for(const [index,value] of [[3,crypto.randomUUID()],[4,origin+'/claimtest-otheruser'],[6,'did:plc:'+'c'.repeat(24)],
    [7,'bafyre'+'a'.repeat(53)],[8,'bafyre'+'b'.repeat(53)],[9,'2222222222222'],[10,crypto.randomBytes(32)],[10,Buffer.alloc(32)]]){
    const other=importArgs.slice();other[index]=value;assert.equal(await importIdentity(importer,other),false);
  }
  await assert.rejects(rawImporter.query('INSERT INTO paper_atproto_authority.identities(owner_webid) VALUES($1)',[pendingInput.webId]),{code:'42501'});
  await assert.rejects(rawImporter.query('SELECT * FROM paper_atproto_authority.consents'),{code:'42501'});
  await assert.rejects(identityFirst.query(importSql,importArgs),{code:'42501'});
  await withdrawImport();try{await assert.rejects(importIdentity(importer,importArgs));}finally{await importScope();}
  await withdrawIdentity();try{assert.equal(await importIdentity(importer,importArgs),false);}finally{await identityScope();}
  await root.query("UPDATE paper_atproto_repo_proof.native_event_outbox SET blocked_at=clock_timestamp() WHERE did=$1",[did]);
  try{assert.equal(await importIdentity(importer,importArgs),false);}
  finally{await root.query('UPDATE paper_atproto_repo_proof.native_event_outbox SET blocked_at=NULL WHERE did=$1',[did]);}
  assert.equal((await root.query('SELECT count(*)::int AS n FROM paper_atproto_authority.identities WHERE owner_webid=$1',[pendingInput.webId])).rows[0].n,0);
  const readSqlGenesis='SELECT * FROM paper_account_reservation_proof.hosted_read_managed_genesis($1,$2,$3,$4)';
  const readArgs=importArgs.slice(0,4);
  const genesisRow=await importer.query(readSqlGenesis,readArgs);
  assert.equal(genesisRow.rowCount,1);assert.equal(genesisRow.rows[0].did,did);
  assert.equal((await importer.query(readSqlGenesis,[...readArgs.slice(0,3),crypto.randomUUID()])).rowCount,0);
  // Reference loopback transport is confined to this disposable harness.
  // The hosted factory never accepts the callback or a caller URL.
  const readPlc=async(value,kind)=>{
    assert.equal(value,did);assert(['document','operation'].includes(kind));
    const response=await fetch(referencePlc.origin+'/'+value+(kind==='operation'?'/log/last':''),{redirect:'error',signal:AbortSignal.timeout(3500)});
    assert.equal(response.status,200);const chunks=[];let size=0;
    for await(const chunk of response.body){size+=chunk.length;assert(size<=16384);chunks.push(Buffer.from(chunk));}
    return JSON.parse(Buffer.concat(chunks,size).toString('utf8'));
  };
  const operation=await readPlc(did,'operation'),document=await readPlc(did,'document');
  const exactProof={did,handle,pdsOrigin:origin,operation,document};
  const independent=verifyManagedPlcGenesis(exactProof);
  assert.equal(independent.operationSha256,plcEvidence.operationSha256);
  assert.equal(independent.publicKeyPem,plcEvidence.publicKeyPem);
  for(const changed of [{operation:{...operation,sig:Buffer.alloc(64).toString('base64url')}},
    {operation:{...operation,prev:'other'}},{document:{...document,alsoKnownAs:['at://other.example.test']}},
    {document:{...document,verificationMethod:[...document.verificationMethod,...document.verificationMethod]}},
    {handle:'other.example.test'}])assert.throws(()=>verifyManagedPlcGenesis({...exactProof,...changed}));
  const makeVerifier=(connection,read=readPlc)=>makeHostedManagedIdentityVerifier({query:connection.query,admit:connection.admit,
    readPlc:read,providerOrigin:origin,appClientId:grant.appClientId,handleDomain:'example.test'});
  const invalidVerifier=makeVerifier(importer,async(value,kind)=>kind==='operation'?{...operation,sig:Buffer.alloc(64).toString('base64url')}:readPlc(value,kind));
  await assert.rejects(invalidVerifier.verifyAndImport(settlement.reservationId));
  assert.equal((await root.query('SELECT count(*)::int AS n FROM paper_atproto_authority.identities WHERE owner_webid=$1',[pendingInput.webId])).rows[0].n,0);
  const importResults=await Promise.allSettled([makeVerifier(importer).verifyAndImport(settlement.reservationId),
    makeVerifier(importerReplica).verifyAndImport(settlement.reservationId)]);
  assert.equal(importResults.filter(x=>x.status==='fulfilled').length,1);
  assert.equal(importResults.find(x=>x.status==='fulfilled').value.did,did);
  console.log('HOSTED_MANAGED_IDENTITY_VERIFIER realPg18=true exactRoleConfig=true realReferenceOperation=true independentlyVerifiedSignature=true actualCarReadback=true currentDirectoryRecheck=true oneImportAcrossReplicas=true invalidEvidenceDenied=true liveHttpsDirectory=false productionReleased=false');
  assert.equal(await importIdentity(importerReplica,importArgs),false);
  const importedIdentity=(await root.query('SELECT did,revision::int,state,source_proof_sha256 FROM paper_atproto_authority.identities WHERE owner_webid=$1',[pendingInput.webId])).rows[0];
  assert.equal(importedIdentity.did,did);assert.equal(importedIdentity.revision,1);assert.equal(importedIdentity.state,'active');
  assert.deepEqual(importedIdentity.source_proof_sha256,importArgs[10]);
  console.log('HOSTED_MANAGED_IDENTITY_IMPORT realPg18=true verifiedTls=true actualReferencePlcDigest=true exactDidHash=true sameReservation=true restrictedImporter=true rawTableDenied=true wrongScopeAndHeadDenied=true scopeWithdrawalDenied=true blockedOutboxDenied=true oneImportAcrossReplicas=true noConsentOrActivation=true productionReleased=false');
  // A pre-consent projected head would invert the established owner
  // enrollment sequence. Reject it; the actual writer runs after consent.
  await root.query("UPDATE paper_atproto_repo_proof.rdf_projection_jobs SET state='applied',lease_epoch=1,applied_at=clock_timestamp() WHERE account_id=$1",[pendingInput.webId]);
  await assert.rejects(identityTwo.bindAndBeginEnrollment(bindInput),denied);
  await root.query("UPDATE paper_atproto_repo_proof.rdf_projection_jobs SET state='pending',lease_epoch=0,applied_at=NULL WHERE account_id=$1",[pendingInput.webId]);
  for(const delta of [{did:'did:plc:'+'c'.repeat(24)},{rootCid:'bafya'},{rev:'2222222222222'},
    {pds:'https://other.invalid'},{reservationId:crypto.randomUUID()}])
    await assert.rejects(identityTwo.bindAndBeginEnrollment({...bindInput,...delta}),denied);
  await root.query("UPDATE paper_atproto_repo_proof.native_event_outbox SET blocked_at=clock_timestamp() WHERE did=$1",[did]);
  await assert.rejects(identityOne.bindAndBeginEnrollment(bindInput),denied);
  await root.query('UPDATE paper_atproto_repo_proof.native_event_outbox SET blocked_at=NULL WHERE did=$1',[did]);
  await withdrawIdentity();await assert.rejects(identityOne.bindAndBeginEnrollment(bindInput),denied);await identityScope();
  await assert.rejects(identityFirst.query("UPDATE paper_account_candidate.accounts SET state='provisioning'"),{code:'42501'});
  await assert.rejects(identityFirst.query("INSERT INTO paper_account_candidate.transitions(account_id) VALUES(gen_random_uuid())"),{code:'42501'});
  const before=(await root.query('SELECT a.generation::int,a.state FROM paper_account_candidate.accounts a JOIN paper_account_reservation_proof.reservations r ON r.v4_account_id=a.account_id WHERE r.reservation_id=$1',[settlement.reservationId])).rows[0];
  assert.deepEqual(before,{generation:1,state:'reserved'});
  // The atomic transaction must roll back BOTH writes if the enrollment
  // journal refuses its session update after the identity transition.
  await root.query(`CREATE FUNCTION paper_account_candidate.fixture_reject_enrollment_issue() RETURNS trigger
    LANGUAGE plpgsql SET search_path=pg_catalog AS $$BEGIN
      IF NEW.enrollment_state='awaiting_consent' AND OLD.enrollment_state IS NULL
        THEN RAISE EXCEPTION 'Disposable enrollment issue failure'; END IF; RETURN NEW;
    END$$;
    REVOKE ALL ON FUNCTION paper_account_candidate.fixture_reject_enrollment_issue() FROM PUBLIC;
    CREATE TRIGGER fixture_reject_enrollment_issue BEFORE UPDATE ON paper_account_candidate.signup_operations
    FOR EACH ROW EXECUTE FUNCTION paper_account_candidate.fixture_reject_enrollment_issue()`);
  try{await assert.rejects(identityOne.bindAndBeginEnrollment(bindInput),denied);}
  finally{await root.query('DROP TRIGGER fixture_reject_enrollment_issue ON paper_account_candidate.signup_operations; DROP FUNCTION paper_account_candidate.fixture_reject_enrollment_issue()');}
  const rolledBack=(await root.query(`SELECT a.state,a.generation::int AS generation,o.enrollment_state,
    (SELECT count(*)::int FROM paper_account_candidate.transitions t WHERE t.account_id=a.account_id) AS transitions
    FROM paper_account_candidate.accounts a JOIN paper_account_candidate.signup_operations o ON o.account_id=a.account_id
    JOIN paper_account_reservation_proof.reservations r ON r.v4_account_id=a.account_id WHERE r.reservation_id=$1`,[settlement.reservationId])).rows[0];
  assert.deepEqual(rolledBack,{state:'reserved',generation:1,enrollment_state:null,transitions:0});
  for(const [role,fn] of [['paper_hosted_native_identity_writer',schema+'.hosted_bind_enrollment_identity(text,text,text,uuid,text,text,text,text,text,text,text)'],
    ['paper_enrollment_runtime','paper_account_candidate.begin_enrollment(text,text,uuid,bytea,bytea,bytea,bytea,text,text,text,jsonb)']]){
    assert.equal((await root.query("SELECT has_function_privilege($1,$2,'EXECUTE') AS ok",[role,fn])).rows[0].ok,false);
  }
  const issuerLogin='paper_atproto_consent_issuer_login',issuerPassword=crypto.randomBytes(32).toString('base64url');
  await root.query('CREATE ROLE '+issuerLogin+" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '"+issuerPassword+"'");
  await root.query('GRANT paper_atproto_consent_issuer TO '+issuerLogin+' WITH INHERIT TRUE,SET FALSE,ADMIN FALSE');
  const issuerScope=()=>root.query('INSERT INTO '+schema+'.hosted_reservation_scopes VALUES($1,$2,$3,20)',[issuerLogin,provider,app]);
  const withdrawIssuer=()=>root.query('DELETE FROM '+schema+'.hosted_reservation_scopes WHERE login_name=$1',[issuerLogin]);
  await issuerScope();
  const issuerPath=process.env.PAPER_PROVIDER_NATIVE_CONFIG_FILE+'.consent-issuer';
  const issuerConfig={appClientId:grant.appClientId,browserOrigin:appOrigin,
    postgresDsn:'postgres://'+issuerLogin+':'+issuerPassword+'@'+importAuth.postgres.host+':5432/'+importAuth.postgres.database};
  process.env.PAPER_CONSENT_ISSUER_CONFIG_FILE=issuerPath;
  await fs.writeFile(issuerPath,JSON.stringify(issuerConfig),{mode:0o600});
  const consentIssuer=await openHostedConsentIssuer();genesisConnections.push(consentIssuer);
  const rawConsentIssuer=restricted(issuerLogin,issuerPassword);
  await assert.rejects(rawConsentIssuer.query('SELECT paper_atproto_authority.begin_session_owner_consent($1,$2,$3)',[origin,appOrigin,crypto.randomBytes(32)]),{code:'42501'});
  await assert.rejects(rawConsentIssuer.query('SELECT * FROM paper_atproto_authority.consents'),{code:'42501'});
  let lookups=0,reserveCalls=0,registerCalls=0;
  let inspectClaimedOwner=async()=>{throw Error('Claim inspector not configured');};
  const registration=pendingInput.webId+'/apps/fixture-registration',grantUri=pendingInput.webId+'/grants/fixture-grant';
  const csrfKey=crypto.randomBytes(32);
  let registrationStorage;
  const registrationGraph=()=>{
    const owner=pendingInput.webId,set=owner+'/data/registry-set',agent=owner+'/data/agent-registry',
      registry=owner+'/data/authorization-registry',authorization=owner+'/data/access-authorizations/native',need=approval.manifest.groups[0].uri;
    const triples=[[owner,interop+'hasRegistrySet',set],[set,interop+'hasAgentRegistry',agent],
      [set,interop+'hasAuthorizationRegistry',registry],[agent,interop+'hasApplicationRegistration',registration],
      [registration,'http://www.w3.org/1999/02/22-rdf-syntax-ns#type',interop+'ApplicationRegistration'],
      [registration,interop+'registeredBy',owner],[registration,interop+'registeredAgent',grant.appClientId],
      [registration,interop+'hasAccessGrant',grantUri],[grantUri,'http://www.w3.org/1999/02/22-rdf-syntax-ns#type',interop+'AccessGrant'],
      [grantUri,interop+'grantedBy',owner],[grantUri,interop+'grantee',grant.appClientId],[grantUri,interop+'hasAccessNeedGroup',need],
      [registry,interop+'hasAccessAuthorization',authorization],[authorization,'http://www.w3.org/1999/02/22-rdf-syntax-ns#type',interop+'AccessAuthorization'],
      [authorization,interop+'grantedBy',owner],[authorization,interop+'grantee',grant.appClientId],[authorization,interop+'hasAccessNeedGroup',need]];
    for(const right of mandatoryRights){
      const iri=apods+right.slice(6);triples.push([grantUri,apods+'hasSpecialRights',iri],[authorization,apods+'hasSpecialRights',iri]);
    }
    // All fixture terms are canonical HTTPS/constant HTTP IRIs; never interpolate an unchecked browser value.
    return triples.map(triple=>triple.map(value=>{
      const url=new URL(value);assert(['https:','http:'].includes(url.protocol));assert.equal(url.href,value);
      assert(!/[<>"{}|^\\]/u.test(value));return '<'+value+'>';
    }).join(' ')+' .').join('\n');
  };
  const {makeNativeEnrollmentRegistration}=require('../provider-browser-enrollment-service');
  const deniedBroker={async call(){assert.fail('Hosted registration must never use ordinary broker');}};
  assert.throws(()=>makeNativeEnrollmentRegistration({broker:deniedBroker,lookupPendingOwner:identityOne.lookupPendingOwner}),
    /composition required/);
  let unexpectedDispatch=0;
  const isolatedRegistration=makeNativeEnrollmentRegistration({broker:deniedBroker,lookupPendingOwner:identityOne.lookupPendingOwner,
    async registerHostedApp(){unexpectedDispatch++;return registration;}});
  const registrationInput={webId:pendingInput.webId,username:grant.username,appUri:grant.appClientId,
    acceptedAccessNeeds:[],acceptedSpecialRights:mandatoryRights,pendingOwner:expected,approvedManifest:approval};
  await assert.rejects(isolatedRegistration(registrationInput),/checkpoint required/);
  await assert.rejects(isolatedRegistration({...registrationInput,assertCurrent:async()=>{throw Error('withdrawn');}}),/withdrawn/);
  await assert.rejects(isolatedRegistration({...registrationInput,webId:'https://other.invalid/user',assertCurrent:async()=>{}}),/owner account mismatch/);
  assert.equal(unexpectedDispatch,0);
  const makeEnrollment=writer=>createProviderBrowserEnrollment({pool:enrollmentPool,providerId:origin,
    appClientId:grant.appClientId,appUri:grant.appClientId,browserOrigin:appOrigin,returnUri,csrfKey,
    fixtureOnly:true,journalBoundConsent:true,lookupPendingOwner:writer.lookupPendingOwner,
    bindAndBeginEnrollment:writer.bindAndBeginEnrollment,
    loadRequirements:resolveRequirements,
    async reserveOwnerConsent(input){
      reserveCalls++;
      // Check the exact claimed cookie is now admitted, and that a
      // withdrawn role cannot create the pending consent even at this point.
      await withdrawIssuer();
      try{await assert.rejects(consentIssuer.reserve(input));}finally{await issuerScope();}
      await withdrawIdentity();
      try{await assert.rejects(consentIssuer.reserve(input));}finally{await identityScope();}
      // A browser claim is not itself canonical pending consent.
      const row=(await root.query('SELECT v4_operation_id FROM '+schema+'.reservations WHERE reservation_id=$1',[settlement.reservationId])).rows[0];
      await assert.rejects(writer.lookupPendingOwner({webId:pendingInput.webId,username:grant.username,
        operationId:row.v4_operation_id,tokenHash:input.tokenHash,origin:input.origin}),denied);
      return consentIssuer.reserve(input);
    },
    registerApp:makeNativeEnrollmentRegistration({broker:deniedBroker,lookupPendingOwner:writer.lookupPendingOwner,
      async registerHostedApp(input){
        registerCalls++;
        const {assertCurrent,...data}=input;
        assert.deepEqual(data,{ownerWebId:pendingInput.webId,dataset:grant.username,reservationId:settlement.reservationId,
          appUri:grant.appClientId,acceptedAccessNeeds:[],acceptedSpecialRights:mandatoryRights,approvedManifest:approval});
        assert(Object.isFrozen(input));assert(Object.isFrozen(input.acceptedSpecialRights));
        await assertCurrent();
        await inspectClaimedOwner();
        await assertNativePod();
        const c=await root.query('SELECT state,revision::int FROM paper_atproto_authority.consents WHERE owner_webid=$1',[pendingInput.webId]);
        assert.deepEqual(c.rows,[{state:'pending',revision:1}]);
        // The browser-owned pending registration is now coupled to the
        // original native storage generation. This graph is deliberately
        // fixture-authored; native SAI service lifecycle composition is
        // still separate. No fabricated SPARQL results reach the attestor.
        registrationStorage=await writer.openRegistrationStorage({...consentInput,reservationId:settlement.reservationId});
        try{
          const exactStorage={...storageScope};
          assert.equal(await registrationStorage.currentStorage(exactStorage),true);
          await assert.rejects(registrationStorage.currentStorage({...exactStorage,storageGenerationId:crypto.randomUUID()}));
          await assert.rejects(registrationStorage.currentStorage({...exactStorage,reservationId:crypto.randomUUID()}));
          const wrong=await writer.openRegistrationStorage({...consentInput,reservationId:settlement.reservationId,tokenHash:crypto.randomBytes(32)});
          try{await assert.rejects(wrong.currentStorage(exactStorage));}finally{wrong.close();}
          await nativePod.withDataScope(registrationStorage,async(access)=>{
            const url=nativePod.storageOrigin+'/'+grant.username;
            const request=(write,body)=>access.fetch(url+(write?'/update':'/query'),{body,headers:{
              'content-type':write?'application/sparql-update':'application/sparql-query','X-SemappsUser':'system',
              accept:'application/sparql-results+json'}});
            const graph=registrationGraph();
            assert.equal((await (await request(false,'ASK { <'+registration+'> ?p ?o }')).json()).boolean,false);
            await assertCurrent();
            await request(true,'INSERT DATA { '+graph+' }');
            assert.equal((await (await request(false,'ASK { '+graph+' }')).json()).boolean,true);
            await withdrawIssuer();
            try{await assert.rejects(request(true,'DELETE DATA { '+graph+' }'));}finally{await issuerScope();}
            await assertCurrent();
          });
          return registration;
        }finally{registrationStorage.close();}
      }})});
  const firstEnrollment=makeEnrollment(identityOne),secondEnrollment=makeEnrollment(identityTwo);
  await assert.rejects(firstEnrollment.issue({}));
  const options={providerId:origin,appClientId:grant.appClientId,returnUri,
    broker:{async call(action,params){
      assert.equal(action,'identitybindings.getByCanonicalAccountId');
      assert.deepEqual(params,{canonicalAccountId:pendingInput.webId});
      return {webId:pendingInput.webId,activityPubActorId:pendingInput.webId,atprotoSource:'managed',
        atprotoManaged:true,atSigningKeyRef:'fixture-signing',atRotationKeyRef:'fixture-rotation',
        repoRootCid:signed.rootCid,repoRev:signed.rev,repoInitialized:true,atprotoDid:did,
        atprotoHandle:handle,atprotoPdsUrl:origin};
    }}};
  assert.throws(()=>createProviderEnrollmentHandoff(options),/Hosted pending-owner lookup and atomic issuer required/);
  const makeHandoff=(writer,enrollment)=>createProviderEnrollmentHandoff({...options,async lookupPendingOwner(value){
    lookups++;assert.deepEqual(value,pendingInput);return writer.lookupPendingOwner(value);
  },issueHosted:enrollment.issueHosted});
  const handoffInput={...pendingInput,appClientId:grant.appClientId,redirectUri:returnUri};
  manifestUnavailable=true;
  await assert.rejects(makeHandoff(identityOne,firstEnrollment)({...handoffInput,setCookie(){throw Error('must not issue cookie');}}));
  manifestUnavailable=false;
  assert.deepEqual(await identityOne.lookupPendingOwner(pendingInput),expected);
  const cookies=[];
  const attempts=await Promise.allSettled([makeHandoff(identityOne,firstEnrollment)({...handoffInput,setCookie:value=>cookies.push(value)}),
    makeHandoff(identityTwo,secondEnrollment)({...handoffInput,setCookie:value=>cookies.push(value)})]);
  assert.equal(attempts.filter(x=>x.status==='fulfilled').length,1);assert.equal(cookies.length,1);
  const issued=attempts.find(x=>x.status==='fulfilled').value;
  assert.equal(issued.state,'awaiting_consent');assert.deepEqual(issued.requirements,requirements);
  assert.deepEqual(issued.manifest,approval.manifest);
  assert.equal(lookups,3);
  assert.match(cookies[0],/^__Host-paper-enrollment=[A-Za-z0-9_-]{43}; Path=\/; Secure; HttpOnly; SameSite=Strict; Max-Age=600$/u);
  const cookie=cookies[0].split(';')[0],rawToken=cookie.split('=')[1];
  const token=crypto.createHash('sha256').update('paper:enrollment:v1:session\0').update(rawToken).digest();
  assert.deepEqual(await secondEnrollment.view({cookie,origin:appOrigin}),issued);
  await assert.rejects(secondEnrollment.view({cookie,origin:'https://other.invalid'}));
  const issuedOperation=(await root.query('SELECT v4_operation_id FROM '+schema+'.reservations WHERE reservation_id=$1',[settlement.reservationId])).rows[0].v4_operation_id;
  await assert.rejects(identityOne.bindAndBeginEnrollment(bindInput),denied);
  await assert.rejects(identityOne.lookupPendingOwner(pendingInput),denied);
  const transition=(await root.query('SELECT t.* FROM paper_account_candidate.transitions t JOIN paper_account_reservation_proof.reservations r ON r.v4_account_id=t.account_id WHERE r.reservation_id=$1',[settlement.reservationId])).rows;
  assert.equal(transition.length,1);assert.equal(transition[0].operation_id,issuedOperation);
  const digest=crypto.createHash('sha256').update(JSON.stringify(['bind_unified_identity',origin,transition[0].account_id,
    pendingInput.webId,pendingInput.webId,did,handle,origin,true,null])).digest('hex');
  assert.equal(transition[0].payload_digest,digest);
  console.log('HOSTED_ATOMIC_ENROLLMENT_ISSUE realPg18=true actualBrowserCookie=true atomicBindAndSession=true failedIssueRollback=true missingManifestDenied=true oneSession=true legacyIssueDenied=true noLogin=true productionReleased=false');
  console.log('HOSTED_CANONICAL_ENROLLMENT_BINDER realPg18=true verifiedTls=true sameNativeAccount=true actualSignedGenesis=true realReferenceDid=true restrictedAuthorityImport=true pendingProjectionBeforeConsent=true oneTransition=true legacyRolesRetired=true missingEvidenceDenied=true wrongHeadDenied=true blockedOutboxDenied=true noReadyState=true productionReleased=false');
  const consentInput={webId:pendingInput.webId,username:grant.username,operationId:issuedOperation,tokenHash:token,origin:appOrigin};
  await assert.rejects(identityOne.lookupPendingOwner(consentInput),denied);
  const consentRequest={cookie,origin:appOrigin,csrfToken:issued.csrfToken,approve:true,selected:mandatoryRights};
  await assert.rejects(consentIssuer.reserve({providerId:origin,origin:appOrigin,tokenHash:token}));
  await assert.rejects(secondEnrollment.consent({...consentRequest,csrfToken:crypto.randomBytes(32).toString('base64url')}));
  await assert.rejects(secondEnrollment.consent({...consentRequest,origin:'https://other.invalid'}));
  await assert.rejects(secondEnrollment.consent({...consentRequest,selected:mandatoryRights.slice(0,2)}));
  await assert.rejects(secondEnrollment.consent({...consentRequest,selected:[...mandatoryRights,'apods:UpdateWebId']}));
  manifestUnavailable=true;
  try{await assert.rejects(secondEnrollment.consent(consentRequest));}finally{manifestUnavailable=false;}
  manifestChanged=true;
  try{
    await assert.rejects(secondEnrollment.view({cookie,origin:appOrigin}),{code:'ENROLLMENT_REQUIREMENTS_CHANGED'});
    await assert.rejects(secondEnrollment.consent(consentRequest),{code:'ENROLLMENT_REQUIREMENTS_CHANGED'});
  }finally{manifestChanged=false;}
  assert.equal(reserveCalls,0);assert.equal(registerCalls,0);
  inspectClaimedOwner=async()=>{
    assert.deepEqual(await identityOne.lookupPendingOwner(consentInput),expected);
    for(const delta of [{operationId:crypto.randomUUID()},{tokenHash:crypto.randomBytes(32)},{origin:'https://other.invalid'},
      {webId:'https://other.invalid/'+grant.username}])
      await assert.rejects(identityTwo.lookupPendingOwner({...consentInput,...delta}),denied);
    await withdrawIdentity();try{await assert.rejects(identityOne.lookupPendingOwner(consentInput),denied);}finally{await identityScope();}
    await withdrawIssuer();try{await assert.rejects(identityOne.lookupPendingOwner(consentInput),denied);}finally{await issuerScope();}
    // Disposable transaction deliberately changes the authoritative row and
    // restores it before continuing the same test ceremony. Never expose
    // such repair to any runtime principal.
    await root.query("UPDATE paper_atproto_authority.consents SET state='blocked',revision=2 WHERE owner_webid=$1",[pendingInput.webId]);
    try{await assert.rejects(identityOne.lookupPendingOwner(consentInput),denied);}
    finally{await root.query("UPDATE paper_atproto_authority.consents SET state='pending',revision=1 WHERE owner_webid=$1",[pendingInput.webId]);}
    await root.query("UPDATE paper_atproto_authority.consents SET activation_request_sha256=decode(repeat('ab',32),'hex') WHERE owner_webid=$1",[pendingInput.webId]);
    try{await assert.rejects(identityTwo.lookupPendingOwner(consentInput),denied);}
    finally{await root.query("UPDATE paper_atproto_authority.consents c SET activation_request_sha256=b.request_sha256 FROM paper_atproto_authority.bound_signup_owner_scope($1,$2,'begin') b WHERE c.owner_webid=b.owner_webid AND c.app_uri=b.app_uri",[settlement.reservationId,issuedOperation]);}
    assert.deepEqual(await identityOne.lookupPendingOwner(consentInput),expected);
  };
  // The browser handler, not root or manual claim SQL, owns the immutable
  // selection, pending canonical grant and registration receipt.
  const approvals=await Promise.allSettled([firstEnrollment.consent(consentRequest),secondEnrollment.consent(consentRequest)]);
  assert.equal(approvals.filter(x=>x.status==='fulfilled').length,1);
  assert.deepEqual(approvals.find(x=>x.status==='fulfilled').value,{state:'consent_recorded',completionPending:true});
  assert.equal(reserveCalls,1);assert.equal(registerCalls,1);
  await assert.rejects(secondEnrollment.consent(consentRequest));
  await assert.rejects(consentIssuer.reserve({providerId:origin,origin:appOrigin,tokenHash:token}));
  await assert.rejects(identityOne.lookupPendingOwner(consentInput),denied);
  await assert.rejects(registrationStorage.currentStorage(storageScope));
  const expiredRegistration=await identityOne.openRegistrationStorage({...consentInput,reservationId:settlement.reservationId});
  try{await assert.rejects(expiredRegistration.currentStorage(storageScope));}finally{expiredRegistration.close();}
  await assertNativePod();
  console.log('HOSTED_BROWSER_CONSENT realPg18=true pinnedTls=true exactSession=true actualBrowserHandler=true invalidCsrfAndSelectionDenied=true withdrawnScopeDenied=true oneApproval=true oneNativeRegistrationDispatch=true actualScopedRegistrationAdapter=true actualJsonLdDocumentResolver=true fixtureDocumentTransport=true exactManifestRevision=true changedGroupDenied=true ordinaryBrokerDenied=true nativeRegistrationFixture=true recordedNotActive=true productionReleased=false');
  // Real scoped SQL admission and separate PG18/TLS pools for the
  // established post-consent genesis worker. No account/runtime role may
  // claim a projection lease or write the independent receipt.
  const pg=deployment.deploymentScope().postgres;
  const genesis={};
  for(const role of ['projector','attestor']){
    const group='paper_provider_genesis_'+role,login=group+'_login',password=crypto.randomBytes(32).toString('base64url');
    await root.query('CREATE ROLE '+login+" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '"+password+"'");
    await root.query('GRANT '+group+' TO '+login+' WITH INHERIT TRUE,SET FALSE,ADMIN FALSE');
    await root.query('INSERT INTO '+schema+'.hosted_reservation_scopes VALUES($1,$2,$3,20)',[login,provider,app]);
    // Each role loads only its own owner-only configuration, using the
    // same signed provider/PG CA and handle domain as identity verification.
    const configPath=process.env.PAPER_PROVIDER_NATIVE_CONFIG_FILE+'.genesis-'+role;
    const workerConfig={appClientId:grant.appClientId,
      postgresDsn:'postgres://'+login+':'+password+'@'+pg.host+':5432/'+pg.database,
      handleDomain:'example.test',plcApprovedAddresses:['8.8.8.8']};
    await fs.writeFile(configPath,JSON.stringify(workerConfig),{mode:0o600});
    process.env.PAPER_GENESIS_WORKER_CONFIG_FILE=configPath;
    const loadedWorker=loadHostedGenesisWorkerConfig(role);
    assert.throws(()=>loadHostedGenesisWorkerConfig(role==='projector'?'attestor':'projector'));
    // The production factory is process-owned. This two-role test harness
    // changes the env path between role setup, so its scoped connections use
    // the existing provider admission and the verified immutable settings.
    const config={authorization:loadedWorker.authorization,assertCurrent:runtime.admit,postgres:loadedWorker.settings['genesis-'+role]};
    const connection=await openHostedNativeSql(config,'genesis-'+role);genesisConnections.push(connection);genesis[role]=connection;
    if(role==='projector'){genesis.replica=await openHostedNativeSql(config,'genesis-projector');genesisConnections.push(genesis.replica);}
  }
  const argsGenesis=[provider,app,grant.appClientId,settlement.reservationId,issuedOperation,did];
  const readSql='SELECT * FROM paper_account_reservation_proof.hosted_read_provider_genesis($1,$2,$3,$4,$5,$6)';
  const claimSql='SELECT * FROM paper_account_reservation_proof.hosted_claim_provider_genesis($1,$2,$3,$4,$5,$6,$7)';
  const currentSql='SELECT paper_account_reservation_proof.hosted_provider_genesis_current($1,$2,$3,$4,$5,$6,$7,$8,$9) AS ok';
  const ackSql='SELECT paper_account_reservation_proof.hosted_ack_provider_genesis($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) AS ok';
  const claimArgs=[...argsGenesis,signed.commitCid];
  assert.equal((await genesis.projector.query(claimSql,claimArgs)).rowCount,0);
  assert.equal((await genesis.attestor.query(readSql,argsGenesis)).rowCount,0);
  // Actual narrow hosted SQL attestor, reading the persisted fixture-authored
  // registration through the independent signed native storage reader.
  const attestorLogin='paper_atproto_consent_attestor_login',attestorPassword=crypto.randomBytes(32).toString('base64url');
  await root.query('CREATE ROLE '+attestorLogin+" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '"+attestorPassword+"'");
  await root.query('GRANT paper_atproto_consent_attestor TO '+attestorLogin+' WITH INHERIT TRUE,SET FALSE,ADMIN FALSE');
  const attestorScope=()=>root.query('INSERT INTO '+schema+'.hosted_reservation_scopes VALUES($1,$2,$3,20)',[attestorLogin,provider,app]);
  const withdrawAttestor=()=>root.query('DELETE FROM '+schema+'.hosted_reservation_scopes WHERE login_name=$1',[attestorLogin]);
  await attestorScope();
  const consentAttestor=restricted(attestorLogin,attestorPassword);
  await assert.rejects(consentAttestor.query('SELECT paper_atproto_authority.attest_bound_owner_consent($1,$2,$3,$4,$5)',
    [settlement.reservationId,issuedOperation,registration,grantUri,crypto.randomBytes(32)]),{code:'42501'});
  await assert.rejects(consentAttestor.query('SELECT enrollment_requirements FROM paper_account_candidate.signup_operations'),{code:'42501'});
  assert.equal((await genesis.projector.query(claimSql,claimArgs)).rowCount,0,'recorded receipt is not independently attested consent');
  const attestorPath=process.env.PAPER_PROVIDER_NATIVE_CONFIG_FILE+'.sai-attestor';
  process.env.PAPER_SAI_ATTESTOR_CONFIG_FILE=attestorPath;
  await fs.writeFile(attestorPath,JSON.stringify({appClientId:grant.appClientId,
    postgresDsn:'postgres://'+attestorLogin+':'+attestorPassword+'@'+importAuth.postgres.host+':5432/'+importAuth.postgres.database}),{mode:0o600});
  await nativePod.withSaiReader(scoped,async(reader)=>{
  let badNative=false,badSecondRead=false,withdrawDuringRead=false,reads=0,lastReadAdmission;
  let injected=0;
  await assert.rejects(openHostedSaiAttestor({async readNativeSai(){injected++;return [];}}));
  await assert.rejects(openHostedSaiAttestorForProof({async readNativeSai(){injected++;return [];}}));
  assert.equal(injected,0);
  const nativeAttestor=await openHostedSaiAttestorForProof({
    fixtureOnly:plcFixtureEnv?.NODE_ENV==='test'&&plcFixtureEnv?.PAPER_HOSTED_NATIVE_SQL_FIXTURE==='confirmed',
    async readNativeSai(request){
    reads++;
    assert.equal(request.ownerWebId,pendingInput.webId);assert.equal(request.dataset,grant.username);
    assert.equal(request.reservationId,settlement.reservationId);assert.equal(request.operationId,issuedOperation);
    assert.match(request.query,/LIMIT 65/);
    assert.equal(request.registrationUri,registration);
    assert.equal(request.storageServiceId,nativePod.storageServiceId);
    assert.equal(request.storageGenerationId,nativePod.storageGenerationId);
    assert.equal(await request.assertCurrent(),true);
    if(lastReadAdmission)await assert.rejects(lastReadAdmission(),'Prior read scope must never revive');
    lastReadAdmission=request.assertCurrent;
    if(withdrawDuringRead)await withdrawIssuer();
    const rows=await reader.readNativeSai(request);
    assert.equal(rows.length,mandatoryRights.length**2);
    return badNative||(badSecondRead&&reads%2===0)?rows.slice(1):rows;
  }});
  genesisConnections.push(nativeAttestor);
  const evidenceInput={ownerWebId:pendingInput.webId,dataset:grant.username,reservationId:settlement.reservationId,
    operationId:issuedOperation,approval,acceptedAccessNeeds:[],acceptedSpecialRights:mandatoryRights};
  const forged=require('../hosted-sai-manifest').normalizeHostedManifest({...approval.manifest,
    groups:approval.manifest.groups.map(g=>({...g,uri:g.uri+'/forged'}))});
  const rawAttest='SELECT paper_account_reservation_proof.hosted_prepare_native_sai($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) AS ok';
  const rawArgs=[provider,app,grant.appClientId,settlement.reservationId,issuedOperation,pendingInput.webId,registration,grantUri,
    JSON.stringify(approval.manifest),crypto.randomBytes(32),nativePod.storageServiceId,nativePod.storageGenerationId];
  assert.equal((await consentAttestor.query(rawAttest,[...rawArgs.slice(0,8),JSON.stringify(forged.manifest),...rawArgs.slice(9)])).rows[0].ok,false);
  assert.equal((await consentAttestor.query(rawAttest,[...rawArgs.slice(0,5),pendingInput.webId+'-other',...rawArgs.slice(6)])).rows[0].ok,false);
  const scopeSql='SELECT * FROM paper_account_reservation_proof.hosted_read_native_sai_scope($1,$2,$3,$4,$5,$6,$7)';
  const scopeArgs=[provider,app,grant.appClientId,settlement.reservationId,issuedOperation,pendingInput.webId,JSON.stringify(approval.manifest)];
  const admittedScope=await consentAttestor.query(scopeSql,scopeArgs);
  assert.equal(admittedScope.rowCount,1);
  assert.deepEqual(admittedScope.rows[0],{registration_uri:registration,storage_service_id:nativePod.storageServiceId,
    storage_generation_id:nativePod.storageGenerationId});
  assert.equal((await root.query(scopeSql,scopeArgs)).rowCount,0,'Admin session cannot invoke attestor scope');
  assert.equal((await consentAttestor.query(scopeSql,[...scopeArgs.slice(0,6),JSON.stringify(forged.manifest)])).rowCount,0);
  const rawCommit='SELECT paper_account_reservation_proof.hosted_commit_native_sai($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) AS ok';
  for(const statement of [rawAttest,rawCommit]){
    for(const index of [10,11]){
      const wrong=[...rawArgs];wrong[index]=crypto.randomUUID();
      assert.equal((await consentAttestor.query(statement,wrong)).rows[0].ok,false);
    }
  }
  assert.equal((await consentAttestor.query(rawAttest,rawArgs)).rows[0].ok,true);
  assert.equal((await root.query('SELECT state FROM paper_atproto_authority.consents WHERE owner_webid=$1',[pendingInput.webId])).rows[0].state,'pending');
  const preReadCount=reads;
  await assert.rejects(nativeAttestor.attest({...evidenceInput,operationId:crypto.randomUUID()}));
  await assert.rejects(nativeAttestor.attest({...evidenceInput,reservationId:crypto.randomUUID()}));
  await assert.rejects(nativeAttestor.attest({...evidenceInput,approval:forged}));
  const otherName='claimtest-'+crypto.randomBytes(6).toString('hex');
  await assert.rejects(nativeAttestor.attest({...evidenceInput,dataset:otherName,ownerWebId:origin+'/'+otherName}));
  await withdrawAttestor();try{await assert.rejects(nativeAttestor.attest(evidenceInput));}finally{await attestorScope();}
  await withdrawIssuer();try{await assert.rejects(nativeAttestor.attest(evidenceInput));}finally{await issuerScope();}
  assert.equal(reads,preReadCount,'Invalid owner, manifest, reservation, or withdrawn scope must not reach storage');
  withdrawDuringRead=true;
  try{await assert.rejects(nativeAttestor.attest(evidenceInput));assert.equal(reads,preReadCount+1);}
  finally{withdrawDuringRead=false;await issuerScope();}
  await assert.rejects(lastReadAdmission(),'Read admission must expire when its read exits');
  assert.equal((await root.query('SELECT state FROM paper_atproto_authority.consents WHERE owner_webid=$1',[pendingInput.webId])).rows[0].state,'pending');
  badNative=true;try{await assert.rejects(nativeAttestor.attest(evidenceInput));}finally{badNative=false;}
  assert.equal((await root.query('SELECT state FROM paper_atproto_authority.consents WHERE owner_webid=$1',[pendingInput.webId])).rows[0].state,'pending');
  // A valid first read followed by incomplete evidence must NOT activate.
  // Set the parity explicitly; the failed second read occurs after SQL preflight.
  reads=0;badSecondRead=true;
  try{await assert.rejects(nativeAttestor.attest(evidenceInput));assert.equal(reads,2);}
  finally{badSecondRead=false;}
  assert.equal((await root.query('SELECT state FROM paper_atproto_authority.consents WHERE owner_webid=$1',[pendingInput.webId])).rows[0].state,'pending');
  assert.equal((await genesis.projector.query(claimSql,claimArgs)).rowCount,0,'failed second read cannot enable genesis');
  // Successful activation must use the actual closed runtime factory,
  // not the injected fault reader (which was used only for denials).
  const runtimeAttestor=await openHostedSaiAttestor();
  let attested;
  try{attested=await runtimeAttestor.attest(evidenceInput);}finally{await runtimeAttestor.close();}
  await assert.rejects(runtimeAttestor.attest(evidenceInput));
  assert.equal(attested.status,'evidence_only');assert.equal(attested.productionReady,false);
  assert.equal(attested.registrationUri,registration);assert.equal(attested.grantUri,grantUri);
  assert.equal(injected,0);
  console.log('HOSTED_EXACT_SAI_ATTESTATION realPg18=true pinnedTls=true scopedRole=true legacyAttestationDenied=true exactManifestBytes=true wrongOwnerDenied=true scopeWithdrawalDenied=true preReadCanonicalAdmission=true originalStorageGenerationBound=true withdrawnDuringReadDenied=true expiredReadAdmissionDenied=true doubleReadback=true actualOriginalJena=true signedIndependentReader=true closedRuntimeComposition=true injectedRuntimeReaderDenied=true nativeRegistrationFixture=true productionReleased=false');
  });
  await withdrawAttestor();try{assert.equal((await genesis.projector.query(claimSql,claimArgs)).rowCount,0);}finally{await attestorScope();}
  await withdrawIssuer();try{assert.equal((await genesis.projector.query(claimSql,claimArgs)).rowCount,0);}finally{await issuerScope();}
  const source=(await genesis.projector.query(readSql,argsGenesis)).rows[0];
  assert.equal(source.webid,pendingInput.webId);assert.equal(source.head_cid,signed.commitCid);
  const car=await carFromBlocks({commitCid:source.head_cid,rootCid:source.root_cid,commitBytes:source.commit_block,rootBytes:source.root_block});
  const resolved=await identity.read(referencePlc);
  assert.deepEqual(resolved,plcEvidence);
  const verified=await verifySignedEmptyRepo({did,carBytes:car,publicKeyPem:resolved.publicKeyPem});
  assert.equal(verified.valid,true);assert.equal(verified.commitCid,signed.commitCid);
  assert.equal((await genesis.projector.query(claimSql,[...argsGenesis,'bafyre'+'a'.repeat(53)])).rowCount,0);
  const workerScope={reservationId:settlement.reservationId,operationId:issuedOperation,did};
  const makeWorker=(role,connection,openRdf,read=readPlc)=>makeHostedGenesisWorker({role,query:connection.query,admit:connection.admit,
    readPlc:read,openRdf,providerOrigin:origin,appClientId:grant.appClientId,handleDomain:'example.test'});
  const noRdf=()=>{throw Error('Claim must never open RDF');};
  const workerOne=makeWorker('projector',genesis.projector,noRdf),workerTwo=makeWorker('projector',genesis.replica,noRdf);
  assert.equal(workerOne.attest,undefined);
  await assert.rejects(workerOne.claim({...workerScope,head:signed.commitCid}));
  const badWorker=makeWorker('projector',genesis.projector,noRdf,async(value,kind)=>kind==='operation'?{...operation,sig:Buffer.alloc(64).toString('base64url')}:readPlc(value,kind));
  await assert.rejects(badWorker.claim(workerScope));
  const claimed=await Promise.allSettled([workerOne.claim(workerScope),workerTwo.claim(workerScope)]);
  assert.equal(claimed.filter(x=>x.status==='fulfilled').length,1);
  const workerLease=claimed.find(x=>x.status==='fulfilled').value;
  const lease={lease_owner:workerLease.leaseOwner,lease_epoch:workerLease.leaseEpoch},epoch=workerLease.leaseEpoch;
  const leaseArgs=[...claimArgs,lease.lease_owner,epoch];
  assert.equal((await genesis.attestor.query(currentSql,leaseArgs)).rows[0].ok,true);
  assert.equal((await genesis.attestor.query(currentSql,[...claimArgs,crypto.randomUUID(),epoch])).rows[0].ok,false);
  assert.throws(()=>genesis.projector.query(ackSql,[...leaseArgs,crypto.randomBytes(32)]),{code:'HOSTED_RESERVATION_UNAVAILABLE'});
  assert.throws(()=>genesis.attestor.query(claimSql,claimArgs),{code:'HOSTED_RESERVATION_UNAVAILABLE'});
  await root.query("DELETE FROM "+schema+".hosted_reservation_scopes WHERE login_name='paper_provider_genesis_attestor_login'");
  try{await assert.rejects(genesis.attestor.query(currentSql,leaseArgs));}
  finally{await root.query("INSERT INTO "+schema+".hosted_reservation_scopes VALUES('paper_provider_genesis_attestor_login',$1,$2,20)",[provider,app]);}
  const current=role=>async p=>{
    if(p.accountId!==pendingInput.webId||p.did!==did||p.commitCid!==signed.commitCid||p.rootCid!==signed.rootCid||
      p.rev!==signed.rev||p.leaseEpoch!==epoch)return false;
    const result=await genesis[role].query(currentSql,leaseArgs);
    return result.rows[0]?.ok===true;
  };
  const projected=await proveProtectedRdf({accountId:pendingInput.webId,did,commitCid:signed.commitCid,rootCid:signed.rootCid,rev:signed.rev,leaseEpoch:epoch},{
    projectorCurrent:current('projector'),attestorCurrent:current('attestor'),
    async project(openRdf){
      const worker=makeWorker('projector',genesis.projector,openRdf);
      await assert.rejects(worker.project(workerScope,{...workerLease,leaseOwner:crypto.randomUUID()}));
      return worker.project(workerScope,workerLease);
    },
    async attest(openRdf){
      const worker=makeWorker('attestor',genesis.attestor,openRdf);
      assert.equal(worker.claim,undefined);assert.equal(worker.project,undefined);
      await assert.rejects(worker.attest(workerScope,{...workerLease,leaseEpoch:String(BigInt(epoch)+1n)}));
      return worker.attest(workerScope,workerLease);
    }});
  const acknowledged=(await root.query(`SELECT j.state,j.lease_epoch::text AS epoch,o.provider_genesis_rdf_digest
    FROM paper_atproto_repo_proof.rdf_projection_jobs j JOIN paper_account_candidate.accounts a ON a.webid=j.account_id
    JOIN paper_account_candidate.signup_operations o ON o.account_id=a.account_id WHERE j.account_id=$1`,[pendingInput.webId])).rows[0];
  assert.equal(acknowledged.state,'applied');assert.equal(acknowledged.epoch,epoch);
  assert.equal(acknowledged.provider_genesis_rdf_digest.toString('hex'),projected.receipt.rdfSha256);
  assert.equal((await genesis.attestor.query(ackSql,[...leaseArgs,Buffer.from(projected.receipt.rdfSha256,'hex')])).rows[0].ok,false);
  await root.query("SELECT * FROM paper_atproto_authority.block_consent($1,$2,$3,1)",[pendingInput.webId,grant.appClientId,grantUri]);
  assert.equal((await genesis.projector.query(readSql,argsGenesis)).rowCount,0);
  await assertNativePod();
  console.log('HOSTED_GENESIS_WORKER_RUNTIME realPg18=true actualReferencePlc=true scopedRoleConfig=true independentSignedCar=true separateProjectorAttestor=true realProtectedJena=true workerClaimAndAck=true staleLeaseDenied=true syntheticNativeSai=true productionReleased=false');
  console.log('HOSTED_POSTCONSENT_GENESIS realPg18=true verifiedTls=true sameReservation=true pendingBeforeConsent=true recordedOnlyDenied=true separateClaimAndAckRoles=true actualSignedCar=true actualProtectedJena=true exactReceiptCommitted=true replayDenied=true consentRevocationDenied=true syntheticNativeSai=true realReferenceDid=true restrictedAuthorityImport=true productionReleased=false');
  await root.query("UPDATE paper_account_candidate.signup_operations SET enrollment_expires_at=clock_timestamp()-interval '1 second' WHERE operation_id=$1",[issuedOperation]);
  await assert.rejects(identityOne.lookupPendingOwner(consentInput),denied);
  const final=(await root.query(`SELECT a.state AS account_state,o.state AS journal_state,o.enrollment_state,r.state AS reservation_state
    FROM paper_account_reservation_proof.reservations r JOIN paper_account_candidate.accounts a ON a.account_id=r.v4_account_id
    JOIN paper_account_candidate.signup_operations o ON o.operation_id=r.v4_operation_id WHERE r.reservation_id=$1`,[settlement.reservationId])).rows[0];
  assert.deepEqual(final,{account_state:'provisioning',journal_state:'reconciliation_required',enrollment_state:'consent_recorded',reservation_state:'side_effects_started'});
  assert.equal(await count(),1);
  console.log('HOSTED_PENDING_OWNER_LOOKUP realPg18=true sameNativeAccount=true minimalProjection=true actualEnrollmentHandoff=true exactClaimedSession=true wrongScopeDenied=true expiredConsentDenied=true syntheticIdentityBinding=true saiMutation=false productionReleased=false');
  await replaceConfig(value=>({...value,appClientId:value.appClientId+'/other'}));
  assert.throws(()=>runtime.admit());await restoreConfig();
  console.log('HOSTED_NATIVE_PROVIDER_RUNTIME signedProviderV2=true pinnedCa=true exactRole=true actualPgPools=true ambientPrivilegeDriftDenied=true configurationWithdrawalDenied=true separateRoleCredentials=true sameReservation=true noPublicRoute=true productionReleased=false');
  }finally{await Promise.allSettled([...genesisConnections.map(connection=>connection.close()),referencePlc?.close()]);
    try{await replica?.close();}finally{await runtime.close();}}
  });


}
