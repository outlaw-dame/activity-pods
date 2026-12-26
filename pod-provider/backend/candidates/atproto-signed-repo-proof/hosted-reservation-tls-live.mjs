/**
 * Real disposable PostgreSQL 18/TLS acceptance of the hosted reservation
 * adapters. No service listener, production credential, or actual identity.
 * The CI runner maps two synthetic Railway-shaped DNS names to loopback.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import fs from 'node:fs/promises';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { Pool } from 'pg';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import mode from '../../utils/paper-release-mode.mts';
import providerScope from '../../utils/paper-deployment-scope.mts';
import wire from '../../services/utils/atproto-account-coordinator-client.mts';
import { createHostedIssuerRequest, verifyHostedIssuerResponse } from './hosted-claim-issuer-protocol.mjs';
import { createHostedReserveRequest,verifyHostedReserveResponse,createHostedConsumeRequest,verifyHostedConsumeResponse } from './hosted-coordinator-protocol.mjs';
import { verifyScopedDatasetClaim,verifyScopedDatasetClaimMaterial } from './dataset-claim-codec.mjs';
import { issueBoundDatasetClaim } from './account-reservation-issuer.mjs';
import { proveHostedIssuerNetwork } from './hosted-issuer-network-proof.mjs';
import { proveHostedFusekiRecovery } from './hosted-fuseki-recovery-proof.mjs';
import {proveHostedNativeSql} from './hosted-native-sql-proof.mjs';
import {proveHostedQualifiedSettlement} from './hosted-dataset-settlement-proof.mjs';
import {proveHostedNativeAccount} from './hosted-native-account-continuation-proof.mjs';
import {proveHostedProtectedRdf} from './hosted-protected-rdf-proof.mjs';
import {proveHostedArchiveReconciliation} from './hosted-archive-reconciliation-proof.mjs';
import {proveHostedLocalObservation} from './hosted-local-observation-proof.mjs';
import {proveStorageTransition} from './hosted-storage-transition-proof.mjs';
import {proveHostedProviderChannel} from './hosted-provider-peer-proof.mjs';
import {
  openHostedPrecompletionAuthority, openHostedClaimLeaseAuthority,
  makeAccountReservationAuthority, openHostedDatasetClaimIssuer, openHostedDatasetClaimAuthority, openHostedCoordinatorProtocol, openHostedCoordinatorServer, openHostedDatasetReconciliationReader
} from './account-reservation-authority.mjs';

const DB = 'atproto_signed_repo_proof_test';
const HOST = 'postgres.railway.internal';
const WRONG_HOST = 'wrong-postgres.railway.internal';
const COORDINATOR = 'paper_account_hosted_coordinator_login';
const ISSUER = 'paper_account_hosted_issuer_login';
const DATASET_ADMIN = 'paper_dataset_hosted_admin_login';
const SCHEMA = 'paper_account_reservation_proof';
const ORIGIN = 'https://paper-hosted-fixture.up.railway.app';
const PROVIDER = ORIGIN + '/provider';
const CLIENT_ID = 'https://paper-callback-fixture.up.railway.app/oauth/client.json';
const APP = wire.appScopeForClientId(CLIENT_ID);
assert.match(APP, /^[a-f0-9]{64}$/u);
assert.notEqual(APP, wire.appScopeForClientId(CLIENT_ID + '/'));
assert.equal(APP, crypto.createHash('sha256').update('activitypods:approved-app:v1\0').update(CLIENT_ID).digest('hex'));
const PROJECT = crypto.randomUUID();
const ENVIRONMENT = crypto.randomUUID();
const savedEnv = { ...process.env };

if (process.env.NODE_ENV !== 'test' ||
    process.env.PAPER_HOSTED_RESERVATION_TLS_FIXTURE !== 'confirmed' ||
    !process.env.RUNNER_TEMP?.startsWith('/') ||
    !process.env.PAPER_HOSTED_TLS_CA_FILE?.startsWith(process.env.RUNNER_TEMP + '/')) {
  throw Error('Hosted reservation TLS proof must remain strictly disposable');
}
for (const host of [HOST, WRONG_HOST]) {
  const records = await dns.lookup(host, { all: true });
  assert(records.length > 0 && records.every(r => r.address === '127.0.0.1'),
    'Synthetic test database hosts must resolve exclusively to loopback');
}
const ca = await fs.readFile(process.env.PAPER_HOSTED_TLS_CA_FILE, 'utf8');
const digest = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const caPin = digest(new crypto.X509Certificate(ca).raw);
const operator = crypto.generateKeyPairSync('ed25519');
const claim = crypto.generateKeyPairSync('ed25519');
const trust = operator.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
const claimPin = digest(claim.publicKey.export({ type: 'spki', format: 'der' }));
const mac = () => crypto.randomBytes(32).toString('base64url');
const coordinatorPassword = mac();
const issuerPassword = mac();
const adminPassword = mac();
const issuerMacKey = mac();
const directory = await fs.mkdtemp(path.join(process.env.RUNNER_TEMP, 'paper-hosted-pg-'));
const authFile = path.join(directory, 'authorization.json');
const configFile = path.join(directory, 'config.json');
const root = new Pool({ host: '127.0.0.1', port: 5432, database: DB, user: 'paper_probe',
  password: 'probe_local_only', ssl: false, max: 2, connectionTimeoutMillis: 3000,
  statement_timeout: 5000, query_timeout: 6000, allowExitOnIdle: true });
root.on('error', () => {});
const resources = [];
const write = async (file, content) => {
  await fs.writeFile(file, content, { mode: 0o600 });
  await fs.chmod(file, 0o600);
};
const configFor = async (role, host = HOST, lifetime = 600) => {
  const coordinator = role === 'coordinator';
  const now = Math.floor(Date.now() / 1000);
  const service = crypto.randomUUID();
  const privateDomain = 'paper-' + role + '.railway.internal';
  const payload = Buffer.from(JSON.stringify({
    v: 1, mode: 'hosted-staging-helper', role,
    railwayProjectId: PROJECT, railwayEnvironmentId: ENVIRONMENT, railwayServiceId: service,
    privateDomain, origins: { provider: ORIGIN,
      frontend: 'https://paper-frontend-fixture.up.railway.app',
      callback: 'https://paper-callback-fixture.up.railway.app',
      plc: 'https://paper-plc-fixture.up.railway.app' },
    postgres: { host, database: DB }, fuseki: 'http://fuseki.railway.internal:3030',
    postgresCaSha256: caPin, claimIssuerKeySha256: claimPin,
    notBefore: now - 1, expiresAt: now + lifetime
  }));
  const authorization = JSON.stringify({ payload: payload.toString('base64url'),
    signature: crypto.sign(null, payload, operator.privateKey).toString('base64url') });
  const admin = role === 'dataset-admin';
  const config = JSON.stringify({
    postgresDsn: 'postgres://' + (admin ? DATASET_ADMIN : coordinator ? COORDINATOR : ISSUER) + ':' +
      (admin ? adminPassword : coordinator ? coordinatorPassword : issuerPassword) + '@' + host + ':5432/' + DB,
    postgresCaPem: ca,
    ...(admin ? {fusekiAdminUsername:'hosted-provisioner',fusekiAdminPassword:mac(),podDataPassword:mac(),
      claimIssuerPublicKeyPem:claim.publicKey.export({type:'spki',format:'pem'})} :
      coordinator ? { issuerMacKey, providerMacKey: mac(),
      claimIssuerPublicKeyPem: claim.publicKey.export({ type: 'spki', format: 'pem' }) } :
      { issuerMacKey, claimSigningPrivateKeyPem: claim.privateKey.export({ type: 'pkcs8', format: 'pem' }) })
  });
  await write(authFile, authorization);
  await write(configFile, config);
  for (const key of Object.keys(process.env)) delete process.env[key];
  Object.assign(process.env, {
    NODE_ENV: 'production', PAPER_RELEASE_MODE: 'hosted-staging-helper',
    PAPER_HELPER_AUTHORIZATION_FILE: authFile, PAPER_HELPER_CONFIG_FILE: configFile,
    RAILWAY_PROJECT_ID: PROJECT, RAILWAY_ENVIRONMENT_ID: ENVIRONMENT,
    RAILWAY_SERVICE_ID: service, RAILWAY_PRIVATE_DOMAIN: privateDomain
  });
  mode._resetForTests({ trustedKeys: [trust] });
  return { authorization, config };
};
function restricted(login, password, host = HOST) {
  const pool = new Pool({ host, port: 5432, database: DB, user: login, password,
    ssl: { ca, rejectUnauthorized: true }, max: 1, connectionTimeoutMillis: 3000,
    statement_timeout: 5000, query_timeout: 6000, allowExitOnIdle: true });
  pool.on('error', () => {});
  resources.push(() => pool.end());
  return pool;
}
async function open(factory) {
  const authority = await factory();
  resources.push(() => authority.close());
  return authority;
}
const unavailable = error => error?.code === 'HOSTED_RESERVATION_UNAVAILABLE';
const unsafe = error => error?.code === 'ACCOUNT_RESERVATION_SQL_PRIVILEGES_UNSAFE';
const permission = error => error?.code === '42501';
const hashKey = (app, key) => crypto.createHash('sha256')
  .update('activitypods:account-reservation:key:v1\0', 'utf8')
  .update(PROVIDER).update('\0').update(app).update('\0').update(key).digest();

try {
  // The pure codec refactor must not broaden the older fixture issuer gate.
  // Refuse a redirected Fuseki scope before touching the lease authority.
  try {
    Object.assign(process.env, {
      ATPROTO_REPO_PROOF_DISPOSABLE: 'confirmed',
      ATPROTO_FUSEKI_ISOLATION_DISPOSABLE: 'confirmed',
      APODS_ACCOUNT_RESERVATION_DISPOSABLE: 'confirmed',
      APODS_DATASET_CLAIM_ISSUER_DISPOSABLE: 'confirmed',
      FUSEKI_ISOLATION_URL: 'http://127.0.0.1:3049'
    });
    let leaseReads=0;
    await assert.rejects(issueBoundDatasetClaim({
      authority: {async getDatasetClaimLease(){leaseReads++;return new Date(Date.now()+60000);}},
      privateKey:claim.privateKey, fence:{reservationId:crypto.randomUUID()},
      dataset:'claimtest-fixture01'
    }), e=>e?.code==='ACCOUNT_CLAIM_ISSUER_DENIED');
    assert.equal(leaseReads,0);
  } finally {
    for(const key of Object.keys(process.env))delete process.env[key];
    Object.assign(process.env,savedEnv);
  }
  const initial = await root.query("SELECT current_database() AS db, to_regnamespace($1) AS schema", [SCHEMA]);
  assert.equal(initial.rows[0].db, DB);
  assert.equal(initial.rows[0].schema, null, 'Fresh dedicated proof database required');
  await root.query(await fs.readFile(new URL('./pg-preaccount-reservations.sql', import.meta.url), 'utf8'));
  const migration = await fs.readFile(new URL('./pg-hosted-precompletion-role.sql', import.meta.url), 'utf8');

  // The additive hosted migration must not silently share fixture credentials.
  await root.query('CREATE ROLE paper_old_fixture_login LOGIN');
  await root.query('GRANT paper_account_proof_worker TO paper_old_fixture_login');
  await assert.rejects(root.query(migration), /Fixture reservation roles still have members/);
  await root.query('ROLLBACK');
  await root.query('DROP ROLE paper_old_fixture_login');
  await root.query(migration);
  await root.query(await fs.readFile(new URL('./pg-dataset-admin-claim.sql',import.meta.url),'utf8'));
  const hostedAdminMigration=await fs.readFile(new URL('./pg-hosted-dataset-claim.sql',import.meta.url),'utf8');
  await root.query('CREATE ROLE paper_old_admin_fixture LOGIN');
  await root.query('GRANT paper_dataset_admin_agent TO paper_old_admin_fixture');
  await assert.rejects(root.query(hostedAdminMigration),/Fixture dataset administrator still has members/);
  await root.query('ROLLBACK');
  await root.query('DROP ROLE paper_old_admin_fixture');
  await root.query(hostedAdminMigration);
  for (const [login, password, role] of [
    [COORDINATOR, coordinatorPassword, 'paper_account_precompletion_worker'],
    [ISSUER, issuerPassword, 'paper_account_hosted_issuer'],
    [DATASET_ADMIN, adminPassword, 'paper_dataset_hosted_admin']
  ]) {
    // Names are constants and generated passwords use only base64url characters.
    await root.query('CREATE ROLE ' + login + " LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE " +
      "NOREPLICATION NOBYPASSRLS PASSWORD '" + password + "'");
    await root.query('GRANT ' + role + ' TO ' + login + ' WITH INHERIT TRUE, SET FALSE, ADMIN FALSE');
    await root.query('INSERT INTO ' + SCHEMA + '.hosted_reservation_scopes ' +
      '(login_name,provider_id,app_client_id,daily_limit) VALUES($1,$2,$3,$4)', [login, PROVIDER, APP, 2]);
  }

  await assert.rejects(root.query('INSERT INTO ' + SCHEMA + '.hosted_reservation_scopes VALUES($1,$2,$3,2)', [COORDINATOR,PROVIDER,CLIENT_ID]), e=>e?.code==='23514');
  // Exercise the legacy provider TLS boundary with a real, separate login
  // carrying no reservation-schema authority. This is a handshake proof,
  // not authorization to provision accounts from the provider.
  const providerLogin='paper_hosted_tls_probe_login';
  const providerPassword=mac();
  await root.query('CREATE ROLE '+providerLogin+
    " LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '"+providerPassword+"'");
  const providerCaFile=path.join(directory,'provider-ca.pem');
  await write(providerCaFile,ca);
  const providerAuthorization=async (host,version=2)=> {
    const seconds=Math.floor(Date.now()/1000);
    const origins={provider:ORIGIN,frontend:'https://paper-frontend-fixture.up.railway.app',
      callback:'https://paper-callback-fixture.up.railway.app',plc:'https://paper-plc-fixture.up.railway.app'};
    const payload=Buffer.from(JSON.stringify({
      v:version,mode:'hosted-staging',railwayProjectId:PROJECT,railwayEnvironmentId:ENVIRONMENT,
      origins,postgres:{host,database:DB},fuseki:'http://fuseki.railway.internal:3030',
      notBefore:seconds-1,expiresAt:seconds+300,...(version===2?{postgresCaSha256:caPin}:{})
    }));
    await write(authFile,JSON.stringify({payload:payload.toString('base64url'),
      signature:crypto.sign(null,payload,operator.privateKey).toString('base64url')}));
    mode._resetForTests({trustedKeys:[trust]});
    return {NODE_ENV:'production',PAPER_RELEASE_MODE:'hosted-staging',
      PAPER_STAGING_AUTHORIZATION_FILE:authFile,PAPER_PROVIDER_POSTGRES_CA_FILE:providerCaFile,
      RAILWAY_PROJECT_ID:PROJECT,RAILWAY_ENVIRONMENT_ID:ENVIRONMENT,
      SEMAPPS_HOME_URL:origins.provider+'/',SEMAPPS_FRONTEND_URL:origins.frontend+'/',
      APODS_ATPROTO_PLC_DIRECTORY_URL:origins.plc};
  };
  const providerProbe=async (host,env)=> {
    const pg=providerScope.deploymentScope(env).postgres;
    assert.equal(pg.host,host);
    const ssl=providerScope.postgresTls(env);
    const pool=new Pool({host:pg.host,port:Number(pg.port),database:pg.database,
      user:providerLogin,password:providerPassword,ssl,max:1,
      connectionTimeoutMillis:2500,query_timeout:3000});
    pool.on('error',()=>{});
    try {
      return await pool.query("SELECT current_user AS login, (SELECT ssl FROM pg_catalog.pg_stat_ssl WHERE pid=pg_backend_pid()) AS tls");
    } finally { await pool.end(); }
  };
  const policyOnly=await providerAuthorization(HOST,1);
  assert.throws(()=>providerScope.postgresTls(policyOnly),e=>e?.code==='DEPLOYMENT_SCOPE_UNAVAILABLE');
  const providerEnv=await providerAuthorization(HOST);
  const providerResult=await providerProbe(HOST,providerEnv);
  assert.equal(providerResult.rows[0].login,providerLogin);
  assert.equal(providerResult.rows[0].tls,true);
  const wrongProviderEnv=await providerAuthorization(WRONG_HOST);
  await assert.rejects(providerProbe(WRONG_HOST,wrongProviderEnv),e=>e?.code==='ERR_TLS_CERT_ALTNAME_INVALID');
  const config = await configFor('coordinator');
  const coordinator = await open(openHostedPrecompletionAuthority);
  await assert.rejects(openHostedDatasetClaimIssuer(), e => e?.code === 'HOSTED_HELPER_CONFIG_REFUSED');
  const otherCell = await open(openHostedPrecompletionAuthority);
  assert.deepEqual(Object.keys(coordinator).sort(), ['claimSignup','close','reserve','startSideEffects']);
  assert.throws(() => makeAccountReservationAuthority({ workerPool: root }), /not released/);
  await assert.rejects(openHostedClaimLeaseAuthority(), e => e?.code === 'HOSTED_HELPER_CONFIG_REFUSED');
  const raw = restricted(COORDINATOR, coordinatorPassword);
  const tls = await raw.query('SELECT ssl,version FROM pg_catalog.pg_stat_ssl WHERE pid=pg_backend_pid()');
  assert.equal(tls.rows[0].ssl, true);
  assert.match(tls.rows[0].version, /^TLSv1\.[23]$/u);

  const input = { appClientId: APP, username: 'claimtest-' + crypto.randomBytes(5).toString('hex'),
    idempotencyKey: crypto.randomUUID(), requestFingerprint: digest('request one'), dailyLimit: 2 };
  const results = await Promise.all(Array.from({ length: 6 }, (_, i) =>
    (i % 2 ? otherCell : coordinator).reserve(input)));
  const receipt = results.find(r => r.outcome === 'reserved');
  assert(receipt?.reservationId && receipt?.fenceToken);
  assert.equal(results.filter(r => r.outcome === 'reserved').length, 1);
  assert.equal(results.filter(r => r.outcome === 'already_reserved' && r.fenceToken === null).length, 5);
  const fence = { appClientId: APP, idempotencyKey: input.idempotencyKey,
    reservationId: receipt.reservationId, fenceToken: receipt.fenceToken };
  const key = hashKey(APP, input.idempotencyKey);
  const fp = Buffer.from(input.requestFingerprint, 'hex');
  const webid = ORIGIN + '/' + input.username;
  const reserveSql = 'SELECT * FROM ' + SCHEMA + '.hosted_reserve($1,$2,$3,$4,$5,$6,$7,$8)';
  const reserveArgs = [PROVIDER, APP, key, fp, input.username, webid, 2, 120];
  await assert.rejects(raw.query(reserveSql, [...reserveArgs.slice(0, 1), 'unapproved-app', ...reserveArgs.slice(2)]), permission);
  await assert.rejects(raw.query(reserveSql, ['https://other.up.railway.app/provider', ...reserveArgs.slice(1)]), permission);
  await assert.rejects(raw.query(reserveSql, [...reserveArgs.slice(0, 6), 3, 120]), permission);
  await assert.rejects(raw.query(reserveSql.replace('hosted_reserve', 'reserve'), reserveArgs), permission);
  await assert.rejects(raw.query('SELECT * FROM ' + SCHEMA + '.reservations'), permission);
  await assert.rejects(raw.query('SELECT * FROM ' + SCHEMA + '.hosted_reservation_scopes'), permission);
  await assert.rejects(raw.query('SET ROLE paper_account_precompletion_worker'), permission);
  await assert.rejects(raw.query('SELECT ' + SCHEMA + '.hosted_dataset_claim_lease($1,$2,$3,$4,$5,$6)',
    [PROVIDER, APP, receipt.reservationId, receipt.fenceToken, input.username, webid]), permission);
  await assert.rejects(coordinator.reserve({ ...input, appClientId: 'unapproved-app' }), unavailable);
  await assert.rejects(coordinator.reserve({ ...input, appClientId: [APP] }),
    e => e?.code === 'ACCOUNT_RESERVATION_INPUT_INVALID');

  // Effective-grant drift is checked on an already open adapter as well as at startup.
  const completeSig = SCHEMA + '.complete(text,text,bytea,uuid,uuid,text,text,text,text,bytea)';
  for (const grant of ['EXECUTE ON FUNCTION ' + completeSig,
    'SELECT (provider_id) ON ' + SCHEMA + '.hosted_reservation_scopes',
    'CREATE ON SCHEMA public', 'pg_monitor']) {
    await root.query('GRANT ' + grant + ' TO ' + COORDINATOR);
    try { await assert.rejects(coordinator.reserve(input), unsafe); }
    finally { await root.query('REVOKE ' + grant + ' FROM ' + COORDINATOR); }
  }
  await root.query('CREATE TABLE public.unrelated_private (secret text)');
  await root.query('GRANT SELECT ON public.unrelated_private TO ' + COORDINATOR);
  try { await assert.rejects(coordinator.reserve(input), unsafe); }
  finally { await root.query('DROP TABLE public.unrelated_private'); }

  assert.equal(await coordinator.startSideEffects({ ...fence, fenceToken: crypto.randomUUID() }), false);
  const starts = await Promise.all([coordinator.startSideEffects(fence), otherCell.startSideEffects(fence)]);
  assert.equal(starts.filter(Boolean).length, 1);
  const invocation = { ...input, reservationId: receipt.reservationId };
  assert.equal(await coordinator.claimSignup({ ...invocation, requestFingerprint: digest('different owner request') }), false);
  const claims = await Promise.all([coordinator.claimSignup(invocation), otherCell.claimSignup(invocation)]);
  assert.equal(claims.filter(Boolean).length, 1);
  // Even with a real fence and claimed signup, no supplied hash can mark the identity complete.
  await assert.rejects(raw.query('SELECT ' + SCHEMA + '.complete($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)',
    [PROVIDER, APP, key, receipt.reservationId, receipt.fenceToken, webid, webid,
      'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa', ORIGIN, Buffer.alloc(32, 1)]), permission);

  const second = { ...input, username: 'claimtest-' + crypto.randomBytes(5).toString('hex'),
    idempotencyKey: crypto.randomUUID(), requestFingerprint: digest('request two') };
  // Block the actual SQL mutation on the operator scope row. Remove the
  // signed file only once PostgreSQL confirms that the request is in flight.
  // The database may commit, but no fence may be returned to the caller.
  const locker = await root.connect();
  let pending;
  try {
    await locker.query('BEGIN');
    await locker.query('SELECT 1 FROM ' + SCHEMA + '.hosted_reservation_scopes ' +
      'WHERE login_name=$1 FOR UPDATE', [COORDINATOR]);
    pending = coordinator.reserve(second).then(value => ({ value }), error => ({ error }));
    let blocked = false;
    for (let i = 0; i < 30; i++) {
      const activity = await root.query(
        "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_stat_activity WHERE usename=$1 " +
        "AND wait_event_type='Lock' AND query LIKE '%hosted_reserve%') AS blocked", [COORDINATOR]);
      if (activity.rows[0].blocked) { blocked = true; break; }
      await sleep(50);
    }
    assert.equal(blocked, true, 'Must revoke during a real dispatched SQL operation');
    await fs.unlink(authFile);
    await locker.query('COMMIT');
    const result = await pending;
    assert(unavailable(result.error), 'Unknown dispatched outcome must require reconciliation');
    assert.equal(result.value, undefined);
  } finally {
    await locker.query('ROLLBACK').catch(() => {});
    locker.release();
    await pending;
    await write(authFile, config.authorization);
  }
  const secondReceipt = await coordinator.reserve(second);
  assert.equal(secondReceipt.outcome, 'already_reserved');
  assert.equal(secondReceipt.fenceToken, null, 'Lost acknowledgment must never reissue the fence');
  assert.equal(await coordinator.claimSignup({ ...second, reservationId: receipt.reservationId }), false);
  assert.equal((await coordinator.reserve({ ...second, username: 'claimtest-' + crypto.randomBytes(5).toString('hex'),
    idempotencyKey: crypto.randomUUID(), requestFingerprint: digest('request three') })).outcome, 'quota_exceeded');
  await root.query('DELETE FROM ' + SCHEMA + '.hosted_reservation_scopes WHERE login_name=$1', [COORDINATOR]);
  await assert.rejects(coordinator.reserve(input), unavailable);
  await root.query('INSERT INTO ' + SCHEMA + '.hosted_reservation_scopes VALUES($1,$2,$3,2)', [COORDINATOR, PROVIDER, APP]);
  await fs.unlink(authFile);
  await assert.rejects(coordinator.reserve(input), e => e?.code === 'HOSTED_HELPER_CONFIG_REFUSED');
  await write(authFile, config.authorization);
  await coordinator.close();
  await otherCell.close();

  // Same trusted CA but wrong DNS identity must fail actual TLS negotiation.
  await configFor('coordinator', WRONG_HOST);
  await assert.rejects(openHostedPrecompletionAuthority(), unavailable);

  const issuerConfig = await configFor('issuer');
  const issuer = await open(openHostedClaimLeaseAuthority);
  assert.deepEqual(Object.keys(issuer).sort(), ['assertDatasetBinding','close','getDatasetClaimLease']);
  assert.equal(await issuer.assertDatasetBinding(fence, input.username, webid), true);
  assert(await issuer.getDatasetClaimLease(fence, input.username, webid) instanceof Date);
  assert.equal(await issuer.getDatasetClaimLease({ ...fence, fenceToken: crypto.randomUUID() },
    input.username, webid), null);
  assert.equal(await issuer.assertDatasetBinding(fence, second.username, ORIGIN + '/' + second.username), false);
  const rawIssuer = restricted(ISSUER, issuerPassword);
  const issueSql = 'SELECT ' + SCHEMA + '.hosted_dataset_claim_lease($1,$2,$3,$4,$5,$6)';
  const issueArgs = [PROVIDER, APP, receipt.reservationId, receipt.fenceToken, input.username, webid];
  await assert.rejects(rawIssuer.query(issueSql, [PROVIDER, 'unapproved-app', ...issueArgs.slice(2)]), permission);
  await assert.rejects(rawIssuer.query(issueSql, ['https://other.up.railway.app/provider', ...issueArgs.slice(1)]), permission);
  await assert.rejects(rawIssuer.query(issueSql.replace('hosted_dataset_claim_lease', 'dataset_claim_lease'), issueArgs), permission);
  await assert.rejects(rawIssuer.query(reserveSql, reserveArgs), permission);
  const signer = await open(openHostedDatasetClaimIssuer);
  assert.deepEqual(Object.keys(signer).sort(), ['close','handleRequest']);
  const requestFor = (overrides = {}) => createHostedIssuerRequest({
    fence, dataset: input.username, secret: issuerMacKey, ...overrides
  });
  const verify = (request, response, overrides = {}) => verifyHostedIssuerResponse({
    request, response, secret: issuerMacKey, publicKey: claim.publicKey, providerOrigin: ORIGIN, ...overrides
  });
  const firstRequest = requestFor();
  const response = await signer.handleRequest(firstRequest);
  const ticket = verify(firstRequest,response);
  const proof = verifyScopedDatasetClaim(ticket,claim.publicKey,ORIGIN);
  assert.equal(proof.ownerWebid,webid);
  assert.equal(proof.reservationId,receipt.reservationId);
  assert.equal(ticket.claim.expiresAtMs,receipt.leaseExpiresAt.getTime());
  assert.equal(ticket.claim.nonce,receipt.reservationId);
  const retryRequest = requestFor();
  const retryResponse = await signer.handleRequest(retryRequest);
  assert.deepEqual(verify(retryRequest,retryResponse),ticket,'Retries use the same signed claim, not a new lease');
  assert.throws(()=>verify(retryRequest,response),'A valid old MAC cannot authorize a different request');
  assert.throws(()=>verify(firstRequest,response,{providerOrigin:'https://different.up.railway.app'}));
  assert.throws(()=>verify(firstRequest,response,{publicKey:crypto.generateKeyPairSync('ed25519').publicKey}));
  assert.throws(()=>verify(firstRequest,{...response,mac:mac()}));
  const altered=JSON.parse(response.raw);
  altered.ticket.claim.ownerWebid=ORIGIN+'/'+second.username;
  const alteredRaw=JSON.stringify(altered);
  assert.throws(()=>verify(firstRequest,{raw:alteredRaw,mac:wire.computeMac(issuerMacKey,'hosted-issuer-response',alteredRaw)}));
  for (const bad of [
    {...firstRequest,mac:mac()},
    {...firstRequest,mac:wire.computeMac(issuerMacKey,'issuer',firstRequest.raw)},
    requestFor({now:Date.now()-31000}),
    requestFor({fence:{...fence,fenceToken:crypto.randomUUID()}}),
    requestFor({fence:{...fence,appClientId:wire.appScopeForClientId(CLIENT_ID+'/')}}),
    requestFor({dataset:second.username}),
    requestFor({fence:{...fence,reservationId:secondReceipt.reservationId},dataset:second.username})
  ]) await assert.rejects(signer.handleRequest(bad));
  await fs.unlink(authFile);
  await assert.rejects(signer.handleRequest(firstRequest), e=>e?.code==='HOSTED_HELPER_CONFIG_REFUSED');
  await write(authFile,issuerConfig.authorization);
  assert.deepEqual(verify(firstRequest,await signer.handleRequest(firstRequest)),ticket);
  await signer.close();
  await assert.rejects(signer.handleRequest(firstRequest));

  // Separate private HTTPS processes, signed peer identities and real SQL.
  await proveHostedIssuerNetwork({directory,certificateDirectory:path.dirname(savedEnv.PAPER_HOSTED_TLS_CA_FILE),
    configFor,operator,trust,fence,dataset:input.username,ticket,secondDataset:second.username});

  // Independently admitted administrator consumes only the exact currently
  // claimed signup. Repeat, even across pools, yields reconciliation only.
  await configFor('dataset-admin');
  const admin=await open(openHostedDatasetClaimAuthority);
  const adminReplica=await open(openHostedDatasetClaimAuthority);
  assert.deepEqual(Object.keys(admin).sort(),['assertClaimCurrent','close','consume']);
  await assert.rejects(admin.assertClaimCurrent(ticket));
  await assert.rejects(admin.consume({...ticket,signature:mac()}));
  const adminRaw=restricted(DATASET_ADMIN,adminPassword);
  const consumeSql='SELECT '+SCHEMA+'.hosted_consume_dataset_claim($1,$2,$3,$4,$5,$6,$7,$8)';
  const signedMaterial=verifyScopedDatasetClaimMaterial(ticket,claim.publicKey,ORIGIN);
  const consumeArgs=[PROVIDER,receipt.reservationId,input.username,webid,ticket.claim.expiresAtMs,proof.sha256,signedMaterial.payload,signedMaterial.signature];
  for(const invalid of [
    ['https://other.up.railway.app/provider',...consumeArgs.slice(1)],
    [PROVIDER,crypto.randomUUID(),...consumeArgs.slice(2)],
    [PROVIDER,receipt.reservationId,second.username,ORIGIN+'/'+second.username,...consumeArgs.slice(4)],
    [...consumeArgs.slice(0,4),ticket.claim.expiresAtMs+1,...consumeArgs.slice(5)]
  ]) await assert.rejects(adminRaw.query(consumeSql,invalid),permission);
  await assert.rejects(adminRaw.query('SELECT * FROM paper_dataset_admin_proof.claims'),permission);
  await assert.rejects(adminRaw.query('UPDATE paper_dataset_admin_proof.claims SET state=\'created\''),permission);
  await assert.rejects(adminRaw.query('SELECT '+SCHEMA+'.complete($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)',
    [PROVIDER,APP,key,receipt.reservationId,receipt.fenceToken,webid,webid,
      'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa',ORIGIN,proof.sha256]),permission);
  const outcomes=await Promise.all([admin.consume(ticket),adminReplica.consume(ticket),admin.consume(ticket)]);
  assert.equal(outcomes.filter(x=>x==='admitted').length,1);
  assert.equal(outcomes.filter(x=>x==='reconcile_required').length,2);
  assert.equal(await admin.assertClaimCurrent(ticket),true);
  await assert.rejects(adminRaw.query(consumeSql,[...consumeArgs.slice(0,5),Buffer.alloc(32,9),...consumeArgs.slice(6)]),permission);
  const stored=await root.query('SELECT signed_ticket_payload,signed_ticket_signature FROM paper_dataset_admin_proof.claims WHERE reservation_id=$1',[receipt.reservationId]);
  assert.deepEqual(stored.rows[0],{signed_ticket_payload:signedMaterial.payload,signed_ticket_signature:signedMaterial.signature});
  const swapped=Buffer.from(signedMaterial.payload);swapped[0]^=1;
  await assert.rejects(adminRaw.query(consumeSql,[...consumeArgs.slice(0,6),swapped,signedMaterial.signature]),permission);
  await root.query('DELETE FROM '+SCHEMA+'.hosted_reservation_scopes WHERE login_name=$1',[ISSUER]);
  await assert.rejects(admin.assertClaimCurrent(ticket),unavailable);
  await assert.rejects(admin.consume(ticket),unavailable);
  await root.query('INSERT INTO '+SCHEMA+'.hosted_reservation_scopes VALUES($1,$2,$3,2)',[ISSUER,PROVIDER,APP]);
  assert.equal(await admin.consume(ticket),'reconcile_required');
  const adminRows=await root.query('SELECT state,count(*)::int AS count FROM paper_dataset_admin_proof.claims GROUP BY state');
  assert.deepEqual(adminRows.rows,[{state:'pending',count:1}]);
  await admin.close();await adminReplica.close();

  // Do not sign a ticket whose database lease would outlive this operator authorization.
  await configFor('issuer',HOST,5);
  const shortSigner=await open(openHostedDatasetClaimIssuer);
  await assert.rejects(shortSigner.handleRequest(requestFor()));
  await shortSigner.close();
  await write(authFile,issuerConfig.authorization);
  await write(configFile,issuerConfig.config);
  const oldAuthorization=JSON.parse(Buffer.from(JSON.parse(issuerConfig.authorization).payload,'base64url').toString());
  process.env.RAILWAY_SERVICE_ID=oldAuthorization.railwayServiceId;
  const revokedSigner=await open(openHostedDatasetClaimIssuer);
  await root.query('DELETE FROM ' + SCHEMA + '.hosted_reservation_scopes WHERE login_name=$1', [ISSUER]);
  await assert.rejects(issuer.getDatasetClaimLease(fence, input.username, webid), unavailable);
  await assert.rejects(revokedSigner.handleRequest(requestFor()), unavailable);

  const final = await root.query('SELECT state,count(*)::int AS count FROM ' + SCHEMA + '.reservations GROUP BY state ORDER BY state');
  assert.deepEqual(final.rows, [{ state: 'reserved', count: 1 }, { state: 'side_effects_started', count: 1 }]);
  // Keep the prior quota/denial assertions intact; create a fresh third
  // reservation only after the independent operator explicitly raises the
  // disposable quota. Never recover the lost second fence.
  if(savedEnv.PAPER_HOSTED_FUSEKI_FIXTURE==='confirmed'){
    await root.query('INSERT INTO '+SCHEMA+'.hosted_reservation_scopes VALUES($1,$2,$3,3)',[ISSUER,PROVIDER,APP]);
    await root.query('UPDATE '+SCHEMA+'.hosted_reservation_scopes SET daily_limit=3');
    await configFor('coordinator');
    const cell=await open(openHostedPrecompletionAuthority);
    const third={...input,username:'claimtest-'+crypto.randomBytes(5).toString('hex'),
      idempotencyKey:crypto.randomUUID(),requestFingerprint:digest('real Jena recovery'),dailyLimit:3};
    const reserved=await cell.reserve(third);
    assert.equal(reserved.outcome,'reserved');
    const thirdFence={appClientId:APP,idempotencyKey:third.idempotencyKey,reservationId:reserved.reservationId,fenceToken:reserved.fenceToken};
    assert.equal(await cell.startSideEffects(thirdFence),true);
    assert.equal(await cell.claimSignup({...third,reservationId:reserved.reservationId}),true);
    await cell.close();
    await configFor('issuer');
    const thirdIssuer=await open(openHostedDatasetClaimIssuer);
    const req=requestFor({fence:thirdFence,dataset:third.username});
    const thirdTicket=verify(req,await thirdIssuer.handleRequest(req));
    await thirdIssuer.close();
    await proveHostedFusekiRecovery({savedEnv,directory,operator,configFor,ticket:thirdTicket,root,
      proof:verifyScopedDatasetClaim(thirdTicket,claim.publicKey,ORIGIN)});
  }
  // A separate SQL reader observes only an explicitly approved, expired
  // pending claim. It cannot replay provisioning or mark an account complete.
  await root.query(await fs.readFile(new URL('./pg-hosted-dataset-reconciliation.sql',import.meta.url),'utf8'));
  // The preceding helper rehearsals deliberately run under production
  // mode. Restore the original disposable test environment for this
  // operator-only fixture, then restore the exact helper environment.
  const helperEnv={...process.env};
  try{
    for(const k of Object.keys(process.env))delete process.env[k];
    Object.assign(process.env,savedEnv);
    await proveStorageTransition({root,provider:PROVIDER});
  }finally{
    for(const k of Object.keys(process.env))delete process.env[k];
    Object.assign(process.env,helperEnv);
  }
  await root.query('INSERT INTO '+SCHEMA+'.hosted_reservation_scopes VALUES($1,$2,$3,4) ON CONFLICT DO NOTHING',[ISSUER,PROVIDER,APP]);
  await root.query('UPDATE '+SCHEMA+'.hosted_reservation_scopes SET daily_limit=4');
  const recoveryLogin='paper_dataset_reconcile_login', recoveryPassword=mac();
  await root.query('CREATE ROLE '+recoveryLogin+' LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '+ "'"+recoveryPassword+"'");
  await root.query('GRANT paper_dataset_reconcile_reader TO '+recoveryLogin+' WITH INHERIT TRUE,SET FALSE,ADMIN FALSE');
  const reader=restricted(recoveryLogin,recoveryPassword);
  const recoveryKey=crypto.randomUUID(), recoveryHash=hashKey(APP,recoveryKey);
  const recoveryDataset='claimtest-'+crypto.randomBytes(5).toString('hex'), recoveryWebid=ORIGIN+'/'+recoveryDataset;
  const recoveryFp=Buffer.from(digest('short real lease for read-only reconciliation'),'hex');
  const short=await raw.query(reserveSql,[PROVIDER,APP,recoveryHash,recoveryFp,recoveryDataset,recoveryWebid,4,12]);
  const row=short.rows[0];
  assert.equal(row.outcome,'reserved');
  assert.equal((await raw.query('SELECT '+SCHEMA+'.hosted_start_side_effects($1,$2,$3,$4,$5) AS ok',
    [PROVIDER,APP,recoveryHash,row.reservation_id,row.fence_token])).rows[0].ok,true);
  assert.equal((await raw.query('SELECT '+SCHEMA+'.hosted_claim_signup_once($1,$2,$3,$4,$5,$6,$7) AS ok',
    [PROVIDER,APP,recoveryHash,recoveryFp,row.reservation_id,recoveryDataset,recoveryWebid])).rows[0].ok,true);
  await configFor('issuer');
  const recoveryIssuer=await open(openHostedDatasetClaimIssuer);
  const recoveryRequest=requestFor({fence:{appClientId:APP,idempotencyKey:recoveryKey,
    reservationId:row.reservation_id,fenceToken:row.fence_token},dataset:recoveryDataset});
  const recoveryTicket=verify(recoveryRequest,await recoveryIssuer.handleRequest(recoveryRequest));
  await recoveryIssuer.close();
  await configFor('dataset-admin');
  const recoveryAdmin=await open(openHostedDatasetClaimAuthority);
  assert.equal(await recoveryAdmin.consume(recoveryTicket),'admitted');
  const recoveryMaterial=verifyScopedDatasetClaimMaterial(recoveryTicket,claim.publicKey,ORIGIN);
  const recoveryProof=recoveryMaterial.proof;
  const retrieveSql='SELECT * FROM '+SCHEMA+'.hosted_read_expired_dataset_ticket($1,$2,$3,$4)';
  const retrieveArgs=[PROVIDER,APP,row.reservation_id,recoveryProof.sha256];
  const retrieve=()=>reader.query(retrieveSql,retrieveArgs);
  const observationSql='SELECT '+SCHEMA+'.hosted_expired_dataset_claim_is_pending($1,$2,$3,$4,$5,$6,$7) AS pending';
  const observationArgs=[PROVIDER,APP,row.reservation_id,recoveryDataset,recoveryWebid,recoveryTicket.claim.expiresAtMs,recoveryProof.sha256];
  const observe=async(args=observationArgs)=>(await reader.query(observationSql,args)).rows[0].pending;
  const permitTable=SCHEMA+'.dataset_reconciliation_permits';
  const permit=()=>root.query('INSERT INTO '+permitTable+'(login_name,provider_id,app_client_id,reservation_id,signed_ticket_sha256,valid_until) VALUES($1,$2,$3,$4,$5,clock_timestamp()+interval \'5 minutes\')',
    [recoveryLogin,PROVIDER,APP,row.reservation_id,recoveryProof.sha256]);
  assert.equal(await observe(),false,'No operator permit');
  assert.equal((await retrieve()).rowCount,0);
  await permit();
  assert.equal(await observe(),false,'Active lease not recoverable through expired-claim reader');
  assert.equal((await retrieve()).rowCount,0);
  const tlsReader=(await reader.query('SELECT current_user AS login,(SELECT ssl FROM pg_catalog.pg_stat_ssl WHERE pid=pg_backend_pid()) AS tls')).rows[0];
  assert.equal(tlsReader.login,recoveryLogin);assert.equal(tlsReader.tls,true);
  const privileges=(await reader.query("SELECT count(*)::int AS n FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname=$1 AND has_function_privilege(current_user,p.oid,'EXECUTE')",[SCHEMA])).rows[0].n;
  assert.equal(privileges,2);
  for(const client of [raw,rawIssuer,adminRaw])await assert.rejects(client.query(retrieveSql,retrieveArgs),permission);
  for(const client of [raw,rawIssuer,adminRaw])await assert.rejects(client.query(observationSql,observationArgs),permission);
  for(const sql of ['SELECT * FROM '+permitTable,'SELECT * FROM '+SCHEMA+'.reservations',
    'SELECT * FROM paper_dataset_admin_proof.claims','DELETE FROM '+permitTable,
    'UPDATE paper_dataset_admin_proof.claims SET state=\'created\'','SET ROLE paper_dataset_reconcile_reader'])
    await assert.rejects(reader.query(sql),permission);
  await assert.rejects(reader.query(consumeSql,[PROVIDER,row.reservation_id,recoveryDataset,recoveryWebid,recoveryTicket.claim.expiresAtMs,recoveryProof.sha256,recoveryMaterial.payload,recoveryMaterial.signature]),permission);
  await assert.rejects(reader.query(reserveSql,[PROVIDER,APP,recoveryHash,recoveryFp,recoveryDataset,recoveryWebid,4,120]),permission);
  await assert.rejects(reader.query('SELECT '+SCHEMA+'.complete($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)',
    [PROVIDER,APP,recoveryHash,row.reservation_id,row.fence_token,recoveryWebid,recoveryWebid,'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa',ORIGIN,recoveryProof.sha256]),permission);
  // Wait for actual database lease expiration, not a fabricated clock or
  // an edited historical lease/digest.
  let expired=false;
  for(let i=0;i<80;i++){
    expired=(await root.query('SELECT lease_expires_at<=clock_timestamp() AS expired FROM '+SCHEMA+'.reservations WHERE reservation_id=$1',[row.reservation_id])).rows[0].expired;
    if(expired)break;
    await sleep(200);
  }
  assert(expired,'Short real lease must expire');
  await assert.rejects(recoveryAdmin.consume(recoveryTicket));
  await assert.rejects(recoveryAdmin.assertClaimCurrent(recoveryTicket));
  assert.equal(await observe(),true);
  assert.deepEqual((await retrieve()).rows,[{payload:recoveryMaterial.payload,signature:recoveryMaterial.signature}]);
  for(const wrong of [[PROVIDER,'b'.repeat(64),row.reservation_id,recoveryProof.sha256],
    [PROVIDER,APP,crypto.randomUUID(),recoveryProof.sha256],[PROVIDER,APP,row.reservation_id,Buffer.alloc(32,9)]])
    assert.equal((await reader.query(retrieveSql,wrong)).rowCount,0);
  await assert.rejects(root.query('UPDATE paper_dataset_admin_proof.claims SET signed_ticket_signature=$1 WHERE reservation_id=$2',
    [Buffer.alloc(64,7),row.reservation_id]),e=>e?.code==='23514');
  for(const [index,value] of [[0,'https://other.up.railway.app/provider'],[1,'b'.repeat(64)],
    [2,crypto.randomUUID()],[3,input.username],[4,webid],[5,recoveryTicket.claim.expiresAtMs+1],[6,Buffer.alloc(32,9)]]){
    const wrong=[...observationArgs];wrong[index]=value;assert.equal(await observe(wrong),false);
  }
  // No permit implies no observation even with the exact old digest.
  await root.query('DELETE FROM '+permitTable+' WHERE login_name=$1 AND reservation_id=$2',[recoveryLogin,row.reservation_id]);
  assert.equal(await observe(),false);
  assert.equal((await retrieve()).rowCount,0);
  // The operator may issue a fresh read-only permit without changing the
  // original lease or ticket. Expired permits fail closed.
  await root.query('INSERT INTO '+permitTable+'(login_name,provider_id,app_client_id,reservation_id,signed_ticket_sha256,issued_at,valid_until) VALUES($1,$2,$3,$4,$5,clock_timestamp()-interval \'2 minutes\',clock_timestamp()-interval \'1 minute\')',
    [recoveryLogin,PROVIDER,APP,row.reservation_id,recoveryProof.sha256]);
  assert.equal(await observe(),false);
  await root.query('DELETE FROM '+permitTable+' WHERE login_name=$1 AND reservation_id=$2',[recoveryLogin,row.reservation_id]);
  await permit();assert.equal(await observe(),true);
  const unchanged=await root.query('SELECT r.state AS account_state,r.lease_expires_at,c.state AS claim_state,c.signed_ticket_sha256 FROM '+SCHEMA+'.reservations r JOIN paper_dataset_admin_proof.claims c USING(reservation_id) WHERE r.reservation_id=$1',[row.reservation_id]);
  assert.equal(unchanged.rows[0].account_state,'side_effects_started');
  assert.equal(unchanged.rows[0].claim_state,'pending');
  assert.equal(unchanged.rows[0].lease_expires_at.getTime(),recoveryTicket.claim.expiresAtMs);
  assert.deepEqual(unchanged.rows[0].signed_ticket_sha256,recoveryProof.sha256);
  await recoveryAdmin.close();
  const baseRecovery=await configFor('dataset-admin');
  const recoveryPayload=JSON.parse(Buffer.from(JSON.parse(baseRecovery.authorization).payload,'base64url').toString());
  recoveryPayload.v=4; recoveryPayload.role='dataset-reconciler';
  recoveryPayload.privateDomain='paper-dataset-reconciler.railway.internal';
  recoveryPayload.notBefore=Math.floor(Date.now()/1000)-1;
  recoveryPayload.expiresAt=recoveryPayload.notBefore+300;
  recoveryPayload.reconciliation={appScope:APP,reservationId:row.reservation_id,ticketSha256:recoveryProof.sha256.toString('hex')};
  const recoveryBytes=Buffer.from(JSON.stringify(recoveryPayload));
  const recoveryEnvelope=JSON.stringify({payload:recoveryBytes.toString('base64url'),signature:crypto.sign(null,recoveryBytes,operator.privateKey).toString('base64url')});
  const readerConfig=JSON.stringify({postgresDsn:'postgres://'+recoveryLogin+':'+recoveryPassword+'@'+HOST+':5432/'+DB,
    postgresCaPem:ca,claimIssuerPublicKeyPem:claim.publicKey.export({type:'spki',format:'pem'})});
  process.env.RAILWAY_PRIVATE_DOMAIN=recoveryPayload.privateDomain;
  await write(authFile,recoveryEnvelope);await write(configFile,readerConfig);
  const reconciler=await open(openHostedDatasetReconciliationReader);
  assert.deepEqual(Object.keys(reconciler).sort(),['close','observeExpiredClaim','recoverExpiredClaim']);
  assert.deepEqual(await reconciler.recoverExpiredClaim(),recoveryTicket);
  // The original bytes survive closing the first pool and reopening the reader.
  const freshReader=await open(openHostedDatasetReconciliationReader);
  assert.deepEqual(await freshReader.recoverExpiredClaim(),recoveryTicket);await freshReader.close();
  await proveHostedArchiveReconciliation({directory,operator,baseText:recoveryEnvelope,ticket:recoveryTicket,
    ticketSha256:recoveryProof.sha256.toString('hex'),write,permit,
    revoke:()=>root.query('DELETE FROM '+permitTable+' WHERE login_name=$1 AND reservation_id=$2',[recoveryLogin,row.reservation_id])});
  await proveHostedLocalObservation({directory,operator,baseText:recoveryEnvelope,ticket:recoveryTicket,issuerPublicKey:claim.publicKey,
    ticketSha256:recoveryProof.sha256.toString('hex'),write,permit,
    revoke:()=>root.query('DELETE FROM '+permitTable+' WHERE login_name=$1 AND reservation_id=$2',[recoveryLogin,row.reservation_id])});
  // Independent executable process, no supplied historical ticket or
  // operator private key. Only synthetic public test trust is injected by
  // this explicitly disposable CI harness, never by the real entrypoint.
  const modeUrl=new URL('../../utils/paper-release-mode.mts',import.meta.url).href;
  const runtimeUrl=new URL('./hosted-reconcile-once.mjs',import.meta.url).href;
  const runtimeSource='import mode from '+JSON.stringify(modeUrl)+';mode._resetForTests({trustedKeys:[process.argv[1]]});'+
    'process.argv=[process.execPath,'+JSON.stringify(runtimeUrl)+'];await import('+JSON.stringify(runtimeUrl)+');';
  const runReader=()=>promisify(execFile)(process.execPath,['--input-type=module','-e',runtimeSource,trust],
    {env:{...process.env},timeout:15000,maxBuffer:4096});
  const firstProcess=await runReader();assert.equal(firstProcess.stdout,'Historical pending claim observed; no completion authorized\n');
  assert.equal(firstProcess.stderr,'');
  const secondProcess=await runReader();assert.equal(secondProcess.stdout,firstProcess.stdout);
  assert.deepEqual(await reconciler.observeExpiredClaim(recoveryTicket),{outcome:'pending_claim_observed'});
  await assert.rejects(reconciler.observeExpiredClaim({...recoveryTicket,signature:mac()}));
  await assert.rejects(openHostedDatasetClaimAuthority());
  await root.query('GRANT SELECT ON '+permitTable+' TO '+recoveryLogin);
  try {await assert.rejects(reconciler.observeExpiredClaim(recoveryTicket),unsafe);}
  finally {await root.query('REVOKE SELECT ON '+permitTable+' FROM '+recoveryLogin);}
  await root.query('DELETE FROM '+permitTable+' WHERE login_name=$1 AND reservation_id=$2',[recoveryLogin,row.reservation_id]);
  await assert.rejects(reconciler.observeExpiredClaim(recoveryTicket));
  await assert.rejects(reconciler.recoverExpiredClaim());
  await assert.rejects(runReader(),error=>error.code===1&&error.stdout===''&&error.stderr==='Hosted reconciliation observation refused\n');
  await permit();
  await write(configFile,JSON.stringify({...JSON.parse(readerConfig),podDataPassword:mac()}));
  await assert.rejects(reconciler.observeExpiredClaim(recoveryTicket));
  await assert.rejects(openHostedDatasetReconciliationReader());
  await write(configFile,readerConfig);
  assert.deepEqual(await reconciler.observeExpiredClaim(recoveryTicket),{outcome:'pending_claim_observed'});
  await fs.unlink(authFile);await assert.rejects(reconciler.observeExpiredClaim(recoveryTicket));
  await assert.rejects(reconciler.recoverExpiredClaim());
  await assert.rejects(runReader(),error=>error.code===1&&error.stdout===''&&error.stderr==='Hosted reconciliation observation refused\n');
  await reconciler.close();
  console.log('HOSTED_ORIGINAL_TICKET_RETENTION '+JSON.stringify({realPg18:true,exactSignedBytes:true,atomicFirstDispatch:true,expiredOnly:true,
    separatePoolRecovery:true,independentReconcilerExecutable:true,noExternalTicket:true,permitWithdrawalDenied:true,otherRolesDenied:true,noStorageOrCompletion:true}));
  console.log('HOSTED_SIGNED_RECONCILER '+JSON.stringify({signedExactScope:true,realPg18:true,privilegeDriftDenied:true,permitWithdrawalDenied:true,secretMixingDenied:true,authorizationWithdrawalDenied:true,noStorageOrCompletion:true}));
  console.log('HOSTED_DATASET_EXPIRED_RECONCILIATION '+JSON.stringify({realPg18:true,verifiedTls:true,
    actualLeaseExpiry:true,exactPermitAndDigest:true,wrongScopeDenied:true,withdrawalDenied:true,expiredPermitDenied:true,
    noProvisionOrCompletion:true,originalLeaseUnchanged:true,productionReleased:false}));
  // Real protocol composition uses the same scoped TLS SQL adapter and
  // independent issuer process. No production provider or ingress listener.
  await root.query('UPDATE '+SCHEMA+'.hosted_reservation_scopes SET daily_limit=5');
  await proveHostedIssuerNetwork({directory,certificateDirectory:path.dirname(savedEnv.PAPER_HOSTED_TLS_CA_FILE),
    configFor,operator,trust,coordinatorExercise:async secret=>{
      const grant={allowed:true,approvedApp:true,verifiedUser:true,capabilityId:'provider.account.provisioning',
        appClientId:CLIENT_ID,username:'claimtest-'+crypto.randomBytes(5).toString('hex'),
        idempotencyKey:crypto.randomUUID(),requestFingerprint:digest('hosted coordinator composed proof'),dailyLimit:5};
      const options={secret,publicKey:claim.publicKey,providerOrigin:ORIGIN};
      const request=()=>createHostedReserveRequest({grant,username:grant.username,appClientId:CLIENT_ID,secret});
      const first=await openHostedCoordinatorProtocol();
      let second;
      try{
        second=await openHostedCoordinatorProtocol();
        assert.deepEqual(Object.keys(first).sort(),['close','consume','reserve']);
        const requests=[request(),request()];
        const results=await Promise.allSettled([first.reserve(requests[0]),second.reserve(requests[1])]);
        assert.equal(results.filter(r=>r.status==='fulfilled').length,1);
        const index=results.findIndex(r=>r.status==='fulfilled');
        const response=results[index].value;
        const receipt=verifyHostedReserveResponse({request:requests[index],response,...options});
        assert.equal(receipt.admission.fenceToken,undefined);
        assert.throws(()=>verifyHostedReserveResponse({request:requests[1-index],response,...options}));
        await assert.rejects(first.reserve(request()));
        const consumes=[createHostedConsumeRequest({...receipt,...options}),createHostedConsumeRequest({...receipt,...options})];
        const consumed=await Promise.allSettled([first.consume(consumes[0]),second.consume(consumes[1])]);
        assert.equal(consumed.filter(r=>r.status==='fulfilled').length,1);
        const accepted=consumed.findIndex(r=>r.status==='fulfilled');
        assert.deepEqual(verifyHostedConsumeResponse({request:consumes[accepted],response:consumed[accepted].value,...options}),{admitted:true});
        assert.throws(()=>verifyHostedConsumeResponse({request:consumes[1-accepted],response:consumed[accepted].value,...options}));
        await assert.rejects(second.consume(consumes[accepted]));
        const ledger=await root.query('SELECT state,signup_claimed_at,lease_expires_at FROM '+SCHEMA+'.reservations WHERE reservation_id=$1',[receipt.admission.reservationId]);
        assert.equal(ledger.rowCount,1);assert.equal(ledger.rows[0].state,'side_effects_started');
        assert(ledger.rows[0].signup_claimed_at instanceof Date);
        assert.equal(ledger.rows[0].lease_expires_at.getTime(),receipt.ticket.claim.expiresAtMs);
        await root.query('UPDATE '+SCHEMA+'.hosted_reservation_scopes SET daily_limit=6');
        await proveHostedProviderChannel({channel:'coordinator',directory,operator,publicKey:claim.publicKey,secret,
          openServer:openHostedCoordinatorServer,exercise:async({client,wrongPeer,withdraw,restore})=>{
            const remoteGrant={...grant,username:'claimtest-'+crypto.randomBytes(5).toString('hex'),
              idempotencyKey:crypto.randomUUID(),requestFingerprint:digest('real provider mTLS'),dailyLimit:6};
            const input={grant:remoteGrant,username:remoteGrant.username,appClientId:CLIENT_ID};
            await assert.rejects(wrongPeer.call('reserve',input));
            const count=await root.query('SELECT count(*)::int AS n FROM '+SCHEMA+'.reservations WHERE username=$1',[remoteGrant.username]);
            assert.equal(count.rows[0].n,0);
            const remote=await client.call('reserve',input);assert.equal(remote.admission.fenceToken,undefined);
            await assert.rejects(client.call('reserve',input));
            assert.deepEqual(await client.call('consume',remote),{admitted:true});
            await assert.rejects(client.call('consume',remote));
            await withdraw();await assert.rejects(client.call('reserve',input));await restore();
            const found=await root.query('SELECT state,signup_claimed_at FROM '+SCHEMA+'.reservations WHERE reservation_id=$1',[remote.admission.reservationId]);
            assert.equal(found.rowCount,1);assert.equal(found.rows[0].state,'side_effects_started');assert(found.rows[0].signup_claimed_at instanceof Date);
          }});
        await fs.unlink(process.env.PAPER_HELPER_TRANSPORT_FILE);
        await assert.rejects(first.reserve(request()));
        await assert.rejects(second.consume(consumes[accepted]));
        await assert.rejects(openHostedCoordinatorProtocol());
      }finally{await Promise.allSettled([first.close(),second?.close()]);}
      console.log('HOSTED_COORDINATOR_COMPOSED '+JSON.stringify({realPg18:true,verifiedTls:true,independentIssuerProcess:true,
        oneReservationAcrossPools:true,oneSignupClaimAcrossPools:true,exactResponseBinding:true,noFenceExposed:true,
        transportWithdrawalDenied:true,providerCoordinatorMutualTls:true,alternateProviderDenied:true,
        peerWithdrawalDenied:true,productionReleased:false}));
    }});
  // Exercise the actual hosted coordinator runtime with the canonical
  // schema installed. Preserve earlier observation-only rehearsals and
  // never migrate a live database or adopt historical fixture reservations.
  for(const file of [
    ...['v1','v2-signup-ledger','v3-evidence-seal','v4-atomic-completion'].map(v=>'../../sql/paper-account-postgres-candidate-'+v+'.sql'),
    './schema.sql','../../sql/paper-atproto-canonical-authority-v1.sql',
    './pg-v4-reservation-completion-bridge.sql','./pg-canonical-signup-reserver.sql',
    './pg-hosted-canonical-signup-admission.sql'
  ])await root.query(await fs.readFile(new URL(file,import.meta.url),'utf8'));
  await root.query('UPDATE '+SCHEMA+'.hosted_reservation_scopes SET daily_limit=20');
  const canonicalKey=mac();
  const canonicalConfigFor=async(role,...args)=>{
    const original=await configFor(role,...args);
    if(role!=='coordinator')return original;
    const config=JSON.stringify({...JSON.parse(original.config),
      canonicalSignup:{appClientId:CLIENT_ID,hmacKey:canonicalKey,hmacKeyVersion:1}});
    await write(configFile,config);
    return {...original,config};
  };
  await configFor('coordinator');
  await assert.rejects(openHostedPrecompletionAuthority(),unsafe,'configured privilege set must match migration');
  await canonicalConfigFor('coordinator');
  const configModule=(await import('../../utils/paper-hosted-helper-config.mts')).default;
  const validConfig=await fs.readFile(configFile,'utf8');
  const decoded=JSON.parse(validConfig);
  for(const invalid of [
    {...decoded.canonicalSignup,appClientId:'http://other.invalid/app'},
    {...decoded.canonicalSignup,hmacKey:decoded.providerMacKey},
    {...decoded.canonicalSignup,hmacKeyVersion:0},
    {...decoded.canonicalSignup,extra:true}
  ]){
    await write(configFile,JSON.stringify({...decoded,canonicalSignup:invalid}));
    assert.throws(()=>configModule.loadHostedHelperConfig('coordinator'));
  }
  await write(configFile,validConfig);
  const probe=await open(openHostedPrecompletionAuthority);
  assert.equal(typeof probe.canonicalAdmission.admit,'function');
  await probe.close();
  let canonicalReceipt,canonicalGrant;
  await proveHostedIssuerNetwork({directory,certificateDirectory:path.dirname(savedEnv.PAPER_HOSTED_TLS_CA_FILE),
    configFor:canonicalConfigFor,operator,trust,coordinatorExercise:async secret=>{
      const options={secret,publicKey:claim.publicKey,providerOrigin:ORIGIN};
      const grant=()=>({allowed:true,approvedApp:true,verifiedUser:true,capabilityId:'provider.account.provisioning',
        appClientId:CLIENT_ID,username:'claimtest-'+crypto.randomBytes(5).toString('hex'),
        idempotencyKey:crypto.randomUUID(),requestFingerprint:digest(crypto.randomBytes(32)),dailyLimit:20});
      const first=await openHostedCoordinatorProtocol(),second=await openHostedCoordinatorProtocol();
      try{
        const g=grant(),request=()=>createHostedReserveRequest({grant:g,username:g.username,appClientId:CLIENT_ID,secret});
        const reqs=[request(),request()];
        const results=await Promise.allSettled([first.reserve(reqs[0]),second.reserve(reqs[1])]);
        assert.equal(results.filter(x=>x.status==='fulfilled').length,1);
        const index=results.findIndex(x=>x.status==='fulfilled');
        const receipt=verifyHostedReserveResponse({request:reqs[index],response:results[index].value,...options});
        const row=await root.query(`SELECT r.v4_account_id,r.v4_operation_id,o.state,o.generation,o.may_have_side_effects,
          a.username_key,a.state AS account_state,o.idempotency_hmac,o.request_hmac
          FROM paper_account_reservation_proof.reservations r JOIN paper_account_candidate.signup_operations o ON o.operation_id=r.v4_operation_id
          JOIN paper_account_candidate.accounts a ON a.account_id=o.account_id WHERE r.reservation_id=$1`,[receipt.admission.reservationId]);
        assert.equal(row.rowCount,1);
        assert.equal(row.rows[0].state,'reconciliation_required');
        assert.equal(Number(row.rows[0].generation),2);
        assert.equal(row.rows[0].may_have_side_effects,true);
        assert.equal(row.rows[0].account_state,'reserved');assert.equal(row.rows[0].username_key,g.username);
        const hmacs=wire.deriveCanonicalSignupHmacs(Buffer.from(canonicalKey,'base64url'),g.idempotencyKey,g.requestFingerprint);
        assert.deepEqual(row.rows[0].idempotency_hmac,hmacs.idempotencyHmac);
        assert.deepEqual(row.rows[0].request_hmac,hmacs.requestHmac);
        const req=createHostedConsumeRequest({...receipt,...options});
        const consumed=await Promise.allSettled([first.consume(req),second.consume(req)]);
        assert.equal(consumed.filter(x=>x.status==='fulfilled').length,1);
        assert.equal(verifyHostedConsumeResponse({request:req,response:consumed.find(x=>x.status==='fulfilled').value,...options}).admitted,true);
        await assert.rejects(first.reserve(request()));
        // Real separate provider process and pinned mTLS to coordinator;
        // independent issuer process remains alive throughout.
        await proveHostedProviderChannel({channel:'coordinator',directory,operator,publicKey:claim.publicKey,secret,
          openServer:openHostedCoordinatorServer,exercise:async({client,wrongPeer,withdraw,restore})=>{
            const g=grant(),input={grant:g,username:g.username,appClientId:CLIENT_ID};
            await assert.rejects(wrongPeer.call('reserve',input));
            assert.equal((await root.query('SELECT count(*)::int AS n FROM paper_account_candidate.accounts WHERE username_key=$1',[g.username])).rows[0].n,0);
            canonicalReceipt=await client.call('reserve',input);canonicalGrant=g;
            assert.equal((await client.call('consume',canonicalReceipt)).admitted,true);
            await assert.rejects(client.call('consume',canonicalReceipt));
            await withdraw();await assert.rejects(client.call('reserve',{...input,grant:{...g,idempotencyKey:crypto.randomUUID()}}));await restore();
          }});
        const forbidden=await root.query("SELECT has_function_privilege($1,'paper_account_reservation_proof.hosted_admit_canonical_signup(text,text,bytea,bytea,uuid,text,uuid,uuid,smallint,bytea,bytea)','EXECUTE') AS allowed",[ISSUER]);
        assert.equal(forbidden.rows[0].allowed,false);
        await root.query('DELETE FROM '+SCHEMA+'.hosted_reservation_scopes WHERE login_name=$1',[COORDINATOR]);
        try{
          const g=grant();
          await assert.rejects(first.reserve(createHostedReserveRequest({grant:g,username:g.username,appClientId:CLIENT_ID,secret})));
          assert.equal((await root.query('SELECT count(*)::int AS n FROM paper_account_candidate.accounts WHERE username_key=$1',[g.username])).rows[0].n,0);
        }finally{await root.query('INSERT INTO '+SCHEMA+'.hosted_reservation_scopes VALUES($1,$2,$3,20)',[COORDINATOR,PROVIDER,APP]);}
      }finally{await Promise.allSettled([first.close(),second.close()]);}
    }});
  assert(canonicalReceipt&&canonicalGrant);
  // Continue the SAME remote reservation into the actual dataset admin
  // admission. This is one-dispatch authority, not a creation attestation.
  const assertCanonicalPending=async()=>{
    const canonicalJoined=await root.query(`SELECT a.state AS account_state,o.state AS journal_state,r.state AS reservation_state,
      c.state AS dataset_state,r.signup_claimed_at,a.username_key,c.owner_webid
      FROM paper_account_reservation_proof.reservations r
      JOIN paper_account_candidate.accounts a ON a.account_id=r.v4_account_id
      JOIN paper_account_candidate.signup_operations o ON o.operation_id=r.v4_operation_id
      JOIN paper_dataset_admin_proof.claims c USING(reservation_id) WHERE r.reservation_id=$1`,[canonicalReceipt.admission.reservationId]);
    assert.equal(canonicalJoined.rowCount,1);
    const joined=canonicalJoined.rows[0];
    assert.equal(joined.account_state,'reserved');assert.equal(joined.journal_state,'reconciliation_required');
    assert.equal(joined.reservation_state,'side_effects_started');assert.equal(joined.dataset_state,'pending');
    assert(joined.signup_claimed_at instanceof Date);
    assert.equal(joined.username_key,canonicalGrant.username);assert.equal(joined.owner_webid,ORIGIN+'/'+canonicalGrant.username);
    console.log('HOSTED_CANONICAL_TLS_HANDOFF realPg18=true exactRole=true signedConfig=true pinnedTls=true independentIssuer=true providerMutualTls=true oneCanonicalJournal=true oneSignupClaim=true sameDatasetAdmission=true pendingOnly=true productionReleased=false nativeJena='+String(savedEnv.PAPER_HOSTED_NATIVE_SQL_FIXTURE==='confirmed'));
  };
  const continueWithNativePod=async(nativeEvidence,nativePod)=>{
    await assertCanonicalPending();
    await nativePod.assertOriginalVolume();
    const settlement=await proveHostedQualifiedSettlement({root,restricted,provider:PROVIDER,app:APP,
      ticket:canonicalReceipt.ticket,publicKey:claim.publicKey,nativeEvidence});
    const withProviderConfig=async({signupPassword,identityPassword},exercise)=>{
      const previous={...process.env};
      const providerAuth=path.join(directory,'native-provider-authorization.json');
      const providerConfig=path.join(directory,'native-provider-config.json');
      const providerCa=path.join(directory,'native-provider-ca.pem');
      const now=Math.floor(Date.now()/1000);
      const origins={provider:ORIGIN,frontend:'https://paper-frontend-fixture.up.railway.app',
        callback:new URL(CLIENT_ID).origin,plc:'https://paper-plc-fixture.up.railway.app'};
      const payload=Buffer.from(JSON.stringify({v:2,mode:'hosted-staging',
        railwayProjectId:PROJECT,railwayEnvironmentId:ENVIRONMENT,origins,postgres:{host:HOST,database:DB},
        postgresCaSha256:caPin,fuseki:'http://'+new URL(nativePod.storageOrigin).hostname+':3030',notBefore:now-1,expiresAt:now+600}));
      const signed=JSON.stringify({payload:payload.toString('base64url'),
        signature:crypto.sign(null,payload,operator.privateKey).toString('base64url')});
      const config={appClientId:CLIENT_ID,
        signupPostgresDsn:'postgres://paper_hosted_native_signup_login:'+signupPassword+'@'+HOST+':5432/'+DB,
        identityPostgresDsn:'postgres://paper_hosted_native_identity_login:'+identityPassword+'@'+HOST+':5432/'+DB};
      const restoreConfig=()=>write(providerConfig,JSON.stringify(config));
      try{
        await write(providerAuth,signed);await restoreConfig();await write(providerCa,ca);
        for(const key of Object.keys(process.env))delete process.env[key];
        Object.assign(process.env,{NODE_ENV:'production',PAPER_RELEASE_MODE:'hosted-staging',
          PAPER_STAGING_AUTHORIZATION_FILE:providerAuth,PAPER_PROVIDER_NATIVE_CONFIG_FILE:providerConfig,
          PAPER_PROVIDER_POSTGRES_CA_FILE:providerCa,RAILWAY_PROJECT_ID:PROJECT,RAILWAY_ENVIRONMENT_ID:ENVIRONMENT,
          SEMAPPS_HOME_URL:origins.provider+'/',SEMAPPS_FRONTEND_URL:origins.frontend+'/',APODS_ATPROTO_PLC_DIRECTORY_URL:origins.plc});
        assert.equal(mode.isHostedStaging(),true);
        await exercise({replaceConfig:edit=>write(providerConfig,JSON.stringify(edit(config))),restoreConfig});
      }finally{for(const key of Object.keys(process.env))delete process.env[key];Object.assign(process.env,previous);}
    };
    await proveHostedNativeAccount({root,restricted,provider:PROVIDER,app:APP,grant:canonicalGrant,settlement,withProviderConfig,plcFixtureEnv:savedEnv,nativePod,
      proveProtectedRdf:(scope,authority)=>proveHostedProtectedRdf({scope,authority,directory,operator,savedEnv})});

    await nativePod.assertOriginalVolume();
  };
  if(savedEnv.PAPER_HOSTED_NATIVE_SQL_FIXTURE==='confirmed'){
    // Reuse the existing real native Jena dispatch/restart/lost-ACK proof
    // with the SAME canonical reservation, not an unrelated fixture ticket.
    // The helper performs the first SQL consume itself; do not pre-consume.
    await proveHostedNativeSql({savedEnv,directory,operator,configFor,
      ticket:canonicalReceipt.ticket,publicKey:claim.publicKey,root,continueWithNativePod,appUri:CLIENT_ID});
  }else{
    await configFor('dataset-admin');
    const canonicalAdmin=await open(openHostedDatasetClaimAuthority);
    try{
      assert.equal(await canonicalAdmin.consume(canonicalReceipt.ticket),'admitted');
      assert.equal(await canonicalAdmin.consume(canonicalReceipt.ticket),'reconcile_required');
    }finally{await canonicalAdmin.close();}
    await assertCanonicalPending();
  }
  console.log('HOSTED_RESERVATION_TLS_PROOF ' + JSON.stringify({
    realPg18: true, verifiedTls: true, wrongHostnameDenied: true,
    exactRolePrivileges: true, scopeWithdrawalDenied: true, crossOwnerDenied: true,
    oneReservationAcrossPools: true, oneSignupClaimAcrossPools: true,
    completionPrivilegeDenied: true, dispatchedRevocationReconciled: true,
    signedHostedClaim: true, exactAppScope: true, responseReplayDenied: true,
    issuerWithdrawalDenied: true, issuerExpiryBound: true,
    providerVerifiedTls: true, providerWrongHostnameDenied: true, providerLegacyTlsDenied: true,
    mutualTlsIssuerNetwork: true, alternatePeerDenied: true, networkAuthorizationWithdrawalDenied: true,
    datasetClaimConsumedOnce: true, datasetClaimScopeWithdrawalDenied: true,
    datasetCompletionNotGranted: true, productionReleased: false
  }));
} finally {
  for (const key of Object.keys(process.env)) delete process.env[key];
  Object.assign(process.env, savedEnv);
  mode._resetForTests();
  await Promise.allSettled(resources.map(close => close()));
  await root.end();
  await fs.rm(directory, { recursive: true, force: true });
}
