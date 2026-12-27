/**
 * NONACTIVATED PostgreSQL lifecycle reservation proof for ActivityPods NEW accounts.
 * The issuer and the provider are NOT allowed to infer identity from a client
 * claim. ActivityPods remains the only WebID/AP/DID/PDS identity owner.
 *
 * No automatic lease takeover, failed-state reuse, or response/token replay:
 * a network timeout can follow an irreversible WebID/DID operation.
 */
import helperConfig from '../../utils/paper-hosted-helper-config.mts';
import { Pool } from 'pg';
import { deriveBoundDatasetClaim } from './account-reservation-issuer.mjs';
import { verifyScopedDatasetClaimMaterial, verifyExpiredScopedDatasetClaim, recoverExpiredScopedDatasetClaim } from './dataset-claim-codec.mjs';
import { makeHostedIssuerProtocol } from './hosted-claim-issuer-protocol.mjs';
import transportLoader from '../../utils/paper-hosted-helper-transport.mts';
import { listenHostedIssuer, makeHostedIssuerClient } from './hosted-issuer-https.mjs';
import { makeHostedCoordinatorProtocol } from './hosted-coordinator-protocol.mjs';
import {makeHostedDatasetProtocol} from './hosted-dataset-protocol.mjs';
import peerChannel from '../../utils/paper-hosted-peer-channel.mts';
import {listenHostedPeer} from './hosted-peer-https.mjs';
import deploymentScopeModule from '../../utils/paper-deployment-scope.mts';
const { deploymentScope } = deploymentScopeModule;
import crypto from 'node:crypto';
import wire from '../../services/utils/atproto-account-coordinator-client.mts';

// Provider scope bound into every reservation row and HMAC.
const FP = /^[a-f0-9]{64}$/u;
const USERNAME = /^[a-z][a-z0-9_-]{1,31}$/u;
const KEY = /^[a-zA-Z0-9._:-]{8,128}$/u;
const APP = /^[a-zA-Z0-9._:-]{1,128}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;

function assertDisposable() {
  if (process.env.NODE_ENV !== 'test' ||
      process.env.ATPROTO_REPO_PROOF_DISPOSABLE !== 'confirmed' ||
      process.env.APODS_ACCOUNT_RESERVATION_DISPOSABLE !== 'confirmed') {
    throw Error('PostgreSQL pre-account reservation proof is not released');
  }
}
function deny() {
  const error = Error('Invalid PostgreSQL account reservation input');
  error.code = 'ACCOUNT_RESERVATION_INPUT_INVALID';
  throw error;
}
function validateInput(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input) ||
      typeof input.appClientId !== 'string' || !APP.test(input.appClientId) ||
      typeof input.username !== 'string' || !USERNAME.test(input.username) ||
      typeof input.idempotencyKey !== 'string' || !KEY.test(input.idempotencyKey) ||
      typeof input.requestFingerprint !== 'string' || !FP.test(input.requestFingerprint) ||
      !Number.isInteger(input.dailyLimit) || input.dailyLimit < 1 ||
      input.dailyLimit > 100000) deny();
}
function hashKey(scope, app, key) {
  return crypto.createHash('sha256')
    .update('activitypods:account-reservation:key:v1\0', 'utf8')
    .update(scope, 'utf8').update('\0', 'utf8')
    .update(app, 'utf8').update('\0', 'utf8')
    .update(key, 'utf8').digest();
}
function assertFence(value) {
  if (!value || typeof value !== 'object' ||
      typeof value.appClientId !== 'string' || !APP.test(value.appClientId) ||
      typeof value.idempotencyKey !== 'string' || !KEY.test(value.idempotencyKey) ||
      typeof value.reservationId !== 'string' || !UUID.test(value.reservationId) ||
      typeof value.fenceToken !== 'string' || !UUID.test(value.fenceToken)) deny();
}
// Scoped function-only adapter, shared by the live candidate and PG proof.
// The app URL is fixed by service config; the network request carries only
// its approved hash. SQL independently checks the session_user scope.
export function createHostedCanonicalAdmission({query,admit,providerOrigin,appClientId,hmacKey,hmacKeyVersion}={}){
  if(typeof query!=='function'||typeof admit!=='function'||typeof appClientId!=='string'||
     typeof hmacKey!=='string'||!/^[A-Za-z0-9_-]{43}$/u.test(hmacKey)||
     !Number.isInteger(hmacKeyVersion)||hmacKeyVersion<1||hmacKeyVersion>255)deny();
  const key=Buffer.from(hmacKey,'base64url');
  if(key.length!==32||key.toString('base64url')!==hmacKey)deny();
  const app=new URL(appClientId),origin=new URL(providerOrigin);
  if(app.protocol!=='https:'||app.href!==appClientId||app.username||app.password||app.hash||
     origin.protocol!=='https:'||origin.origin!==providerOrigin)deny();
  const appScope=wire.appScopeForClientId(appClientId);
  const provider=providerOrigin+'/provider';
  return Object.freeze({async admit(input){
    admit();
    if(!input||input.appScope!==appScope||typeof input.reservationId!=='string'||!UUID.test(input.reservationId)||
       typeof input.username!=='string'||!USERNAME.test(input.username)||
       typeof input.idempotencyKey!=='string'||!KEY.test(input.idempotencyKey)||
       typeof input.requestFingerprint!=='string'||!FP.test(input.requestFingerprint))deny();
    const accountId=crypto.randomUUID(),operationId=crypto.randomUUID();
    const {idempotencyHmac,requestHmac}=wire.deriveCanonicalSignupHmacs(key,input.idempotencyKey,input.requestFingerprint);
    const result=await query('SELECT * FROM paper_account_reservation_proof.hosted_admit_canonical_signup($1,$2,$3,$4,$5,$6,$7,$8,$9::smallint,$10,$11)',
      [provider,appScope,hashKey(provider,appScope,input.idempotencyKey),Buffer.from(input.requestFingerprint,'hex'),
        input.reservationId,appClientId,accountId,operationId,hmacKeyVersion,idempotencyHmac,requestHmac]);
    admit();
    if(result.rowCount!==1||result.rows[0].account_id!==accountId||result.rows[0].operation_id!==operationId)deny();
    return Object.freeze({accountId,operationId});
  }});
}
function assertPool(pool) {
  if (!pool || typeof pool.query !== 'function') deny();
}
// One implementation of reservation semantics, with fixed operation names
// chosen internally. Hosted helpers cannot call the fixture completion path.
function makeReservationAuthority({workerPool, issuerPool, admit, providerOrigin, hosted = false}) {
  const providerScope = providerOrigin + '/provider';
  const ownerForScope = username => {
    if (typeof username !== 'string' || !USERNAME.test(username)) deny();
    return providerOrigin + '/' + username;
  };
  const operation = name => 'paper_account_reservation_proof.' + (hosted ? 'hosted_' : '') + name;
  const api = {
    async reserve(input) {
      admit();
      validateInput(input);
      const result = await workerPool.query(
        'SELECT outcome,reservation_id,fence_token,lease_expires_at ' +
        'FROM ' + operation('reserve') + '($1,$2,$3,$4,$5,$6,$7,$8)',
        [providerScope, input.appClientId, hashKey(providerScope, input.appClientId, input.idempotencyKey),
          Buffer.from(input.requestFingerprint, 'hex'), input.username,
          ownerForScope(input.username), input.dailyLimit, 120]
      );
      if (result.rowCount !== 1 ||
          !['reserved', 'already_reserved', 'completed', 'idempotency_conflict',
            'quota_exceeded', 'username_taken'].includes(result.rows[0]?.outcome)) {
        throw Error('Unexpected account reservation authority response');
      }
      const row = result.rows[0];
      if (row.outcome !== 'reserved' && row.fence_token !== null) {
        throw Error('PostgreSQL replay unexpectedly returned a fencing credential');
      }
      return Object.freeze({
        outcome: row.outcome,
        reservationId: row.reservation_id || null,
        fenceToken: row.outcome === 'reserved' ? row.fence_token : null,
        leaseExpiresAt: row.lease_expires_at || null
      });
    },
    async startSideEffects(fence) {
      admit();
      assertFence(fence);
      const result = await workerPool.query(
        'SELECT ' + operation('start_side_effects') + '($1,$2,$3,$4,$5) AS started',
        [providerScope, fence.appClientId, hashKey(providerScope, fence.appClientId, fence.idempotencyKey),
          fence.reservationId, fence.fenceToken]
      );
      return result.rowCount === 1 && result.rows[0]?.started === true;
    },
    async claimSignup(input) {
      admit();
      if (!input || typeof input !== 'object' ||
          typeof input.appClientId !== 'string' || !APP.test(input.appClientId) ||
          typeof input.idempotencyKey !== 'string' || !KEY.test(input.idempotencyKey) ||
          typeof input.requestFingerprint !== 'string' || !FP.test(input.requestFingerprint) ||
          typeof input.username !== 'string' || !USERNAME.test(input.username) ||
          typeof input.reservationId !== 'string' || !UUID.test(input.reservationId)) deny();
      const result=await workerPool.query(
        'SELECT ' + operation('claim_signup_once') + '($1,$2,$3,$4,$5,$6,$7) AS claimed',
        [providerScope,input.appClientId,
          hashKey(providerScope, input.appClientId,input.idempotencyKey),
          Buffer.from(input.requestFingerprint,'hex'),
          input.reservationId,input.username,ownerForScope(input.username)]
      );
      return result.rowCount===1 && result.rows[0]?.claimed===true;
    },
    async complete(fence, proof) {
      admit();
      if (hosted) deny();
      assertFence(fence);
      if (!proof || typeof proof !== 'object' ||
          proof.webId !== ownerForScope(proof.username) ||
          !USERNAME.test(proof.username || '') ||
          typeof proof.activityPubActorId !== 'string' ||
          typeof proof.atprotoDid !== 'string' ||
          typeof proof.atprotoPdsUrl !== 'string' ||
          !FP.test(proof.evidenceSha256 || '')) deny();
      // This candidate proves monotonic SQL fencing, not PDS cryptographic
      // attestation. A production caller MUST verify the evidence independently.
      const result = await workerPool.query(
        'SELECT paper_account_reservation_proof.complete($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) AS completed',
        [providerScope, fence.appClientId, hashKey(providerScope, fence.appClientId, fence.idempotencyKey),
          fence.reservationId, fence.fenceToken, proof.webId,
          proof.activityPubActorId, proof.atprotoDid, proof.atprotoPdsUrl,
          Buffer.from(proof.evidenceSha256, 'hex')]
      );
      return result.rowCount === 1 && result.rows[0]?.completed === true;
    },
    async getDatasetClaimLease(fence, dataset, expectedWebId) {
      admit();
      assertFence(fence);
      if (!issuerPool) throw Error('Restricted issuer PostgreSQL connection required');
      assertPool(issuerPool);
      if (!USERNAME.test(dataset) || expectedWebId !== ownerForScope(dataset)) deny();
      const result = await issuerPool.query(
        'SELECT ' + operation('dataset_claim_lease') + '($1,$2,$3,$4,$5,$6) AS lease_expires_at',
        [providerScope, fence.appClientId, fence.reservationId,
          fence.fenceToken, dataset, expectedWebId]
      );
      const expiry = result.rows?.[0]?.lease_expires_at;
      if (result.rowCount !== 1 || !(expiry instanceof Date) ||
          !Number.isSafeInteger(expiry.getTime()) ||
          expiry.getTime() <= Date.now() ||
          expiry.getTime() > Date.now() + 120000) return null;
      return expiry;
    },
    async assertDatasetBinding(fence, dataset, expectedWebId) {
      admit();
      assertFence(fence);
      if (!issuerPool) throw Error('Separate restricted issuer PostgreSQL connection is required');
      assertPool(issuerPool);
      if (!USERNAME.test(dataset) || expectedWebId !== ownerForScope(dataset)) deny();
      const result = await issuerPool.query(
        'SELECT ' + operation('dataset_binding_is_live') + '($1,$2,$3,$4,$5,$6) AS admitted',
        [providerScope, fence.appClientId, fence.reservationId,
          fence.fenceToken, dataset, expectedWebId]
      );
      return result.rowCount === 1 && result.rows[0]?.admitted === true;
    }
  };
  if (hosted) {
    return Object.freeze(workerPool ? { reserve: api.reserve, startSideEffects: api.startSideEffects,
      claimSignup: api.claimSignup } : { getDatasetClaimLease: api.getDatasetClaimLease,
      assertDatasetBinding: api.assertDatasetBinding });
  }
  return Object.freeze(api);
}

export function makeAccountReservationAuthority({workerPool, issuerPool} = {}) {
  assertDisposable();
  assertPool(workerPool);
  return makeReservationAuthority({ workerPool, issuerPool, admit: assertDisposable,
    providerOrigin: deploymentScope().providerOrigin });
}
export async function assertRestrictedAccountProofLogin(pool, kind) {
  assertDisposable();
  if (!['worker', 'issuer'].includes(kind)) deny();
  return assertReservationSqlPrivileges(pool, kind);
}

async function assertReservationSqlPrivileges(pool, kind) {
  assertPool(pool);
  const expectedRole = kind === 'worker' ? 'paper_account_proof_worker' :
    kind === 'precompletion' ? 'paper_account_precompletion_worker' :
    kind === 'hosted-issuer' ? 'paper_account_hosted_issuer' :
    kind === 'dataset-admin' ? 'paper_dataset_hosted_admin' :
    kind === 'dataset-reconciler' ? 'paper_dataset_reconcile_reader' :
    kind === 'native-signup' ? 'paper_hosted_native_signup_writer' :
    kind === 'native-identity' ? 'paper_hosted_native_identity_writer' :
    kind === 'identity-importer' ? 'paper_atproto_authority_importer' :
    kind === 'consent-issuer' ? 'paper_atproto_consent_issuer' :
    kind === 'sai-attestor' ? 'paper_atproto_consent_attestor' :
    kind === 'genesis-projector' ? 'paper_provider_genesis_projector' :
    kind === 'genesis-attestor' ? 'paper_provider_genesis_attestor' : 'paper_account_proof_issuer';
  const result = await pool.query(`
    SELECT current_user AS role_name,
      current_setting('server_version_num')::int AS version,
      (SELECT rolcanlogin FROM pg_catalog.pg_roles WHERE rolname=current_user) AS can_login,
      (SELECT rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls
       FROM pg_catalog.pg_roles WHERE rolname = current_user) AS privileged,
      pg_has_role(current_user, $1, 'USAGE') AS expected_role,
      pg_has_role(current_user, $1, 'SET') AS role_switch,
      pg_has_role(current_user, (SELECT nspowner FROM pg_catalog.pg_namespace
        WHERE nspname='paper_account_reservation_proof'), 'MEMBER') AS owner_member,
      (SELECT count(*)::int FROM pg_catalog.pg_auth_members am
       JOIN pg_catalog.pg_roles member_role ON member_role.oid=am.member
       JOIN pg_catalog.pg_roles target_role ON target_role.oid=am.roleid
       WHERE member_role.rolname=current_user AND target_role.rolname<>$1) AS extra_roles,
      (SELECT count(*)::int FROM pg_catalog.pg_auth_members am
       JOIN pg_catalog.pg_roles member_role ON member_role.oid=am.member
       JOIN pg_catalog.pg_roles target_role ON target_role.oid=am.roleid
       WHERE member_role.rolname=current_user AND target_role.rolname=$1
         AND (am.set_option OR am.admin_option OR NOT am.inherit_option)) AS bad_role_options,
      (SELECT count(*)::int FROM pg_catalog.pg_auth_members am
       JOIN pg_catalog.pg_roles member_role ON member_role.oid=am.member
       WHERE member_role.rolname=$1) AS inherited_extra_roles,
      has_schema_privilege(current_user, 'paper_account_reservation_proof', 'CREATE') AS schema_create,
      has_table_privilege(current_user, 'paper_account_reservation_proof.reservations',
        'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN') AS ledger_dml,
      has_table_privilege(current_user, 'paper_account_reservation_proof.daily_usage',
        'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN') AS quota_dml,
      has_any_column_privilege(current_user, 'paper_account_reservation_proof.reservations',
        'SELECT,INSERT,UPDATE,REFERENCES') AS ledger_column_dml,
      has_any_column_privilege(current_user, 'paper_account_reservation_proof.daily_usage',
        'SELECT,INSERT,UPDATE,REFERENCES') AS quota_column_dml,
      pg_has_role(current_user, 'pg_read_all_data', 'member') AS read_all,
      pg_has_role(current_user, 'pg_write_all_data', 'member') AS write_all,
      pg_has_role(current_user, 'pg_monitor', 'member') AS monitor,
      has_function_privilege(current_user,
        'paper_account_reservation_proof.reserve(text,text,bytea,bytea,text,text,integer,integer)',
        'EXECUTE') AS can_reserve,
      has_function_privilege(current_user,
        'paper_account_reservation_proof.start_side_effects(text,text,bytea,uuid,uuid)',
        'EXECUTE') AS can_start,
      has_function_privilege(current_user,
        'paper_account_reservation_proof.claim_signup_once(text,text,bytea,bytea,uuid,text,text)',
        'EXECUTE') AS can_claim_signup,
      has_function_privilege(current_user,
        'paper_account_reservation_proof.complete(text,text,bytea,uuid,uuid,text,text,text,text,bytea)',
        'EXECUTE') AS can_complete,
      has_function_privilege(current_user,
        'paper_account_reservation_proof.dataset_binding_is_live(text,text,uuid,uuid,text,text)',
        'EXECUTE') AS can_issue,
      has_function_privilege(current_user,
        'paper_account_reservation_proof.dataset_claim_lease(text,text,uuid,uuid,text,text)',
        'EXECUTE') AS can_read_lease`,[expectedRole]);
  const row = result.rows[0];
  const safe = result.rowCount === 1 && row.version >= 180000 &&
    row.can_login === true && row.privileged === false &&
    row.expected_role === true && row.role_switch === false &&
    row.owner_member === false && row.extra_roles === 0 &&
    row.bad_role_options === 0 && row.inherited_extra_roles === 0 &&
    row.schema_create === false && row.ledger_dml === false &&
    row.quota_dml === false && row.ledger_column_dml === false &&
    row.quota_column_dml === false && row.read_all === false &&
    row.write_all === false && row.monitor === false &&
    row.can_reserve === (kind === 'worker') &&
    row.can_start === (kind === 'worker') &&
    row.can_claim_signup === (kind === 'worker') &&
    row.can_complete === (kind === 'worker') &&
    row.can_issue === (kind === 'issuer') &&
    row.can_read_lease === (kind === 'issuer');
  if (!safe) unsafePrivileges();
  return true;
}

function unsafePrivileges() {
  const error = Error('Restricted pre-account PostgreSQL privileges are unsafe');
  error.code = 'ACCOUNT_RESERVATION_SQL_PRIVILEGES_UNSAFE';
  throw error;
}

// For a hosted login, reject all effective EXECUTE grants in this schema
// except the exact allowlist, including newly added routines and grant options.
// This also inspects the operator scope table, not just the original ledger.
const GENESIS_READ_SQL=Object.freeze({
  'hosted_read_provider_genesis(text,text,text,uuid,uuid,text)':
    'SELECT * FROM paper_account_reservation_proof.hosted_read_provider_genesis($1,$2,$3,$4,$5,$6)',
  'hosted_provider_genesis_current(text,text,text,uuid,uuid,text,text,uuid,bigint)':
    'SELECT paper_account_reservation_proof.hosted_provider_genesis_current($1,$2,$3,$4,$5,$6,$7,$8,$9) AS ok'
});
const NATIVE_LOGINS=Object.freeze({
  'consent-issuer':'paper_atproto_consent_issuer_login',
  'sai-attestor':'paper_atproto_consent_attestor_login',
  'identity-importer':'paper_atproto_authority_importer_login',
  'native-signup':'paper_hosted_native_signup_login','native-identity':'paper_hosted_native_identity_login',
  'genesis-projector':'paper_provider_genesis_projector_login','genesis-attestor':'paper_provider_genesis_attestor_login'
});
const NATIVE_SQL=Object.freeze({
  'sai-attestor':Object.freeze({
    'hosted_read_native_sai_scope(text,text,text,uuid,uuid,text,text)':
      'SELECT * FROM paper_account_reservation_proof.hosted_read_native_sai_scope($1,$2,$3,$4,$5,$6,$7)',
    'hosted_prepare_native_sai(text,text,text,uuid,uuid,text,text,text,text,bytea,uuid,uuid)':
      'SELECT paper_account_reservation_proof.hosted_prepare_native_sai($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) AS ok',
    'hosted_commit_native_sai(text,text,text,uuid,uuid,text,text,text,text,bytea,uuid,uuid)':
      'SELECT paper_account_reservation_proof.hosted_commit_native_sai($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) AS ok'
  }),
  'consent-issuer':Object.freeze({
    'hosted_begin_session_owner_consent(text,text,text,text,bytea)':
      'SELECT paper_account_reservation_proof.hosted_begin_session_owner_consent($1,$2,$3,$4,$5) AS ok'
  }),
  'identity-importer':Object.freeze({
    'hosted_read_managed_genesis(text,text,text,uuid)':
      'SELECT * FROM paper_account_reservation_proof.hosted_read_managed_genesis($1,$2,$3,$4)',
    'hosted_import_managed_identity(text,text,text,uuid,text,text,text,text,text,text,bytea)':
      'SELECT paper_account_reservation_proof.hosted_import_managed_identity($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) AS ok'
  }),
  'genesis-projector':Object.freeze({...GENESIS_READ_SQL,
    'hosted_claim_provider_genesis(text,text,text,uuid,uuid,text,text)':
      'SELECT * FROM paper_account_reservation_proof.hosted_claim_provider_genesis($1,$2,$3,$4,$5,$6,$7)'
  }),
  'genesis-attestor':Object.freeze({...GENESIS_READ_SQL,
    'hosted_ack_provider_genesis(text,text,text,uuid,uuid,text,text,uuid,bigint,bytea)':
      'SELECT paper_account_reservation_proof.hosted_ack_provider_genesis($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) AS ok'
  }),
  'native-signup':Object.freeze({
    'hosted_create_native_account(text,text,bytea,bytea,uuid,bytea,bytea,text,text,text)':
      'SELECT paper_account_reservation_proof.hosted_create_native_account($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) AS id',
    'hosted_recover_native_account(text,text,bytea,bytea,uuid,bytea,bytea,text,text)':
      'SELECT paper_account_reservation_proof.hosted_recover_native_account($1,$2,$3,$4,$5,$6,$7,$8,$9) AS id'
  }),
  'native-identity':Object.freeze({
    'hosted_native_registration_storage_current(text,text,text,uuid,uuid,bytea,text,text,text,uuid,uuid)':
      'SELECT paper_account_reservation_proof.hosted_native_registration_storage_current($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) AS ok',
    'hosted_native_identity_storage_current(text,text,bytea,bytea,uuid,uuid,uuid,uuid)':
      'SELECT paper_account_reservation_proof.hosted_native_identity_storage_current($1,$2,$3,$4,$5,$6,$7,$8) AS ok',
    'hosted_claim_native_identity(text,text,bytea,bytea,uuid,uuid)':
      'SELECT * FROM paper_account_reservation_proof.hosted_claim_native_identity($1,$2,$3,$4,$5,$6)',
    'hosted_native_identity_current(text,text,bytea,bytea,uuid,uuid)':
      'SELECT paper_account_reservation_proof.hosted_native_identity_current($1,$2,$3,$4,$5,$6) AS ok',
    'hosted_attach_native_webid(text,text,bytea,bytea,uuid,uuid,text)':
      'SELECT paper_account_reservation_proof.hosted_attach_native_webid($1,$2,$3,$4,$5,$6,$7) AS ok',
    'hosted_pending_enrollment_owner(text,text,text,uuid,uuid,bytea,text,text,text)':
      'SELECT * FROM paper_account_reservation_proof.hosted_pending_enrollment_owner($1,$2,$3,$4,$5,$6,$7,$8,$9)',
    'hosted_bind_and_begin_enrollment(text,text,text,uuid,text,text,text,text,text,text,text,bytea,bytea,text,text,jsonb)':
      'SELECT paper_account_reservation_proof.hosted_bind_and_begin_enrollment($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16) AS ok'
  })
});
async function assertHostedConnection(client, config, kind) {
  await assertReservationSqlPrivileges(client, kind);
  const coordinator = kind === 'precompletion';
  const approved = Object.hasOwn(NATIVE_SQL,kind) ? Object.keys(NATIVE_SQL[kind]) : coordinator ? [
    'hosted_reserve(text,text,bytea,bytea,text,text,integer,integer)',
    'hosted_start_side_effects(text,text,bytea,uuid,uuid)',
    'hosted_claim_signup_once(text,text,bytea,bytea,uuid,text,text)',
    ...(config.credentials.canonicalSignup?['hosted_admit_canonical_signup(text,text,bytea,bytea,uuid,text,uuid,uuid,smallint,bytea,bytea)']:[])
  ] : kind === 'dataset-admin' ? [
    'hosted_consume_dataset_claim(text,uuid,text,text,bigint,bytea,bytea,bytea)',
    'hosted_assert_dataset_claim(text,uuid,text,text,bigint,bytea)'
  ] : kind === 'dataset-reconciler' ? [
    'hosted_expired_dataset_claim_is_pending(text,text,uuid,text,text,bigint,bytea)',
    'hosted_read_expired_dataset_ticket(text,text,uuid,bytea)'
  ] : [
    'hosted_dataset_binding_is_live(text,text,uuid,uuid,text,text)',
    'hosted_dataset_claim_lease(text,text,uuid,uuid,text,text)'
  ];
  const result = await client.query(`
    SELECT current_user::text AS login, session_user::text AS session_login,
      current_database() AS database,
      (SELECT ssl FROM pg_catalog.pg_stat_ssl WHERE pid=pg_backend_pid()) AS tls,
      (SELECT count(*)::int FROM pg_catalog.pg_proc p
       JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
       WHERE n.nspname='paper_account_reservation_proof'
         AND has_function_privilege(current_user,p.oid,'EXECUTE')) AS executable,
      (SELECT count(*)::int FROM unnest($1::text[]) AS a(signature)
       WHERE has_function_privilege(current_user,
         'paper_account_reservation_proof.' || a.signature,'EXECUTE')) AS expected,
      EXISTS (SELECT 1 FROM pg_catalog.pg_proc p
       JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
       WHERE n.nspname='paper_account_reservation_proof'
         AND has_function_privilege(current_user,p.oid,'EXECUTE WITH GRANT OPTION')) AS delegate_execute,
      EXISTS (SELECT 1 FROM pg_catalog.pg_class c
       JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
       WHERE n.nspname NOT IN ('pg_catalog','information_schema')
         AND n.nspname NOT LIKE 'pg_toast%' AND n.nspname NOT LIKE 'pg_temp_%'
         AND c.relkind IN ('r','p','v','m','f')
         AND (has_table_privilege(current_user,c.oid,
           'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
         OR has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))) AS table_access,
      EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n
       WHERE n.nspname NOT IN ('pg_catalog','information_schema')
         AND n.nspname NOT LIKE 'pg_toast%' AND n.nspname NOT LIKE 'pg_temp_%'
         AND has_schema_privilege(current_user,n.oid,'CREATE')) AS schema_create_any,
      has_database_privilege(current_user,current_database(),'CREATE') AS database_create,
      EXISTS (SELECT 1 FROM pg_catalog.pg_proc p
       JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
       WHERE n.nspname NOT IN ('paper_account_reservation_proof','pg_catalog','information_schema')
         AND n.nspname NOT LIKE 'pg_toast%' AND n.nspname NOT LIKE 'pg_temp_%'
         AND has_schema_privilege(current_user,n.oid,'USAGE')
         AND has_function_privilege(current_user,p.oid,'EXECUTE')) AS other_functions,
      to_regclass('paper_account_reservation_proof.hosted_reservation_scopes') IS NOT NULL AS scope_installed,
      (SELECT count(*)::int FROM pg_catalog.pg_auth_members m
       JOIN pg_catalog.pg_roles r ON r.oid=m.roleid
       WHERE r.rolname IN ('paper_account_proof_worker','paper_account_proof_issuer',
         'paper_dataset_admin_agent')) AS fixture_members
  `, [approved]);
  const row = result.rows[0];
  if (result.rowCount !== 1 || row.login !== config.postgres.user ||
      row.session_login !== config.postgres.user || row.database !== config.postgres.database ||
      row.tls !== true || row.executable !== approved.length || row.expected !== approved.length ||
      row.delegate_execute !== false || row.table_access !== false || row.scope_installed !== true ||
      row.schema_create_any !== false || row.database_create !== false || row.other_functions !== false ||
      row.fixture_members !== 0) unsafePrivileges();
  if(Object.hasOwn(NATIVE_SQL,kind)){
    // Fail closed if a restore or migration omitted/disabled either native
    // guard. Catalog OIDs avoid granting private-auth/epoch schema USAGE.
    const guards=await client.query(`SELECT count(*)::int AS installed
      FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
      JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
      JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
      JOIN pg_catalog.pg_namespace pn ON pn.oid=p.pronamespace
      WHERE n.nspname='paper_private_auth' AND c.relname='accounts'
      AND NOT t.tgisinternal AND t.tgenabled IN ('O','A') AND p.prosecdef
      AND ((t.tgname='guard_identity' AND pn.nspname='paper_private_auth' AND p.proname='guard_identity' AND t.tgtype=19)
        OR (t.tgname='paper_native_epoch_guard' AND pn.nspname='paper_credential_epoch'
          AND p.proname='guard_native_account' AND t.tgtype=31))`);
    if(guards.rowCount!==1||guards.rows[0].installed!==2)unsafePrivileges();
  }
  if((coordinator&&config.credentials.canonicalSignup)||Object.hasOwn(NATIVE_SQL,kind)){
    const retired=await client.query(`SELECT count(*)::int AS members FROM pg_catalog.pg_auth_members m
      JOIN pg_catalog.pg_roles r ON r.oid=m.roleid WHERE r.rolname IN
      ('paper_account_signup_reserver','paper_account_bridge_binder') OR ($1::boolean AND r.rolname IN ('paper_private_auth_runtime','paper_enrollment_handoff','paper_enrollment_identity_binder'))`,[Object.hasOwn(NATIVE_SQL,kind)]);
    if(retired.rowCount!==1||retired.rows[0].members!==0)unsafePrivileges();
  }
}

function hostedUnavailable() {
  const error = new Error('Hosted reservation authority unavailable; reconcile before retrying');
  error.code = 'HOSTED_RESERVATION_UNAVAILABLE';
  return error;
}

// Nonactivated, service-local adapters. Neither returns a raw connection,
// registers HTTP routes, completes an account, or accepts arbitrary SQL.
// Shared exact-role and verified-TLS connection lifecycle. The native
// provider gets only fixed statement capabilities; helpers retain their
// existing protocol adapters. No pool or arbitrary SQL escapes a service.
async function openCheckedHostedSql(config,kind) {
  config.assertCurrent();
  const pool = new Pool(config.postgres);
  pool.on('error', () => {}); // Never log a connection string or credentials.
  let closed = false;
  const admit = () => {
    if (closed) throw hostedUnavailable();
    config.assertCurrent();
  };
  const checkedQuery = async (sql, params) => {
    let client;
    let dispatched = false;
    let failed = false;
    try {
      admit();
      client = await pool.connect();
      admit();
      await assertHostedConnection(client, config, kind);
      admit();
      // No automatic retry of a mutation or of an uncertain acknowledgment.
      dispatched = true;
      const result = await client.query(sql, params);
      admit();
      return result;
    } catch (error) {
      failed = true;
      // Once dispatched, even a later authorization refusal cannot prove
      // that SQL did not commit. Return a reconciliation-only outcome.
      if (!dispatched && (error?.code === 'HOSTED_HELPER_CONFIG_REFUSED' ||
          error?.code === 'ACCOUNT_RESERVATION_SQL_PRIVILEGES_UNSAFE')) throw error;
      throw hostedUnavailable();
    } finally {
      // A timed-out query or failed connection must never return to the pool
      // as a healthy connection with an uncertain operation still in flight.
      client?.release(failed);
    }
  };
  try{
    await checkedQuery('SELECT 1');
    const close=async()=>{if(!closed){closed=true;await pool.end();}};
    return Object.freeze({checkedQuery,admit,close});
  }catch(error){closed=true;await pool.end();throw error;}
}
export async function openHostedNativeSql(config,kind){
  if(!Object.hasOwn(NATIVE_SQL,kind)||config?.authorization?.mode!=='hosted-staging')throw hostedUnavailable();
  const scope=deploymentScope(),tls=deploymentScopeModule.postgresTls();
  if(scope.mode!=='hosted-staging'||scope.providerOrigin!==config.authorization.origins.provider||
     config.postgres.host!==scope.postgres.host||config.postgres.port!==Number(scope.postgres.port)||
     config.postgres.database!==scope.postgres.database||config.postgres.ssl?.rejectUnauthorized!==true||
     config.postgres.ssl.ca!==tls.ca||Object.keys(config.postgres.ssl).sort().join()!=='ca,rejectUnauthorized'||
     config.postgres.user!==NATIVE_LOGINS[kind])throw hostedUnavailable();
  const connection=await openCheckedHostedSql(config,kind);
  const allowed=new Set(Object.values(NATIVE_SQL[kind]));
  return Object.freeze({query(sql,params){
    if(!allowed.has(sql))throw hostedUnavailable();
    return connection.checkedQuery(sql,params);
  },admit:connection.admit,close:connection.close});
}
async function openHostedReservation(role, signClaims = false, config = helperConfig.loadHostedHelperConfig(role)) {
  config.assertCurrent();
  const kind = role === 'coordinator' ? 'precompletion' :
    role === 'dataset-admin' ? 'dataset-admin' :
    role === 'dataset-reconciler' ? 'dataset-reconciler' : 'hosted-issuer';
  const {checkedQuery,admit,close}=await openCheckedHostedSql(config,kind);
  try {
    if (role === 'dataset-reconciler') {
      const origin=config.authorization.origins.provider;
      const scope=config.authorization.reconciliation;
      let active=0;
      return Object.freeze({
        async recoverExpiredClaim() {
          admit();
          if(active>=2)throw hostedUnavailable();
          active++;
          try {
            const result=await checkedQuery('SELECT * FROM paper_account_reservation_proof.hosted_read_expired_dataset_ticket($1,$2,$3,$4)',
              [origin+'/provider',scope.appScope,scope.reservationId,Buffer.from(scope.ticketSha256,'hex')]);
            if(result.rowCount!==1)deny();
            const {ticket,proof}=recoverExpiredScopedDatasetClaim(result.rows[0].payload,result.rows[0].signature,
              config.credentials.claimIssuerPublicKey,origin);
            if(proof.reservationId!==scope.reservationId||proof.sha256.toString('hex')!==scope.ticketSha256)deny();
            admit();return ticket;
          }finally{active--;}
        },
        async observeExpiredClaim(ticket) {
          admit();
          if(active>=2)throw hostedUnavailable();
          active++;
          try{
            const proof=verifyExpiredScopedDatasetClaim(ticket,config.credentials.claimIssuerPublicKey,origin);
            if(proof.reservationId!==scope.reservationId || proof.sha256.toString('hex')!==scope.ticketSha256) deny();
            const values=[origin+'/provider',scope.appScope,proof.reservationId,proof.dataset,proof.ownerWebid,
              ticket.claim.expiresAtMs,proof.sha256];
            const result=await checkedQuery(
              'SELECT paper_account_reservation_proof.hosted_expired_dataset_claim_is_pending($1,$2,$3,$4,$5,$6,$7) AS pending',values);
            if(result.rowCount!==1 || result.rows[0]?.pending!==true) deny();
            return Object.freeze({outcome:'pending_claim_observed'});
          }finally{active--;}
        },
        close
      });
    }
    if (role === 'dataset-admin') {
      const origin = config.authorization.origins.provider;
      const verify = ticket => {
        admit();
        const {proof,payload,signature} = verifyScopedDatasetClaimMaterial(ticket,config.credentials.claimIssuerPublicKey,origin);
        const expiry = ticket.claim.expiresAtMs;
        if (ticket.claim.nonce !== proof.reservationId ||
            expiry > config.authorization.expiresAt * 1000) deny();
        return {values:[origin+'/provider',proof.reservationId,proof.dataset,proof.ownerWebid,expiry,proof.sha256],payload,signature};
      };
      return Object.freeze({
        async consume(ticket) {
          const {values,payload,signature}=verify(ticket);
          const result=await checkedQuery(
            'SELECT paper_account_reservation_proof.hosted_consume_dataset_claim($1,$2,$3,$4,$5,$6,$7,$8) AS outcome',[...values,payload,signature]);
          if (result.rowCount!==1 ||
              !['admitted','reconcile_required'].includes(result.rows[0].outcome)) deny();
          return result.rows[0].outcome;
        },
        async assertClaimCurrent(ticket) {
          const {values}=verify(ticket);
          const result=await checkedQuery(
            'SELECT paper_account_reservation_proof.hosted_assert_dataset_claim($1,$2,$3,$4,$5,$6) AS current',values);
          if (result.rowCount!==1 || result.rows[0].current!==true) deny();
          return true;
        },
        close
      });
    }
    const scopedPool = Object.freeze({ query: checkedQuery });
    const authority = makeReservationAuthority({
      ...(role === 'coordinator' ? { workerPool: scopedPool } : { issuerPool: scopedPool }),
      admit, providerOrigin: config.authorization.origins.provider, hosted: true
    });
    if (signClaims) {
      if (role !== 'issuer') deny();
      // The lease authority, MAC and signing key all belong to the exact
      // same verified configuration snapshot. No key or pool escapes.
      const handleRequest = makeHostedIssuerProtocol({
        secret: config.credentials.issuerMacKey, admit,
        issue: (fence, dataset) => deriveBoundDatasetClaim({
          authority, privateKey: config.credentials.claimSigningPrivateKey,
          fence, dataset, providerOrigin: config.authorization.origins.provider,
          admit, authorizationExpiresAtMs: config.authorization.expiresAt * 1000
        })
      });
      return Object.freeze({ handleRequest, close });
    }
    const canonical=role==='coordinator'?config.credentials.canonicalSignup:undefined;
    const canonicalAdmission=canonical?createHostedCanonicalAdmission({
      query:checkedQuery,admit,providerOrigin:config.authorization.origins.provider,...canonical
    }):undefined;
    return Object.freeze({ ...authority,...(canonicalAdmission?{canonicalAdmission}:{}), close });
  } catch (error) {
    await close();
    throw error;
  }
}

export function openHostedPrecompletionAuthority() {
  return openHostedReservation('coordinator');
}
export function openHostedClaimLeaseAuthority() {
  return openHostedReservation('issuer');
}

export function openHostedDatasetClaimIssuer() {
  return openHostedReservation('issuer', true);
}

// Actual listener remains opt-in through a role-specific V2 signed transport
// authorization. SQL and transport share one admitted credential snapshot.
export async function openHostedDatasetClaimIssuerServer() {
  const base = helperConfig.loadHostedHelperConfig('issuer');
  let stopping=false;
  const config=Object.freeze({...base,assertCurrent(){if(stopping)deny();return base.assertCurrent();}});
  const transport = transportLoader.loadHostedHelperTransport(config);
  const authority = await openHostedReservation('issuer', true, config);
  let listener;
  try {
    listener = await listenHostedIssuer(transport, authority);
    config.assertCurrent();
    let closing;
    return Object.freeze({assertCurrent(){config.assertCurrent();return listener.assertCurrent();},close() {
      stopping=true;
      if(!closing)closing=(async()=>{try{await listener.close();}finally{await authority.close();}})();
      return closing;
    }});
  } catch (error) {
    try { await listener?.close(); } finally { await authority.close(); }
    throw error;
  }
}

// Nonactivated SQL-only boundary; no Fuseki request or completion authority.
export function openHostedDatasetClaimAuthority() {
  return openHostedReservation('dataset-admin');
}

// Nonactivated storage candidate: share the exact SQL and TLS admission
// snapshot. No server registration, canonical completion or raw SQL.
export async function openHostedDatasetProvisioner() {
  const {provision,close}=await makeHostedProvisioner(helperConfig.loadHostedHelperConfig('dataset-admin'));
  return Object.freeze({provision,close});
}
async function makeHostedProvisioner(config) {
  const transport = transportLoader.loadHostedFusekiTransport(config);
  const { makeHostedFusekiRequest, makeHostedDatasetProvisioner } = await import('./hosted-fuseki-provisioning.mjs');
  const { default: template } = await import('@semapps/triplestore/dist/templates/secure-dataset.ttl.js');
  const authority = await openHostedReservation('dataset-admin', false, config);
  try {
    config.assertCurrent();
    const service=makeHostedDatasetProvisioner({ config, authority, template,
      request: makeHostedFusekiRequest({config,transport,template}), closeAuthority: authority.close });
    return Object.freeze({...service,assertCurrent(){config.assertCurrent();transport.assertCurrent();return true;}});
  } catch (error) { await authority.close(); throw error; }
}

// Nonactivated application-level coordinator. All SQL and issuer operations
// are bound to one admitted configuration; no raw connection, fence token,
// listener or signing key escapes the service-local protocol.
export async function openHostedCoordinatorProtocol() {
  const {reserve,consume,close}=await makeHostedCoordinatorService(helperConfig.loadHostedHelperConfig('coordinator'));
  return Object.freeze({reserve,consume,close});
}
async function makeHostedCoordinatorService(config) {
  const transport=transportLoader.loadHostedHelperTransport(config);
  const authority=await openHostedReservation('coordinator',false,config);
  let issuer,closed=false;
  const admit=()=>{
    if(closed)deny();
    config.assertCurrent();transport.assertCurrent();
  };
  try {
    issuer=makeHostedIssuerClient(config,transport);
    admit();
    const protocol=makeHostedCoordinatorProtocol({secret:config.credentials.providerMacKey,
      publicKey:config.credentials.claimIssuerPublicKey,providerOrigin:config.authorization.origins.provider,
      authority,issue:(fence,dataset)=>issuer.issue(fence,dataset),admit,canonicalAdmission:authority.canonicalAdmission});
    return Object.freeze({...protocol,assertCurrent(){admit();return true;},async close(){
      if(closed)return;closed=true;
      try{issuer.close();}finally{await authority.close();}
    }});
  }catch(error){try{issuer?.close();}finally{await authority.close();}throw error;}
}

// Service-local listener factories. Link withdrawal must also reach the
// underlying SQL and storage admission, not only the network wrapper.
function guardedConfig(config,link,assertRunning){
  return Object.freeze({...config,assertCurrent(){
    // link.assertCurrent already checks the original helper config snapshot.
    assertRunning();link.assertCurrent();return true;
  }});
}
async function openPeerServer(channel,role,makeService,handlers){
  const base=helperConfig.loadHostedHelperConfig(role);
  const link=peerChannel.loadHostedPeerChannel(channel,role,{config:base});
  let stopping=false;
  const assertRunning=()=>{if(stopping)deny();};
  const service=await makeService(guardedConfig(base,link,assertRunning));
  let listener,closing;
  try{
    listener=await listenHostedPeer(channel,link.transport,handlers(service,link));
    link.assertCurrent();
    return Object.freeze({assertCurrent(){assertRunning();service.assertCurrent();return listener.assertCurrent();},close(){
      stopping=true;
      if(!closing)closing=(async()=>{try{await listener.close();}finally{await service.close();}})();
      return closing;
    }});
  }catch(error){try{await listener?.close();}finally{await service.close();}throw error;}
}
export function openHostedCoordinatorServer(){
  return openPeerServer('coordinator','coordinator',makeHostedCoordinatorService,
    service=>({reserve:service.reserve,consume:service.consume}));
}
export function openHostedDatasetAdminServer(){
  return openPeerServer('dataset','dataset-admin',makeHostedProvisioner,(provisioner,link)=>({
    provision:makeHostedDatasetProtocol({secret:link.macKey,publicKey:link.publicKey,providerOrigin:link.providerOrigin,
      provisioner,admit:link.assertCurrent})
  }));
}

// SQL-only historical observation; no storage or completion capability.
export function openHostedDatasetReconciliationReader() {
  return openHostedReservation('dataset-reconciler');
}
