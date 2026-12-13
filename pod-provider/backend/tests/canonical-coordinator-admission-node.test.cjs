'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs/promises');
const path = require('node:path');
const { Pool } = require('pg');

async function drainDatabaseConnections(admin, database) {
  const deadline = Date.now() + 5000;
  while ((await admin.query('SELECT 1 FROM pg_stat_activity WHERE datname=$1', [database])).rowCount) {
    if (Date.now() >= deadline) throw Error('Disposable database still has live connections');
    await new Promise(resolve => setTimeout(resolve, 50));
  }
}

test('canonical coordinator: actual restricted SQL, durable fence and no duplicate execution', async () => {
  assert.equal(process.env.NODE_ENV, 'test');
  for (const name of ['PAPER_ACCOUNTS_DISPOSABLE','APODS_ACCOUNT_RESERVATION_DISPOSABLE','ATPROTO_REPO_PROOF_DISPOSABLE']) assert.equal(process.env[name], 'confirmed');
  const { createCanonicalCoordinatorAdmission } = await import('../candidates/atproto-signed-repo-proof/canonical-coordinator-admission.mjs');
  const { makeAccountReservationAuthority } = await import('../candidates/atproto-signed-repo-proof/account-reservation-authority.mjs');
  const config = JSON.parse(await fs.readFile(process.env.PAPER_ENROLLMENT_TEST_CONFIG, 'utf8'));
  const root = new URL(config.databaseUrl);
  assert.equal(root.hostname, '127.0.0.1'); assert.equal(root.port, '5549'); assert.equal(root.pathname, '/paper_local_plc');
  const options = { max: 3, connectionTimeoutMillis: 3000, query_timeout: 6000, statement_timeout: 5000,
    idleTimeoutMillis: 1000, allowExitOnIdle: true };
  const admin = new Pool({ ...options, connectionString: root.href });
  const suffix = crypto.randomBytes(8).toString('hex');
  const database = 'paper_coordinator_' + suffix;
  const pools = [], logins = [], createdRoles = [];
  let owner, databaseCreated = false;
  try {
    await admin.query(`CREATE DATABASE ${database}`); databaseCreated = true;
    const db = new URL(root); db.pathname = '/' + database;
    owner = new Pool({ ...options, connectionString: db.href });
    const files = [
      ...['v1','v2-signup-ledger','v3-evidence-seal','v4-atomic-completion','v6-enrollment'].map(v => '../sql/paper-account-postgres-candidate-' + v + '.sql'),
      '../sql/paper-browser-signup-transaction.sql', '../candidates/atproto-signed-repo-proof/schema.sql', '../sql/paper-atproto-canonical-authority-v1.sql',
      ...['pg-preaccount-reservations','pg-v4-reservation-completion-bridge','pg-canonical-signup-reserver','pg-enrollment-handoff','pg-dataset-admin-claim'].map(v => '../candidates/atproto-signed-repo-proof/' + v + '.sql'),
      '../sql/paper-provider-genesis-readback.sql', '../sql/paper-provider-genesis-projection.sql', '../sql/paper-provider-genesis-hosting.sql',
      '../sql/paper-provider-genesis-sealer.sql', '../sql/paper-local-native-auth.sql',
      '../sql/paper-provider-owner-activation.sql'
    ];
    for (const file of files) {
      const sql = await fs.readFile(path.join(__dirname, file), 'utf8');
      for (const match of sql.matchAll(/CREATE ROLE ([a-z_]+)/g)) {
        if (!(await admin.query('SELECT 1 FROM pg_roles WHERE rolname=$1', [match[1]])).rowCount) createdRoles.push(match[1]);
      }
      await owner.query(sql);
    }
    const runtime = async role => {
      const login = 'paper_test_' + logins.length + '_' + suffix;
      const password = crypto.randomBytes(32).toString('hex');
      await admin.query(`CREATE ROLE ${login} LOGIN PASSWORD '${password}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`);
      logins.push(login);
      await admin.query(`GRANT ${role} TO ${login} WITH INHERIT TRUE, SET FALSE, ADMIN FALSE`);
      const url = new URL(db); url.username = login; url.password = password;
      const pool = new Pool({ ...options, connectionString: url.href }); pools.push(pool); return pool;
    };
    const worker = await runtime('paper_account_proof_worker');
    const issuer = await runtime('paper_account_proof_issuer');
    const reserver = await runtime('paper_account_signup_reserver');
    const binder = await runtime('paper_account_bridge_binder');
    const { makeBrowserSignupTransaction } = require('../candidates/browser-signup-transaction');
    const txConfig = { providerId: 'https://provider.example', appClientId: 'https://app.example/id',
      browserOrigin: 'https://login.example', returnUri: 'https://app.example/return', encryptionKey: crypto.randomBytes(32) };
    const verifierPool = await runtime('paper_browser_signup_verifier');
    const verifier = makeBrowserSignupTransaction({ ...txConfig, pool: verifierPool });
    const redeemerPool = await runtime('paper_browser_signup_redeemer');
    const redeemer = makeBrowserSignupTransaction({ ...txConfig, pool: redeemerPool });
    const fingerprint = crypto.randomBytes(32).toString('hex'), idempotencyKey = crypto.randomUUID();
    const proof = 'fixture.' + crypto.randomBytes(32).toString('base64url');
    let cookie;
    const tx = { idempotencyKey, fingerprint, proof, expiresAt: new Date(Date.now()+60000), setCookie: value => { cookie = value; } };
    await assert.rejects(redeemer.bindVerified(tx), { code: '42501' });
    await verifier.bindVerified(tx);
    const redemption = { cookie, origin: txConfig.browserOrigin, fingerprint };
    await assert.rejects(verifier.bindVerified(tx));
    await assert.rejects(redeemer.consume({ ...redemption, fingerprint: 'a'.repeat(64) }));
    await assert.rejects(redeemer.consume({ ...redemption, origin: 'https://other.example' }));
    await assert.rejects(redeemer.consume({ ...redemption, cookie: cookie + '; ' + cookie.split(';')[0] }));
    const otherReturn = makeBrowserSignupTransaction({ ...txConfig, returnUri: 'https://app.example/other',
      pool: await runtime('paper_browser_signup_redeemer') });
    await assert.rejects(otherReturn.consume(redemption));
    await assert.rejects(verifier.bindVerified({ ...tx, expiresAt: new Date(Date.now()-1000) }));
    const redemptions = await Promise.allSettled([redeemer.consume(redemption), redeemer.consume(redemption)]);
    assert.deepEqual(redemptions.filter(item => item.status === 'fulfilled').map(item => item.value),
      [{ idempotencyKey, challengeToken: proof }]);
    assert.equal((await owner.query('SELECT sealed_proof IS NULL AS cleared FROM paper_browser_signup.transactions')).rows[0].cleared,true);
    const { makeLocalSignupVerifier, issueLocalInvitation } = require('../candidates/local-browser-signup-verifier');
    const api = require('../services/unified-account-api.service.mts').UnifiedAccountApiService.methods;
    const policy = require('../services/provider-capabilities.service.mts').ProviderCapabilitiesService.methods;
    const { fingerprint: signupFingerprint } = require('../services/utils/atproto-account-coordinated-signup.mts');
    const invitationKeys = crypto.generateKeyPairSync('ed25519');
    const scope = { ...txConfig };
    const verificationKey = crypto.randomBytes(32).toString('base64url');
    const env = { ...process.env, APODS_ACCOUNT_REQUEST_FINGERPRINT_KEY: crypto.randomBytes(32).toString('base64url'),
      APODS_ACCOUNT_VERIFICATION_HMAC_KEY: verificationKey };
    const verify = makeLocalSignupVerifier({ publicKey: invitationKeys.publicKey, scope, transaction: verifier, env });
    const account = { username:'invited', email:'invited@example.test', password:'disposable-password',
      profile:{displayName:'invited'} };
    const invitation = issueLocalInvitation({ scope, privateKey:invitationKeys.privateKey, username:account.username,email:account.email });
    // A signed invitation must always fit the downstream verifier's UTF-8 byte budget.
    assert.throws(() => issueLocalInvitation({ scope: { ...scope, appClientId: 'https://app.example/' + 'x'.repeat(260) },
      privateKey: invitationKeys.privateKey, username: account.username, email: 'é'.repeat(150) + '@example.test' }));
    let issuedCookie;
    const verification = { account, origin:scope.browserOrigin, invitation, setCookie: value => { issuedCookie = value; } };
    await assert.rejects(verify({ ...verification, account:{...account,email:'another@example.test'} }));
    await assert.rejects(verify({ ...verification, origin:'https://other.example' }));
    await verify(verification);
    await assert.rejects(verify(verification));
    const fp = signupFingerprint({ api, appClientId:scope.appClientId, redirectUri:scope.returnUri, accountParams:account,
      protocols:api.requestedProtocolsFromAccountParams.call(api, account),env });
    const verifiedProof = await redeemer.consume({ cookie:issuedCookie,origin:scope.browserOrigin,fingerprint:fp });
    const previousKey = process.env.APODS_ACCOUNT_VERIFICATION_HMAC_KEY;
    try {
      process.env.APODS_ACCOUNT_VERIFICATION_HMAC_KEY = verificationKey;
      assert(policy.verifyDurableSignupChallenge({ ...account,verification:verifiedProof, idempotencyKey:verifiedProof.idempotencyKey,
        appClientId:scope.appClientId,redirectUri:scope.returnUri,origin:scope.browserOrigin,requestFingerprint:fp }));
    } finally {
      if (previousKey === undefined) delete process.env.APODS_ACCOUNT_VERIFICATION_HMAC_KEY;
      else process.env.APODS_ACCOUNT_VERIFICATION_HMAC_KEY = previousKey;
    }
    const authority = makeAccountReservationAuthority({ workerPool: worker, issuerPool: issuer });
    const appClientId = 'https://paper.example.org/application';
    const appScope = crypto.createHash('sha256').update('activitypods:approved-app:v1\0').update(appClientId).digest('hex');
    const settings = { reserverPool: reserver, binderPool: binder, appClientId, hmacKey: crypto.randomBytes(32) };
    const admission = createCanonicalCoordinatorAdmission(settings);
    const reserve = async () => {
      const input = { appClientId: appScope, username: 'local-' + crypto.randomBytes(5).toString('hex'),
        idempotencyKey: crypto.randomUUID(), requestFingerprint: crypto.randomBytes(32).toString('hex'), dailyLimit: 100 };
      const result = await authority.reserve(input);
      assert.equal(result.outcome, 'reserved');
      const fence = { ...input, ...result };
      assert.equal(await authority.startSideEffects(fence), true);
      return { input, fence, request: { ...input, appScope, reservationId: result.reservationId } };
    };
    const lease = async f => {
      return (await issuer.query('SELECT paper_account_reservation_proof.dataset_claim_lease($1,$2,$3,$4,$5,$6) AS lease',
        ['https://paper.example.org/provider', appScope, f.fence.reservationId, f.fence.fenceToken,
          f.input.username, 'https://paper.example.org/' + f.input.username])).rows[0].lease;
    };
    for (const ownerUri of ['https://paper.example.org/users/scopecheck', 'https://other.example/scopecheck']) {
      await assert.rejects(worker.query(
        'SELECT * FROM paper_account_reservation_proof.reserve($1,$2,$3,$4,$5,$6,$7,$8)',
        ['https://paper.example.org/provider', appScope, crypto.randomBytes(32), crypto.randomBytes(32),
          'scopecheck', ownerUri, 100, 120]), { code: '22023' });
    }
    const first = await reserve();
    assert.equal(await authority.claimSignup(first.fence), false, 'unbound execution denied');
    assert.equal(await lease(first), null, 'unbound ticket denied');
    await assert.rejects(admission.admit({ ...first.request, appScope: '0'.repeat(64) }));
    const race = await Promise.allSettled([admission.admit(first.request), admission.admit(first.request)]);
    assert.equal(race.filter(r => r.status === 'fulfilled').length, 1);
    const admitted = race.find(r => r.status === 'fulfilled').value;
    const row = (await owner.query(`SELECT o.state,o.may_have_side_effects,r.v4_account_id,r.v4_operation_id
      FROM paper_account_candidate.signup_operations o JOIN paper_account_reservation_proof.reservations r
      ON r.v4_operation_id=o.operation_id WHERE o.operation_id=$1`, [admitted.operationId])).rows[0];
    assert.deepEqual(row, { state: 'reconciliation_required', may_have_side_effects: true,
      v4_account_id: admitted.accountId, v4_operation_id: admitted.operationId });
    assert(await lease(first) instanceof Date);
    const claims = await Promise.all([authority.claimSignup(first.fence), authority.claimSignup(first.fence)]);
    assert.equal(claims.filter(Boolean).length, 1);
    assert.equal((await authority.reserve(first.input)).fenceToken, null);
    await assert.rejects(admission.admit(first.request));
    assert.equal((await owner.query('SELECT count(*)::int AS n FROM paper_account_candidate.accounts')).rows[0].n, 1);
    await assert.rejects(reserver.query("UPDATE paper_account_candidate.accounts SET state='ready'"), { code: '42501' });
    await assert.rejects(reserver.query("UPDATE paper_account_candidate.signup_operations SET evidence_sealed_at=now()"), { code: '42501' });
    await assert.rejects(reserver.query('SELECT webid FROM paper_account_candidate.accounts'), { code: '42501' });

    const failed = await reserve();
    const broken = createCanonicalCoordinatorAdmission({ ...settings, binderPool: { connect: async () => { throw Error('lost binder'); } } });
    await assert.rejects(broken.admit(failed.request), { code: 'CANONICAL_SIGNUP_ADMISSION_UNAVAILABLE', retryable: false });
    await assert.rejects(admission.admit(failed.request), 'uncertain admission cannot start again');
    assert.equal(await lease(failed), null);
    assert.equal(await authority.claimSignup(failed.fence), false);
    assert.equal((await owner.query('SELECT count(*)::int AS n FROM paper_account_candidate.accounts')).rows[0].n, 2);

    const lost = await reserve();
    const lostAck = createCanonicalCoordinatorAdmission({ ...settings, binderPool: { async connect() {
      const client = await binder.connect();
      return { release: discard => client.release(discard), async query(sql, values) {
        const result = await client.query(sql, values);
        if (sql.startsWith('SELECT paper_account_reservation_proof.bind_v4_signup(')) throw Error('lost committed bind reply');
        return result;
      } };
    } } });
    await assert.rejects(lostAck.admit(lost.request));
    assert.equal((await owner.query('SELECT v4_bound_at IS NOT NULL AS bound FROM paper_account_reservation_proof.reservations WHERE reservation_id=$1', [lost.fence.reservationId])).rows[0].bound, true);
    assert.equal(await lease(lost), null, 'binding without the durable canonical side-effect fence is insufficient');
    assert.equal(await authority.claimSignup(lost.fence), false);
    await assert.rejects(admission.admit(lost.request));
    assert.equal((await owner.query('SELECT count(*)::int AS n FROM paper_account_candidate.accounts')).rows[0].n, 3);

    const handoffPool = await runtime('paper_enrollment_handoff');
    const enrollmentPool = await runtime('paper_enrollment_runtime');
    const providerId = 'https://paper.example.org';
    const webId = providerId + '/' + first.input.username;
    const returnUri = providerId + '/signup-return';
    const { createCandidate } = require('../candidates/postgres-account-lifecycle');
    const { makeBrowserEnrollmentService } = require('../candidates/provider-browser-enrollment-service');
    const identityBinder = await runtime('paper_enrollment_identity_binder');
    const lifecycle = createCandidate({ pool: identityBinder, fixtureOnly: true });
    let pendingReservation = first.fence.reservationId;
    const broker = { async call(action) {
      if (action === 'auth.account.findByWebId') {
        return { webId, username: first.input.username, signupReservationId: pendingReservation };
      }
      if (action === 'auth-agent.registerApp') return webId+'/registration';
      assert.equal(action, 'identitybindings.getByCanonicalAccountId');
      return { webId, activityPubActorId: webId, atprotoManaged: true, repoInitialized: true,
        atSigningKeyRef: 'signing-ref', atRotationKeyRef: 'rotation-ref', repoRootCid: 'test-root', repoRev: 'test-rev',
        atprotoDid: 'did:plc:' + 'a'.repeat(24), atprotoHandle: first.input.username + '.paper.example.org',
        atprotoPdsUrl: providerId };
    } };
    const enrollment = makeBrowserEnrollmentService({ broker, handoffPool, lifecycle,
      pool: enrollmentPool, providerId, appClientId, returnUri, browserOrigin: providerId,
      appUri: appClientId, csrfKey: crypto.randomBytes(32), fixtureOnly: true,
      loadRequirements: async () => ({ required: [appClientId + '#profile'], optional: [], revision: 'b'.repeat(64) })
    });
    const { ServiceBroker } = require('moleculer');
    const ApiGateway = require('moleculer-web');
    const { makeLocalBrowserSignupServices } = require('../candidates/provider-browser-enrollment-service');
    const httpBroker = new ServiceBroker({ logger:false });
    const gateway = httpBroker.createService({ mixins:[ApiGateway], settings:{ port:0, ip:'127.0.0.1',
      routes:[], logRequest:null, logResponse:null, log4XXResponses:false } });
    const previousEnv = Object.fromEntries(['APODS_ACCOUNT_VERIFICATION_HMAC_KEY','APODS_ACCOUNT_REQUEST_FINGERPRINT_KEY']
      .map(name => [name,process.env[name]]));
    try {
      for (const name of Object.keys(previousEnv)) process.env[name] = env[name];
      const signedScope = { providerId, appClientId, returnUri, browserOrigin:providerId };
      const services = makeLocalBrowserSignupServices({ ...signedScope, handoffPool,lifecycle,broker:httpBroker,
        verifierPool,redeemerPool, transactionKey:txConfig.encryptionKey, invitationPublicKey:invitationKeys.publicKey,
        appBearer:crypto.randomBytes(32).toString('base64url'), pool:enrollmentPool, csrfKey:crypto.randomBytes(32),
        fixtureOnly:true, appUri:appClientId, loadRequirements:async()=>({required:[],optional:[],revision:'b'.repeat(64)}) });
      httpBroker.createService({name:'auth.account'});
      httpBroker.createService({name:'auth-agent'});
      httpBroker.createService(services.schema);
      await httpBroker.start();
      const endpoint = 'http://127.0.0.1:'+gateway.server.address().port+'/api/signup-enrollment/verify';
      const invite = issueLocalInvitation({ scope:signedScope, privateKey:invitationKeys.privateKey,
        username:account.username,email:account.email });
      const post = origin => fetch(endpoint,{method:'POST',headers:{origin,'content-type':'application/json'},
        body:JSON.stringify({account,invitation:invite})});
      assert.equal((await post('https://another.example')).status,403);
      const response = await post(providerId);
      assert.equal(response.status,200);
      assert.deepEqual(await response.json(),{state:'verified'});
      const sessionCookie = response.headers.get('set-cookie');
      assert.match(sessionCookie,/^__Host-paper-signup=/u);
      assert.equal((await post(providerId)).status,403);
      const received = await makeBrowserSignupTransaction({ ...signedScope,pool:redeemerPool,encryptionKey:txConfig.encryptionKey })
        .consume({cookie:sessionCookie.split(';')[0],origin:providerId,fingerprint:signupFingerprint({
          api,appClientId,redirectUri:returnUri,accountParams:account,protocols:api.requestedProtocolsFromAccountParams.call(api, account),env
        })});
      assert.equal(received.idempotencyKey,invite.split('.')[0]);
    } finally {
      await httpBroker.stop();
      for(const [name,value] of Object.entries(previousEnv)) {
        if(value === undefined) delete process.env[name]; else process.env[name]=value;
      }
    }
    const handoff = enrollment.signupApi.methods.beginDisposableEnrollment;
    const cookies = [];
    const input = { reservationId: first.fence.reservationId, appClientId, redirectUri: returnUri,
      username: first.input.username, webId, setCookie: value => cookies.push(value) };
    await assert.rejects(handoff({ ...input, redirectUri: providerId + '/other' }));
    pendingReservation = failed.fence.reservationId;
    await assert.rejects(handoff(input));
    await assert.rejects(handoff({ ...input, reservationId: pendingReservation }));
    assert.deepEqual(cookies, []);
    pendingReservation = first.fence.reservationId;
    const handoffs = await Promise.allSettled([handoff(input), handoff(input)]);
    if (handoffs.every(result => result.status === "rejected")) throw handoffs[0].reason;
    assert.equal(handoffs.filter(result => result.status === 'fulfilled').length, 1);
    assert.equal(cookies.length, 1);
    assert.match(cookies[0], /^__Host-paper-enrollment=/u);
    const view = enrollment.schema.actions.view.handler;
    const session = await view({ meta: { enrollmentCookie: cookies[0].split(';')[0], enrollmentOrigin: providerId } });
    assert.equal(session.state, 'awaiting_consent');
    assert.deepEqual(session.requirements.required, [appClientId + '#profile']);
    await assert.rejects(view({ meta: { enrollmentCookie: cookies[0].split(';')[0],
      enrollmentOrigin: 'https://other.example.org' } }));
    assert.equal((await createCandidate({ pool: owner, fixtureOnly: true })
      .read({ providerId, accountId: admitted.accountId })).state, 'provisioning');
    await assert.rejects(identityBinder.query("UPDATE paper_account_candidate.accounts SET state='ready' WHERE account_id=$1",
      [admitted.accountId]), { code: '42501' });
    await assert.rejects(identityBinder.query("UPDATE paper_account_candidate.signup_operations SET state='ready'"),
      { code: '42501' });
    await assert.rejects(handoff(input));
    await assert.rejects(handoffPool.query('SELECT * FROM paper_account_candidate.accounts'), { code: '42501' });

    // Complete the SQL prerequisites with fixture blocks. Separate signed-CAR
    // verification runs against the reference PLC in the browser rehearsal.
    const bootstrapReader = await runtime('paper_provider_genesis_reader');
    const projector = await runtime('paper_provider_genesis_projector');
    const attestor = await runtime('paper_provider_genesis_attestor');
    const did = 'did:plc:' + 'a'.repeat(24);
    const head = 'bafyre' + 'b'.repeat(53), rootCid = 'bafyre' + 'c'.repeat(53);
    const rev = '3aaaaaaaaaaaa';
    const bootstrapScope = [first.fence.reservationId, admitted.operationId, did];
    const readGenesis = 'SELECT * FROM paper_account_reservation_proof.read_provider_genesis($1,$2,$3)';
    const claimGenesis = 'SELECT * FROM paper_account_reservation_proof.claim_provider_genesis($1,$2,$3,$4)';
    const ackGenesis = 'SELECT paper_account_reservation_proof.ack_provider_genesis($1,$2,$3,$4,$5,$6,$7) AS applied';
    await owner.query("INSERT INTO paper_dataset_admin_proof.claims(dataset,owner_webid,reservation_id,signed_ticket_sha256,state,completed_at) VALUES ($1,$2,$3,$4,'created',now())",
      [first.input.username,webId,bootstrapScope[0],crypto.randomBytes(32)]);
    await owner.query('INSERT INTO paper_atproto_repo_proof.repos(account_id,did,head_cid,root_cid,rev) VALUES ($1,$2,$3,$4,$5)',[webId,did,head,rootCid,rev]);
    await owner.query('INSERT INTO paper_atproto_repo_proof.blocks(did,cid,block) VALUES ($1,$2,$4),($1,$3,$4)',[did,head,rootCid,Buffer.from([1])]);
    await owner.query("INSERT INTO paper_atproto_repo_proof.native_event_outbox(did,commit_cid,rev,kind) VALUES ($1,$2,$3,'at.commit.v1')",[did,head,rev]);
    await owner.query('INSERT INTO paper_atproto_repo_proof.rdf_projection_jobs(account_id,did,head_cid,root_cid,rev) VALUES ($1,$2,$3,$4,$5)',[webId,did,head,rootCid,rev]);
    assert.equal((await bootstrapReader.query(readGenesis,bootstrapScope)).rowCount,0,'unconsented bootstrap denied');
    const consent=await enrollment.schema.actions.consent.handler({
      meta:{ enrollmentCookie:cookies[0].split(';')[0], enrollmentOrigin:providerId },
      params:{ csrfToken:session.csrfToken, approve:true, selected:[appClientId+'#profile'] }
    });
    assert.equal(consent.state,'consent_recorded');
    assert.equal((await bootstrapReader.query(readGenesis,bootstrapScope)).rows[0].webid,webId);
    assert.equal((await bootstrapReader.query(readGenesis,[crypto.randomUUID(),...bootstrapScope.slice(1)])).rowCount,0);
    await assert.rejects(bootstrapReader.query('SELECT * FROM paper_atproto_repo_proof.blocks'),{code:'42501'});
    const hostedScope = 'SELECT * FROM paper_account_reservation_proof.hosted_genesis_scope($1)';
    assert.equal((await bootstrapReader.query(hostedScope,[did])).rowCount,0);
    const leaseArgs=[...bootstrapScope,head];
    const leases=await Promise.all([projector.query(claimGenesis,leaseArgs),projector.query(claimGenesis,leaseArgs)]);
    assert.equal(leases.reduce((count,result)=>count+result.rowCount,0),1);
    const {lease_owner,lease_epoch}=leases.flatMap(result=>result.rows)[0];
    const ackArgs=[...leaseArgs,lease_owner,lease_epoch,crypto.randomBytes(32)];
    await assert.rejects(projector.query(ackGenesis,ackArgs),{code:'42501'});
    assert.equal((await attestor.query(ackGenesis,[...leaseArgs,crypto.randomUUID(),lease_epoch,ackArgs[6]])).rows[0].applied,false);
    assert.equal((await attestor.query(ackGenesis,ackArgs)).rows[0].applied,true);
    assert.equal((await attestor.query(ackGenesis,ackArgs)).rows[0].applied,false);
    assert.equal((await owner.query('SELECT count(*)::int AS n FROM paper_atproto_authority.consents')).rows[0].n,0);

    const hosted = (await bootstrapReader.query(hostedScope,[did])).rows;
    assert.equal(hosted.length, 1);
    assert.equal(hosted[0].operation_id,admitted.operationId);
    assert.equal(hosted[0].lease_epoch,lease_epoch);
    assert.deepEqual(hosted[0].rdf_digest,ackArgs[6]);
    const sealer = await runtime('paper_provider_genesis_sealer');
    await assert.rejects(sealer.query("UPDATE paper_account_candidate.accounts SET changed_at=clock_timestamp() WHERE account_id=$1",[admitted.accountId]),{code:'42501'});
    await assert.rejects(sealer.query("UPDATE paper_account_candidate.signup_operations SET state='ready' WHERE operation_id=$1",[admitted.operationId]),{code:'42501'});
    const seal = "UPDATE paper_account_candidate.signup_operations SET state='evidence_sealed',generation=generation+1,evidence_digest=$2,evidence_commit_cid=$3,evidence_root_cid=$4,evidence_rev=$5,evidence_fence=$6,evidence_account_generation=2,evidence_sealed_at=clock_timestamp() WHERE operation_id=$1";
    const sealArgs = [admitted.operationId,crypto.randomBytes(32),head,rootCid,rev,lease_epoch];
    await assert.rejects(sealer.query(seal,[...sealArgs.slice(0,-1),Number(lease_epoch)+1]),{code:'42501'});
    assert.equal((await sealer.query(seal,sealArgs)).rowCount,1);
    assert.equal((await owner.query('SELECT state FROM paper_account_candidate.accounts WHERE account_id=$1',[admitted.accountId])).rows[0].state,'provisioning');
    const activator = await runtime('paper_provider_owner_activator');
    const native = await runtime('paper_private_auth_runtime');
    const discover = 'SELECT * FROM paper_account_reservation_proof.provider_owner_scope($1,$2)';
    assert.equal((await bootstrapReader.query(discover,[bootstrapScope[0],webId])).rows[0].operation_id,admitted.operationId);
    assert.equal((await bootstrapReader.query(discover,[crypto.randomUUID(),webId])).rowCount,0);
    const activate = 'SELECT paper_account_reservation_proof.activate_provider_owner($1,$2,$3,$4,$5,$6,$7,$8) AS ok';
    const args = [bootstrapScope[0], admitted.operationId, webId, did, head, rootCid, rev, lease_epoch];
    const ready = 'SELECT paper_private_auth.owner_ready($1,$2,$3) AS ok';
    const ownerArgs = [bootstrapScope[0],webId,first.input.username];
    assert.equal((await activator.query(activate,args)).rows[0].ok,false,'missing private owner');
    await owner.query('INSERT INTO paper_private_auth.accounts(id,data) VALUES($1,$2)',[crypto.randomUUID(),
      {username:first.input.username,webId,signupReservationId:bootstrapScope[0]}]);
    assert.equal((await native.query(ready,ownerArgs)).rows[0].ok,false);
    assert.equal((await activator.query(activate,[...args.slice(0,-1),Number(lease_epoch)+1])).rows[0].ok,false);
    await assert.rejects(native.query(activate,args),{code:'42501'});
    await assert.rejects(activator.query('SELECT * FROM paper_private_auth.accounts'),{code:'42501'});
    const results=await Promise.all([activator.query(activate,args),activator.query(activate,args)]);
    assert.ok(results.every(result=>result.rows[0].ok===true));
    assert.equal((await native.query(ready,ownerArgs)).rows[0].ok,true);
    assert.equal((await native.query(ready,[crypto.randomUUID(),...ownerArgs.slice(1)])).rows[0].ok,false);
    assert.equal((await bootstrapReader.query(readGenesis,bootstrapScope)).rowCount,1);
    assert.equal((await bootstrapReader.query(hostedScope,[did])).rowCount,1);
    const completed=await owner.query('SELECT state,generation FROM paper_account_candidate.accounts WHERE account_id=$1',[admitted.accountId]);
    assert.equal(completed.rows[0].state,'ready');
    assert.equal(Number(completed.rows[0].generation),3,'concurrent activation commits once');
    await owner.query("UPDATE paper_atproto_repo_proof.native_event_outbox SET blocked_at=clock_timestamp() WHERE did=$1",[did]);
    assert.equal((await bootstrapReader.query(hostedScope,[did])).rowCount,0);
    assert.equal((await bootstrapReader.query(readGenesis,bootstrapScope)).rowCount,0);

    const drift = await reserve();
    await owner.query(`GRANT SELECT(webid) ON paper_account_candidate.accounts TO ${logins[2]}`);
    await assert.rejects(admission.admit(drift.request));
    await owner.query(`REVOKE SELECT(webid) ON paper_account_candidate.accounts FROM ${logins[2]}`);
    assert.equal((await owner.query('SELECT count(*)::int AS n FROM paper_account_candidate.accounts')).rows[0].n, 3);
    await owner.query(`GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.canonical_signup_is_fenced(uuid) TO ${logins[2]}`);
    await assert.rejects(admission.admit(drift.request));
    await owner.query(`REVOKE EXECUTE ON FUNCTION paper_account_reservation_proof.canonical_signup_is_fenced(uuid) FROM ${logins[2]}`);
    assert.equal((await owner.query('SELECT count(*)::int AS n FROM paper_account_candidate.accounts')).rows[0].n, 3);
    // Compose the authenticated hosted coordinator message protocol with the
    // REAL existing restricted canonical admission and independent issuer
    // lease. No synthetic ready flag or manual journal row creation.
    const { makeHostedCoordinatorProtocol,createHostedReserveRequest,verifyHostedReserveResponse,
      createHostedConsumeRequest,verifyHostedConsumeResponse } = await import('../candidates/atproto-signed-repo-proof/hosted-coordinator-protocol.mjs');
    const { signScopedDatasetClaim } = await import('../candidates/atproto-signed-repo-proof/dataset-claim-codec.mjs');
    const providerOrigin = 'https://paper.example.org';
    const keys = crypto.generateKeyPairSync('ed25519');
    const secret = crypto.randomBytes(32).toString('base64url');
    const protoOptions = { secret,publicKey:keys.publicKey,providerOrigin };
    // Switch to the hosted SQL scopes only after all prior local tests.
    // The migration explicitly refuses any remaining fixture membership.
    await admin.query('REVOKE paper_account_proof_worker FROM '+logins[0]);
    await admin.query('REVOKE paper_account_proof_issuer FROM '+logins[1]);
    const hostedMigration = await fs.readFile(path.join(__dirname,'../candidates/atproto-signed-repo-proof/pg-hosted-precompletion-role.sql'),'utf8');
    for(const match of hostedMigration.matchAll(/CREATE ROLE ([a-z_]+)/g)){
      if(!(await admin.query('SELECT 1 FROM pg_roles WHERE rolname=$1',[match[1]])).rowCount)createdRoles.push(match[1]);
    }
    await owner.query(hostedMigration);
    const hostedWorker=await runtime('paper_account_precompletion_worker');
    const hostedIssuer=await runtime('paper_account_hosted_issuer');
    for(const pool of [hostedWorker,hostedIssuer]){
      const login=(await pool.query('SELECT session_user AS login')).rows[0].login;
      await owner.query('INSERT INTO paper_account_reservation_proof.hosted_reservation_scopes VALUES($1,$2,$3,100)',[login,providerOrigin+'/provider',appScope]);
    }
    const keyHash=key=>crypto.createHash('sha256').update('activitypods:account-reservation:key:v1\0')
      .update(providerOrigin+'/provider').update('\0').update(appScope).update('\0').update(key).digest();
    const workerAuthority={
      async reserve(m){
        const r=await hostedWorker.query('SELECT * FROM paper_account_reservation_proof.hosted_reserve($1,$2,$3,$4,$5,$6,$7,$8)',
          [providerOrigin+'/provider',m.appClientId,keyHash(m.idempotencyKey),Buffer.from(m.requestFingerprint,'hex'),
            m.username,providerOrigin+'/'+m.username,m.dailyLimit,120]);
        const row=r.rows[0];return {outcome:row.outcome,reservationId:row.reservation_id,fenceToken:row.fence_token};
      },
      async startSideEffects(f){
        return (await hostedWorker.query('SELECT paper_account_reservation_proof.hosted_start_side_effects($1,$2,$3,$4,$5) AS ok',
          [providerOrigin+'/provider',f.appClientId,keyHash(f.idempotencyKey),f.reservationId,f.fenceToken])).rows[0].ok;
      },
      async claimSignup(m){
        return (await hostedWorker.query('SELECT paper_account_reservation_proof.hosted_claim_signup_once($1,$2,$3,$4,$5,$6,$7) AS ok',
          [providerOrigin+'/provider',m.appClientId,keyHash(m.idempotencyKey),Buffer.from(m.requestFingerprint,'hex'),
            m.reservationId,m.username,providerOrigin+'/'+m.username])).rows[0].ok;
      }
    };
    let issued=0;
    const issue=async(f,dataset)=>{
      const lease=(await hostedIssuer.query('SELECT paper_account_reservation_proof.hosted_dataset_claim_lease($1,$2,$3,$4,$5,$6) AS lease',
        [providerOrigin+'/provider',f.appClientId,f.reservationId,f.fenceToken,dataset,providerOrigin+'/'+dataset])).rows[0].lease;
      assert(lease instanceof Date,'issuer MUST observe durable canonical fence before signing');
      issued++;
      const now=Date.now();
      return signScopedDatasetClaim({version:1,issuer:providerOrigin+'/provider',audience:'urn:activitypods:dataset-admin:v1',
        dataset,ownerWebid:providerOrigin+'/'+dataset,reservationId:f.reservationId,nonce:f.reservationId,issuedAtMs:now,
        expiresAtMs:Math.min(now+60000,lease.getTime())},keys.privateKey,providerOrigin);
    };
    const freshGrant=()=>({allowed:true,approvedApp:true,verifiedUser:true,capabilityId:'provider.account.provisioning',
      appClientId,username:'claimtest-'+crypto.randomBytes(6).toString('hex'),idempotencyKey:crypto.randomUUID(),
      requestFingerprint:crypto.randomBytes(32).toString('hex'),dailyLimit:100});
    const requestFor=grant=>createHostedReserveRequest({grant,username:grant.username,appClientId,secret});
    const protocol=makeHostedCoordinatorProtocol({...protoOptions,authority:workerAuthority,issue,admit(){},canonicalAdmission:admission});
    const grant=freshGrant(),request=requestFor(grant);
    const concurrent=await Promise.allSettled([protocol.reserve(request),protocol.reserve(request)]);
    assert.equal(concurrent.filter(x=>x.status==='fulfilled').length,1);
    const receipt=verifyHostedReserveResponse({request,response:concurrent.find(x=>x.status==='fulfilled').value,...protoOptions});
    assert.equal(issued,1);
    const linked=await owner.query(`SELECT r.v4_account_id,r.v4_operation_id,o.state,o.may_have_side_effects,a.username_key
      FROM paper_account_reservation_proof.reservations r JOIN paper_account_candidate.signup_operations o ON o.operation_id=r.v4_operation_id
      JOIN paper_account_candidate.accounts a ON a.account_id=o.account_id WHERE r.reservation_id=$1`,[receipt.admission.reservationId]);
    assert.equal(linked.rowCount,1);
    assert.equal(linked.rows[0].state,'reconciliation_required');assert.equal(linked.rows[0].may_have_side_effects,true);
    assert.equal(linked.rows[0].username_key,grant.username);
    const consume=createHostedConsumeRequest({...receipt,...protoOptions});
    assert.deepEqual(verifyHostedConsumeResponse({request:consume,response:await protocol.consume(consume),...protoOptions}),{admitted:true});
    await assert.rejects(protocol.consume(consume));await assert.rejects(protocol.reserve(request));
    // Observation-only compatibility cannot issue when the real canonical
    // schema is installed, and a failed binder cannot be replayed.
    const noBind=makeHostedCoordinatorProtocol({...protoOptions,authority:workerAuthority,issue,admit(){}});
    await assert.rejects(noBind.reserve(requestFor(freshGrant())));
    const failureGrant=freshGrant(),failureRequest=requestFor(failureGrant);
    const failedBind=makeHostedCoordinatorProtocol({...protoOptions,authority:workerAuthority,issue,admit(){},canonicalAdmission:broken});
    await assert.rejects(failedBind.reserve(failureRequest));await assert.rejects(protocol.reserve(failureRequest));
    assert.equal(issued,1);
    assert.equal((await owner.query('SELECT count(*)::int AS n FROM paper_account_candidate.accounts WHERE username_key=$1',[grant.username])).rows[0].n,1);
    await assert.rejects(hostedWorker.query('SELECT * FROM paper_account_candidate.accounts'),{code:'42501'});
    await assert.rejects(hostedIssuer.query('SELECT * FROM paper_account_candidate.signup_operations'),{code:'42501'});
    console.log('HOSTED_CANONICAL_JOURNAL_HANDOFF: restricted PG18 scopes, journal-before-ticket, one claim, no replay or cross-role access');
    // Retire the raw local canonical roles before activating the function-
    // only hosted adapter. The same ledger and v4 binder are used.
    const atomicMigration=await fs.readFile(path.join(__dirname,'../candidates/atproto-signed-repo-proof/pg-hosted-canonical-signup-admission.sql'),'utf8');
    const migrationClient=await owner.connect();
    try { await assert.rejects(migrationClient.query(atomicMigration), /Local canonical signup writer roles still have members/); }
    finally { try { await migrationClient.query('ROLLBACK'); } finally { migrationClient.release(); } }
    await admin.query('REVOKE paper_account_signup_reserver FROM '+logins[2]);
    await admin.query('REVOKE paper_account_bridge_binder FROM '+logins[3]);
    await owner.query(atomicMigration);
    const {createHostedCanonicalAdmission}=await import('../candidates/atproto-signed-repo-proof/account-reservation-authority.mjs');
    const hmacKey=crypto.randomBytes(32).toString('base64url');
    const scopedAdmission=createHostedCanonicalAdmission({query:(sql,params)=>hostedWorker.query(sql,params),
      admit(){},providerOrigin,appClientId,hmacKey,hmacKeyVersion:1});
    const scopedProtocol=makeHostedCoordinatorProtocol({...protoOptions,authority:workerAuthority,issue,admit(){},canonicalAdmission:scopedAdmission});
    const atomicGrant=freshGrant(),atomicRequest=requestFor(atomicGrant);
    const atomicReply=await scopedProtocol.reserve(atomicRequest);
    const atomicReceipt=verifyHostedReserveResponse({request:atomicRequest,response:atomicReply,...protoOptions});
    const atomicRow=await owner.query(`SELECT r.v4_account_id,r.v4_operation_id,o.state,o.generation,o.may_have_side_effects,a.state AS account_state
      FROM paper_account_reservation_proof.reservations r JOIN paper_account_candidate.signup_operations o ON o.operation_id=r.v4_operation_id
      JOIN paper_account_candidate.accounts a ON a.account_id=o.account_id WHERE r.reservation_id=$1`,[atomicReceipt.admission.reservationId]);
    assert.equal(atomicRow.rowCount,1);
    assert.equal(atomicRow.rows[0].state,'reconciliation_required');
    assert.equal(Number(atomicRow.rows[0].generation),2);
    assert.equal(atomicRow.rows[0].account_state,'reserved');
    assert.equal(atomicRow.rows[0].may_have_side_effects,true);
    await assert.rejects(scopedAdmission.admit(atomicReceipt.admission));
    const atomicConsume=createHostedConsumeRequest({...atomicReceipt,...protoOptions});
    assert.equal(verifyHostedConsumeResponse({request:atomicConsume,response:await scopedProtocol.consume(atomicConsume),...protoOptions}).admitted,true);
    await assert.rejects(scopedProtocol.consume(atomicConsume));
    // A different approved-app hash or unscoped login cannot bind a journal.
    await assert.rejects(scopedAdmission.admit({...atomicReceipt.admission,appScope:'a'.repeat(64)}));
    const atomicSql='SELECT * FROM paper_account_reservation_proof.hosted_admit_canonical_signup($1,$2,$3,$4,$5,$6,$7,$8,$9::smallint,$10,$11)';
    const collision=freshGrant();
    const raw=await workerAuthority.reserve({...collision,appClientId:appScope});
    assert.equal(await workerAuthority.startSideEffects({...raw,appClientId:appScope,idempotencyKey:collision.idempotencyKey}),true);
    const canonicalArgs=[providerOrigin+'/provider',appScope,keyHash(collision.idempotencyKey),Buffer.from(collision.requestFingerprint,'hex'),
      raw.reservationId,appClientId,crypto.randomUUID(),atomicRow.rows[0].v4_operation_id,1,crypto.randomBytes(32),crypto.randomBytes(32)];
    await assert.rejects(hostedIssuer.query(atomicSql,canonicalArgs),{code:'42501'});
    await assert.rejects(hostedWorker.query(atomicSql,[...canonicalArgs.slice(0,5),'https://other.example/app',...canonicalArgs.slice(6)]),{code:'42501'});
    // Duplicate operation UUID after the account INSERT must roll the
    // account and journal back, never leave a half-linked canonical row.
    await assert.rejects(hostedWorker.query(atomicSql,canonicalArgs),{code:'23505'});
    assert.equal((await owner.query('SELECT count(*)::int AS n FROM paper_account_candidate.accounts WHERE account_id=$1',[canonicalArgs[6]])).rows[0].n,0);
    assert.equal((await owner.query('SELECT v4_bound_at IS NULL AS unbound FROM paper_account_reservation_proof.reservations WHERE reservation_id=$1',[raw.reservationId])).rows[0].unbound,true);
    const collisionAdmission={appScope,username:collision.username,idempotencyKey:collision.idempotencyKey,requestFingerprint:collision.requestFingerprint,reservationId:raw.reservationId};
    const workerLogin=(await hostedWorker.query('SELECT session_user AS login')).rows[0].login;
    await owner.query('DELETE FROM paper_account_reservation_proof.hosted_reservation_scopes WHERE login_name=$1',[workerLogin]);
    await assert.rejects(scopedAdmission.admit(collisionAdmission),{code:'42501'});
    assert.equal((await owner.query('SELECT count(*)::int AS n FROM paper_account_candidate.accounts WHERE username_key=$1',[collision.username])).rows[0].n,0);
    await assert.rejects(hostedWorker.query('SELECT * FROM paper_account_candidate.signup_operations'),{code:'42501'});
    await assert.rejects(hostedWorker.query("UPDATE paper_account_candidate.accounts SET state='ready'"),{code:'42501'});
    console.log('HOSTED_CANONICAL_ATOMIC_ADMISSION: scoped function-only role, exact v4 binder, atomic rollback, no fixture credentials, withdrawn scope denied');

    const saved = process.env.NODE_ENV; process.env.NODE_ENV = 'production';
    try { assert.throws(() => createCanonicalCoordinatorAdmission(settings)); await assert.rejects(admission.admit(drift.request)); }
    finally { process.env.NODE_ENV = saved; }
  } finally {
    await Promise.allSettled(pools.map(p => p.end()));
    await owner?.end();
    if (databaseCreated) {
      // release(true) removes clients from pg's pool before their sockets have
      // finished closing. Never force-terminate those sockets during teardown.
      await drainDatabaseConnections(admin, database);
      await admin.query(`DROP DATABASE ${database}`);
    }
    for (const login of logins.reverse()) await admin.query(`DROP ROLE ${login}`);
    for (const role of [...new Set(createdRoles)].reverse()) await admin.query(`DROP ROLE IF EXISTS ${role}`);
    await admin.end();
  }
});


test('local coordinator configuration rejects unsafe files, endpoints and production', async () => {
  const os = require('node:os');
  const { loadCanonicalCoordinator } = await import('../candidates/atproto-signed-repo-proof/canonical-coordinator-config.mjs');
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'paper-coordinator-config-'));
  const filename = path.join(directory, 'private.json');
  const config = { appClientId: 'https://paper.example.org/application',
    reserverDsn: 'postgres://paper_account_reserver_login:disposable@127.0.0.1:5548/atproto_signed_repo_proof_test',
    binderDsn: 'postgres://paper_bridge_binder_login:disposable@127.0.0.1:5548/atproto_signed_repo_proof_test',
    hmacKeyBase64: crypto.randomBytes(32).toString('base64'), hmacKeyVersion: 1 };
  try {
    await fs.writeFile(filename, JSON.stringify(config), { mode: 0o600 });
    const loaded = await loadCanonicalCoordinator(filename); await loaded.close();
    await fs.chmod(filename, 0o644); await assert.rejects(loadCanonicalCoordinator(filename));
    await fs.chmod(filename, 0o600);
    await fs.symlink(filename, path.join(directory, 'link'));
    await assert.rejects(loadCanonicalCoordinator(path.join(directory, 'link')));
    for (const changed of [{ ...config, binderDsn: config.binderDsn + '?options=-crole=admin' },
      { ...config, extra: true }, { ...config, hmacKeyBase64: 'invalid' },
      { ...config, reserverDsn: config.reserverDsn.replace('127.0.0.1', 'other.example') }]) {
      await fs.writeFile(filename, JSON.stringify(changed)); await assert.rejects(loadCanonicalCoordinator(filename));
    }
    await fs.writeFile(filename, 'x'.repeat(16385)); await assert.rejects(loadCanonicalCoordinator(filename));
    await fs.writeFile(filename, JSON.stringify(config));
    const saved = process.env.NODE_ENV; process.env.NODE_ENV = 'production';
    try { await assert.rejects(loadCanonicalCoordinator(filename)); } finally { process.env.NODE_ENV = saved; }
  } finally { await fs.rm(directory, { recursive: true, force: true }); }
});
