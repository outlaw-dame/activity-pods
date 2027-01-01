'use strict';

// Invitation-only signup on the verified hosted-staging provider (utils/provider-invitations.mts,
// services/core/auth.mts): a valid, unexpired, unrevoked, unused invitation is required, each use is reserved
// atomically before the account is created, counted once it exists, and freed when no account was created.
// The atomic scripts run against a real redis-server when one is installed (the concurrency proof), and always
// against an in-process double that applies each script in one synchronous step, as Redis runs a script.
const { test, beforeEach, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
const Module = require('node:module');
const { spawn, spawnSync } = require('node:child_process');
const mode = require('../utils/paper-release-mode.mts').default;
const invitations = require('../utils/provider-invitations.mts');
const { requireWithStubs } = require('./support/require-with-stubs.cjs');

for (const [file, exports] of [
  ['../config/config.js', {
    BASE_URL: 'https://paper-provider-staging.up.railway.app/', FRONTEND_URL: 'https://paper-frontend-staging.up.railway.app/',
    AUTH_ACCOUNTS_DATASET: 'settings', AUTH_RESERVED_USER_NAMES: [], FROM_NAME: 'Paper', FROM_EMAIL: 'noreply@example.invalid'
  }],
  ['../config/transport.js', {}]
]) {
  const filename = require.resolve(file);
  const stub = new Module(filename);
  Object.assign(stub, { filename, loaded: true, exports });
  require.cache[filename] = stub;
}
// The identity provisioning after the account record is created; each test says how it ends.
let provisionOutcome = async () => ({ webId: 'https://paper-provider-staging.up.railway.app/alice', newUser: true });
// The real auth service with that provisioning (an ES module, so its imports are answered by
// tests/support/require-with-stubs.cjs); its other imports are the real modules.
const { AuthService: authService } = requireWithStubs(path.join(__dirname, '../services/core/auth.mts'), {
  'url-join': require('url-join'),
  moleculer: require('moleculer'),
  '@semapps/auth': require('@semapps/auth'),
  '../../lib/birth-date.mts': require('../lib/birth-date.mts'),
  '../../utils/credential-fence.mts': require('../utils/credential-fence.mts'),
  '../../utils/account-signup-rollback-policy.mts': require('../utils/account-signup-rollback-policy.mts'),
  '../../utils/jwt-key-dir.mts': require('../utils/jwt-key-dir.mts'),
  '../../utils/login-of-identity.mts': require('../utils/login-of-identity.mts'),
  '../utils/atproto-account-coordinator-client.mts': require('../services/utils/atproto-account-coordinator-client.mts'),
  '../utils/signup-identity-provisioning.mts': { provisionSignupIdentity: (...args) => provisionOutcome(...args) },
  '../utils/fast-container-wait.mts': require('../services/utils/fast-container-wait.mts'),
  '../../utils/paper-release-mode.mts': mode,
  '../../utils/provider-invitations.mts': invitations,
  '../../utils/mail-language.mts': require('../utils/mail-language.mts'),
  '../../utils/mail-texts.mts': require('../utils/mail-texts.mts'),
  '../../utils/password-reset.mts': require('../utils/password-reset.mts'),
  '../../config/config.js': require('../config/config.js'),
  '../../config/transport.js': require('../config/transport.js')
});

// ── Redis: an in-process double, and a real server when one is installed ──────────────────────────────────────────
class ScriptRedis {
  constructor() { this.strings = new Map(); this.sets = new Map(); this.evals = 0; }
  async eval(script, numKeys, ...args) {
    this.evals += 1;
    const keys = args.slice(0, numKeys).map(String);
    const argv = args.slice(numKeys).map(String);
    const set = key => { if (!this.sets.has(key)) this.sets.set(key, new Set()); return this.sets.get(key); };
    if (script === invitations.RESERVE_SCRIPT) {
      const used = Number(this.strings.get(keys[0]) || 0);
      if (used + set(keys[1]).size >= Number(argv[0])) return 0;
      set(keys[1]).add(argv[1]);
      return 1;
    }
    if (script === invitations.COMMIT_SCRIPT) {
      if (!set(keys[1]).delete(argv[0])) return 0;
      this.strings.set(keys[0], String(Number(this.strings.get(keys[0]) || 0) + 1));
      return 1;
    }
    if (script === invitations.RELEASE_SCRIPT) return set(keys[0]).delete(argv[0]) ? 1 : 0;
    throw new Error('unexpected script');
  }
  dump() {
    return JSON.stringify([[...this.strings], [...this.sets].map(([key, value]) => [key, [...value]])]);
  }
}

const redisServerPath = spawnSync('sh', ['-c', 'command -v redis-server'], { encoding: 'utf8' }).stdout.trim();
let redisServer;
let realRedis;
async function freePort() {
  return new Promise(resolve => {
    const server = net.createServer();
    server.listen(0, '127.0.0.1', () => { const { port } = server.address(); server.close(() => resolve(port)); });
  });
}
async function startRealRedis() {
  if (!redisServerPath) return null;
  const port = await freePort();
  redisServer = spawn(redisServerPath, ['--port', String(port), '--bind', '127.0.0.1', '--save', '', '--appendonly', 'no'],
    { stdio: 'ignore' });
  const Redis = require('ioredis');
  const client = new Redis({ host: '127.0.0.1', port, lazyConnect: true, maxRetriesPerRequest: 1,
    retryStrategy: times => (times > 50 ? null : 50) });
  for (let attempt = 0; attempt < 100; attempt += 1) {
    try { await client.connect(); break; } catch { await new Promise(resolve => setTimeout(resolve, 50)); }
  }
  if (client.status !== 'ready') { client.disconnect(); redisServer.kill(); return null; }
  return client;
}
async function realDump(client) {
  const keys = await client.keys('*');
  const out = [];
  for (const key of keys.sort()) {
    const type = await client.type(key);
    out.push([key, type === 'set' ? await client.smembers(key) : await client.get(key)]);
  }
  return JSON.stringify(out);
}

// ── Invitations as the dashboard stores them ──────────────────────────────────────────────────────────────────────
const CODE = 'c0ffee'.repeat(6) + 'beef';
const OTHER_CODE = 'deadbeef'.repeat(5);
const id = () => crypto.randomBytes(13).toString('hex').toUpperCase().slice(0, 26);
function invitation(overrides = {}) {
  return { id: id(), maxUses: 1, expiresAt: null, revoked: false, ...overrides };
}
function redeemer(redis, table, now) {
  return invitations.createInvitationRedeemer({
    redis: () => redis,
    lookup: async code => (Object.hasOwn(table, code) ? table[code] : null),
    ...(now ? { now } : {})
  });
}
const refusedWith = type => error => error.type === type && !String(error.message).includes(CODE) &&
  !JSON.stringify(error.data || {}).includes(CODE);

// ── The hosted-staging provider, as the gates test builds it ──────────────────────────────────────────────────────
const PROJECT = '93161ec9-89dc-49a2-82a4-45220f357245';
const ENVIRONMENT = 'ec8fdfe3-31f3-4a77-8ef7-f9c7caa847df';
const HANDLE_DOMAIN = 'staging.paper.example.org';
const origins = {
  provider: 'https://paper-provider-staging.up.railway.app',
  frontend: 'https://paper-frontend-staging.up.railway.app',
  callback: 'https://paper-callback-staging.up.railway.app',
  plc: 'https://plc.directory',
  handleDomain: HANDLE_DOMAIN
};
const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
const spki = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'paper-invitations-'));
const savedEnv = { ...process.env };
function setEnv(values) {
  for (const key of Object.keys(process.env)) delete process.env[key];
  Object.assign(process.env, { PATH: savedEnv.PATH }, values);
  mode._resetForTests({ trustedKeys: [spki] });
}
function hostedProvider() {
  const now = Math.floor(Date.now() / 1000);
  const bytes = Buffer.from(JSON.stringify({
    v: 1, mode: 'hosted-staging', railwayProjectId: PROJECT, railwayEnvironmentId: ENVIRONMENT, origins,
    postgres: { host: 'postgres.railway.internal', database: 'paper' }, fuseki: 'http://fuseki.railway.internal:3030',
    notBefore: now - 120, expiresAt: now + 3600
  }));
  const file = path.join(directory, crypto.randomUUID() + '.json');
  fs.writeFileSync(file, JSON.stringify({ payload: bytes.toString('base64url'),
    signature: crypto.sign(null, bytes, privateKey).toString('base64url') }), { mode: 0o600 });
  setEnv({
    NODE_ENV: 'production', PAPER_RELEASE_MODE: 'hosted-staging', PAPER_STAGING_AUTHORIZATION_FILE: file,
    RAILWAY_PROJECT_ID: PROJECT, RAILWAY_ENVIRONMENT_ID: ENVIRONMENT,
    SEMAPPS_HOME_URL: origins.provider + '/', SEMAPPS_FRONTEND_URL: origins.frontend + '/',
    APODS_ATPROTO_HANDLE_DOMAIN: HANDLE_DOMAIN,
    SEMAPPS_SPARQL_ENDPOINT: 'http://fuseki.railway.internal:3030/', SEMAPPS_JENA_PASSWORD: 'provider-admin-password'
  });
}

/**
 * The real /auth/signup action with every RPC recorded. `table` maps codes to invitations (the dashboard store),
 * `gate` (optional) holds the signup at username moderation until it resolves.
 */
function signupHarness({ redis, table, accountLeft = async () => false }) {
  const calls = [];
  const logs = [];
  const service = {
    invitationRedis: () => redis,
    logger: { info: m => logs.push(m), warn: m => logs.push(m), error: m => logs.push(m) },
    pickAccountData: rest => rest,
    settings: { atproto: {} }
  };
  async function signup(params, { gate } = {}) {
    const ctx = {
      params: { username: 'alice', email: 'alice@example.invalid', password: 'DisposableOnlyPassword123', birthDate: '1990-05-17', ...params },
      meta: {},
      async call(action, callParams) {
        calls.push([action, callParams]);
        switch (action) {
          case 'user-settings-api.resolveInvitationForSignup':
            return Object.hasOwn(table, callParams.code) ? table[callParams.code] : null;
          case 'user-settings-api.recordInvitationUse':
            return { recorded: true };
          case 'user-settings-api.keepSignupBirthDate':
            return { kept: true };
          case 'username-moderation.assertSafe':
            if (gate) await gate;
            return {};
          case 'dataset-provisioning.ensureSecureDataset':
            return {};
          case 'triplestore.dataset.exist':
            return true;
          case 'auth.account.create':
            return { '@id': 'urn:account:alice', ...callParams };
          // After a failed signup: whether its account is still stored (a failed rollback leaves it).
          case 'auth.account.usernameExists':
            return accountLeft(callParams.username);
          default:
            throw new Error('unexpected call ' + action);
        }
      },
      emit() {}
    };
    try {
      return { result: await authService.actions.signup.call(service, ctx) };
    } catch (error) {
      return { error };
    }
  }
  return { signup, calls, logs };
}

beforeEach(() => {
  setEnv({ NODE_ENV: 'test' });
  provisionOutcome = async () => ({ webId: 'https://paper-provider-staging.up.railway.app/alice', newUser: true });
});
after(async () => {
  setEnv(savedEnv);
  mode._resetForTests();
  fs.rmSync(directory, { recursive: true, force: true });
  if (realRedis) await realRedis.quit().catch(() => realRedis.disconnect());
  redisServer?.kill();
});

// ── The redeemer ──────────────────────────────────────────────────────────────────────────────────────────────────
for (const backend of ['in-process', 'redis-server']) {
  const makeRedis = async t => {
    if (backend === 'in-process') return new ScriptRedis();
    realRedis ??= await startRealRedis();
    if (!realRedis) { t.skip('redis-server is not installed'); return null; }
    return realRedis;
  };

  test(`[${backend}] a missing, malformed, unknown, revoked or expired code is refused and changes nothing`, async t => {
    const redis = await makeRedis(t);
    if (!redis) return;
    const now = Date.parse('2026-12-11T12:00:00Z');
    const table = {
      [CODE]: invitation({ revoked: true }),
      [OTHER_CODE]: invitation({ expiresAt: '2026-12-11T12:00:00.000Z' }),
      ['f'.repeat(40)]: invitation({ expiresAt: 'not a date' })
    };
    const before = backend === 'in-process' ? redis.dump() : await realDump(redis);
    const r = redeemer(redis, table, () => now);
    for (const code of [undefined, null, '']) await assert.rejects(r.reserve(code), refusedWith('SIGNUP_INVITATION_REQUIRED'));
    for (const code of ['short', 42, { code: CODE }, CODE + ' ', 'https://example.org/' + CODE, '0'.repeat(129)]) {
      await assert.rejects(r.reserve(code), refusedWith('SIGNUP_INVITATION_INVALID'));
    }
    for (const code of [CODE, OTHER_CODE, 'f'.repeat(40), 'e'.repeat(40)]) {
      await assert.rejects(r.reserve(code), refusedWith('SIGNUP_INVITATION_INVALID'));
    }
    assert.equal(backend === 'in-process' ? redis.dump() : await realDump(redis), before);
    // An invitation expiring later is accepted.
    table[OTHER_CODE] = invitation({ expiresAt: '2026-12-11T12:00:01.000Z' });
    assert.ok((await r.reserve(OTHER_CODE)).reservationId);
    // A store that cannot be read is not a refusal of the code.
    const broken = invitations.createInvitationRedeemer({ redis: () => redis, lookup: async () => { throw new Error('down'); } });
    await assert.rejects(broken.reserve(CODE), refusedWith('SIGNUP_INVITATION_UNAVAILABLE'));
    const noRedis = invitations.createInvitationRedeemer({
      redis: () => ({ eval: async () => { throw new Error('down'); } }), lookup: async () => invitation()
    });
    await assert.rejects(noRedis.reserve(CODE), refusedWith('SIGNUP_INVITATION_UNAVAILABLE'));
  });

  test(`[${backend}] concurrent signups with one invitation: exactly as many pass as it admits`, async t => {
    const redis = await makeRedis(t);
    if (!redis) return;
    for (const maxUses of [1, 3, null]) {
      const table = { [CODE]: invitation({ maxUses }) };
      const r = redeemer(redis, table);
      const outcomes = await Promise.allSettled(Array.from({ length: 40 }, () => r.reserve(CODE)));
      const admitted = outcomes.filter(o => o.status === 'fulfilled');
      // An invitation without a limit admits one account.
      assert.equal(admitted.length, maxUses ?? 1, `maxUses ${maxUses}`);
      assert.ok(outcomes.filter(o => o.status === 'rejected')
        .every(o => refusedWith('SIGNUP_INVITATION_INVALID')(o.reason)));
      // Committing them all, concurrently and twice each, counts each use once and admits nobody else.
      const commits = await Promise.all(admitted.flatMap(o => [r.commit(o.value), r.commit(o.value)]));
      assert.equal(commits.filter(Boolean).length, admitted.length);
      await assert.rejects(r.reserve(CODE), refusedWith('SIGNUP_INVITATION_INVALID'));
      // A late release of a counted use frees nothing.
      assert.equal(await r.release(admitted[0].value), false);
      await assert.rejects(r.reserve(CODE), refusedWith('SIGNUP_INVITATION_INVALID'));
    }
  });

  test(`[${backend}] a released use is free again; an unsettled one keeps counting`, async t => {
    const redis = await makeRedis(t);
    if (!redis) return;
    const table = { [CODE]: invitation() };
    const r = redeemer(redis, table);
    const first = await r.reserve(CODE);
    // While the first signup runs, nobody else passes: there is no window between check and use.
    await assert.rejects(r.reserve(CODE), refusedWith('SIGNUP_INVITATION_INVALID'));
    assert.equal(await r.release(first), true);
    assert.equal(await r.release(first), false);
    const second = await r.reserve(CODE);
    assert.equal(await r.commit(second), true);
    await assert.rejects(r.reserve(CODE), refusedWith('SIGNUP_INVITATION_INVALID'));
    // The code itself is never written to Redis: keys and values name the invitation by its id.
    const dump = backend === 'in-process' ? redis.dump() : await realDump(redis);
    assert.ok(!dump.includes(CODE));
    assert.ok(dump.includes(table[CODE].id));
  });
}

// ── /auth/signup on the hosted-staging provider ───────────────────────────────────────────────────────────────────
test('a refused code is logged with its reason and length, never the code', async () => {
  const redis = new ScriptRedis();
  const used = invitation({ maxUses: 1 });
  const table = { [CODE]: invitation({ revoked: true }), [OTHER_CODE]: used, ['a'.repeat(40)]: invitation() };
  const seen = [];
  const r = invitations.createInvitationRedeemer({
    redis: () => redis,
    lookup: async code => (Object.hasOwn(table, code) ? table[code] : null),
    onRefused: (reason, details) => seen.push([reason, details])
  });
  await assert.rejects(r.reserve('Abcd-efgh-ijkl!'), refusedWith('SIGNUP_INVITATION_INVALID'));
  await assert.rejects(r.reserve('e'.repeat(40)), refusedWith('SIGNUP_INVITATION_INVALID'));
  await assert.rejects(r.reserve(CODE), refusedWith('SIGNUP_INVITATION_INVALID'));
  assert.ok((await r.reserve(OTHER_CODE)).reservationId);
  await assert.rejects(r.reserve(OTHER_CODE), refusedWith('SIGNUP_INVITATION_INVALID'));
  await assert.rejects(r.reserve(''), refusedWith('SIGNUP_INVITATION_REQUIRED'));
  await assert.rejects(r.reserve('01KCAB2ZJ8Q4N7XW3V5T6R9M0P'), refusedWith('SIGNUP_INVITATION_INVALID'));
  assert.deepEqual(seen.map(([reason]) => reason), ['malformed', 'unknown', 'revoked-or-expired', 'used-up', 'invitation-id-not-code']);
  assert.deepEqual(seen[4][1], { length: 26 });
  assert.deepEqual(seen[0][1], { length: 15 });
  assert.equal(seen[3][1].invitationId, used.id);
  assert.ok(!JSON.stringify(seen).includes(CODE) && !JSON.stringify(seen).includes(OTHER_CODE));
  // A logger that throws never changes the answer.
  const loud = invitations.createInvitationRedeemer({ redis: () => redis, lookup: async () => null, onRefused: () => { throw new Error('x'); } });
  await assert.rejects(loud.reserve('b'.repeat(40)), refusedWith('SIGNUP_INVITATION_INVALID'));
});

test('hosted staging: /auth/signup requires an invitation before any call', async () => {
  hostedProvider();
  assert.equal(invitations.invitationRequired(), true);
  const redis = new ScriptRedis();
  const { signup, calls } = signupHarness({ redis, table: { [CODE]: invitation() } });
  for (const params of [{}, { invitationCode: '' }, { invitationCode: null }]) {
    const { error } = await signup(params);
    assert.ok(refusedWith('SIGNUP_INVITATION_REQUIRED')(error), String(error));
  }
  assert.deepEqual(calls, []);
  assert.equal(redis.evals, 0);
});

test('hosted staging: a signup admitted by the release gate still needs an invitation if the authorization lapses', async t => {
  hostedProvider();
  // The release gate reads the authorization and admits the signup; the authorization then lapses (it expires or is
  // withdrawn) before the invitation check reads it again.
  t.mock.method(mode, 'isHostedStagingProvider', () => false);
  assert.equal(mode.providerSignupReleased(), true);
  assert.equal(invitations.invitationRequired(), false);
  const redis = new ScriptRedis();
  const { signup, calls } = signupHarness({ redis, table: { [CODE]: invitation() } });
  const { error } = await signup({});
  assert.ok(refusedWith('SIGNUP_INVITATION_REQUIRED')(error), String(error));
  assert.deepEqual(calls, []);
});

test('hosted staging: a signup that creates the account uses the invitation exactly once', async () => {
  hostedProvider();
  const redis = new ScriptRedis();
  const table = { [CODE]: invitation() };
  const { signup, calls, logs } = signupHarness({ redis, table });
  const { result, error } = await signup({ invitationCode: CODE });
  assert.equal(error, undefined);
  assert.equal(result.newUser, true);
  // The code never becomes account data and is never logged.
  const created = calls.find(([action]) => action === 'auth.account.create')[1];
  assert.equal(Object.hasOwn(created, 'invitationCode'), false);
  assert.ok(!JSON.stringify(created).includes(CODE));
  assert.ok(!logs.join('\n').includes(CODE));
  assert.deepEqual(calls.find(([action]) => action === 'user-settings-api.recordInvitationUse')[1], { id: table[CODE].id });
  // The second signup with the same code is refused before moderation.
  const before = calls.length;
  const again = await signup({ invitationCode: CODE, username: 'bob' });
  assert.ok(refusedWith('SIGNUP_INVITATION_INVALID')(again.error));
  assert.deepEqual(calls.slice(before).map(([action]) => action), ['user-settings-api.resolveInvitationForSignup']);
});

test('hosted staging: a signup that fails before the account exists does not use the invitation', async () => {
  hostedProvider();
  const redis = new ScriptRedis();
  const table = { [CODE]: invitation() };
  const { signup } = signupHarness({ redis, table });
  // Identity provisioning fails and the account is removed again.
  provisionOutcome = async () => { throw Object.assign(new Error('provisioning failed'), { type: 'ACCOUNT_PROVISIONING_FAILED' }); };
  assert.equal((await signup({ invitationCode: CODE })).error.type, 'ACCOUNT_PROVISIONING_FAILED');
  // The code still admits one account.
  provisionOutcome = async () => ({ webId: 'https://paper-provider-staging.up.railway.app/alice', newUser: true });
  assert.equal((await signup({ invitationCode: CODE })).error, undefined);
  assert.ok(refusedWith('SIGNUP_INVITATION_INVALID')((await signup({ invitationCode: CODE })).error));
});

test('hosted staging: a failed signup whose account could not be removed uses the invitation', async () => {
  hostedProvider();
  for (const accountLeft of [async () => true, async () => { throw new Error('store unavailable'); }]) {
    const redis = new ScriptRedis();
    const { signup, calls } = signupHarness({ redis, table: { [CODE]: invitation() }, accountLeft });
    // Identity provisioning fails and removing the account fails too: the account record stays.
    provisionOutcome = async () => { throw new Error('account removal failed'); };
    assert.equal((await signup({ invitationCode: CODE })).error.message, 'account removal failed');
    assert.deepEqual(calls.filter(([action]) => action === 'auth.account.usernameExists'),
      [['auth.account.usernameExists', { username: 'alice' }]]);
    provisionOutcome = async () => ({ webId: 'https://paper-provider-staging.up.railway.app/bob', newUser: true });
    assert.ok(refusedWith('SIGNUP_INVITATION_INVALID')((await signup({ invitationCode: CODE, username: 'bob' })).error));
  }
});

test('hosted staging: a failed signup whose account is kept for reconciliation uses the invitation', async () => {
  hostedProvider();
  const redis = new ScriptRedis();
  const { signup } = signupHarness({ redis, table: { [CODE]: invitation() } });
  provisionOutcome = async () => {
    throw Object.assign(new Error('kept'), { type: 'ACCOUNT_IDENTITY_RECONCILIATION_REQUIRED' });
  };
  assert.equal((await signup({ invitationCode: CODE })).error.type, 'ACCOUNT_IDENTITY_RECONCILIATION_REQUIRED');
  provisionOutcome = async () => ({ webId: 'https://paper-provider-staging.up.railway.app/bob', newUser: true });
  assert.ok(refusedWith('SIGNUP_INVITATION_INVALID')((await signup({ invitationCode: CODE, username: 'bob' })).error));
});

test('hosted staging: two concurrent signups with one invitation never both pass', async () => {
  hostedProvider();
  const redis = new ScriptRedis();
  const { signup, calls } = signupHarness({ redis, table: { [CODE]: invitation() } });
  let open;
  const gate = new Promise(resolve => { open = resolve; });
  const first = signup({ invitationCode: CODE }, { gate });
  const second = signup({ invitationCode: CODE, username: 'bob' }, { gate });
  await new Promise(resolve => setImmediate(resolve));
  open();
  const outcomes = await Promise.all([first, second]);
  assert.equal(outcomes.filter(o => !o.error).length, 1);
  assert.ok(refusedWith('SIGNUP_INVITATION_INVALID')(outcomes.find(o => o.error).error));
  assert.equal(calls.filter(([action]) => action === 'auth.account.create').length, 1);
});

test('hosted staging: revoked and expired invitations are refused', async () => {
  hostedProvider();
  for (const entry of [invitation({ revoked: true }), invitation({ expiresAt: '2020-01-01T00:00:00.000Z' })]) {
    const { signup, calls } = signupHarness({ redis: new ScriptRedis(), table: { [CODE]: entry } });
    assert.ok(refusedWith('SIGNUP_INVITATION_INVALID')((await signup({ invitationCode: CODE })).error));
    assert.deepEqual(calls.map(([action]) => action), ['user-settings-api.resolveInvitationForSignup']);
  }
});

test('outside hosted staging an invitation is not required, and a given code is never account data', async () => {
  for (const env of [{ NODE_ENV: 'test' }, { NODE_ENV: 'development' }, {}]) {
    setEnv(env);
    assert.equal(invitations.invitationRequired(), false);
    const redis = new ScriptRedis();
    const { signup, calls } = signupHarness({ redis, table: {} });
    for (const params of [{}, { invitationCode: CODE }]) {
      assert.equal((await signup(params)).error, undefined);
    }
    assert.equal(redis.evals, 0);
    assert.ok(calls.every(([action]) => action !== 'user-settings-api.resolveInvitationForSignup' && action !== 'user-settings-api.recordInvitationUse'));
    assert.ok(calls.filter(([action]) => action === 'auth.account.create')
      .every(([, params]) => !Object.hasOwn(params, 'invitationCode')));
  }
});

test('hosted staging: a signup needs the birth date of someone 13 or over, before its invitation is used', async () => {
  hostedProvider();
  const redis = new ScriptRedis();
  const { signup, calls, logs } = signupHarness({ redis, table: { [CODE]: invitation() } });
  const now = new Date();
  const born = (years, days = 0) => new Date(Date.UTC(now.getUTCFullYear() - years, now.getUTCMonth(), now.getUTCDate() + days)).toISOString().slice(0, 10);
  for (const birthDate of [undefined, '', '2001-02-30', 'yesterday', born(-1), 19900517]) {
    assert.equal((await signup({ invitationCode: CODE, birthDate })).error.type, 'SIGNUP_BIRTH_DATE_REQUIRED');
  }
  assert.equal((await signup({ invitationCode: CODE, birthDate: born(13, 1) })).error.type, 'SIGNUP_UNDER_AGE');
  assert.deepEqual([calls.length, redis.evals], [0, 0]);
  const birthDate = born(14);
  assert.equal((await signup({ invitationCode: CODE, birthDate })).error, undefined);
  const withDate = calls.filter(([, params]) => JSON.stringify(params ?? {}).includes(birthDate));
  assert.deepEqual(withDate, [['user-settings-api.keepSignupBirthDate', { webId: 'https://paper-provider-staging.up.railway.app/alice', birthDate }]]);
  assert.ok(logs.every(line => !line.includes(birthDate)));
});

test('outside production a birth date is optional, but someone under 13 is still refused', async () => {
  setEnv({ NODE_ENV: 'test' });
  const { signup, calls } = signupHarness({ redis: new ScriptRedis(), table: {} });
  assert.equal((await signup({ birthDate: undefined })).error, undefined);
  assert.ok(calls.every(([action]) => action !== 'user-settings-api.keepSignupBirthDate'));
  assert.equal((await signup({ birthDate: `${new Date().getUTCFullYear() - 5}-01-01` })).error.type, 'SIGNUP_UNDER_AGE');
});

test('NodeInfo tells the signup form when an invitation is required', async () => {
  const { ServiceBroker } = require('moleculer');
  const { default: nodeinfo } = await import('../services/nodeinfo.mts');
  async function schema() {
    const broker = new ServiceBroker({ logger: false });
    broker.createService({ name: 'api', actions: { addRoute() {} } });
    broker.createService({ mixins: [nodeinfo], actions: { getUsersCount: () => ({ total: 0 }) } });
    await broker.start();
    try { return await broker.call('nodeinfo.getSchema'); } finally { await broker.stop(); }
  }
  hostedProvider();
  let answer = await schema();
  assert.equal(answer.openRegistrations, true);
  assert.equal(answer.metadata.invitationRequired, true);
  assert.equal(answer.metadata.birthDateRequired, true);
  assert.equal(answer.metadata.frontend_url, 'https://paper-frontend-staging.up.railway.app/');
  setEnv({ NODE_ENV: 'production' });
  answer = await schema();
  assert.deepEqual([answer.openRegistrations, answer.metadata.invitationRequired], [false, false]);
  setEnv({ NODE_ENV: 'test' });
  answer = await schema();
  assert.deepEqual([answer.openRegistrations, answer.metadata.invitationRequired, answer.metadata.birthDateRequired], [true, false, false]);
});

test('the dashboard store answers an invitation by its code without ever returning the code', async () => {
  const { default: settingsApi } = await import('../services/dashboard/user-settings-api.service.mts');
  const stored = [
    { id: '01JFAKEINVITATION000000001', token: CODE, maxUses: 2, uses: 0, expiresAt: '2030-01-01T00:00:00.000Z',
      note: null, revoked: false, createdAt: '2026-12-01T00:00:00.000Z', createdBy: 'x' },
    { id: '01JFAKEINVITATION000000002', token: OTHER_CODE, maxUses: null, uses: 0, expiresAt: null,
      note: null, revoked: true, createdAt: '2026-12-01T00:00:00.000Z', createdBy: 'x' }
  ];
  const self = { _invitations: stored };
  const resolve = code => settingsApi.actions.resolveInvitationForSignup.handler.call(self, { params: { code } });
  assert.deepEqual(resolve(CODE),
    { id: '01JFAKEINVITATION000000001', maxUses: 2, expiresAt: '2030-01-01T00:00:00.000Z', revoked: false });
  assert.deepEqual(resolve(OTHER_CODE), { id: '01JFAKEINVITATION000000002', maxUses: null, expiresAt: null, revoked: true });
  assert.equal(resolve('e'.repeat(40)), null);
  assert.ok(!JSON.stringify(resolve(CODE)).includes(CODE));
  // Neither action is published on an HTTP route.
  const source = fs.readFileSync(path.join(__dirname, '../services/dashboard/user-settings-api.service.mts'), 'utf8');
  assert.ok(!/['"][A-Z]+ [^'"]*['"]:\s*'user-settings-api\.(resolveInvitationForSignup|recordInvitationUse)'/.test(source));
  assert.equal(settingsApi.actions.resolveInvitationForSignup.visibility, 'public');
});

test('the operator creates the first invitation only on hosted staging, only by a top-level call', async () => {
  const { default: settingsApi } = await import('../services/dashboard/user-settings-api.service.mts');
  const self = () => ({ _invitations: [], addInvitation: settingsApi.methods.addInvitation,
    saveProviderData: async () => {}, recordAuditEvent() {} });
  const create = (svc, ctx) => settingsApi.actions.createInvitationForOperator.handler.call(svc, ctx);
  const operatorCall = params => ({ caller: null, level: 1, meta: {}, params });
  hostedProvider();
  const svc = self();
  const { data } = await create(svc, operatorCall({ note: 'first' }));
  assert.equal(data.maxUses, 1);
  assert.match(data.token, /^[0-9a-f]{40}$/);
  assert.equal(data.createdBy, 'operator');
  assert.deepEqual(svc._invitations, [data]);
  // The new code admits exactly one signup.
  const r = redeemer(new ScriptRedis(), { [data.token]: { id: data.id, maxUses: data.maxUses, expiresAt: null, revoked: false } });
  await r.commit(await r.reserve(data.token));
  await assert.rejects(r.reserve(data.token), refusedWith('SIGNUP_INVITATION_INVALID'));
  // Not a top-level call (another service, the API gateway, request state): refused.
  for (const ctx of [{ ...operatorCall({}), caller: 'api', level: 2 }, { ...operatorCall({}), level: 2 },
    { ...operatorCall({}), meta: { $headers: {} } }, { ...operatorCall({}), meta: { webId: 'x' } }]) {
    await assert.rejects(create(self(), ctx), e => e.type === 'PLC_TOMBSTONE_OPERATOR_ONLY' || e.code === 403);
  }
  // Anywhere but on hosted staging: refused.
  for (const env of [{ NODE_ENV: 'test' }, { NODE_ENV: 'production' }]) {
    setEnv(env);
    await assert.rejects(create(self(), operatorCall({})), e => e.type === 'SIGNUP_INVITATION_NOT_RELEASED');
  }
  assert.equal(settingsApi.actions.createInvitationForOperator.visibility, 'public');
  // The dashboard's own invitations also default to one account.
  const dashboard = self();
  const created = await settingsApi.actions.createInvitation.call(
    { ...dashboard, requireWebId: () => 'https://p/owner', requireProvider() {} }, { params: { note: 'x' } });
  assert.equal(created.data.maxUses, 1);
});

test('the operator invitation script prints the code once and refuses bad arguments', async () => {
  const script = await import('../scripts/staging/create-staging-invitation.mjs');
  const sink = () => { const chunks = []; return { write: c => chunks.push(String(c)), text: () => chunks.join('') }; };
  const calls = [];
  const call = async params => { calls.push(params); return { data: { id: 'X', token: CODE, maxUses: params.maxUses ?? 1, expiresAt: null } }; };
  const out = sink();
  const err = sink();
  assert.equal(await script.main(['--max-uses', '2', '--note', 'beta'], { call, out, err }), 0);
  assert.deepEqual(calls.pop(), { maxUses: 2, note: 'beta' });
  assert.equal(out.text(), CODE + '\n');
  assert.ok(!err.text().includes(CODE));
  // The operator is told which line is the code, and that the id is not it.
  assert.match(err.text(), /Invitation code \(40 characters\)\. Paste this line into the signup form/);
  assert.match(err.text(), /which is not the code/);
  for (const argv of [['--max-uses'], ['--max-uses', '0'], ['--max-uses', '1001'], ['--max-uses', '1.5'],
    ['--expires-at', 'soon'], ['--token', 'x'], ['--note', 'a', '--note', 'b']]) {
    assert.equal(await script.main(argv, { call, out: sink(), err: sink() }), 2, argv.join(' '));
  }
  assert.deepEqual(calls, []);
  assert.equal(await script.main([], { call: async () => { throw Object.assign(new Error('x'), { type: 'SIGNUP_INVITATION_NOT_RELEASED' }); },
    out: sink(), err: sink() }), 2);
});
