'use strict';

// Retiring hosted-staging did:plc identities before a staging wipe (lib/atproto-staging-did-retirement.mts, the
// atproto-staging-did-retirement service, signing.signAtprotoPlcTombstone, scripts/staging/retire-staging-dids.mjs).
//
// Everything runs on a real Moleculer broker, so the caller and call level the gates read are Moleculer's own, and
// against the local PLC directory stand-in (tests/support/plc-directory-stand-in.mjs), which applies the reference
// implementation's rules (@did-plc/lib). Nothing is ever sent to the public PLC directory: the directory URL is the
// stand-in's, and fetch refuses plc.directory for the whole test.
const { test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { ServiceBroker } = require('moleculer');

const realFetch = globalThis.fetch;
globalThis.fetch = (input, init) => {
  const url = new URL(typeof input === 'string' ? input : input.url);
  if (url.hostname === 'plc.directory' || url.hostname.endsWith('.plc.directory')) {
    throw new Error('Tests never contact the public PLC directory');
  }
  return realFetch(input, init);
};

const TOKEN = 'd'.repeat(64);
const PDS = 'https://pds.staging.paper.example.org';
const savedEnv = { ...process.env };

let directory;
let directoryUrl;
let m;

class MemoryRedis {
  constructor() { this.values = new Map(); }
  async get(key) { return this.values.has(key) ? this.values.get(key) : null; }
  async set(key, value, ...args) {
    if (args.includes('NX') && this.values.has(key)) return null;
    this.values.set(key, value);
    return 'OK';
  }
  async del(...keys) { let n = 0; for (const key of keys) if (this.values.delete(key)) n += 1; return n; }
  async scan(_cursor, _match, pattern) {
    const re = new RegExp(`^${pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`);
    return ['0', [...this.values.keys()].filter(key => re.test(key))];
  }
  async exists(...keys) { return keys.filter(key => this.values.has(key)).length; }
  async pexpire(key) { return this.values.has(key) ? 1 : 0; }
  async incr(key) { const value = Number(this.values.get(key) || 0) + 1; this.values.set(key, String(value)); return value; }
}

function makeKey() {
  const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
  const jwk = pair.privateKey.export({ format: 'jwk' });
  const uncompressed = Buffer.concat([Buffer.from([0x04]), Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')]);
  return {
    privateKeyPem: pair.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    publicKeyPem: pair.publicKey.export({ type: 'spki', format: 'pem' }),
    privateKeyBytes: Buffer.from(jwk.d, 'base64url'),
    didKey: m.atprotoCrypto.formatDidKey('ES256K', uncompressed)
  };
}

async function audit(did) {
  return (await realFetch(`${directoryUrl}/${did}/log/audit`)).json();
}

/**
 * A provider: accounts with bindings and key fixtures, and the real signing, PLC builder, PLC submitter and
 * retirement services on one broker.
 */
async function makeProvider({ published = false } = {}) {
  // published: the two actions as if someone had published them to the API gateway by mistake.
  const publish = (schema, name) => (published ? { ...schema, actions: { ...schema.actions,
    [name]: { ...schema.actions[name], visibility: 'published' } } } : schema);
  const keys = new Map();
  const bindings = new Map();
  const broker = new ServiceBroker({ logger: false, nodeID: 'provider-' + crypto.randomUUID() });
  broker.createService({ name: 'api', actions: { addRoute() {}, removeRoute() {} } });
  broker.createService({
    name: 'keys',
    actions: {
      getAtprotoKeyPair(ctx) {
        const key = keys.get(ctx.params.keyRef);
        if (!key) throw new Error('KEY_INVALID');
        return { privateKeyPem: key.privateKeyPem, publicKeyPem: key.publicKeyPem };
      }
    }
  });
  broker.createService({
    name: 'identitybindings',
    actions: {
      getByCanonicalAccountId(ctx) {
        const binding = bindings.get(ctx.params.canonicalAccountId);
        return binding ? { ...binding } : null;
      },
      upsert(ctx) {
        const binding = bindings.get(ctx.params.canonicalAccountId);
        Object.assign(binding, Object.fromEntries(Object.entries(ctx.params).filter(([, v]) => v !== undefined)));
        return { ...binding };
      },
      // Two bindings per page, so the retirement pages through.
      list(ctx) {
        const all = [...bindings.values()];
        const start = ctx.params.since ? Number(ctx.params.since) : 0;
        const items = all.slice(start, start + 2).map(binding => ({ ...binding }));
        return { items, nextCursor: start + 2 < all.length ? String(start + 2) : null };
      }
    }
  });
  broker.createService({
    ...publish(m.signingSchema, 'signAtprotoPlcTombstone'),
    dependencies: [],
    created() {},
    started() {},
    settings: { ...m.signingSchema.settings, auth: { bearerToken: TOKEN } }
  });
  broker.createService({ ...m.Builder, dependencies: [], settings: { ...m.Builder.settings, internalBearerToken: TOKEN } });
  const submitterRedis = new MemoryRedis();
  broker.createService({
    ...m.Submitter,
    dependencies: [],
    settings: { ...m.Submitter.settings, enabled: true, plcDirectoryUrl: directoryUrl, baseDelayMs: 100, maxDelayMs: 200 },
    started() { this.redis = submitterRedis; },
    stopped() {}
  });
  broker.createService({ ...publish(m.Retirement, 'run'), settings: { ...m.Retirement.settings, internalBearerToken: TOKEN } });
  await broker.start();

  /** An account whose did:plc is created through the real builder, signer and submitter. */
  async function addAccount(name) {
    const account = `https://paper-provider-staging.up.railway.app/${name}`;
    const commit = makeKey();
    const rotation = makeKey();
    keys.set(`${account}/data/key-commit`, commit);
    keys.set(`${account}/data/key-rotation`, rotation);
    bindings.set(account, {
      canonicalAccountId: account, webId: account, atprotoSource: 'local', atprotoManaged: true,
      atSigningKeyRef: `${account}/data/key-commit`, atRotationKeyRef: `${account}/data/key-rotation`,
      atprotoHandle: `${name}.staging.paper.example.org`, atprotoPdsUrl: PDS, status: 'pending-plc'
    });
    const queued = await broker.call('atproto-plc-submitter.buildAndEnqueue',
      { canonicalAccountId: account, handle: `${name}.staging.paper.example.org`, pdsEndpoint: PDS });
    const submitted = await broker.call('atproto-plc-submitter.submit', { canonicalAccountId: account });
    assert.equal(submitted.status, 'confirmed');
    Object.assign(bindings.get(account), { atprotoDid: queued.did, status: 'active' });
    return { account, did: queued.did, rotation, commit };
  }
  return { broker, keys, bindings, addAccount };
}

/** The verified hosted-staging gate, as the services read it. Each test says whether it is open. */
let released = false;
function useGate(t) {
  t.mock.method(m.releaseMode, 'isHostedStagingProvider', () => released);
}

before(async () => {
  directory = spawn(process.execPath, [path.join(__dirname, 'support/plc-directory-stand-in.mjs')], {
    cwd: path.join(__dirname, '..'), stdio: ['ignore', 'pipe', 'inherit']
  });
  const port = await new Promise((resolve, reject) => {
    directory.once('error', reject);
    directory.stdout.on('data', chunk => {
      const match = /PLC_STAND_IN_PORT=(\d+)/.exec(String(chunk));
      if (match) resolve(match[1]);
    });
  });
  directoryUrl = `http://127.0.0.1:${port}`;
  process.env.APODS_ATPROTO_PLC_DIRECTORY_URL = directoryUrl;
  // The PDS origin provisioning gives the DIDs it hosts (each genesis below names it).
  process.env.APODS_ATPROTO_LOCAL_PDS_BASE_URL = PDS;
  process.env.ACTIVITYPODS_TOKEN = TOKEN;
  m = {
    atprotoCrypto: require('@atproto/crypto'),
    releaseMode: require('../utils/paper-release-mode.mts').default,
    policy: require('../lib/atproto-signing-policy.mts'),
    log: require('../lib/atproto-plc-log.mts'),
    retirement: require('../lib/atproto-staging-did-retirement.mts'),
    signingSchema: require('../services/signing.service.mts').SigningService,
    Builder: require('../services/core/atproto-plc-builder.service.mts').AtprotoPlcBuilderService,
    Submitter: require('../services/core/atproto-plc-submitter.service.mts').AtprotoPlcSubmitterService,
    Retirement: require('../services/atproto-staging-did-retirement.service.mts').AtprotoStagingDidRetirementService
  };
});

after(() => {
  directory?.kill();
  for (const key of Object.keys(process.env)) delete process.env[key];
  Object.assign(process.env, savedEnv);
  globalThis.fetch = realFetch;
});

beforeEach(() => { released = false; });

// ── Where it is allowed ───────────────────────────────────────────────────────────────────────────────────────────
test('the retirement is released only on the verified hosted-staging provider', () => {
  const mode = m.releaseMode;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'paper-retirement-'));
  const env = { ...process.env };
  const PROJECT = '93161ec9-89dc-49a2-82a4-45220f357245';
  const ENVIRONMENT = 'ec8fdfe3-31f3-4a77-8ef7-f9c7caa847df';
  const origins = { provider: 'https://paper-provider-staging.up.railway.app',
    frontend: 'https://paper-frontend-staging.up.railway.app', callback: 'https://paper-callback-staging.up.railway.app' };
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const write = documentOrigins => {
    const now = Math.floor(Date.now() / 1000);
    const bytes = Buffer.from(JSON.stringify({ v: 1, mode: 'hosted-staging', railwayProjectId: PROJECT,
      railwayEnvironmentId: ENVIRONMENT, origins: documentOrigins, postgres: { host: 'postgres.railway.internal', database: 'paper' },
      fuseki: 'http://fuseki.railway.internal:3030', notBefore: now - 60, expiresAt: now + 600 }));
    const file = path.join(dir, crypto.randomUUID() + '.json');
    fs.writeFileSync(file, JSON.stringify({ payload: bytes.toString('base64url'),
      signature: crypto.sign(null, bytes, privateKey).toString('base64url') }), { mode: 0o600 });
    return file;
  };
  const set = values => {
    for (const key of Object.keys(process.env)) delete process.env[key];
    Object.assign(process.env, { PATH: env.PATH }, values);
  };
  const base = { NODE_ENV: 'production', PAPER_RELEASE_MODE: 'hosted-staging', RAILWAY_PROJECT_ID: PROJECT,
    RAILWAY_ENVIRONMENT_ID: ENVIRONMENT, SEMAPPS_HOME_URL: origins.provider + '/', SEMAPPS_FRONTEND_URL: origins.frontend + '/' };
  const providerDoc = write({ ...origins, plc: 'https://plc.directory', handleDomain: 'staging.paper.example.org' });
  const candidateDoc = write({ ...origins, plc: 'https://paper-plc-staging.up.railway.app' });
  mode._resetForTests({ trustedKeys: [publicKey.export({ type: 'spki', format: 'der' }).toString('base64')] });
  try {
    set({ ...base, PAPER_STAGING_AUTHORIZATION_FILE: providerDoc, APODS_ATPROTO_HANDLE_DOMAIN: 'staging.paper.example.org' });
    assert.equal(m.retirement.stagingDidRetirementReleased(), true);
    assert.doesNotThrow(() => m.retirement.assertStagingDidRetirementReleased());
    for (const values of [
      { NODE_ENV: 'test' }, { NODE_ENV: 'production' }, {},
      // A candidate document, a public PLC directory without the signed handle domain, a sandbox directory.
      { ...base, PAPER_STAGING_AUTHORIZATION_FILE: candidateDoc, APODS_ATPROTO_PLC_DIRECTORY_URL: 'https://paper-plc-staging.up.railway.app' },
      { ...base, PAPER_STAGING_AUTHORIZATION_FILE: providerDoc },
      { ...base, PAPER_STAGING_AUTHORIZATION_FILE: providerDoc, APODS_ATPROTO_HANDLE_DOMAIN: 'staging.paper.example.org',
        APODS_ATPROTO_PLC_DIRECTORY_URL: 'http://127.0.0.1:2582' },
      { ...base, PAPER_STAGING_AUTHORIZATION_FILE: providerDoc, APODS_ATPROTO_HANDLE_DOMAIN: 'staging.paper.example.org',
        PAPER_ACCOUNTS_DISPOSABLE: 'confirmed' }
    ]) {
      set(values);
      assert.equal(m.retirement.stagingDidRetirementReleased(), false, JSON.stringify(values));
      assert.throws(() => m.retirement.assertStagingDidRetirementReleased(), e => e.type === 'PLC_TOMBSTONE_NOT_RELEASED');
    }
  } finally {
    set(env);
    mode._resetForTests();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ── The operation ─────────────────────────────────────────────────────────────────────────────────────────────────
test('the tombstone is exactly the PLC specification\'s, as @did-plc/lib builds and checks it', async t => {
  const plc = await import('@did-plc/lib');
  const dagCbor = await import('@ipld/dag-cbor');
  const { CID } = await import('multiformats/cid');
  const provider = await makeProvider();
  t.after(() => provider.broker.stop());
  const { did, rotation } = await provider.addAccount('lib-check');
  const state = await m.log.validatePlcAuditLog(did, await audit(did));
  const unsigned = m.policy.buildPlcTombstoneOperation({ current: state, provider: { rotationKey: rotation.didKey },
    pdsEndpoint: PDS });
  assert.deepEqual(unsigned, { type: 'plc_tombstone', prev: state.cid });
  const ours = m.policy.encodeCanonicalCbor(unsigned);
  // The reference library's own tombstone for the same prev and key: the same unsigned DAG-CBOR bytes.
  const keypair = await m.atprotoCrypto.Secp256k1Keypair.import(rotation.privateKeyBytes);
  const reference = await plc.tombstoneOp(CID.parse(state.cid), keypair);
  const { sig: _referenceSig, ...referenceUnsigned } = reference;
  assert.deepEqual(Buffer.from(dagCbor.encode(referenceUnsigned)), ours);
  assert.deepEqual(Buffer.from(dagCbor.encode(unsigned)), ours);
  // assertAuthorizedPlcTombstone accepts exactly those bytes and nothing else.
  assert.deepEqual(m.policy.assertAuthorizedPlcTombstone({ bytes: ours, current: state, provider: { rotationKey: rotation.didKey },
    pdsEndpoint: PDS }),
    unsigned);
  const refusedBytes = [
    m.policy.encodeCanonicalCbor({ type: 'plc_tombstone', prev: 'bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm' }),
    m.policy.encodeCanonicalCbor({ type: 'plc_tombstone', prev: state.cid, extra: 'x' }),
    m.policy.encodeCanonicalCbor({ type: 'plc_tombstone', prev: state.cid, sig: 'x' }),
    m.policy.encodeCanonicalCbor({ type: 'plc_operation', prev: state.cid }),
    Buffer.from(JSON.stringify(unsigned))
  ];
  for (const bytes of refusedBytes) {
    assert.throws(() => m.policy.assertAuthorizedPlcTombstone({ bytes, current: state, provider: { rotationKey: rotation.didKey },
      pdsEndpoint: PDS }),
      e => e.type === 'PLC_TRANSITION_NOT_AUTHORIZED' || e.code === 403 || e.code === 409);
  }
  // A key that is not a rotation key of the current state cannot have it signed.
  assert.throws(() => m.policy.buildPlcTombstoneOperation({ current: state, provider: { rotationKey: makeKey().didKey },
    pdsEndpoint: PDS }), e => e.code === 409);
  // Nor a DID whose PDS is not this provider's (or with no PDS of this provider's to compare with).
  for (const pdsEndpoint of ['https://pds.elsewhere.example', 'https://pds.staging.paper.example.org.evil.example', '', null]) {
    assert.throws(() => m.policy.buildPlcTombstoneOperation({ current: state, provider: { rotationKey: rotation.didKey },
      pdsEndpoint }), e => e.code === 409, String(pdsEndpoint));
    assert.throws(() => m.policy.assertAuthorizedPlcTombstone({ bytes: ours, current: state,
      provider: { rotationKey: rotation.didKey }, pdsEndpoint }), e => e.code === 409, String(pdsEndpoint));
  }
  // The schema and signature checks of the reference implementation accept a tombstone signed as the signer signs.
  const sig = crypto.sign('sha256', ours, { key: rotation.privateKeyPem, dsaEncoding: 'ieee-p1363' });
  const signed = { ...unsigned, sig: Buffer.from(normalizeLowS(sig)).toString('base64url') };
  assert.ok(plc.def.tombstone.parse(signed));
  await plc.assureValidSig([rotation.didKey], signed);
  // The user-facing PLC flow never makes a tombstone.
  assert.equal(m.policy.PLC_UPDATE_TRANSITIONS.includes('tombstone'), false);
  assert.throws(() => m.policy.buildPlcUpdateOperation({ current: state, transition: { kind: 'tombstone' },
    provider: { rotationKey: rotation.didKey, commitKey: makeKey().didKey } }), e => e.code === 403);
});

/** Low-S normalization of a raw secp256k1 signature, as the directory requires (the signing service does the same). */
function normalizeLowS(raw) {
  const n = BigInt('0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141');
  const r = raw.subarray(0, 32);
  let s = BigInt('0x' + raw.subarray(32).toString('hex'));
  if (s > n / 2n) s = n - s;
  return Buffer.concat([r, Buffer.from(s.toString(16).padStart(64, '0'), 'hex')]);
}

test('a dry run is the default: it lists what would be retired and changes nothing', async t => {
  useGate(t);
  released = true;
  const provider = await makeProvider();
  const accounts = [await provider.addAccount('dry-a'), await provider.addAccount('dry-b'), await provider.addAccount('dry-c')];
  const before = await Promise.all(accounts.map(a => audit(a.did)));
  try {
    for (const params of [{}, { confirm: false }]) {
      const report = await provider.broker.call('atproto-staging-did-retirement.run', params);
      assert.equal(report.dryRun, true);
      assert.equal(report.directory, directoryUrl);
      assert.deepEqual(report.retirable.map(e => e.did).sort(), accounts.map(a => a.did).sort());
      assert.deepEqual([report.retired, report.pending, report.failed, report.skipped], [[], [], [], []]);
    }
    assert.deepEqual(await Promise.all(accounts.map(a => audit(a.did))), before);
  } finally {
    await provider.broker.stop();
  }
});

test('with confirm, each hosted DID is tombstoned with the provider key, submitted and read back', async t => {
  useGate(t);
  released = true;
  const provider = await makeProvider();
  const a = await provider.addAccount('wipe-a');
  const b = await provider.addAccount('wipe-b');
  // A binding of an identity this provider does not host is never touched.
  provider.bindings.set('https://elsewhere.example/carol', { canonicalAccountId: 'https://elsewhere.example/carol',
    atprotoDid: 'did:plc:abcdefghijklmnopqrstuvwx', atprotoSource: 'external' });
  try {
    const report = await provider.broker.call('atproto-staging-did-retirement.run', { confirm: true });
    assert.equal(report.dryRun, false);
    assert.deepEqual(report.retired.map(e => e.did).sort(), [a.did, b.did].sort());
    assert.equal(report.notHosted, 1);
    assert.deepEqual([report.failed, report.skipped, report.pending], [[], [], []]);
    for (const { did, rotation } of [a, b]) {
      const log = await audit(did);
      const last = log[log.length - 1];
      assert.equal(last.operation.type, 'plc_tombstone');
      assert.deepEqual(Object.keys(last.operation).sort(), ['prev', 'sig', 'type']);
      assert.equal(last.operation.prev, log[log.length - 2].cid);
      assert.equal(last.nullified, false);
      assert.equal(await m.log.plcOperationSigner(last.operation, [rotation.didKey]), rotation.didKey);
      assert.equal(report.retired.find(e => e.did === did).opCid, last.cid);
      assert.equal((await realFetch(`${directoryUrl}/${did}`)).status, 410);
    }
    // A second run finds them retired and submits nothing.
    const again = await provider.broker.call('atproto-staging-did-retirement.run', { confirm: true });
    assert.deepEqual(again.alreadyRetired.map(e => e.did).sort(), [a.did, b.did].sort());
    assert.deepEqual([again.retirable, again.retired, again.failed], [[], [], []]);
  } finally {
    await provider.broker.stop();
  }
});

test('a DID a key of the user\'s moved away from the provider key is skipped and reported', async t => {
  useGate(t);
  released = true;
  const provider = await makeProvider();
  const kept = await provider.addAccount('moved');
  const other = await provider.addAccount('still-ours');
  try {
    // The provider adds the user's recovery key above its own (the allowlisted update), then the user's key removes
    // the provider key, as a user leaving for another host does.
    const user = await m.atprotoCrypto.Secp256k1Keypair.create();
    const userKey = user.did();
    const state = await m.log.validatePlcAuditLog(kept.did, await audit(kept.did));
    const transition = { kind: 'add-recovery-key', recoveryKey: userKey };
    const unsigned = m.policy.buildPlcUpdateOperation({ current: state, transition,
      provider: { rotationKey: kept.rotation.didKey, commitKey: kept.commit.didKey } });
    const signed = await provider.broker.call('signing.signAtprotoPlcUpdate', {
      canonicalAccountId: kept.account, did: kept.did, transition,
      operationBytesBase64: m.policy.encodeCanonicalCbor(unsigned).toString('base64')
    }, { meta: { $headers: { authorization: `Bearer ${TOKEN}` } } });
    const post = async op => (await realFetch(`${directoryUrl}/${kept.did}`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(op) })).status;
    assert.equal(await post({ ...unsigned, sig: signed.signatureBase64Url }), 200);
    const afterAdd = await m.log.validatePlcAuditLog(kept.did, await audit(kept.did));
    const userOp = { ...afterAdd.operation, rotationKeys: [userKey], prev: afterAdd.cid };
    delete userOp.sig;
    const userSig = await user.sign(m.policy.encodeCanonicalCbor(userOp));
    assert.equal(await post({ ...userOp, sig: Buffer.from(userSig).toString('base64url') }), 200);
    const before = await audit(kept.did);

    const report = await provider.broker.call('atproto-staging-did-retirement.run', { confirm: true });
    assert.deepEqual(report.skipped, [{ did: kept.did, canonicalAccountId: kept.account, reason: 'NOT_SIGNABLE_BY_PROVIDER_KEY' }]);
    assert.deepEqual(report.retired.map(e => e.did), [other.did]);
    assert.deepEqual(await audit(kept.did), before);
  } finally {
    await provider.broker.stop();
  }
});

test('a DID the user moved to another PDS, keeping the provider key, is never tombstoned', async t => {
  useGate(t);
  released = true;
  const provider = await makeProvider();
  const moved = await provider.addAccount('left-for-elsewhere');
  const other = await provider.addAccount('stays-here');
  try {
    // The user's move to another host through this provider (the allowlisted move-pds without a new rotation key):
    // the provider key stays a rotation key of the DID, which now lives on the other PDS.
    const state = await m.log.validatePlcAuditLog(moved.did, await audit(moved.did));
    const transition = { kind: 'move-pds', endpoint: 'https://pds.elsewhere.example', signingKey: makeKey().didKey,
      userRequested: true, userReauthenticatedAt: new Date().toISOString() };
    const unsigned = m.policy.buildPlcUpdateOperation({ current: state, transition,
      provider: { rotationKey: moved.rotation.didKey, commitKey: moved.commit.didKey } });
    const auth = { meta: { $headers: { authorization: `Bearer ${TOKEN}` } } };
    const signed = await provider.broker.call('signing.signAtprotoPlcUpdate', {
      canonicalAccountId: moved.account, did: moved.did, transition,
      operationBytesBase64: m.policy.encodeCanonicalCbor(unsigned).toString('base64')
    }, auth);
    const response = await realFetch(`${directoryUrl}/${moved.did}`, { method: 'POST',
      headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ...unsigned, sig: signed.signatureBase64Url }) });
    assert.equal(response.status, 200);
    const afterMove = await m.log.validatePlcAuditLog(moved.did, await audit(moved.did));
    assert.ok(afterMove.operation.rotationKeys.includes(moved.rotation.didKey));
    const before = await audit(moved.did);

    const report = await provider.broker.call('atproto-staging-did-retirement.run', { confirm: true });
    assert.deepEqual(report.skipped, [{ did: moved.did, canonicalAccountId: moved.account, reason: 'NOT_HOSTED_HERE' }]);
    assert.deepEqual(report.retired.map(e => e.did), [other.did]);
    assert.deepEqual(await audit(moved.did), before);

    // The signer refuses it too, even called by the retirement action with the exact tombstone bytes.
    const signing = provider.broker.getLocalService('signing');
    const signerCtx = {
      caller: 'atproto-staging-did-retirement', level: 2, meta: auth.meta,
      params: { canonicalAccountId: moved.account, did: moved.did,
        operationBytesBase64: m.policy.encodeCanonicalCbor({ type: 'plc_tombstone', prev: afterMove.cid }).toString('base64') },
      call: (action, params, opts) => provider.broker.call(action, params, opts)
    };
    await assert.rejects(m.signingSchema.actions.signAtprotoPlcTombstone.handler.call(signing, signerCtx),
      e => e.type === 'PLC_TRANSITION_NOT_AUTHORIZED' && e.code === 409);
    assert.deepEqual(await audit(moved.did), before);
  } finally {
    await provider.broker.stop();
  }
});

test('nothing is retired or signed anywhere but on the verified hosted-staging provider', async t => {
  useGate(t);
  released = false;
  const provider = await makeProvider();
  released = true;
  const a = await provider.addAccount('closed');
  released = false;
  const before = await audit(a.did);
  try {
    await assert.rejects(provider.broker.call('atproto-staging-did-retirement.run', {}), e => e.type === 'PLC_TOMBSTONE_NOT_RELEASED');
    await assert.rejects(provider.broker.call('atproto-staging-did-retirement.run', { confirm: true }),
      e => e.type === 'PLC_TOMBSTONE_NOT_RELEASED');
    // The signer checks the release again, even when the retirement action itself is the caller.
    const state = await m.log.validatePlcAuditLog(a.did, before);
    const signerCtx = {
      caller: 'atproto-staging-did-retirement', level: 2, meta: { $headers: { authorization: `Bearer ${TOKEN}` } },
      params: { canonicalAccountId: a.account, did: a.did,
        operationBytesBase64: m.policy.encodeCanonicalCbor({ type: 'plc_tombstone', prev: state.cid }).toString('base64') },
      call: () => { throw new Error('the signer must refuse before any call'); }
    };
    await assert.rejects(m.signingSchema.actions.signAtprotoPlcTombstone.handler.call({}, signerCtx),
      e => e.type === 'PLC_TOMBSTONE_NOT_RELEASED');
    assert.deepEqual(await audit(a.did), before);
  } finally {
    await provider.broker.stop();
  }
});

test('only a top-level operator call retires, and only the retirement action gets a tombstone signed', async t => {
  useGate(t);
  released = true;
  const provider = await makeProvider();
  const a = await provider.addAccount('operator');
  const before = await audit(a.did);
  const state = await m.log.validatePlcAuditLog(a.did, before);
  const bytes = m.policy.encodeCanonicalCbor({ type: 'plc_tombstone', prev: state.cid }).toString('base64');
  const auth = { meta: { $headers: { authorization: `Bearer ${TOKEN}` } } };
  const params = { canonicalAccountId: a.account, did: a.did, operationBytesBase64: bytes };
  try {
    // A direct call to the signer, even with the internal token and the exact bytes.
    await assert.rejects(provider.broker.call('signing.signAtprotoPlcTombstone', params, auth),
      e => e.type === 'PLC_TOMBSTONE_OPERATOR_ONLY');
    // Another service calling the retirement action or the signer.
    provider.broker.createService({
      name: 'rogue',
      actions: {
        retire: ctx => ctx.call('atproto-staging-did-retirement.run', { confirm: true }),
        sign: ctx => ctx.call('signing.signAtprotoPlcTombstone', params, auth)
      }
    });
    await provider.broker.waitForServices(['rogue']);
    await assert.rejects(provider.broker.call('rogue.retire'), e => e.type === 'PLC_TOMBSTONE_OPERATOR_ONLY');
    await assert.rejects(provider.broker.call('rogue.sign'), e => e.type === 'PLC_TOMBSTONE_OPERATOR_ONLY');
    // Request state in the call's metadata is never an operator call.
    for (const meta of [{ $headers: { authorization: `Bearer ${TOKEN}` } }, { webId: a.account }, { $statusCode: 200 }]) {
      await assert.rejects(provider.broker.call('atproto-staging-did-retirement.run', { confirm: true }, { meta }),
        e => e.type === 'PLC_TOMBSTONE_OPERATOR_ONLY');
    }
    assert.deepEqual(await audit(a.did), before);
  } finally {
    await provider.broker.stop();
  }
});

test('no HTTP route reaches the retirement or the tombstone signer, even one aliased to them', async t => {
  useGate(t);
  released = true;
  // No service registers a route to either action.
  const backend = path.join(__dirname, '..');
  const sources = [];
  const walk = dir => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === 'node_modules' || entry.name === 'tests' || entry.name === 'candidates') continue;
      const file = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(file);
      else if (/\.(c|m)?(j|t)s$/.test(entry.name)) sources.push(file);
    }
  };
  walk(path.join(backend, 'services'));
  walk(path.join(backend, 'config'));
  for (const file of sources) {
    const text = fs.readFileSync(file, 'utf8');
    assert.ok(!/['"](GET|POST|PUT|PATCH|DELETE|REST)\s[^'"]*['"]\s*:\s*['"](signing\.signAtprotoPlcTombstone|atproto-staging-did-retirement\.run)['"]/.test(text),
      `${path.relative(backend, file)} aliases a retirement action`);
  }
  assert.equal(m.signingSchema.actions.signAtprotoPlcTombstone.rest, undefined);
  assert.equal(m.Retirement.actions.run.rest, undefined);

  // A gateway with aliases to both: the gateway never calls an unpublished action (404), and were they published by
  // mistake, every request is still refused before anything is read or signed (403), the gateway being the caller.
  const ApiGateway = require('moleculer-web');
  for (const [published, status, type] of [[false, 404, 'SERVICE_NOT_FOUND'], [true, 403, 'PLC_TOMBSTONE_OPERATOR_ONLY']]) {
    const provider = await makeProvider({ published });
    const a = await provider.addAccount(`http-${published}`);
    const before = await audit(a.did);
    const state = await m.log.validatePlcAuditLog(a.did, before);
    provider.broker.createService({ ...ApiGateway, name: 'api-http', settings: {
      port: 0, ip: '127.0.0.1',
      routes: [{ path: '/', bodyParsers: { json: true }, mappingPolicy: 'restrict',
        onBeforeCall(ctx, route, req) { ctx.meta.$headers = req.headers; },
        aliases: {
          'POST /retire': 'atproto-staging-did-retirement.run',
          'POST /tombstone': 'signing.signAtprotoPlcTombstone'
        } }]
    } });
    await provider.broker.waitForServices(['api-http']);
    const server = provider.broker.getLocalService('api-http').server;
    const base = `http://127.0.0.1:${server.address().port}`;
    try {
      for (const [route, body] of [
        ['/retire', { confirm: true }], ['/retire', {}],
        ['/tombstone', { canonicalAccountId: a.account, did: a.did,
          operationBytesBase64: m.policy.encodeCanonicalCbor({ type: 'plc_tombstone', prev: state.cid }).toString('base64') }]
      ]) {
        const response = await realFetch(base + route, { method: 'POST',
          headers: { 'content-type': 'application/json', authorization: `Bearer ${TOKEN}` }, body: JSON.stringify(body) });
        assert.equal(response.status, status, `${route} published=${published}`);
        assert.equal((await response.json()).type, type);
      }
      assert.deepEqual(await audit(a.did), before);
    } finally {
      await provider.broker.stop();
    }
  }
});

test('the operator script dry-runs by default and acts only with --confirm', async () => {
  const script = await import('../scripts/staging/retire-staging-dids.mjs');
  const calls = [];
  const sink = () => { const chunks = []; return { write: c => chunks.push(String(c)), text: () => chunks.join('') }; };
  const report = { dryRun: true, directory: directoryUrl, retirable: [{ did: 'did:plc:abcdefghijklmnopqrstuvwx' }],
    retired: [], pending: [], alreadyRetired: [], skipped: [], failed: [], notHosted: 0 };
  const callRetirement = async options => { calls.push(options); return { ...report, dryRun: !options.confirm }; };
  let out = sink();
  assert.equal(await script.main([], { callRetirement, out, err: sink() }), 0);
  assert.deepEqual(calls.pop(), { confirm: false });
  assert.equal(JSON.parse(out.text()).dryRun, true);
  out = sink();
  assert.equal(await script.main(['--confirm'], { callRetirement, out, err: sink() }), 0);
  assert.deepEqual(calls.pop(), { confirm: true });
  for (const argv of [['--confirm=yes'], ['confirm'], ['--yes'], ['--confirm', '--force']]) {
    assert.equal(await script.main(argv, { callRetirement, out: sink(), err: sink() }), 2);
  }
  assert.deepEqual(calls, []);
  // A refusal or a failure is a non-zero exit.
  assert.equal(await script.main(['--confirm'], {
    callRetirement: async () => { throw Object.assign(new Error('refused'), { type: 'PLC_TOMBSTONE_NOT_RELEASED' }); },
    out: sink(), err: sink() }), 2);
  assert.equal(await script.main(['--confirm'], {
    callRetirement: async () => ({ ...report, dryRun: false, failed: [{ did: 'x' }] }), out: sink(), err: sink() }), 1);
  assert.equal(script.RETIREMENT_ACTION, 'atproto-staging-did-retirement.run');
});
