'use strict';

// Phase 2 of the ATProto plan: the user's own recovery key on their did:plc, and the provider-signed PLC updates
// around it. Everything runs against a local PLC directory (tests/support/plc-directory-stand-in.mjs) that accepts or
// refuses each operation with the reference implementation's rules (@did-plc/lib): signatures, prev, the 72-hour
// rotation-key priority window and the 7,500-byte limit. The provider side is the real code: the genesis builder,
// the signing service handlers (keys are fixtures), the submitter (with an in-memory Redis) and the identity service.

const crypto = require('crypto');
const path = require('path');
const { spawn } = require('child_process');
const { P256Keypair, Secp256k1Keypair, formatDidKey } = require('@atproto/crypto');

const TOKEN = 'c'.repeat(64);
const ACCOUNT = 'http://localhost:3000/alice';
const HANDLE = 'alice.example.org';
const PDS = 'https://pds.example.org';
const PASSWORD = 'correct horse battery staple';
const AUTH_META = { $headers: { authorization: `Bearer ${TOKEN}` } };
const HOUR = 60 * 60 * 1000;

let directory;
let directoryUrl;
let modules;

class MemoryRedis {
  constructor() {
    this.values = new Map();
    this.lists = new Map();
  }
  async get(key) {
    return this.values.has(key) ? this.values.get(key) : null;
  }
  async set(key, value, ...args) {
    if (args.includes('NX') && this.values.has(key)) return null;
    this.values.set(key, value);
    return 'OK';
  }
  async del(...keys) {
    let removed = 0;
    for (const key of keys) {
      if (this.values.delete(key) || this.lists.delete(key)) removed += 1;
    }
    return removed;
  }
  async exists(...keys) {
    return keys.filter(key => this.values.has(key)).length;
  }
  async scan(_cursor, _match, pattern) {
    const re = new RegExp(`^${pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`);
    return ['0', [...this.values.keys()].filter(key => re.test(key))];
  }
  async lpush(key, ...values) {
    const list = this.lists.get(key) || [];
    list.unshift(...values.reverse());
    this.lists.set(key, list);
    return list.length;
  }
  async ltrim(key, start, stop) {
    this.lists.set(key, (this.lists.get(key) || []).slice(start, stop + 1));
    return 'OK';
  }
  async lrange(key, start, stop) {
    return (this.lists.get(key) || []).slice(start, stop + 1);
  }
}

function makeKey() {
  const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
  const jwk = pair.publicKey.export({ format: 'jwk' });
  const uncompressed = Buffer.concat([
    Buffer.from([0x04]),
    Buffer.from(jwk.x, 'base64url'),
    Buffer.from(jwk.y, 'base64url')
  ]);
  return {
    privateKeyPem: pair.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    publicKeyPem: pair.publicKey.export({ type: 'spki', format: 'pem' }),
    didKey: formatDidKey('ES256K', uncompressed)
  };
}

async function setClock(at) {
  await fetch(`${directoryUrl}/_test/clock`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ now: new Date(at).toISOString() })
  });
}

async function failNext(status, count, afterCommit = false) {
  await fetch(`${directoryUrl}/_test/fail-next`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ status, count, afterCommit })
  });
}

async function audit(did) {
  const response = await fetch(`${directoryUrl}/${did}/log/audit`);
  return response.json();
}

async function postOp(did, op) {
  const response = await fetch(`${directoryUrl}/${did}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(op)
  });
  return { status: response.status, body: await response.text() };
}

/** A user-signed operation, built and signed outside the provider (as goat would). */
async function userSignedOp(keypair, unsigned) {
  const { encodeCanonicalCbor } = modules.policy;
  const sig = await keypair.sign(encodeCanonicalCbor(unsigned));
  return { ...unsigned, sig: Buffer.from(sig).toString('base64url') };
}

/**
 * One provider: an account with a binding, its key fixtures and the services wired together through ctx.call.
 */
function makeProvider({ handle = HANDLE } = {}) {
  const keys = new Map([
    ['http://localhost:3000/alice/data/key-commit', makeKey()],
    ['http://localhost:3000/alice/data/key-rotation', makeKey()]
  ]);
  const binding = {
    canonicalAccountId: ACCOUNT,
    webId: ACCOUNT,
    atprotoSource: 'local',
    atprotoManaged: true,
    atSigningKeyRef: 'http://localhost:3000/alice/data/key-commit',
    atRotationKeyRef: 'http://localhost:3000/alice/data/key-rotation',
    atprotoHandle: handle,
    atprotoPdsUrl: PDS,
    status: 'pending-plc'
  };
  const mails = [];
  const calls = [];
  const limited = new Set();
  const logger = { info() {}, warn() {}, error() {}, debug() {} };
  const { signingSchema, Submitter, Identity } = modules;

  const signing = { settings: { ...signingSchema.settings, auth: { bearerToken: TOKEN } }, ...signingSchema.methods };
  const submitter = {
    ...Submitter.methods,
    settings: {
      ...Submitter.settings,
      enabled: true,
      plcDirectoryUrl: directoryUrl,
      baseDelayMs: 100,
      maxDelayMs: 200
    },
    logger,
    redis: new MemoryRedis(),
    reconciling: false,
    broker: { emit: (event, payload) => events.push([event, payload]) }
  };
  const identity = {
    ...Identity.methods,
    settings: { ...Identity.settings, plcDirectoryUrl: directoryUrl, internalBearerToken: TOKEN },
    logger,
    redis: new MemoryRedis(),
    broker: { call: (action, params, opts) => call(action, params, opts) }
  };
  const events = [];
  let keyCounter = 0;

  async function call(action, params = {}, opts = {}) {
    calls.push(action);
    const ctx = { params, meta: opts.meta || {}, call };
    switch (action) {
      case 'identitybindings.getByCanonicalAccountId':
        return { ...binding };
      case 'identitybindings.upsert':
        Object.assign(binding, Object.fromEntries(Object.entries(params).filter(([, value]) => value !== undefined)));
        return { ...binding };
      case 'identitybindings.list':
        return { items: [{ ...binding }], nextCursor: null };
      case 'keys.getAtprotoKeyPair': {
        const key = keys.get(params.keyRef);
        if (!key) throw new Error('KEY_INVALID');
        return { privateKeyPem: key.privateKeyPem, publicKeyPem: key.publicKeyPem };
      }
      case 'keys.generateSecp256k1Key': {
        const key = makeKey();
        const keyRef = `http://localhost:3000/alice/data/key-new-${++keyCounter}`;
        keys.set(keyRef, key);
        return { keyRef, publicKeyMultibase: key.didKey.slice('did:key:'.length) };
      }
      case 'rate-limiter.check':
        return { allowed: !limited.has(params.bucket) };
      case 'auth.account.findByWebId':
        return { username: 'alice' };
      case 'auth.account.verify':
        if (params.password !== PASSWORD) throw new Error('wrong password');
        return { ok: true };
      case 'mail-notifications.notify':
        mails.push(params);
        return { queued: true };
      default:
        break;
    }
    const [service, name] = action.split('.');
    if (service === 'signing') return signingSchema.actions[name].handler.call(signing, ctx);
    if (service === 'atproto-plc-submitter') return Submitter.actions[name].handler.call(submitter, ctx);
    if (service === 'atproto-plc-identity') return Identity.actions[name].handler.call(identity, ctx);
    if (service === 'atproto-plc-builder') {
      return modules.builder.actions[name].handler.call({ _signingCallMeta: () => ({ meta: AUTH_META }) }, ctx);
    }
    throw new Error(`unexpected call ${action}`);
  }

  /** Deliver the submitter's announcements to the identity service, as the broker would. */
  async function deliverEvents() {
    while (events.length) {
      const [event, payload] = events.shift();
      await Identity.events[event].handler.call(identity, { params: payload });
    }
  }

  /** The genesis operation, through the real builder, signer and submitter (as provisioning runs them). */
  async function createIdentity() {
    const queued = await call('atproto-plc-submitter.buildAndEnqueue', {
      canonicalAccountId: ACCOUNT,
      handle,
      pdsEndpoint: PDS
    });
    const result = await call('atproto-plc-submitter.submit', { canonicalAccountId: ACCOUNT });
    expect(result).toMatchObject({ status: 'confirmed', did: queued.did });
    Object.assign(binding, { atprotoDid: queued.did, status: 'active' });
    return queued.did;
  }

  const asUser = (action, params = {}) =>
    Identity.actions[action].handler.call(identity, { params, meta: { webId: ACCOUNT }, call });

  const signUpdate = (did, unsigned, transition, extra = {}) =>
    call(
      'signing.signAtprotoPlcUpdate',
      {
        canonicalAccountId: ACCOUNT,
        did,
        operationBytesBase64: modules.policy.encodeCanonicalCbor(unsigned).toString('base64'),
        transition,
        ...extra
      },
      { meta: AUTH_META }
    );

  return {
    keys,
    binding,
    mails,
    calls,
    limited,
    events,
    submitter,
    identity,
    call,
    deliverEvents,
    createIdentity,
    asUser,
    signUpdate,
    rotationDidKey: () => keys.get(binding.atRotationKeyRef).didKey,
    commitDidKey: () => keys.get(binding.atSigningKeyRef).didKey
  };
}

beforeAll(async () => {
  directory = spawn(process.execPath, [path.join(__dirname, 'support/plc-directory-stand-in.mjs')], {
    cwd: path.join(__dirname, '..'),
    stdio: ['ignore', 'pipe', 'inherit']
  });
  const port = await new Promise((resolve, reject) => {
    directory.once('error', reject);
    directory.stdout.on('data', chunk => {
      const match = /PLC_STAND_IN_PORT=(\d+)/.exec(String(chunk));
      if (match) resolve(match[1]);
    });
  });
  directoryUrl = `http://127.0.0.1:${port}`;
  // The signing service reads the directory from the environment at each call; the services under test from
  // their settings (overridden per provider above).
  process.env.APODS_ATPROTO_PLC_DIRECTORY_URL = directoryUrl;
  process.env.ACTIVITYPODS_TOKEN = TOKEN;
  modules = {
    policy: require('../lib/atproto-signing-policy.mts'),
    log: require('../lib/atproto-plc-log.mts'),
    submission: require('../utils/atproto-plc-submission.mts'),
    signingSchema: require('../services/signing.service'),
    builder: require('../services/core/atproto-plc-builder.service.mts').AtprotoPlcBuilderService,
    Submitter: require('../services/core/atproto-plc-submitter.service.mts').AtprotoPlcSubmitterService,
    Identity: require('../services/atproto-plc-identity.service.mts').AtprotoPlcIdentityService
  };
}, 30000);

afterAll(() => {
  directory?.kill();
  delete process.env.APODS_ATPROTO_PLC_DIRECTORY_URL;
});

beforeEach(async () => {
  await setClock(Date.now());
});

describe('adding the user recovery key', () => {
  test('puts the browser-made P-256 key at rotationKeys index 0, above the provider key, and tells the user', async () => {
    const provider = makeProvider();
    const did = await provider.createIdentity();
    await provider.deliverEvents();

    // The key a browser makes (the frontend's own code, on Node's WebCrypto).
    const kit = require('../../frontend/src/utils/recoveryKit.mjs');
    const recovery = await kit.generateRecoveryKey(crypto.webcrypto.subtle);
    expect(modules.policy.canonicalDidKey(recovery.didKey, { rotation: true })).toBe(recovery.didKey);
    expect(recovery.privateKeyMultibase).toMatch(/^z[1-9A-HJ-NP-Za-km-z]+$/);

    const result = await provider.asUser('setRecoveryKey', { recoveryKey: recovery.didKey, password: PASSWORD });
    expect(result).toMatchObject({ status: 'confirmed', kind: 'add-recovery-key', did });
    await provider.deliverEvents();

    const log = await audit(did);
    expect(log).toHaveLength(2);
    expect(log[1].operation.rotationKeys).toEqual([recovery.didKey, provider.rotationDidKey()]);
    expect(log[1].operation.prev).toBe(log[0].cid);
    expect(log[1].nullified).toBe(false);
    // Our CID and DAG-CBOR agree with the reference implementation's.
    expect(modules.log.plcOperationCid(log[1].operation)).toBe(log[1].cid);

    const status = await provider.asUser('getStatus');
    expect(status).toMatchObject({ available: true, did, recoveryKey: recovery.didKey, canReplaceRecoveryKey: true });

    // A notice for the genesis and for the update: in-app and by mail; nothing private in either.
    const { notices } = await provider.asUser('listNotices');
    expect(notices.map(notice => [notice.kind, notice.status])).toEqual([
      ['add-recovery-key', 'confirmed'],
      ['genesis', 'confirmed']
    ]);
    expect(notices[0].undoUntil).toBeNull();
    expect(provider.mails).toHaveLength(2);
    const everything = JSON.stringify({ notices, mails: provider.mails, redis: [...provider.submitter.redis.values] });
    expect(everything).not.toContain(recovery.privateKeyMultibase);
    for (const key of provider.keys.values()) expect(everything).not.toContain(key.privateKeyPem.slice(40, 80));
  });

  test('needs the password: a session alone cannot put a key above the provider, which nobody could undo', async () => {
    const provider = makeProvider();
    const did = await provider.createIdentity();
    await provider.deliverEvents();
    const thief = await P256Keypair.create();

    await expect(provider.asUser('setRecoveryKey', { recoveryKey: thief.did() })).rejects.toMatchObject({
      code: 401,
      type: 'ATPROTO_RECOVERY_KEY_REAUTH_REQUIRED'
    });
    await expect(
      provider.asUser('setRecoveryKey', { recoveryKey: thief.did(), password: 'wrong' })
    ).rejects.toMatchObject({ code: 401, type: 'ATPROTO_RECOVERY_KEY_REAUTH_FAILED' });
    expect(provider.calls).not.toContain('signing.signAtprotoPlcUpdate');
    expect(await audit(did)).toHaveLength(1);

    // With the password it goes through. The provider key ranks below the new key, so the notice must not tell the
    // user they can undo it: only the new key itself could.
    const user = await P256Keypair.create();
    await provider.asUser('setRecoveryKey', { recoveryKey: user.did(), password: PASSWORD });
    await provider.deliverEvents();
    const { notices } = await provider.asUser('listNotices');
    expect(notices[0]).toMatchObject({ kind: 'add-recovery-key', status: 'confirmed', undoUntil: null });
    expect(notices[0].message).not.toMatch(/undo it/);
  });

  test('the status page is rate limited: each read fetches the audit log from the PLC directory', async () => {
    const provider = makeProvider();
    await provider.createIdentity();
    expect(await provider.asUser('getStatus')).toMatchObject({ available: true });
    provider.limited.add('atproto_identity_status');
    await expect(provider.asUser('getStatus')).rejects.toMatchObject({ code: 429, type: 'RATE_LIMITED' });
  });

  test('the recovery key alone can move the identity, without the provider', async () => {
    const provider = makeProvider();
    const did = await provider.createIdentity();
    const user = await P256Keypair.create({ exportable: true });
    await provider.asUser('setRecoveryKey', { recoveryKey: user.did(), password: PASSWORD });
    const newHost = await Secp256k1Keypair.create();

    const [, last] = await audit(did);
    const move = await userSignedOp(user, {
      type: 'plc_operation',
      rotationKeys: [user.did(), newHost.did()],
      verificationMethods: { atproto: newHost.did() },
      alsoKnownAs: [`at://${HANDLE}`],
      services: { atproto_pds: { type: 'AtprotoPersonalDataServer', endpoint: 'https://new-host.example' } },
      prev: last.cid
    });
    expect((await postOp(did, move)).status).toBe(200);

    // The daily drift check sees it and flags it; the provider no longer has authority to sign anything.
    const summary = await modules.Identity.methods.runDriftCheck.call(provider.identity);
    expect(summary).toMatchObject({ checked: 1, drifted: 1 });
    const drift = JSON.parse(await provider.identity.redis.get(`plc-identity:drift:${did}`));
    expect(drift.differences.map(item => item.code)).toEqual(
      expect.arrayContaining([
        'provider-rotation-key-missing',
        'commit-key-mismatch',
        'pds-endpoint-mismatch',
        'last-operation-not-signed-by-provider'
      ])
    );
    await expect(
      provider.call('atproto-plc-identity.submitTransition', {
        canonicalAccountId: ACCOUNT,
        transition: { kind: 'update-handle', handle: 'new.example.org', userRequested: true }
      })
    ).rejects.toMatchObject({ type: 'PLC_TRANSITION_NOT_AUTHORIZED', code: 409 });
  });
});

describe('the 72-hour rotation-key priority window', () => {
  test('a user-signed recovery op within 72 h overrides an operation the provider signed', async () => {
    const provider = makeProvider();
    const did = await provider.createIdentity();
    const user = await P256Keypair.create();
    await provider.asUser('setRecoveryKey', { recoveryKey: user.did(), password: PASSWORD });
    const keep = (await audit(did))[1];

    // The provider (or someone holding its key) changes the handle.
    const changed = await provider.call('atproto-plc-identity.submitTransition', {
      canonicalAccountId: ACCOUNT,
      transition: { kind: 'update-handle', handle: 'mallory.example.org', userRequested: true }
    });
    expect(changed.status).toBe('confirmed');
    await provider.deliverEvents();
    expect(provider.binding.atprotoHandle).toBe('mallory.example.org');

    // 71 hours later the user rewrites history from the last operation they want to keep.
    await setClock(Date.now() + 71 * HOUR);
    const recovery = await userSignedOp(user, {
      type: 'plc_operation',
      rotationKeys: [user.did(), provider.rotationDidKey()],
      verificationMethods: { atproto: provider.commitDidKey() },
      alsoKnownAs: [`at://${HANDLE}`],
      services: { atproto_pds: { type: 'AtprotoPersonalDataServer', endpoint: PDS } },
      prev: keep.cid
    });
    expect((await postOp(did, recovery)).status).toBe(200);
    const log = await audit(did);
    expect(log.map(entry => entry.nullified)).toEqual([false, false, true, false]);
    expect(log[3].operation.alsoKnownAs).toEqual([`at://${HANDLE}`]);

    // The provider key cannot do the same to the user's operation: it ranks below the recovery key.
    const pem = provider.keys.get(provider.binding.atRotationKeyRef).privateKeyPem;
    const providerKey = await Secp256k1Keypair.import(
      Buffer.from(crypto.createPrivateKey(pem).export({ format: 'jwk' }).d, 'base64url')
    );
    const { sig: _sig, ...unsignedRecovery } = recovery;
    const counter = await userSignedOp(providerKey, { ...unsignedRecovery, alsoKnownAs: ['at://mallory.example.org'] });
    const answer = await postOp(did, counter);
    expect(answer.status).toBe(400);
    expect((await audit(did)).map(entry => entry.nullified)).toEqual([false, false, true, false]);

    const status = await provider.asUser('getStatus');
    expect(status.operations[0]).toMatchObject({ signedBy: 'recovery-key' });
    expect(status.nullifiedOperations).toHaveLength(1);
  });

  test('after 72 h the provider operation stands', async () => {
    const provider = makeProvider();
    const did = await provider.createIdentity();
    const user = await P256Keypair.create();
    await provider.asUser('setRecoveryKey', { recoveryKey: user.did(), password: PASSWORD });
    const keep = (await audit(did))[1];
    await provider.call('atproto-plc-identity.submitTransition', {
      canonicalAccountId: ACCOUNT,
      transition: { kind: 'update-handle', handle: 'later.example.org', userRequested: true }
    });
    await setClock(Date.now() + 73 * HOUR);
    const late = await userSignedOp(user, {
      type: 'plc_operation',
      rotationKeys: [user.did(), provider.rotationDidKey()],
      verificationMethods: { atproto: provider.commitDidKey() },
      alsoKnownAs: [`at://${HANDLE}`],
      services: { atproto_pds: { type: 'AtprotoPersonalDataServer', endpoint: PDS } },
      prev: keep.cid
    });
    const answer = await postOp(did, late);
    expect(answer.status).toBe(400);
    expect(answer.body).toMatch(/recovery|late|72/i);
    expect((await audit(did)).every(entry => !entry.nullified)).toBe(true);
  });
});

describe('the signer refuses everything outside the allowlist', () => {
  let provider;
  let did;
  let current;
  let base;
  beforeAll(async () => {
    await setClock(Date.now());
    provider = makeProvider();
    did = await provider.createIdentity();
    const log = await audit(did);
    current = { operation: log[0].operation, cid: log[0].cid };
    base = {
      type: 'plc_operation',
      rotationKeys: [...current.operation.rotationKeys],
      verificationMethods: { ...current.operation.verificationMethods },
      alsoKnownAs: [...current.operation.alsoKnownAs],
      services: { ...current.operation.services },
      prev: current.cid
    };
  });

  const userKey = () => P256Keypair.create().then(key => key.did());

  test.each([
    [
      'a second key added below the provider',
      async () => [
        { ...base, rotationKeys: [provider.rotationDidKey(), await userKey()] },
        { kind: 'add-recovery-key', recoveryKey: await userKey() }
      ]
    ],
    [
      'a changed service alongside the key',
      async () => {
        const key = await userKey();
        return [
          {
            ...base,
            rotationKeys: [key, provider.rotationDidKey()],
            services: { atproto_pds: { type: 'AtprotoPersonalDataServer', endpoint: 'https://evil.example' } }
          },
          { kind: 'add-recovery-key', recoveryKey: key }
        ];
      }
    ],
    [
      'an extra verification method',
      async () => {
        const key = await userKey();
        return [
          {
            ...base,
            rotationKeys: [key, provider.rotationDidKey()],
            verificationMethods: { ...base.verificationMethods, other: key }
          },
          { kind: 'add-recovery-key', recoveryKey: key }
        ];
      }
    ],
    [
      'a tombstone',
      async () => [
        { type: 'plc_tombstone', prev: current.cid },
        { kind: 'add-recovery-key', recoveryKey: await userKey() }
      ]
    ],
    [
      'an operation with a stale prev',
      async () => {
        const key = await userKey();
        return [
          {
            ...base,
            rotationKeys: [key, provider.rotationDidKey()],
            prev: 'bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
          },
          { kind: 'add-recovery-key', recoveryKey: key }
        ];
      }
    ],
    [
      'a transition outside the allowlist',
      async () => [{ ...base, rotationKeys: [await userKey()] }, { kind: 'remove-provider-key' }]
    ],
    [
      'a recovery key replacement without re-authentication',
      async () => {
        const key = await userKey();
        return [
          { ...base, rotationKeys: [key, provider.rotationDidKey()] },
          { kind: 'replace-recovery-key', recoveryKey: key }
        ];
      }
    ],
    [
      'a PDS move the user did not ask for',
      async () => [
        { ...base, services: { atproto_pds: { type: 'AtprotoPersonalDataServer', endpoint: 'https://evil.example' } } },
        {
          kind: 'move-pds',
          endpoint: 'https://evil.example',
          signingKey: provider.commitDidKey(),
          userRequested: false,
          userReauthenticatedAt: new Date().toISOString()
        }
      ]
    ],
    [
      'an Ed25519 recovery key (not a rotation key curve)',
      async () => {
        const ed = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
        return [
          { ...base, rotationKeys: [ed, provider.rotationDidKey()] },
          { kind: 'add-recovery-key', recoveryKey: ed }
        ];
      }
    ]
  ])('refuses %s, and signs nothing', async (_label, make) => {
    const [unsigned, transition] = await make();
    const error = await provider.signUpdate(did, unsigned, transition).catch(e => e);
    expect(error).toMatchObject({ type: 'PLC_TRANSITION_NOT_AUTHORIZED' });
    expect(error.code).toBeGreaterThanOrEqual(400);
    expect(await audit(did)).toHaveLength(1);
  });

  test('signs the one operation the allowlisted transition makes, with prev read from the directory', async () => {
    const key = await userKey();
    const signed = await provider.signUpdate(
      did,
      { ...base, rotationKeys: [key, provider.rotationDidKey()] },
      {
        kind: 'add-recovery-key',
        recoveryKey: key
      }
    );
    expect(signed).toMatchObject({ did, prev: current.cid, algorithm: 'k256' });
  });

  test('refuses a provider key rotation whose new key is not one of this account', async () => {
    const outsider = makeKey();
    await expect(
      provider.signUpdate(
        did,
        { ...base, verificationMethods: { atproto: outsider.didKey } },
        { kind: 'rotate-provider-key', purpose: 'commit', newKey: outsider.didKey },
        { newKeyRef: 'http://localhost:3000/bob/data/key-commit' }
      )
    ).rejects.toMatchObject({ type: 'INVALID_INPUT' });
  });

  test('refuses a transition whose operation would be over 7,500 bytes', () => {
    const { buildPlcUpdateOperation, plcSignedOperationSize, PLC_MAX_OPERATION_BYTES } = modules.policy;
    // A current state near the limit (written by someone else's key, say): any growth tips it over.
    const services = Object.fromEntries(
      Array.from({ length: 8 }, (_, i) => [`s${i}`, { type: 'X', endpoint: `https://${'b'.repeat(400)}.example` }])
    );
    const alsoKnownAs = [
      `at://${HANDLE}`,
      ...Array.from({ length: 7 }, (_, i) => `https://${'a'.repeat(400)}${i}.example`)
    ];
    const near = { ...base, services: { ...base.services, ...services }, alsoKnownAs, prev: current.cid };
    // Pad one alias so the operation is just under the limit.
    near.services.pad = { type: 'X', endpoint: '' };
    near.services.pad.endpoint = 'p'.repeat(PLC_MAX_OPERATION_BYTES - 60 - plcSignedOperationSize(near));
    expect(plcSignedOperationSize(near)).toBeLessThan(PLC_MAX_OPERATION_BYTES);
    expect(plcSignedOperationSize(near)).toBeGreaterThan(PLC_MAX_OPERATION_BYTES - 100);
    expect(() =>
      buildPlcUpdateOperation({
        current: { operation: { ...near, sig: 'x' }, cid: current.cid },
        transition: {
          kind: 'update-handle',
          handle: `${'d'.repeat(60)}.${'e'.repeat(60)}.${'f'.repeat(60)}.example.org`,
          userRequested: true
        },
        provider: { rotationKey: provider.rotationDidKey(), commitKey: provider.commitDidKey() }
      })
    ).toThrow(/7500 bytes/);
  });

  test('the directory stand-in refuses an operation over 7,500 bytes', async () => {
    const owner = await Secp256k1Keypair.create();
    const genesis = await userSignedOp(owner, {
      type: 'plc_operation',
      rotationKeys: [owner.did()],
      verificationMethods: { atproto: owner.did() },
      alsoKnownAs: Array.from({ length: 20 }, (_, i) => `https://${'c'.repeat(400)}${i}.example`),
      services: {},
      prev: null
    });
    const newDid = modules.log.didForGenesisOperation(genesis);
    const answer = await postOp(newDid, genesis);
    expect(answer.status).toBe(400);
    expect(answer.body).toMatch(/7500/);
  });
});

describe('replacing a lost recovery key', () => {
  test('needs the password, and then the old key loses all authority', async () => {
    const provider = makeProvider();
    const did = await provider.createIdentity();
    const lost = await P256Keypair.create();
    await provider.asUser('setRecoveryKey', { recoveryKey: lost.did(), password: PASSWORD });
    const replacement = await P256Keypair.create();

    await expect(provider.asUser('setRecoveryKey', { recoveryKey: replacement.did() })).rejects.toMatchObject({
      code: 401,
      type: 'ATPROTO_RECOVERY_KEY_REAUTH_REQUIRED'
    });
    await expect(
      provider.asUser('setRecoveryKey', { recoveryKey: replacement.did(), password: 'wrong' })
    ).rejects.toMatchObject({ code: 401, type: 'ATPROTO_RECOVERY_KEY_REAUTH_FAILED' });
    expect(await audit(did)).toHaveLength(2);

    const replaced = await provider.asUser('setRecoveryKey', { recoveryKey: replacement.did(), password: PASSWORD });
    expect(replaced).toMatchObject({ status: 'confirmed', kind: 'replace-recovery-key' });
    const log = await audit(did);
    expect(log[2].operation.rotationKeys).toEqual([replacement.did(), provider.rotationDidKey()]);

    // Whoever finds the old key can no longer sign for the identity.
    const hijack = await userSignedOp(lost, {
      type: 'plc_operation',
      rotationKeys: [lost.did()],
      verificationMethods: { atproto: lost.did() },
      alsoKnownAs: [`at://${HANDLE}`],
      services: { atproto_pds: { type: 'AtprotoPersonalDataServer', endpoint: 'https://thief.example' } },
      prev: log[2].cid
    });
    expect((await postOp(did, hijack)).status).toBe(400);
  });

  test('a stale re-authentication is refused by the signer itself', async () => {
    const provider = makeProvider();
    const did = await provider.createIdentity();
    await provider.asUser('setRecoveryKey', { recoveryKey: (await P256Keypair.create()).did(), password: PASSWORD });
    const log = await audit(did);
    const key = (await P256Keypair.create()).did();
    const stale = new Date(Date.now() - 11 * 60 * 1000).toISOString();
    const unsigned = {
      type: 'plc_operation',
      rotationKeys: [key, provider.rotationDidKey()],
      verificationMethods: log[1].operation.verificationMethods,
      alsoKnownAs: log[1].operation.alsoKnownAs,
      services: log[1].operation.services,
      prev: log[1].cid
    };
    await expect(
      provider.signUpdate(did, unsigned, {
        kind: 'replace-recovery-key',
        recoveryKey: key,
        userReauthenticatedAt: stale
      })
    ).rejects.toMatchObject({ code: 401, type: 'PLC_TRANSITION_NOT_AUTHORIZED' });
  });
});

describe('provider key rotation', () => {
  test('rotates the commit key and switches the binding once the directory confirms it', async () => {
    const provider = makeProvider();
    const did = await provider.createIdentity();
    const before = provider.binding.atSigningKeyRef;
    const result = await provider.call('atproto-plc-identity.submitTransition', {
      canonicalAccountId: ACCOUNT,
      transition: { kind: 'rotate-provider-key', purpose: 'commit' }
    });
    expect(result.status).toBe('confirmed');
    await provider.deliverEvents();
    expect(provider.binding.atSigningKeyRef).not.toBe(before);
    const log = await audit(did);
    expect(log[1].operation.verificationMethods.atproto).toBe(provider.commitDidKey());
    expect(log[1].operation.rotationKeys).toEqual(log[0].operation.rotationKeys);
  });
});

describe('the submitter retries update operations', () => {
  test('a directory outage is retried with the same operation until it is confirmed', async () => {
    const provider = makeProvider();
    const did = await provider.createIdentity();
    await failNext(503, 2);
    const user = await P256Keypair.create();
    const first = await provider.asUser('setRecoveryKey', { recoveryKey: user.did(), password: PASSWORD });
    expect(first).toMatchObject({ status: 'pending', attempts: 1, lastError: 'PLC_SUBMIT_HTTP_503' });

    // A second, different update for the same DID is refused while this one is in flight.
    await expect(
      provider.call('atproto-plc-identity.submitTransition', {
        canonicalAccountId: ACCOUNT,
        transition: { kind: 'update-handle', handle: 'other.example.org', userRequested: true }
      })
    ).rejects.toMatchObject({ type: 'ATPROTO_PLC_UPDATE_IN_FLIGHT' });

    const { Submitter } = modules;
    const retryUntilDone = async () => {
      for (let i = 0; i < 10; i += 1) {
        await new Promise(resolve => setTimeout(resolve, 250));
        const outcome = await Submitter.methods._reconcile.call(provider.submitter);
        expect(outcome.reconciled).toBeGreaterThanOrEqual(0);
        const state = await provider.submitter.redis.get(`plc-submitter:update-pending:${did}`);
        if (!state) return;
      }
      throw new Error('never confirmed');
    };
    await retryUntilDone();
    const log = await audit(did);
    expect(log).toHaveLength(2);
    expect(log[1].cid).toBe(first.opCid);
    await provider.deliverEvents();
    const { notices } = await provider.asUser('listNotices');
    expect(notices[0]).toMatchObject({ kind: 'add-recovery-key', status: 'confirmed', opCid: first.opCid });
  });

  test('an update the directory committed is confirmed, not failed, when its answers were lost and attempts ran out', async () => {
    const provider = makeProvider();
    const did = await provider.createIdentity();
    provider.submitter.settings.maxAttempts = 1;
    // Every answer to the POST is lost after the directory commits, and the read-back fails too at first.
    await failNext(503, 1, true);
    const user = await P256Keypair.create();
    const first = await provider.asUser('setRecoveryKey', { recoveryKey: user.did(), password: PASSWORD });
    expect(first).toMatchObject({ status: 'pending', attempts: 1, lastError: 'PLC_SUBMIT_HTTP_503' });
    expect((await audit(did)).map(entry => entry.cid)).toContain(first.opCid);

    await new Promise(resolve => setTimeout(resolve, 250));
    const outcome = await provider.submitter._submitUpdate(did);
    expect(outcome).toMatchObject({ status: 'confirmed', opCid: first.opCid });
    await provider.deliverEvents();
    const { notices } = await provider.asUser('listNotices');
    expect(notices[0]).toMatchObject({ kind: 'add-recovery-key', status: 'confirmed', opCid: first.opCid });
    expect(notices.some(notice => notice.status === 'failed')).toBe(false);
  });

  test('two submits of the same update at once announce it once', async () => {
    const provider = makeProvider();
    const did = await provider.createIdentity();
    await failNext(503, 1);
    const user = await P256Keypair.create();
    const first = await provider.asUser('setRecoveryKey', { recoveryKey: user.did(), password: PASSWORD });
    expect(first).toMatchObject({ status: 'pending' });
    await new Promise(resolve => setTimeout(resolve, 250));
    const outcomes = await Promise.all([provider.submitter._submitUpdate(did), provider.submitter._submitUpdate(did)]);
    expect(outcomes.filter(outcome => outcome.status === 'confirmed')).toHaveLength(1);
    expect(outcomes.filter(outcome => outcome.status === 'pending')).toHaveLength(1);
    await provider.deliverEvents();
    const { notices } = await provider.asUser('listNotices');
    expect(notices.filter(notice => notice.opCid === first.opCid)).toHaveLength(1);
  });

  test('a refused update is a definitive failure, and the user is told', async () => {
    const provider = makeProvider();
    const did = await provider.createIdentity();
    const user = await P256Keypair.create();
    await failNext(400, 1);
    const result = await provider.asUser('setRecoveryKey', { recoveryKey: user.did(), password: PASSWORD });
    expect(result).toMatchObject({ status: 'failed', lastError: 'PLC_UPDATE_REJECTED_HTTP_400' });
    await provider.deliverEvents();
    const { notices } = await provider.asUser('listNotices');
    expect(notices[0]).toMatchObject({ kind: 'add-recovery-key', status: 'failed' });
    // A later attempt is built from the directory's state again and goes through.
    expect(await provider.asUser('setRecoveryKey', { recoveryKey: user.did(), password: PASSWORD })).toMatchObject({
      status: 'confirmed'
    });
    expect(await audit(did)).toHaveLength(2);
  });
});

describe('the production fuse stays closed', () => {
  const { AtprotoProvisioningService } = require('../services/core/atproto-provisioning.mts');
  let saved;
  beforeEach(() => {
    saved = { NODE_ENV: process.env.NODE_ENV, PLC: process.env.APODS_ATPROTO_ENABLE_PLC_SUBMISSION };
    process.env.NODE_ENV = 'production';
    delete process.env.APODS_ATPROTO_ENABLE_PLC_SUBMISSION; // PLC submission is on by default
  });
  afterEach(() => {
    process.env.NODE_ENV = saved.NODE_ENV;
    if (saved.PLC === undefined) delete process.env.APODS_ATPROTO_ENABLE_PLC_SUBMISSION;
    else process.env.APODS_ATPROTO_ENABLE_PLC_SUBMISSION = saved.PLC;
  });

  test('provisioning and repository bootstrap refuse with 503 before any side effect, PLC submission on', async () => {
    const { plcSubmissionEnabled } = require('../utils/atproto-plc-directory-policy.mts');
    expect(plcSubmissionEnabled()).toBe(true);
    const calls = [];
    const ctx = {
      params: { canonicalAccountId: ACCOUNT, webId: ACCOUNT, didMethod: 'plc' },
      call: async action => {
        calls.push(action);
        return null;
      }
    };
    await expect(
      AtprotoProvisioningService.actions.provisionForAccount.handler.call(
        {
          ...AtprotoProvisioningService.methods,
          settings: { ...AtprotoProvisioningService.settings, plcSubmissionEnabled: true }
        },
        ctx
      )
    ).rejects.toMatchObject({ code: 503, type: 'ATPROTO_PDS_REPOSITORY_NOT_READY' });
    await expect(
      AtprotoProvisioningService.methods.initializeRepoState.call(
        { ...AtprotoProvisioningService.methods, settings: AtprotoProvisioningService.settings },
        ctx,
        { canonicalAccountId: ACCOUNT, did: 'did:plc:abcdefghijklmnopqrstuvwx', handle: HANDLE }
      )
    ).rejects.toMatchObject({ code: 503, type: 'ATPROTO_PDS_REPOSITORY_NOT_READY' });
    expect(calls).toEqual([]);
  });
});

describe('PLC submission switch', () => {
  const { plcSubmissionEnabled, allowMockAtprotoIdentity } = require('../utils/atproto-plc-directory-policy.mts');
  test('is on unless set to false, and refuses other values', () => {
    expect(plcSubmissionEnabled({})).toBe(true);
    expect(plcSubmissionEnabled({ APODS_ATPROTO_ENABLE_PLC_SUBMISSION: 'true' })).toBe(true);
    expect(plcSubmissionEnabled({ APODS_ATPROTO_ENABLE_PLC_SUBMISSION: 'false' })).toBe(false);
    expect(() => plcSubmissionEnabled({ APODS_ATPROTO_ENABLE_PLC_SUBMISSION: 'yes' })).toThrow();
    // Placeholder identities only when submission is switched off, never in production.
    expect(allowMockAtprotoIdentity({ NODE_ENV: 'test' })).toBe(false);
    expect(allowMockAtprotoIdentity({ NODE_ENV: 'test', APODS_ATPROTO_ENABLE_PLC_SUBMISSION: 'false' })).toBe(true);
    expect(allowMockAtprotoIdentity({ NODE_ENV: 'production', APODS_ATPROTO_ENABLE_PLC_SUBMISSION: 'false' })).toBe(
      false
    );
  });
});
