'use strict';

// Phase 2 of the ATProto plan: the user's own rotation key on their did:plc, added the way Bluesky's reference PDS
// does it (com.atproto.identity.requestPlcOperationSignature, signPlcOperation, submitPlcOperation, as goat calls
// them; the sidecar serves the XRPC methods and calls these actions), and the provider-signed PLC updates around it. Everything runs against a local PLC directory (tests/support/plc-directory-stand-in.mjs) that accepts or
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
const EMAIL = 'alice@example.org';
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
  async incr(key) {
    const value = Number(this.values.get(key) || 0) + 1;
    this.values.set(key, String(value));
    return value;
  }
  async pexpire(key) {
    return this.values.has(key) ? 1 : 0;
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

/** A P-256 key, as the key store keeps an account's KEM key. */
function makeKemKey() {
  const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const jwk = pair.publicKey.export({ format: 'jwk' });
  const uncompressed = Buffer.concat([
    Buffer.from([0x04]),
    Buffer.from(jwk.x, 'base64url'),
    Buffer.from(jwk.y, 'base64url')
  ]);
  return {
    privateKeyPem: pair.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    publicKeyPem: pair.publicKey.export({ type: 'spki', format: 'pem' }),
    didKey: formatDidKey('ES256', uncompressed),
    kem: true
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

/** goat's agnostic.IdentitySignPlcOperation_Input, as json.Unmarshal fills it from the directory's /data JSON. */
function goatSignInput(data, token) {
  const { rotationKeys, alsoKnownAs, verificationMethods, services } = JSON.parse(JSON.stringify(data));
  return {
    ...(alsoKnownAs ? { alsoKnownAs } : {}),
    ...(rotationKeys ? { rotationKeys } : {}),
    ...(services ? { services } : {}),
    ...(token ? { token } : {}),
    ...(verificationMethods ? { verificationMethods } : {})
  };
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
  const sent = [];
  const calls = [];
  const account = { username: 'alice', email: EMAIL };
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
      case 'keys.generateAtprotoKemKey': {
        const key = makeKemKey();
        const keyRef = `http://localhost:3000/alice/data/key-kem-${++keyCounter}`;
        keys.set(keyRef, key);
        return { keyRef, publicKeyMultibase: key.didKey.slice('did:key:'.length) };
      }
      case 'keys.getAtprotoKemKeyPair': {
        const key = keys.get(params.keyRef);
        if (!key?.kem) throw new Error('KEY_INVALID');
        return { keyRef: params.keyRef, privateKeyPem: key.privateKeyPem };
      }
      case 'keys.getAtprotoKemPublicKey': {
        const key = keys.get(params.keyRef);
        if (!key?.kem) throw new Error('KEY_INVALID');
        return { keyRef: params.keyRef, publicKeyMultibase: key.didKey.slice('did:key:'.length) };
      }
      case 'rate-limiter.check':
        return { allowed: !limited.has(params.bucket) };
      case 'auth.account.findByWebId':
        return { ...account };
      case 'mail-notifications.notify':
        mails.push(params);
        return { queued: true };
      case 'mail-notifications.send':
        sent.push(params);
        return { sent: true };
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

  /** What the sidecar calls for the account owner's session (it has checked the session; we get its DID). */
  const asSidecar = (action, params = {}) =>
    Identity.actions[action].handler.call(identity, {
      params: { canonicalAccountId: ACCOUNT, did: binding.atprotoDid, ...params },
      meta: {},
      call
    });

  /** goat account plc request-token: the code arrives by mail. */
  async function requestToken() {
    expect(await asSidecar('requestPlcOperationSignature')).toEqual({});
    const mail = sent[sent.length - 1];
    expect(mail).toMatchObject({ to: EMAIL, template: 'single-mail' });
    const match = /code within \d+ minutes: ([A-Z2-7]{5}-[A-Z2-7]{5})/.exec(mail.data.content);
    expect(match).not.toBeNull();
    expect(mail.data.title).not.toContain(match[1]);
    return match[1];
  }

  /**
   * goat account plc add-rotation-key [--first] --token <code> <did:key>: read the DID's data from the directory,
   * insert or append the key, have this host sign it (the JSON goes through goat's IdentitySignPlcOperation_Input,
   * which keeps rotationKeys, alsoKnownAs, verificationMethods and services, drops did, and adds token), then submit
   * the signed operation here.
   */
  async function goatAddRotationKey(key, { first = false, token } = {}) {
    const data = await (await fetch(`${directoryUrl}/${binding.atprotoDid}/data`)).json();
    data.rotationKeys = first ? [key, ...data.rotationKeys] : [...data.rotationKeys, key];
    const body = goatSignInput(data, token ?? (await requestToken()));
    const { operation } = await asSidecar('signPlcOperation', body);
    const submitted = await asSidecar('submitPlcOperation', { operation: JSON.parse(JSON.stringify(operation)) });
    return { operation, submitted };
  }

  /** The internal path the provider's own transitions take (no token: provider- or admin-initiated). */
  const addRecoveryKey = recoveryKey =>
    call('atproto-plc-identity.submitTransition', {
      canonicalAccountId: ACCOUNT,
      transition: { kind: 'add-recovery-key', recoveryKey }
    });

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
    account,
    mails,
    sent,
    calls,
    limited,
    events,
    submitter,
    identity,
    call,
    deliverEvents,
    createIdentity,
    asUser,
    asSidecar,
    requestToken,
    goatAddRotationKey,
    addRecoveryKey,
    signUpdate,
    rotationDidKey: () => keys.get(binding.atRotationKeyRef).didKey,
    commitDidKey: () => keys.get(binding.atSigningKeyRef).didKey,
    kemDidKey: () => keys.get(binding.atKemKeyRef)?.didKey,
    publishKemKeys: () => modules.Identity.methods.publishKemKeys.call(identity)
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
    signingSchema: require('../services/signing.service.mts').SigningService,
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

describe("adding a key of the user's, as goat account plc add-rotation-key does", () => {
  test('--first: code by mail, sign with the code, submit; the key ranks above the provider key, and the user is told', async () => {
    const provider = makeProvider();
    const did = await provider.createIdentity();
    await provider.deliverEvents();
    // goat key generate: the key is made on the user's machine; only its did:key reaches this host.
    const user = await P256Keypair.create();

    const token = await provider.requestToken();
    const { operation, submitted } = await provider.goatAddRotationKey(user.did(), { first: true, token });
    expect(operation.rotationKeys).toEqual([user.did(), provider.rotationDidKey()]);
    expect(submitted).toMatchObject({ status: 'confirmed', did, opCid: modules.log.plcOperationCid(operation) });
    await provider.deliverEvents();

    const log = await audit(did);
    expect(log).toHaveLength(2);
    expect(log[1].operation).toEqual(operation);
    expect(log[1].operation.prev).toBe(log[0].cid);
    expect(log[1].nullified).toBe(false);
    // Our CID and DAG-CBOR agree with the reference implementation's.
    expect(modules.log.plcOperationCid(log[1].operation)).toBe(log[1].cid);

    const status = await provider.asUser('getStatus');
    expect(status).toMatchObject({ available: true, did, providerHasAuthority: true });
    expect(status.rotationKeys).toEqual([
      { didKey: user.did(), holder: 'other', ranksAboveProvider: true },
      { didKey: provider.rotationDidKey(), holder: 'provider', ranksAboveProvider: false }
    ]);

    // A notice for the genesis, the signature and the update: in-app and by mail.
    const { notices } = await provider.asUser('listNotices');
    expect(notices.map(notice => [notice.kind, notice.status])).toEqual([
      ['add-recovery-key', 'confirmed'],
      ['add-recovery-key', 'signed'],
      ['genesis', 'confirmed']
    ]);
    expect(notices[0].undoUntil).toBeNull();
    expect(notices[0].message).not.toMatch(/undo it/);
    expect(provider.mails).toHaveLength(3);
    // The code is used up, and it is stored nowhere: only the mail holds it.
    await expect(
      provider.asSidecar('signPlcOperation', { token, alsoKnownAs: ['at://other.example.org'] })
    ).rejects.toMatchObject({ type: 'InvalidToken' });
    const stored = JSON.stringify({
      notices,
      mails: provider.mails,
      identity: [...provider.identity.redis.values],
      submitter: [...provider.submitter.redis.values]
    });
    expect(stored).not.toContain(token);
    for (const key of provider.keys.values()) expect(stored).not.toContain(key.privateKeyPem.slice(40, 80));
  });

  test('without --first: goat appends the key, directly after the provider key', async () => {
    const provider = makeProvider();
    const did = await provider.createIdentity();
    const user = await Secp256k1Keypair.create();
    const { operation, submitted } = await provider.goatAddRotationKey(user.did());
    expect(operation.rotationKeys).toEqual([provider.rotationDidKey(), user.did()]);
    expect(submitted.status).toBe('confirmed');
    expect((await audit(did))[1].operation.rotationKeys).toEqual([provider.rotationDidKey(), user.did()]);
    await provider.deliverEvents();
    const { notices } = await provider.asUser('listNotices');
    expect(notices[0]).toMatchObject({ kind: 'append-user-key', status: 'confirmed' });
    // The drift check takes a key after ours as expected.
    const summary = await modules.Identity.methods.runDriftCheck.call(provider.identity);
    expect(summary).toMatchObject({ checked: 1 });
    const drift = JSON.parse((await provider.identity.redis.get(`plc-identity:drift:${did}`)) || 'null');
    expect(drift).toBeNull();
  });

  test('a lower-case code works, as the reference PDS upper-cases it', async () => {
    const provider = makeProvider();
    await provider.createIdentity();
    const user = await P256Keypair.create();
    const token = await provider.requestToken();
    const { submitted } = await provider.goatAddRotationKey(user.did(), { first: true, token: token.toLowerCase() });
    expect(submitted.status).toBe('confirmed');
  });
});

describe('the mailed code', () => {
  test('is needed, must be the one mailed, and is refused when wrong, expired or used', async () => {
    const provider = makeProvider();
    const did = await provider.createIdentity();
    const user = await P256Keypair.create();
    const body = { rotationKeys: [user.did(), provider.rotationDidKey()] };

    await expect(provider.asSidecar('signPlcOperation', body)).rejects.toMatchObject({
      code: 400,
      type: 'InvalidRequest',
      message: 'email confirmation token required to sign PLC operations'
    });
    // No code was asked for yet.
    await expect(provider.asSidecar('signPlcOperation', { ...body, token: 'AAAAA-AAAAA' })).rejects.toMatchObject({
      type: 'InvalidToken'
    });

    const token = await provider.requestToken();
    for (const wrong of ['AAAAA-AAAAA', 'not a code', 42]) {
      await expect(provider.asSidecar('signPlcOperation', { ...body, token: wrong })).rejects.toMatchObject({
        code: 400,
        type: 'InvalidToken'
      });
    }
    // A newer code replaces the older one.
    const newer = await provider.requestToken();
    await expect(provider.asSidecar('signPlcOperation', { ...body, token })).rejects.toMatchObject({
      type: 'InvalidToken'
    });

    // 15 minutes later it has expired.
    const issuedAt = Date.now();
    const clock = jest.spyOn(Date, 'now').mockReturnValue(issuedAt + 16 * 60 * 1000);
    try {
      await expect(provider.asSidecar('signPlcOperation', { ...body, token: newer })).rejects.toMatchObject({
        code: 400,
        type: 'ExpiredToken'
      });
    } finally {
      clock.mockRestore();
    }
    await expect(provider.asSidecar('signPlcOperation', { ...body, token: newer })).rejects.toMatchObject({
      type: 'InvalidToken'
    });

    // A good code signs once.
    const good = await provider.requestToken();
    const { operation } = await provider.asSidecar('signPlcOperation', { ...body, token: good });
    expect(operation.rotationKeys).toEqual(body.rotationKeys);
    await expect(provider.asSidecar('signPlcOperation', { ...body, token: good })).rejects.toMatchObject({
      type: 'InvalidToken'
    });
    expect(provider.calls.filter(action => action === 'signing.signAtprotoPlcUpdate')).toHaveLength(1);
    expect(await audit(did)).toHaveLength(1);
  });

  test('is dropped after five wrong tries', async () => {
    const provider = makeProvider();
    await provider.createIdentity();
    const user = await P256Keypair.create();
    const body = { rotationKeys: [user.did(), provider.rotationDidKey()] };
    const token = await provider.requestToken();
    for (let i = 0; i < 5; i += 1) {
      await expect(provider.asSidecar('signPlcOperation', { ...body, token: 'AAAAA-AAAAA' })).rejects.toMatchObject({
        type: 'InvalidToken'
      });
    }
    await expect(provider.asSidecar('signPlcOperation', { ...body, token })).rejects.toMatchObject({
      type: 'InvalidToken'
    });
  });

  test('wrong tries made at the same time are each counted', async () => {
    const provider = makeProvider();
    await provider.createIdentity();
    const user = await P256Keypair.create();
    const body = { rotationKeys: [user.did(), provider.rotationDidKey()] };
    const token = await provider.requestToken();
    const tries = await Promise.allSettled(
      Array.from({ length: 6 }, () => provider.asSidecar('signPlcOperation', { ...body, token: 'AAAAA-AAAAA' }))
    );
    expect(tries.every(item => item.status === 'rejected' && item.reason.type === 'InvalidToken')).toBe(true);
    await expect(provider.asSidecar('signPlcOperation', { ...body, token })).rejects.toMatchObject({
      type: 'InvalidToken'
    });
    expect(provider.calls.filter(action => action === 'signing.signAtprotoPlcUpdate')).toHaveLength(0);
  });

  test('a used code is not brought back by a wrong try made at the same time', async () => {
    const provider = makeProvider();
    await provider.createIdentity();
    const user = await P256Keypair.create();
    const body = { rotationKeys: [user.did(), provider.rotationDidKey()] };
    const token = await provider.requestToken();
    const [good, wrong] = await Promise.allSettled([
      provider.asSidecar('signPlcOperation', { ...body, token }),
      provider.asSidecar('signPlcOperation', { ...body, token: 'AAAAA-AAAAA' })
    ]);
    expect(good.status).toBe('fulfilled');
    expect(wrong).toMatchObject({ status: 'rejected', reason: { type: 'InvalidToken' } });
    await expect(provider.asSidecar('signPlcOperation', { ...body, token })).rejects.toMatchObject({
      type: 'InvalidToken'
    });
    expect(provider.calls.filter(action => action === 'signing.signAtprotoPlcUpdate')).toHaveLength(1);
  });

  test('needs an address to mail it to, and is rate limited', async () => {
    const provider = makeProvider();
    await provider.createIdentity();
    provider.account.email = undefined;
    await expect(provider.asSidecar('requestPlcOperationSignature')).rejects.toMatchObject({
      code: 400,
      type: 'InvalidRequest',
      message: 'account does not have an email address'
    });
    provider.account.email = EMAIL;
    provider.limited.add('atproto_plc_token');
    await expect(provider.asSidecar('requestPlcOperationSignature')).rejects.toMatchObject({ code: 429 });
    expect(provider.sent).toHaveLength(0);
  });

  test('is for this account and its DID only', async () => {
    const provider = makeProvider();
    await provider.createIdentity();
    await expect(
      provider.asSidecar('requestPlcOperationSignature', { did: 'did:plc:abcdefghijklmnopqrstuvwx' })
    ).rejects.toMatchObject({ code: 400, type: 'InvalidRequest' });
    expect(provider.sent).toHaveLength(0);
  });
});

describe('signPlcOperation signs only allowlisted changes, even with a valid code', () => {
  let provider;
  let did;
  beforeEach(async () => {
    provider = makeProvider();
    did = await provider.createIdentity();
  });

  const newKey = () => P256Keypair.create().then(key => key.did());

  test.each([
    ['the provider key removed', async p => ({ rotationKeys: [await newKey()] })],
    ['two keys added at once', async p => ({ rotationKeys: [await newKey(), await newKey(), p.rotationDidKey()] })],
    ['a new signing key without a move', async () => ({ verificationMethods: { atproto: await newKey() } })],
    [
      'an extra verification method',
      async p => ({ verificationMethods: { atproto: p.commitDidKey(), other: await newKey() } })
    ],
    [
      'a key added with a new handle',
      async p => ({ rotationKeys: [await newKey(), p.rotationDidKey()], alsoKnownAs: ['at://other.example.org'] })
    ],
    [
      'an extra service alongside a move',
      async () => ({
        services: {
          atproto_pds: { type: 'AtprotoPersonalDataServer', endpoint: 'https://new.example' },
          other: { type: 'X', endpoint: 'https://x.example' }
        },
        verificationMethods: { atproto: await newKey() }
      })
    ],
    ['nothing changed', async () => ({})]
  ])('refuses %s', async (_label, make) => {
    const body = await make(provider);
    const token = await provider.requestToken();
    const error = await provider.asSidecar('signPlcOperation', { ...body, token }).catch(e => e);
    expect(error).toMatchObject({ type: 'PLC_TRANSITION_NOT_AUTHORIZED' });
    expect(provider.calls).not.toContain('signing.signAtprotoPlcUpdate');
    // The code was accepted and used, as the reference PDS does: a new request needs a new code.
    await expect(provider.asSidecar('signPlcOperation', { ...body, token })).rejects.toMatchObject({
      type: 'InvalidToken'
    });
    expect(await audit(did)).toHaveLength(1);
  });

  test('refuses malformed fields', async () => {
    const token = await provider.requestToken();
    await expect(provider.asSidecar('signPlcOperation', { token, rotationKeys: 'did:key:z' })).rejects.toMatchObject({
      code: 400,
      type: 'InvalidRequest'
    });
  });

  test("replaces one key of the user's in place", async () => {
    const lost = await P256Keypair.create();
    await provider.goatAddRotationKey(lost.did(), { first: true });
    const replacement = await P256Keypair.create();
    const data = await (await fetch(`${directoryUrl}/${did}/data`)).json();
    const token = await provider.requestToken();
    const { operation } = await provider.asSidecar(
      'signPlcOperation',
      goatSignInput({ ...data, rotationKeys: [replacement.did(), provider.rotationDidKey()] }, token)
    );
    const submitted = await provider.asSidecar('submitPlcOperation', { operation });
    expect(submitted.status).toBe('confirmed');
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
    await provider.deliverEvents();
    const { notices } = await provider.asUser('listNotices');
    expect(notices[0]).toMatchObject({ kind: 'replace-recovery-key', status: 'confirmed' });
  });

  test('signs a handle change', async () => {
    const token = await provider.requestToken();
    const { operation } = await provider.asSidecar('signPlcOperation', {
      token,
      alsoKnownAs: ['at://alice.other.example']
    });
    expect(operation.alsoKnownAs).toEqual(['at://alice.other.example']);
    // Submitted here it is refused, as the reference PDS refuses a handle that is not the account's.
    await expect(provider.asSidecar('submitPlcOperation', { operation })).rejects.toMatchObject({
      type: 'InvalidRequest',
      message: 'Incorrect handle in alsoKnownAs'
    });
  });

  test('signs a move to another PDS as goat account migrate asks for it, for the new host to submit', async () => {
    // The new host's com.atproto.identity.getRecommendedDidCredentials.
    const newHost = await Secp256k1Keypair.create();
    const newSigning = await Secp256k1Keypair.create();
    const recommended = {
      alsoKnownAs: ['at://alice.new-host.example'],
      rotationKeys: [newHost.did()],
      services: { atproto_pds: { type: 'AtprotoPersonalDataServer', endpoint: 'https://new-host.example' } },
      verificationMethods: { atproto: newSigning.did() }
    };
    const token = await provider.requestToken();
    const { operation } = await provider.asSidecar('signPlcOperation', { ...recommended, token });
    expect(operation).toMatchObject({ ...recommended, prev: (await audit(did))[0].cid });
    // This host refuses to submit a move away from itself (the new host submits it).
    await expect(provider.asSidecar('submitPlcOperation', { operation })).rejects.toMatchObject({
      type: 'InvalidRequest',
      message: "Rotation keys do not include server's rotation key"
    });
    expect((await postOp(did, operation)).status).toBe(200);
    expect((await audit(did))[1].operation.services.atproto_pds.endpoint).toBe('https://new-host.example');
  });
});

describe('submitPlcOperation', () => {
  test("checks the operation as the reference PDS does, and the DID's log", async () => {
    const provider = makeProvider();
    const did = await provider.createIdentity();
    const user = await P256Keypair.create();
    const [genesis] = await audit(did);
    const base = { ...genesis.operation };
    delete base.sig;
    const valid = { ...base, rotationKeys: [user.did(), provider.rotationDidKey()], prev: genesis.cid };
    const signedByProvider = async unsigned => {
      const pem = provider.keys.get(provider.binding.atRotationKeyRef).privateKeyPem;
      const key = await Secp256k1Keypair.import(
        Buffer.from(crypto.createPrivateKey(pem).export({ format: 'jwk' }).d, 'base64url')
      );
      return userSignedOp(key, unsigned);
    };
    const refused = async (operation, message) => {
      await expect(provider.asSidecar('submitPlcOperation', { operation })).rejects.toMatchObject({
        code: 400,
        type: 'InvalidRequest',
        ...(message ? { message } : {})
      });
    };
    await refused({ hello: 'world' }, 'Invalid operation');
    await refused(await signedByProvider({ ...valid, prev: null }));
    await refused(
      await signedByProvider({ ...valid, rotationKeys: [user.did()] }),
      "Rotation keys do not include server's rotation key"
    );
    await refused(
      await signedByProvider({
        ...valid,
        services: { atproto_pds: { type: 'AtprotoPersonalDataServer', endpoint: 'https://elsewhere.example' } }
      }),
      'Incorrect endpoint on atproto_pds service'
    );
    await refused(
      await signedByProvider({ ...valid, verificationMethods: { atproto: user.did() } }),
      'Incorrect signing key'
    );
    await refused(
      await signedByProvider({ ...valid, prev: 'bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' }),
      'The operation does not follow the latest operation of this DID'
    );
    await refused(await userSignedOp(user, valid), 'The operation is not signed by a rotation key of this DID');
    expect(await audit(did)).toHaveLength(1);

    // An operation the user signed with their own key, within these rules, goes through too.
    const ok = await provider.asSidecar('submitPlcOperation', { operation: await signedByProvider(valid) });
    expect(ok.status).toBe('confirmed');
    const next = await userSignedOp(user, {
      ...valid,
      rotationKeys: [user.did(), provider.rotationDidKey(), (await P256Keypair.create()).did()],
      prev: (await audit(did))[1].cid
    });
    expect((await provider.asSidecar('submitPlcOperation', { operation: next })).status).toBe('confirmed');
    await provider.deliverEvents();
    const { notices } = await provider.asUser('listNotices');
    expect(notices[0]).toMatchObject({ kind: 'append-user-key', status: 'confirmed', undoUntil: null });
  });
});

describe('getRecommendedDidCredentials', () => {
  test("answers this host's keys, handle and endpoint", async () => {
    const provider = makeProvider();
    await provider.createIdentity();
    expect(await provider.asSidecar('getRecommendedDidCredentials')).toEqual({
      rotationKeys: [provider.rotationDidKey()],
      alsoKnownAs: [`at://${HANDLE}`],
      verificationMethods: { atproto: provider.commitDidKey() },
      services: { atproto_pds: { type: 'AtprotoPersonalDataServer', endpoint: PDS } }
    });
  });
});

describe('the internal route', () => {
  test('needs the internal bearer token', () => {
    const { internalTokenMatches } = require('../services/atproto-plc-identity.service.mts');
    expect(internalTokenMatches(TOKEN, `Bearer ${TOKEN}`)).toBe(true);
    expect(internalTokenMatches(TOKEN, `bearer ${TOKEN}`)).toBe(true);
    expect(internalTokenMatches(TOKEN, `Bearer ${TOKEN}x`)).toBe(false);
    expect(internalTokenMatches(TOKEN, undefined)).toBe(false);
    expect(internalTokenMatches('', 'Bearer ')).toBe(false);
  });
});

describe('the identity status', () => {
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
    await provider.addRecoveryKey(user.did());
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
    await provider.addRecoveryKey(user.did());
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
    expect(status.operations[0]).toMatchObject({ signedBy: 'other' });
    expect(status.nullifiedOperations).toHaveLength(1);
  });

  test('after 72 h the provider operation stands', async () => {
    const provider = makeProvider();
    const did = await provider.createIdentity();
    const user = await P256Keypair.create();
    await provider.addRecoveryKey(user.did());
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

describe("replacing a key of the user's", () => {
  test('a stale re-authentication is refused by the signer itself', async () => {
    const provider = makeProvider();
    const did = await provider.createIdentity();
    await provider.addRecoveryKey((await P256Keypair.create()).did());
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
    const first = await provider.addRecoveryKey(user.did());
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
    const first = await provider.addRecoveryKey(user.did());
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
    const first = await provider.addRecoveryKey(user.did());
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
    const result = await provider.addRecoveryKey(user.did());
    expect(result).toMatchObject({ status: 'failed', lastError: 'PLC_UPDATE_REJECTED_HTTP_400' });
    await provider.deliverEvents();
    const { notices } = await provider.asUser('listNotices');
    expect(notices[0]).toMatchObject({ kind: 'add-recovery-key', status: 'failed' });
    // A later attempt is built from the directory's state again and goes through.
    expect(await provider.addRecoveryKey(user.did())).toMatchObject({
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

// Permissioned spaces, step 1: each hosted account's KEM key (#atproto_kem, P-256) in its DID document, as the
// reference PDS (0.6.0 and later) publishes it.
describe('the KEM key', () => {
  test('the key store writes P-256 keys as the did:key @atproto/crypto reads', () => {
    const { p256PublicPemToMultibase } = require('../lib/atproto-kem-key.mts');
    for (let i = 0; i < 16; i += 1) {
      const key = makeKemKey();
      expect(`did:key:${p256PublicPemToMultibase(key.publicKeyPem)}`).toBe(key.didKey);
      expect(modules.policy.canonicalKemDidKey(key.didKey)).toBe(key.didKey);
    }
    // A secp256k1 key is never a KEM key.
    const k256 = makeKey();
    expect(modules.policy.canonicalKemDidKey(k256.didKey)).toBeNull();
    expect(() => p256PublicPemToMultibase(k256.publicKeyPem)).toThrow();
  });

  test('is made once, published in the DID document, and the run after that leaves it alone', async () => {
    const provider = makeProvider();
    const did = await provider.createIdentity();
    await provider.deliverEvents();
    provider.mails.length = 0;

    const first = await provider.publishKemKeys();
    expect(first).toMatchObject({ ran: 1, checked: 1, published: 1, errors: 0 });
    const kemKey = provider.kemDidKey();
    expect(kemKey).toMatch(/^did:key:zDn/);
    const log = await audit(did);
    expect(log).toHaveLength(2);
    expect(log[1].operation.verificationMethods).toEqual({ atproto: provider.commitDidKey(), atproto_kem: kemKey });
    // Nothing else changes, and it is signed with the provider's rotation key.
    expect(log[1].operation.rotationKeys).toEqual(log[0].operation.rotationKeys);
    expect(log[1].operation.alsoKnownAs).toEqual(log[0].operation.alsoKnownAs);
    expect(log[1].operation.services).toEqual(log[0].operation.services);

    // Confirmed: kept in the notices, not mailed.
    await provider.deliverEvents();
    expect(provider.mails).toEqual([]);
    const notices = await provider.asUser('listNotices');
    expect(JSON.stringify(notices)).toContain('publish-kem-key');

    // The next run (the submitted marker expired) sees it published and changes nothing; the key is not remade.
    await provider.identity.redis.del(provider.identity.kemKey(did));
    expect(await provider.publishKemKeys()).toMatchObject({ checked: 1, published: 0, alreadyPublished: 1 });
    expect(provider.kemDidKey()).toBe(kemKey);
    expect(await audit(did)).toHaveLength(2);
    // Marked done: the run after that does not read the directory for it.
    expect(await provider.publishKemKeys()).toMatchObject({ checked: 0, published: 0 });

    // The host's recommended credentials name it, and the drift check is clean.
    expect((await provider.asSidecar('getRecommendedDidCredentials')).verificationMethods).toEqual({
      atproto: provider.commitDidKey(),
      atproto_kem: kemKey
    });
    expect(
      modules.log.comparePlcStateWithBinding({
        state: await provider.identity.readState(did),
        binding: provider.binding,
        provider: await provider.identity.providerKeys(provider.identity.broker, ACCOUNT)
      })
    ).toEqual([]);
  });

  test('ensureAtprotoKemKey never replaces a key the account has', async () => {
    const provider = makeProvider();
    await provider.createIdentity();
    const made = await provider.call(
      'signing.ensureAtprotoKemKey',
      { canonicalAccountId: ACCOUNT },
      { meta: AUTH_META }
    );
    expect(made).toMatchObject({
      created: true,
      algorithm: 'p256',
      keyId: `${provider.binding.atprotoDid}#atproto_kem`
    });
    const again = await provider.call(
      'signing.ensureAtprotoKemKey',
      { canonicalAccountId: ACCOUNT },
      { meta: AUTH_META }
    );
    expect(again).toMatchObject({ created: false, publicKeyMultibase: made.publicKeyMultibase });
    expect(made).not.toHaveProperty('privateKeyPem');
    await expect(provider.call('signing.ensureAtprotoKemKey', { canonicalAccountId: ACCOUNT })).rejects.toBeTruthy();
  });

  test('space MACs: keyed by the account’s KEM key, only for its own repo', async () => {
    const { COMMIT_MAC_PROFILE, encapsulate, formatMacRequest, verifyCommit } = require('@atproto/space');
    const provider = makeProvider();
    const did = await provider.createIdentity();
    const space = 'at:space/did:plc:zyxwvutsrqponmlkjihgfedc/com.example.group/self';
    const commit = { ver: 1, repo: did, space, rev: '3l3qo2vutsw2b', data: Buffer.alloc(32, 7).toString('base64') };
    const mac = share => ({
      canonicalAccountId: ACCOUNT,
      acceptSignature: formatMacRequest(COMMIT_MAC_PROFILE, share.keyShare),
      profile: COMMIT_MAC_PROFILE
    });
    // No KEM key yet.
    const before = await encapsulate(makeKemKey().didKey);
    await expect(
      provider.call('signing.atprotoSpaceMac', { ...mac(before), commit }, { meta: AUTH_META })
    ).rejects.toMatchObject({
      type: 'KEY_UNAVAILABLE'
    });
    const made = await provider.call(
      'signing.ensureAtprotoKemKey',
      { canonicalAccountId: ACCOUNT },
      { meta: AUTH_META }
    );
    const share = await encapsulate(`did:key:${made.publicKeyMultibase}`);
    const result = await provider.call('signing.atprotoSpaceMac', { ...mac(share), commit }, { meta: AUTH_META });
    expect(() =>
      verifyCommit(
        { ...commit, data: new Uint8Array(Buffer.from(commit.data, 'base64')) },
        { ...share, headers: new Headers(result.headers), space, repo: did }
      )
    ).not.toThrow();
    // Another account's repo, and an unauthenticated caller, are refused.
    await expect(
      provider.call(
        'signing.atprotoSpaceMac',
        { ...mac(share), commit: { ...commit, repo: 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa' } },
        { meta: AUTH_META }
      )
    ).rejects.toMatchObject({ type: 'DID_MISMATCH' });
    await expect(provider.call('signing.atprotoSpaceMac', { ...mac(share), commit })).rejects.toBeTruthy();
  });

  test('a DID that names another KEM key, or a key that is not the account’s, is refused', async () => {
    const provider = makeProvider();
    const did = await provider.createIdentity();
    await provider.call('signing.ensureAtprotoKemKey', { canonicalAccountId: ACCOUNT }, { meta: AUTH_META });
    const state = await provider.identity.readState(did);
    const other = makeKemKey().didKey;
    const ownKeys = await provider.identity.providerKeys(provider.identity.broker, ACCOUNT);

    // The builder: only the account's own key.
    expect(() =>
      modules.policy.buildPlcUpdateOperation({
        current: state,
        transition: { kind: 'publish-kem-key', kemKey: other },
        provider: ownKeys
      })
    ).toThrow(/own KEM key/);
    // The signer: whatever key the caller names, it checks the operation against the account's own key.
    const forged = {
      ...state.operation,
      verificationMethods: { ...state.operation.verificationMethods, atproto_kem: other },
      prev: state.cid
    };
    delete forged.sig;
    await expect(provider.signUpdate(did, forged, { kind: 'publish-kem-key', kemKey: other })).rejects.toMatchObject({
      type: 'PLC_TRANSITION_NOT_AUTHORIZED'
    });

    // Another host's KEM key already named: left alone.
    const withOther = {
      ...state.operation,
      verificationMethods: { ...state.operation.verificationMethods, atproto_kem: other },
      prev: state.cid
    };
    delete withOther.sig;
    expect(() =>
      modules.policy.buildPlcUpdateOperation({
        current: { cid: state.cid, operation: { ...withOther, sig: 'x' } },
        transition: { kind: 'publish-kem-key', kemKey: ownKeys.kemKey },
        provider: ownKeys
      })
    ).toThrow(/another KEM key/);
    expect(
      modules.log
        .comparePlcStateWithBinding({
          state: { ...state, operation: { ...withOther, sig: 'x' } },
          binding: provider.binding,
          provider: ownKeys
        })
        .map(item => item.code)
    ).toContain('kem-key-mismatch');
  });

  test('a move away drops this host’s KEM key, or takes the new host’s, even when the key is unreadable', async () => {
    for (const [newHostKem, lose] of [
      [undefined, false],
      [makeKemKey().didKey, false],
      [undefined, true]
    ]) {
      const provider = makeProvider();
      const did = await provider.createIdentity();
      await provider.publishKemKeys();
      expect((await audit(did))[1].operation.verificationMethods.atproto_kem).toBe(provider.kemDidKey());
      // A KEM key the key store can no longer read must not keep the account from moving.
      if (lose) provider.keys.delete(provider.binding.atKemKeyRef);
      const newHost = await Secp256k1Keypair.create();
      const newSigning = await Secp256k1Keypair.create();
      const recommended = {
        alsoKnownAs: ['at://alice.new-host.example'],
        rotationKeys: [newHost.did()],
        services: { atproto_pds: { type: 'AtprotoPersonalDataServer', endpoint: 'https://new-host.example' } },
        verificationMethods: { atproto: newSigning.did(), ...(newHostKem ? { atproto_kem: newHostKem } : {}) }
      };
      const token = await provider.requestToken();
      const { operation } = await provider.asSidecar('signPlcOperation', { ...recommended, token });
      expect(operation.verificationMethods).toEqual(recommended.verificationMethods);
      expect((await postOp(did, operation)).status).toBe(200);
    }
  });
});
