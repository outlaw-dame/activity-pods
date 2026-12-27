'use strict';

// The atproto-repo Moleculer service in a broker with the real signing handlers: routing by shard, provisioning's
// genesis and read-back, the signer's "rev after head" check, and repository deletion with the account.

const crypto: typeof import('node:crypto') = require('node:crypto');
const fs: typeof import('node:fs') = require('node:fs');
const os: typeof import('node:os') = require('node:os');
const path: typeof import('node:path') = require('node:path');

const TOKEN = 'e'.repeat(64);
const REPO_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'atproto-repo-service-'));
// Read when the service module loads (registry metadata) and when it is created.
process.env.ATPROTO_REPO_DIR = REPO_DIR;
process.env.ACTIVITYPODS_TOKEN = TOKEN;
delete process.env.ATPROTO_REPO_SHARDS;
delete process.env.ATPROTO_REPO_SHARD_ID;
delete process.env.SEMAPPS_MOLECULER_MODE;

const { ServiceBroker }: typeof import('moleculer') = require('moleculer');
import type { ServiceSchema } from 'moleculer';
import type { RouterBroker } from '../lib/atproto-repo/repo-router.mts';
const { encode }: typeof import('@atproto/lex-cbor') = require('@atproto/lex-cbor');
const { parseCid }: typeof import('@atproto/lex-data') = require('@atproto/lex-data');
const { readCarWithRoot, verifyRepoCar }: typeof import('@atproto/repo') = require('@atproto/repo');
const signingSchema: typeof import('../services/signing.service.mts').SigningService =
  require('../services/signing.service.mts').SigningService;
const {
  AtprotoRepoService,
  readRepoServiceConfig
}: typeof import('../services/core/atproto-repo.service.mts') = require('../services/core/atproto-repo.service.mts');
const {
  AtprotoProvisioningService
}: typeof import('../services/core/atproto-provisioning.mts') = require('../services/core/atproto-provisioning.mts');
const {
  callRepo,
  deleteAccountRepo
}: typeof import('../lib/atproto-repo/repo-router.mts') = require('../lib/atproto-repo/repo-router.mts');
const {
  repoDirFor
}: typeof import('../lib/atproto-repo/repo-paths.mts') = require('../lib/atproto-repo/repo-paths.mts');

const ACCOUNT = 'http://localhost:3000/alice';
const DID = 'did:plc:abcdefghijklmnopqrstuvwx';
const HANDLE = 'alice.localhost.test';
const POST = 'app.bsky.feed.post';

const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
const keys = {
  privateKeyPem: pair.privateKey.export({ type: 'pkcs8', format: 'pem' }),
  publicKeyPem: pair.publicKey.export({ type: 'spki', format: 'pem' })
};

/** The identity binding the fake identitybindings service holds. */
interface Binding {
  canonicalAccountId: string;
  webId: string;
  activityPubActorId: string;
  atprotoDid: string;
  atprotoHandle: string;
  atprotoSource: string;
  atprotoManaged: boolean;
  atprotoPdsUrl: string;
  atSigningKeyRef: string;
  atRotationKeyRef: string;
  status: string;
  repoInitialized?: boolean;
  repoRootCid?: string;
  repoRev?: string;
}

let binding: Binding;
/**
 * A broker as the repo router reads it. Moleculer's types describe getServiceList's entries as service schemas,
 * without the nodeID and metadata the registry lists with each service.
 */
type Broker = InstanceType<typeof ServiceBroker> & RouterBroker;
type SigningThis = ThisParameterType<typeof signingSchema.actions.signAtprotoCommit.handler>;

let broker: Broker;

function makeBroker() {
  const b = new ServiceBroker({ logger: false, nodeID: 'repo-test' });
  b.createService({
    name: 'identitybindings',
    actions: {
      getByCanonicalAccountId: () => binding,
      upsertRepoBootstrap(ctx) {
        binding = { ...binding, repoInitialized: true, repoRootCid: ctx.params.rootCid, repoRev: ctx.params.rev };
        return binding;
      }
    }
  });
  b.createService({ name: 'keys', actions: { getAtprotoKeyPair: () => keys } });
  // The real signing handlers (the schema's started() registers HTTP routes, which this broker has no gateway for).
  // The schema's own `this`, without a logger: the paths these tests run log nothing.
  const signingThis = () =>
    ({
      settings: { ...signingSchema.settings, auth: { bearerToken: TOKEN } },
      ...signingSchema.methods,
      broker: b
    }) as unknown as SigningThis;
  b.createService({
    name: 'signing',
    actions: {
      signAtprotoCommit: ctx => signingSchema.actions.signAtprotoCommit.handler.call(signingThis(), ctx),
      getAtprotoPublicKey: ctx => signingSchema.actions.getAtprotoPublicKey.handler.call(signingThis(), ctx)
    }
  });
  // The service types its own `this`, which Moleculer's ServiceSchema cannot express.
  b.createService(AtprotoRepoService as unknown as ServiceSchema);
  return b;
}

function provisioning() {
  return {
    ...AtprotoProvisioningService.methods,
    settings: { ...AtprotoProvisioningService.settings, internalBearerToken: TOKEN, localPdsBaseUrl: '' },
    broker,
    logger: { info() {}, warn() {} }
  };
}

beforeAll(async () => {
  binding = {
    canonicalAccountId: ACCOUNT,
    webId: ACCOUNT,
    activityPubActorId: ACCOUNT,
    atprotoDid: DID,
    atprotoHandle: HANDLE,
    atprotoSource: 'local',
    atprotoManaged: true,
    atprotoPdsUrl: 'http://localhost:3000',
    atSigningKeyRef: 'commit-key',
    atRotationKeyRef: 'rotation-key',
    status: 'active'
  };
  broker = makeBroker() as Broker;
  await broker.start();
});

afterAll(async () => {
  await broker.stop();
  fs.rmSync(REPO_DIR, { recursive: true, force: true });
});

async function collect(stream: AsyncIterable<Uint8Array>) {
  const parts: Uint8Array[] = [];
  for await (const chunk of stream) parts.push(chunk);
  return Buffer.concat(parts);
}

test('configuration: one shard by default, none when distributed without a shard id, none in production without a directory', () => {
  expect(readRepoServiceConfig({}).shard).toMatchObject({ shardId: '0', ranges: '00-ff' });
  expect(readRepoServiceConfig({ SEMAPPS_MOLECULER_MODE: 'distributed' }).shard).toBeNull();
  expect(
    readRepoServiceConfig({ SEMAPPS_MOLECULER_MODE: 'distributed', ATPROTO_REPO_SHARD_ID: '0' }).shard
  ).toMatchObject({ shardId: '0' });
  expect(readRepoServiceConfig({ NODE_ENV: 'production' }).shard).toBeNull();
  expect(readRepoServiceConfig({ NODE_ENV: 'production', ATPROTO_REPO_DIR: '/data' }).shard).toMatchObject({
    shardId: '0'
  });
  expect(() => readRepoServiceConfig({ ATPROTO_REPO_BACKEND: 'postgres' })).toThrow(/not supported/);
  expect(() => readRepoServiceConfig({ ATPROTO_REPO_SHARD_ID: '7' })).toThrow(/not in ATPROTO_REPO_SHARDS/);
  expect(() => readRepoServiceConfig({ ATPROTO_REPO_MAX_OPEN: '-1' })).toThrow(/positive integer/);
});

test('provisioning creates a signed genesis repository, records its head and verifies it on read-back', async () => {
  const methods = provisioning();
  const state = await methods.initializeRepoState(broker, { canonicalAccountId: ACCOUNT, did: DID, handle: HANDLE });
  expect(state).toMatchObject({ ok: true, did: DID });
  expect((state as Record<string, unknown>).fixtureOnly).toBeUndefined();
  expect(state.rootCid).toMatch(/^bafyrei/);
  expect(binding).toMatchObject({ repoInitialized: true, repoRootCid: state.rootCid, repoRev: state.rev });
  expect(fs.existsSync(path.join(repoDirFor(REPO_DIR, DID), 'repo.sqlite'))).toBe(true);
  expect(JSON.parse(fs.readFileSync(path.join(repoDirFor(REPO_DIR, DID), 'pod.json'), 'utf8'))).toMatchObject({
    did: DID,
    canonicalAccountId: ACCOUNT
  });
  await methods.verifyProvisionedState(broker, { canonicalAccountId: ACCOUNT, binding, didMethod: 'plc' });
  // Provisioning again is idempotent: the same genesis is answered.
  const again = await methods.initializeRepoState(broker, { canonicalAccountId: ACCOUNT, did: DID, handle: HANDLE });
  expect(again.rootCid).toBe(state.rootCid);
  // A binding claiming a later revision than the repository holds does not verify.
  await expect(
    methods.verifyProvisionedState(broker, {
      canonicalAccountId: ACCOUNT,
      binding: { ...binding, repoRev: 'zzzzzzzzzzzzz' },
      didMethod: 'plc'
    })
  ).rejects.toMatchObject({ type: 'ATPROTO_REPO_BINDING_MISMATCH' });
});

test('writes and reads are routed to the owning shard; getRepo streams a verifiable CAR', async () => {
  const result = await callRepo<{ commit: { rev: string; cid: string } }>(broker, broker, 'applyWrites', {
    did: DID,
    writes: [
      {
        action: 'create',
        collection: POST,
        rkey: 'one',
        value: { $type: POST, text: 'hi', createdAt: '2026-12-10T00:00:00Z' }
      }
    ]
  });
  expect(result.commit.rev).toMatch(/^[a-z2-7]{13}$/);
  expect(await callRepo(broker, broker, 'getRecord', { did: DID, collection: POST, rkey: 'one' })).toMatchObject({
    value: { text: 'hi' }
  });
  const stream = await callRepo<AsyncIterable<Uint8Array>>(broker, broker, 'getRepo', { did: DID });
  const car = await collect(stream);
  const publicKey = await broker.call<{ publicKeyMultibase: string }, Record<string, unknown>>(
    'signing.getAtprotoPublicKey',
    { canonicalAccountId: ACCOUNT, purpose: 'commit' },
    { meta: { $headers: { authorization: `Bearer ${TOKEN}` } } }
  );
  const verified = await verifyRepoCar(car, DID, `did:key:${publicKey.publicKeyMultibase}`);
  expect(verified.commit.cid.toString()).toBe(result.commit.cid);
  const since = await collect(
    await callRepo<AsyncIterable<Uint8Array>>(broker, broker, 'getRepo', { did: DID, since: result.commit.rev })
  );
  expect((await readCarWithRoot(since)).blocks.size).toBe(0);
});

test('the commit signer refuses a revision that is not after the repository head', async () => {
  const head = await callRepo<{ rev: string; dataCid: string }>(broker, broker, 'getHead', { did: DID });
  const unsigned = (rev: string) => ({
    canonicalAccountId: ACCOUNT,
    did: DID,
    rev,
    unsignedCommitBytesBase64: Buffer.from(
      encode({ did: DID, version: 3, data: parseCid(head.dataCid), rev, prev: null })
    ).toString('base64')
  });
  const meta = { meta: { $headers: { authorization: `Bearer ${TOKEN}` } } };
  await expect(broker.call('signing.signAtprotoCommit', unsigned(head.rev), meta)).rejects.toMatchObject({
    type: 'REV_NOT_AFTER_HEAD'
  });
  await expect(broker.call('signing.signAtprotoCommit', unsigned('2222222222222'), meta)).rejects.toMatchObject({
    type: 'REV_NOT_AFTER_HEAD'
  });
  await expect(broker.call('signing.signAtprotoCommit', unsigned('zzzzzzzzzzzzz'), meta)).resolves.toMatchObject({
    did: DID
  });
});

test('deleting the account deletes its repository directory', async () => {
  const dir = repoDirFor(REPO_DIR, DID);
  expect(fs.existsSync(dir)).toBe(true);
  expect(await deleteAccountRepo(broker, broker, ACCOUNT)).toBe(true);
  expect(fs.existsSync(dir)).toBe(false);
  await expect(callRepo(broker, broker, 'getHead', { did: DID })).rejects.toMatchObject({ type: 'RepoNotFound' });
  expect(await deleteAccountRepo(broker, broker, ACCOUNT)).toBe(true);
  binding = { ...binding, atprotoSource: 'external' };
  expect(await deleteAccountRepo(broker, broker, ACCOUNT)).toBe(false);
});
