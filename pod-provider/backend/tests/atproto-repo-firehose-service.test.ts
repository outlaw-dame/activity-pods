'use strict';

// Phase 3 in the atproto-repo Moleculer service: two shard processes (two brokers on Moleculer's in-memory
// transporter). Shard "0" owns the sequencer; shard "1" drains its outbox into it over Moleculer. Signup's repository
// gets its #identity/#account/#commit/#sync, commits from both shards land in one numbering, and
// ATPROTO_SEQUENCER=false turns all of it off.

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const TOKEN = 'e'.repeat(64);
const ROOT = fs.mkdtempSync(path.join(os.tmpdir(), 'atproto-firehose-service-'));
process.env.ACTIVITYPODS_TOKEN = TOKEN;
process.env.ATPROTO_REPO_SHARDS = JSON.stringify({ 0: { vshards: '00-7f' }, 1: { vshards: '80-ff' } });
delete process.env.SEMAPPS_MOLECULER_MODE;
delete process.env.ATPROTO_SEQUENCER;
delete process.env.ATPROTO_SEQUENCER_SHARD;

const { ServiceBroker } = require('moleculer');
const signingSchema = require('../services/signing.service.mts').SigningService;
const { AtprotoRepoService } = require('../services/core/atproto-repo.service.mts');
const { callRepo } = require('../lib/atproto-repo/repo-router.mts');
const { vshardOf } = require('../lib/atproto-repo/repo-paths.mts');
const { decodeFrame } = require('../lib/atproto-repo/sequencer.mts');
import type { Context, Service, ServiceBroker as MoleculerServiceBroker } from 'moleculer';
import type { SqliteEventSequencer } from '../lib/atproto-repo/sequencer.mts';
import type { RepoHandle, SqliteRepoStore } from '../lib/atproto-repo/sqlite-repo-store.mts';

/** The fields of the atproto-repo service that these tests read. */
interface RepoServiceFields {
  metadata: { atprotoRepo: Record<string, unknown> };
  sequencer: SqliteEventSequencer | null;
  drainer: unknown;
  store: SqliteRepoStore;
}

/** A shard process's broker, whose local atproto-repo service is read directly. */
type ShardBroker = MoleculerServiceBroker & {
  getLocalService(name: 'atproto-repo'): Service & RepoServiceFields;
};

const POST = 'app.bsky.feed.post';

function plcDid(seed: string) {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz234567';
  const bytes = crypto.createHash('sha256').update(String(seed)).digest();
  let out = '';
  for (let i = 0; i < 24; i += 1) out += alphabet[bytes[i] % 32];
  return `did:plc:${out}`;
}

/** A DID whose vshard belongs to the shard ("0": 00-7f, "1": 80-ff). */
function didOnShard(shard: string, seed: string) {
  for (let i = 0; ; i += 1) {
    const did = plcDid(`${seed}-${i}`);
    if (parseInt(vshardOf(did), 16) < 0x80 === (shard === '0')) return did;
  }
}

const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
const keys = {
  privateKeyPem: pair.privateKey.export({ type: 'pkcs8', format: 'pem' }),
  publicKeyPem: pair.publicKey.export({ type: 'spki', format: 'pem' })
};
const bindings = new Map();

/** One shard process: its own directory and shard id, its own copy of the service schema. */
function shardService(shardId: string, env: Record<string, string> = {}) {
  const saved: Record<string, string | undefined> = {};
  const set: Record<string, string> = {
    ATPROTO_REPO_SHARD_ID: shardId,
    ATPROTO_REPO_DIR: path.join(ROOT, `shard-${shardId}`),
    ...env
  };
  for (const [key, value] of Object.entries(set)) {
    saved[key] = process.env[key];
    process.env[key] = value;
  }
  return {
    schema: { ...AtprotoRepoService, metadata: { atprotoRepo: { shardId: null, ranges: null } } },
    restore() {
      for (const [key, value] of Object.entries(saved)) {
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
      }
    }
  };
}

function addSupportServices(b: MoleculerServiceBroker) {
  b.createService({
    name: 'identitybindings',
    actions: {
      getByCanonicalAccountId: (ctx: Context<{ canonicalAccountId: string }>) =>
        bindings.get(ctx.params.canonicalAccountId) || null
    }
  });
  b.createService({ name: 'keys', actions: { getAtprotoKeyPair: () => keys } });
  const signingThis = () => ({
    settings: { ...signingSchema.settings, auth: { bearerToken: TOKEN } },
    ...signingSchema.methods,
    broker: b
  });
  b.createService({
    name: 'signing',
    actions: {
      signAtprotoCommit: (ctx: Context) => signingSchema.actions.signAtprotoCommit.handler.call(signingThis(), ctx),
      getAtprotoPublicKey: (ctx: Context) => signingSchema.actions.getAtprotoPublicKey.handler.call(signingThis(), ctx)
    }
  });
}

function makeShard(
  nodeID: string,
  shardId: string,
  env: Record<string, string>,
  withSupport: boolean,
  transporter: string | null = 'Fake'
) {
  const b: MoleculerServiceBroker = new ServiceBroker({
    logger: false,
    nodeID,
    ...(transporter ? { transporter } : {})
  });
  if (withSupport) addSupportServices(b);
  const service = shardService(shardId, env);
  try {
    b.createService(service.schema);
  } finally {
    service.restore();
  }
  return b as ShardBroker;
}

async function startShard(nodeID: string, shardId: string, env: Record<string, string>, withSupport: boolean) {
  const b = makeShard(nodeID, shardId, env, withSupport, null);
  await b.start();
  return b;
}

function register(did: string, account: string, handle: string) {
  bindings.set(account, {
    canonicalAccountId: account,
    webId: account,
    atprotoDid: did,
    atprotoHandle: handle,
    atprotoSource: 'local',
    atprotoManaged: true,
    atSigningKeyRef: 'commit-key',
    atRotationKeyRef: 'rotation-key',
    status: 'active'
  });
}

async function waitFor<T>(check: () => T | Promise<T>, ms = 5000): Promise<NonNullable<T>> {
  const deadline = Date.now() + ms;
  for (;;) {
    const value = await check();
    if (value) return value;
    if (Date.now() > deadline) throw new Error('timed out');
    await new Promise(resolve => setTimeout(resolve, 20));
  }
}

afterAll(() => {
  fs.rmSync(ROOT, { recursive: true, force: true });
});

describe('two shard processes, one sequencer', () => {
  let b0: ShardBroker;
  let b1: ShardBroker;
  beforeAll(async () => {
    b0 = makeShard('shard-0', '0', {}, true);
    b1 = makeShard('shard-1', '1', {}, false);
    await Promise.all([b0.start(), b1.start()]);
    // Each broker sees the other's shard.
    await waitFor(() =>
      [b0, b1].every(
        b =>
          b.registry
            .getServiceList({ onlyAvailable: true, withActions: false })
            .filter(svc => svc.name === 'atproto-repo').length === 2
      )
    );
  });
  afterAll(async () => {
    await b1?.stop();
    await b0?.stop();
  });

  function sequencer() {
    return b0.getLocalService('atproto-repo').sequencer!;
  }

  function frames() {
    return sequencer()
      .read({ after: 0, limit: 1000, maxBytes: Infinity })
      .map(f => decodeFrame(f.frame));
  }

  test('only shard 0 registers and opens the sequencer', () => {
    expect(b0.getLocalService('atproto-repo').metadata.atprotoRepo).toMatchObject({ shardId: '0', sequencer: true });
    expect(b1.getLocalService('atproto-repo').metadata.atprotoRepo).toMatchObject({ shardId: '1', sequencer: false });
    expect(b1.getLocalService('atproto-repo').sequencer).toBeNull();
    expect(fs.existsSync(path.join(ROOT, 'shard-0', 'sequencer.sqlite'))).toBe(true);
    expect(fs.existsSync(path.join(ROOT, 'shard-1', 'sequencer.sqlite'))).toBe(false);
  });

  test('repositories on both shards are sequenced in one numbering, each in its own order', async () => {
    const d0 = didOnShard('0', 'a');
    const d1 = didOnShard('1', 'b');
    register(d0, 'http://localhost:3000/a', 'a.example.org');
    register(d1, 'http://localhost:3000/b', 'b.example.org');
    for (const [did, account, handle] of [
      [d0, 'http://localhost:3000/a', 'a.example.org'],
      [d1, 'http://localhost:3000/b', 'b.example.org']
    ]) {
      await callRepo(b0, b0, 'createRepo', { did, canonicalAccountId: account, handle });
      await callRepo(b1, b1, 'applyWrites', {
        did,
        writes: [
          {
            action: 'create',
            collection: POST,
            rkey: 'x',
            value: { $type: POST, text: 'x', createdAt: '2026-12-12T00:00:00Z' }
          }
        ]
      });
    }
    const all = await waitFor(() => {
      const list = frames();
      return list.length >= 10 ? list : null;
    });
    expect(all.map(f => f.body.seq)).toEqual(Array.from({ length: all.length }, (_, i) => i + 1));
    for (const did of [d0, d1]) {
      const mine = all.filter(f => (f.body.did ?? f.body.repo) === did).map(f => f.header.t);
      expect(mine).toEqual(['#identity', '#account', '#commit', '#sync', '#commit']);
    }
    // A handle change on shard 1, through the service action.
    await callRepo(b0, b0, 'emitIdentity', { did: d1, handle: 'b2.example.org' });
    const last = await waitFor(() => {
      const list = frames();
      return list.length === 11 ? list[10] : null;
    });
    expect(last.body).toMatchObject({ did: d1, handle: 'b2.example.org' });
    expect(await callRepo(b0, b0, 'getRepoStatus', { did: d1 })).toMatchObject({ did: d1, active: true });
    // Deleting the repository on shard 1 sends #account deleted through the sequencer.
    await callRepo(b0, b0, 'deleteRepo', { did: d1 });
    const deleted = await waitFor(() => {
      const list = frames();
      return list.length === 12 ? list[11] : null;
    });
    expect(deleted.body).toMatchObject({ did: d1, active: false, status: 'deleted' });
  });
});

describe('ATPROTO_SEQUENCER=false', () => {
  test('no sequencer, no drainer: the outbox keeps its rows', async () => {
    const b = await startShard(
      'off-0',
      '0',
      { ATPROTO_REPO_DIR: path.join(ROOT, 'off'), ATPROTO_SEQUENCER: 'false' },
      true
    );
    try {
      const svc = b.getLocalService('atproto-repo');
      expect(svc.sequencer).toBeNull();
      expect(svc.drainer).toBeNull();
      expect(svc.metadata.atprotoRepo.sequencer).toBe(false);
      const did = didOnShard('0', 'off');
      register(did, 'http://localhost:3000/off', 'off.example.org');
      await callRepo(b, b, 'createRepo', {
        did,
        canonicalAccountId: 'http://localhost:3000/off',
        handle: 'off.example.org'
      });
      expect(fs.existsSync(path.join(ROOT, 'off', 'sequencer.sqlite'))).toBe(false);
      await svc.store.use(did, (h: RepoHandle) =>
        expect((h.db.prepare('SELECT count(*) AS n FROM outbox').get() as { n: number }).n).toBe(3)
      );
      expect(svc.store.pendingDids()).toEqual([did]);
      await expect(b.call('atproto-repo.sequencerHasEvents', { did })).rejects.toMatchObject({
        type: 'SequencerUnavailable'
      });
    } finally {
      await b.stop();
    }
  });
});
