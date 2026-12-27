'use strict';

// Permissioned spaces, member side (spaces step 2a): an account's repos in spaces, kept in the Pod's repository file
// (lib/atproto-repo/space-repo.mts), with the commits, op log, STAR export and MACs a reader checks with
// @atproto/space, the same library the reference PDS and readers use.

import type { clearSpaceRecords } from '../lib/atproto-repo/space-repo.mts';

const crypto: typeof import('node:crypto') = require('node:crypto');
const fs: typeof import('node:fs') = require('node:fs');
// eslint-disable-next-line @typescript-eslint/no-unused-vars -- loaded with the other Node modules
const http: typeof import('node:http') = require('node:http');
const os: typeof import('node:os') = require('node:os');
const path: typeof import('node:path') = require('node:path');
const { P256Keypair, Secp256k1Keypair, formatDidKey } = require('@atproto/crypto');
const { parseCid } = require('@atproto/lex-data');
const {
  COMMIT_MAC_PROFILE,
  RECORD_MAC_PROFILE,
  RepoCommit,
  encapsulate,
  formatMacRequest,
  verifyCommit,
  verifyRecordMac,
  verifyRepoStarFull
} = require('@atproto/space');
const {
  SqliteRepoStore
}: typeof import('../lib/atproto-repo/sqlite-repo-store.mts') = require('../lib/atproto-repo/sqlite-repo-store.mts');
const {
  RepoWriter
}: typeof import('../lib/atproto-repo/repo-writer.mts') = require('../lib/atproto-repo/repo-writer.mts');
const { createRepoHttpServer } = require('../lib/atproto-repo/repo-http.mts');
const { spaceMacHeaders } = require('../lib/atproto-space-mac.mts');

// RepoWriter.spaceClearRecords infers its result as null only (it is set inside a transaction callback).
type ClearedSpace = ReturnType<typeof clearSpaceRecords>;
type SpaceWrite = Parameters<InstanceType<typeof RepoWriter>['spaceApplyWrites']>[0]['writes'][number];

const ACCOUNT = 'http://localhost:3000/alice';
const DID = 'did:plc:abcdefghijklmnopqrstuvwx';
const AUTHORITY = 'did:plc:zyxwvutsrqponmlkjihgfedc';
const SPACE = `at:space/${AUTHORITY}/com.example.group/self`;
const OTHER_SPACE = `at:space/${AUTHORITY}/com.example.group/other`;
const NOTE = 'com.example.note';
const TOKEN = 't'.repeat(64);

let tmpRoot: string;
let counter = 0;

beforeAll(() => {
  tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'atproto-space-test-'));
});
afterAll(() => {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

function makeKem() {
  const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const jwk = pair.publicKey.export({ format: 'jwk' });
  const uncompressed = Buffer.concat([
    Buffer.from([4]),
    Buffer.from(jwk.x!, 'base64url'),
    Buffer.from(jwk.y!, 'base64url')
  ]);
  return {
    privateKeyPem: pair.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    didKey: formatDidKey('ES256', uncompressed)
  };
}

async function setup() {
  counter += 1;
  const store = new SqliteRepoStore({ dir: path.join(tmpRoot, `shard-${counter}`) });
  const keypair = await Secp256k1Keypair.create();
  const kem = makeKem();
  const signer = {
    commitDidKey: async () => keypair.did(),
    signCommit: async ({ bytes }: { bytes: Uint8Array }) => keypair.sign(bytes),
    // The signing service's atprotoSpaceMac, with its key in hand.
    spaceMac: (input: Record<string, unknown>) => spaceMacHeaders({ privateKeyPem: kem.privateKeyPem, ...input })
  };
  const writer = new RepoWriter({ store, signer });
  await writer.createRepo({ did: DID, canonicalAccountId: ACCOUNT });
  return { store, writer, kem };
}

const note = (text: string) => ({ $type: NOTE, text });

/** What a reader computes the repo's state to be from the records it holds. */
async function expectedCommitData(records: { rkey: string; cid?: string }[]) {
  const repo = RepoCommit.fromRecords(
    records.map(record => ({ collection: NOTE, rkey: record.rkey, cid: parseCid(record.cid) }))
  );
  return Buffer.from(repo.toCommit({ space: SPACE, repo: DID, rev: '2222222222222' }).data).toString('base64');
}

describe('space repos', () => {
  test('writes make one commit each, over the set of records, and never touch the public repo', async () => {
    const { store, writer } = await setup();
    const headBefore = await writer.getHead({ did: DID });
    const first = await writer.spaceApplyWrites({
      did: DID,
      space: SPACE,
      writes: [
        { action: 'create', collection: NOTE, rkey: 'a', value: note('one') },
        { action: 'create', collection: NOTE, rkey: 'b', value: note('two') }
      ]
    });
    expect(first.results).toEqual([
      { action: 'create', uri: `${SPACE}/${DID}/${NOTE}/a`, cid: expect.stringMatching(/^bafyrei/) },
      { action: 'create', uri: `${SPACE}/${DID}/${NOTE}/b`, cid: expect.stringMatching(/^bafyrei/) }
    ]);
    expect(first.commit).toMatchObject({
      ver: 1,
      repo: DID,
      space: SPACE,
      rev: expect.stringMatching(/^[a-z2-7]{13}$/)
    });
    expect(first.commit.data).toBe(
      await expectedCommitData([
        { rkey: 'a', cid: first.results[0]!.cid },
        { rkey: 'b', cid: first.results[1]!.cid }
      ])
    );

    // An update and a delete: a later rev, and the set hash follows the records.
    const second = await writer.spaceApplyWrites({
      did: DID,
      space: SPACE,
      writes: [
        { action: 'update', collection: NOTE, rkey: 'a', value: note('one, edited') },
        { action: 'delete', collection: NOTE, rkey: 'b' }
      ]
    });
    expect(second.commit.rev > first.commit.rev).toBe(true);
    expect(second.commit.data).toBe(await expectedCommitData([{ rkey: 'a', cid: second.results[0]!.cid }]));

    // The public repo is untouched.
    expect(await writer.getHead({ did: DID })).toEqual(headBefore);
    await store.use(DID, handle => {
      expect((handle.db.prepare('SELECT COUNT(*) AS n FROM outbox').get() as { n: number }).n).toBe(3);
      expect((handle.db.prepare('SELECT COUNT(*) AS n FROM record').get() as { n: number }).n).toBe(0);
    });

    // Reads.
    expect(await writer.spaceGetRecord({ did: DID, space: SPACE, collection: NOTE, rkey: 'a' })).toEqual({
      uri: `${SPACE}/${DID}/${NOTE}/a`,
      cid: second.results[0]!.cid,
      value: note('one, edited')
    });
    await expect(writer.spaceGetRecord({ did: DID, space: SPACE, collection: NOTE, rkey: 'b' })).rejects.toMatchObject({
      type: 'RecordNotFound'
    });
    expect((await writer.spaceListRecords({ did: DID, space: SPACE, collection: NOTE })).records).toHaveLength(1);
    expect(await writer.spaceGetLatestCommit({ did: DID, space: SPACE })).toEqual({ commit: second.commit });

    // The op log: every op, oldest first; a value only while it is the record's current one.
    const ops = await writer.spaceListRepoOps({ did: DID, space: SPACE });
    expect(ops.ops.map(op => [op.rev, op.rkey, Boolean(op.cid), Boolean(op.prev), Boolean(op.value)])).toEqual([
      [first.commit.rev, 'a', true, false, false],
      [first.commit.rev, 'b', true, false, false],
      [second.commit.rev, 'a', true, true, true],
      [second.commit.rev, 'b', false, true, false]
    ]);
    const since = await writer.spaceListRepoOps({ did: DID, space: SPACE, since: first.commit.rev, limit: 1 });
    expect(since.ops).toHaveLength(1);
    expect(since.cursor).toBe(`${second.commit.rev}/0`);
    const next = await writer.spaceListRepoOps({ did: DID, space: SPACE, cursor: since.cursor });
    expect(next.ops.map(op => op.rkey)).toEqual(['b']);

    // A reader replaying the ops from empty reaches the commit's state.
    const replayed = new RepoCommit().applyOps(
      ops.ops.map(op => ({
        collection: op.collection,
        rkey: op.rkey,
        cid: op.cid ? parseCid(op.cid) : null,
        prev: op.prev ? parseCid(op.prev) : null
      }))
    );
    expect(
      Buffer.from(replayed.toCommit({ space: SPACE, repo: DID, rev: second.commit.rev }).data).toString('base64')
    ).toBe(second.commit.data);

    // The account's spaces.
    await writer.spaceApplyWrites({
      did: DID,
      space: OTHER_SPACE,
      writes: [{ action: 'create', collection: NOTE, value: note('elsewhere') }]
    });
    const spaces = await writer.spaceListSpaces({ did: DID });
    expect(spaces.spaces.map(item => item.space)).toEqual([OTHER_SPACE, SPACE]);
    expect(spaces.spaces[1]).toEqual({ space: SPACE, repoRev: second.commit.rev, data: second.commit.data });
    expect(await writer.spaceListSpaces({ did: DID, spaceType: 'com.example.other' })).toEqual({ spaces: [] });
    expect((await writer.spaceListSpaces({ did: DID, spaceDid: AUTHORITY })).spaces).toHaveLength(2);
    expect(await writer.spaceListSpaces({ did: DID, spaceDid: 'did:plc:zyxwvutsrqponmlkjihgfedd' })).toEqual({
      spaces: []
    });
    expect((await writer.spaceListSpaces({ did: DID, limit: 1 })).cursor).toBe(OTHER_SPACE);

    // Records across collections, newest URI first, paged by URI.
    await writer.spaceApplyWrites({
      did: DID,
      space: SPACE,
      writes: [{ action: 'create', collection: 'com.example.other', rkey: 'z', value: { $type: 'com.example.other' } }]
    });
    const all = await writer.spaceListRecords({ did: DID, space: SPACE, limit: 1 });
    expect(all.records).toEqual([
      { collection: 'com.example.other', rkey: 'z', cid: expect.any(String), value: { $type: 'com.example.other' } }
    ]);
    const rest = await writer.spaceListRecords({ did: DID, space: SPACE, cursor: all.cursor, excludeValues: true });
    expect(rest.records).toEqual([{ collection: NOTE, rkey: 'a', cid: second.results[0]!.cid }]);
    store.close();
  });

  test('a batch is all or nothing, and bad writes are refused', async () => {
    const { store, writer } = await setup();
    await writer.spaceApplyWrites({
      did: DID,
      space: SPACE,
      writes: [{ action: 'create', collection: NOTE, rkey: 'a', value: note('one') }]
    });
    const before = await writer.spaceGetLatestCommit({ did: DID, space: SPACE });
    const refuse = (writes: SpaceWrite[], type: string, space = SPACE) =>
      expect(writer.spaceApplyWrites({ did: DID, space, writes })).rejects.toMatchObject({ type });

    await refuse(
      [
        { action: 'create', collection: NOTE, rkey: 'b', value: note('two') },
        { action: 'create', collection: NOTE, rkey: 'a', value: note('again') }
      ],
      'RecordAlreadyExists'
    );
    await refuse([{ action: 'update', collection: NOTE, rkey: 'zz', value: note('x') }], 'RecordNotFound');
    await refuse([{ action: 'delete', collection: NOTE, rkey: 'zz' }], 'RecordNotFound');
    await refuse(
      [{ action: 'create', collection: NOTE, value: { $type: 'com.example.other', text: 'x' } }],
      'InvalidRequest'
    );
    await refuse([{ action: 'create', collection: 'not an nsid', value: note('x') }], 'InvalidRequest');
    await refuse(
      [{ action: 'create', collection: NOTE, value: note('x') }],
      'InvalidSpaceUri',
      'at://did:plc:x/col/key'
    );
    await refuse(
      [{ action: 'create', collection: NOTE, value: { $type: NOTE, text: 'x'.repeat(1_100_000) } }],
      'RecordTooLarge'
    );
    await refuse(
      [
        {
          action: 'create',
          collection: NOTE,
          value: {
            $type: NOTE,
            image: {
              $type: 'blob',
              ref: { $link: 'bafkreibme22gw2h7y2h7tg2fhqotaqjucnbc24deqo72b6mkl2egezxhvy' },
              mimeType: 'image/png',
              size: 1
            }
          }
        }
      ],
      'SpaceBlobsNotSupported'
    );
    await refuse(
      Array.from({ length: 201 }, (_, i) => ({ action: 'create', collection: NOTE, value: note(String(i)) })),
      'InvalidRequest'
    );
    expect(await writer.spaceGetLatestCommit({ did: DID, space: SPACE })).toEqual(before);
    expect((await writer.spaceListRecords({ did: DID, space: SPACE, collection: NOTE })).records).toHaveLength(1);
    store.close();
  });

  test('blob links: written only with allowBlobs, answered as held or released, cleared with their records', async () => {
    const { store, writer } = await setup();
    const CID_A = 'bafkreibme22gw2h7y2h7tg2fhqotaqjucnbc24deqo72b6mkl2egezxhvy';
    const CID_B = 'bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku';
    const withImage = (text: string, cid: string) => ({
      $type: NOTE,
      text,
      image: { $type: 'blob', ref: { $link: cid }, mimeType: 'image/png', size: 1 }
    });
    const write = (writes: SpaceWrite[], extra: { allowBlobs?: boolean } = { allowBlobs: true }) =>
      writer.spaceApplyWrites({ did: DID, space: SPACE, writes, ...extra });
    const created = await write([
      { action: 'create', collection: NOTE, rkey: 'a', value: withImage('one', CID_A) },
      { action: 'create', collection: NOTE, rkey: 'b', value: withImage('two', CID_A) }
    ]);
    expect(created.blobs).toEqual({ held: [CID_A], released: [] });
    expect(await writer.spaceHasBlob({ did: DID, space: SPACE, cid: CID_A })).toEqual({ referenced: true });
    expect(await writer.spaceHasBlob({ did: DID, space: SPACE, cid: CID_B })).toEqual({ referenced: false });
    expect(await writer.spaceListBlobs({ did: DID, space: SPACE })).toEqual({ cids: [CID_A] });

    // One record still references A, so it stays held; B is newly held.
    const swapped = await write([{ action: 'update', collection: NOTE, rkey: 'a', value: withImage('one', CID_B) }]);
    expect(swapped.blobs).toEqual({ held: [CID_A, CID_B], released: [] });
    const dropped = await write([{ action: 'delete', collection: NOTE, rkey: 'b' }]);
    expect(dropped.blobs).toEqual({ held: [], released: [CID_A] });

    const cleared = (await writer.spaceClearRecords({ did: DID, space: SPACE })) as ClearedSpace;
    expect(cleared!.blobs).toEqual({ held: [], released: [CID_B] });
    expect(await writer.spaceListBlobs({ did: DID, space: SPACE })).toEqual({ cids: [] });
    await expect(
      write([{ action: 'create', collection: NOTE, rkey: 'c', value: withImage('x', CID_A) }], {})
    ).rejects.toMatchObject({ type: 'SpaceBlobsNotSupported' });
    store.close();
  });

  test('clearRecords keeps the listed collections and resets the op log at a new rev', async () => {
    const { store, writer } = await setup();
    await writer.spaceApplyWrites({
      did: DID,
      space: SPACE,
      writes: [
        { action: 'create', collection: NOTE, rkey: 'a', value: note('one') },
        { action: 'create', collection: 'com.example.keep', rkey: 'k', value: { $type: 'com.example.keep', ok: true } }
      ]
    });
    const before = (await writer.spaceGetLatestCommit({ did: DID, space: SPACE })).commit;
    const cleared = (await writer.spaceClearRecords({
      did: DID,
      space: SPACE,
      keep: ['com.example.keep']
    })) as ClearedSpace;
    expect(cleared!.commit.rev > before.rev).toBe(true);
    expect((await writer.spaceListRepoOps({ did: DID, space: SPACE })).ops).toEqual([]);
    expect((await writer.spaceListRecords({ did: DID, space: SPACE, collection: NOTE })).records).toEqual([]);
    expect(
      (await writer.spaceListRecords({ did: DID, space: SPACE, collection: 'com.example.keep' })).records
    ).toHaveLength(1);
    expect(await writer.spaceClearRecords({ did: DID, space: SPACE, keep: ['com.example.keep'] })).toBeNull();
    store.close();
  });

  test('reads come with the MAC a reader asks for, and the STAR export verifies against its commit', async () => {
    const { store, writer, kem } = await setup();
    const written = await writer.spaceApplyWrites({
      did: DID,
      space: SPACE,
      writes: [
        { action: 'create', collection: NOTE, rkey: 'a', value: note('one') },
        { action: 'create', collection: NOTE, rkey: 'b', value: note('two') }
      ]
    });

    // A commit MAC, verified as a reader does: its own key share, the account's #atproto_kem key.
    const commitShare = await encapsulate(kem.didKey);
    const latest = await writer.spaceGetLatestCommit({
      did: DID,
      space: SPACE,
      acceptSignature: formatMacRequest(COMMIT_MAC_PROFILE, commitShare.keyShare)
    });
    const commit = { ...latest.commit, data: new Uint8Array(Buffer.from(latest.commit.data, 'base64')) };
    expect(() =>
      verifyCommit(commit, { ...commitShare, headers: new Headers(latest.macHeaders), space: SPACE, repo: DID })
    ).not.toThrow();
    // Another reader's secret does not verify it.
    const other = await encapsulate(kem.didKey);
    expect(() =>
      verifyCommit(commit, { ...other, headers: new Headers(latest.macHeaders), space: SPACE, repo: DID })
    ).toThrow();

    // A record MAC.
    const recordShare = await encapsulate(kem.didKey);
    const record = await writer.spaceGetRecord({
      did: DID,
      space: SPACE,
      collection: NOTE,
      rkey: 'a',
      acceptSignature: formatMacRequest(RECORD_MAC_PROFILE, recordShare.keyShare)
    });
    expect(() =>
      verifyRecordMac(record.uri, parseCid(record.cid), {
        ...recordShare,
        headers: new Headers((record as { macHeaders?: Record<string, string> }).macHeaders)
      })
    ).not.toThrow();

    // No MAC unless asked; a malformed request is refused.
    expect(await writer.spaceGetLatestCommit({ did: DID, space: SPACE })).not.toHaveProperty('macHeaders');
    await expect(
      writer.spaceGetLatestCommit({
        did: DID,
        space: SPACE,
        acceptSignature: 'mac=("atproto-space-commit";sf);keyid="nope";tag="atproto-space-commit"'
      })
    ).rejects.toMatchObject({ type: 'InvalidSpaceMac' });

    // The STAR export: every record, verified in full against the commit, with its MAC.
    const starShare = await encapsulate(kem.didKey);
    const exported = await writer.spaceGetRepo({
      did: DID,
      space: SPACE,
      acceptSignature: formatMacRequest(COMMIT_MAC_PROFILE, starShare.keyShare)
    });
    const verified = await verifyRepoStarFull([new Uint8Array(exported.star)], {
      ...starShare,
      headers: new Headers(exported.macHeaders),
      space: SPACE,
      repo: DID
    });
    expect(verified.records.map((item: { rkey: string }) => item.rkey).sort()).toEqual(['a', 'b']);
    expect(written.commit.rev).toBe(exported.commit.rev);
    store.close();
  });

  test('the internal HTTP endpoint serves them, with the MAC headers', async () => {
    const { store, writer, kem } = await setup();
    const server = createRepoHttpServer({ writer, token: TOKEN });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const base = `http://127.0.0.1:${server.address().port}/internal/atproto/repo/`;
    const auth = { authorization: `Bearer ${TOKEN}` };
    try {
      const write = await fetch(`${base}spaceApplyWrites`, {
        method: 'POST',
        headers: { ...auth, 'content-type': 'application/json' },
        body: JSON.stringify({
          did: DID,
          space: SPACE,
          writes: [{ action: 'create', collection: NOTE, rkey: 'a', value: note('one') }]
        })
      });
      expect(write.status).toBe(200);
      const share = await encapsulate(kem.didKey);
      const params = new URLSearchParams({
        did: DID,
        space: SPACE,
        acceptSignature: formatMacRequest(COMMIT_MAC_PROFILE, share.keyShare)
      });
      const latest = (await (await fetch(`${base}spaceGetLatestCommit?${params}`, { headers: auth })).json()) as {
        macHeaders?: unknown;
      };
      expect(latest.macHeaders).toBeTruthy();
      const star = await fetch(`${base}spaceGetRepo?${params}`, { headers: auth });
      expect(star.status).toBe(200);
      expect(star.headers.get('content-type')).toBe('application/vnd.dasl.star');
      expect(JSON.parse(star.headers.get('x-space-mac-headers')!)).toBeTruthy();
      const missing = await fetch(
        `${base}spaceGetRecord?${new URLSearchParams({ did: DID, space: SPACE, collection: NOTE, rkey: 'zz' })}`,
        {
          headers: auth
        }
      );
      expect(missing.status).toBe(404);
      expect((await fetch(`${base}spaceListSpaces?did=${DID}`)).status).toBe(401);
    } finally {
      await new Promise(resolve => server.close(resolve));
      store.close();
    }
  });

  test('the KEM keypair the signing service loads from PEM is the published key', async () => {
    const kem = makeKem();
    const { kemKeypairFromPem } = require('../lib/atproto-space-mac.mts');
    const keypair = await kemKeypairFromPem(kem.privateKeyPem);
    expect(keypair.did()).toBe(kem.didKey);
    expect(keypair).toBeInstanceOf(P256Keypair);
  });
});
