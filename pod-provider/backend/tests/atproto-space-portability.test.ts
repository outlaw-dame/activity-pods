'use strict';

// Permissioned spaces, moving with the account (spaces step 4): com.atproto.space.exportSpaceMeta, importSpaceMeta
// and importRepo (lib/atproto-repo/space-authority.mts, space-repo.mts), as the reference PDS moves a space with its
// authority to another host. Archives are read and checked with @atproto/space.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { Secp256k1Keypair } = require('@atproto/crypto');
const { encode } = require('@atproto/lex-cbor');
const { cidForCbor } = require('@atproto/lex-data');
const { RepoCommit, readRepoStar, readSpaceMetaStar, writeRepoStar, writeSpaceMetaStar } = require('@atproto/space');
const { SqliteRepoStore } = require('../lib/atproto-repo/sqlite-repo-store.mts');
const { RepoWriter } = require('../lib/atproto-repo/repo-writer.mts');
const { createRepoHttpServer } = require('../lib/atproto-repo/repo-http.mts');

const ACCOUNT = 'http://localhost:3000/alice';
const DID = 'did:plc:abcdefghijklmnopqrstuvwx';
const MEMBER = 'did:plc:zyxwvutsrqponmlkjihgfedc';
const OTHER = 'did:plc:bbbbbbbbbbbbbbbbbbbbbbbb';
const TOKEN = 't'.repeat(64);
const DIGEST = Buffer.alloc(32, 7).toString('base64');
const SPACE = `at:space/${DID}/com.example.group/self`;
const THEIRS = `at:space/${OTHER}/com.example.group/club`;

/** A record of a space as spaceListRecords lists it; its value is the record's JSON. */
interface SpaceRecord {
  collection: string;
  rkey: string;
  cid: string;
  value: any;
}

/** The part of the repository writer that records() reads. */
interface SpaceRecordLister {
  spaceListRecords(input: { did: string; space: string; limit: number }): Promise<{ records: SpaceRecord[] }>;
}

let tmpRoot: string;
let counter = 0;
beforeAll(() => {
  tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'atproto-space-portability-test-'));
});
afterAll(() => {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

/** A host holding DID's repository. */
async function host() {
  counter += 1;
  const store = new SqliteRepoStore({ dir: path.join(tmpRoot, `shard-${counter}`) });
  const keypair = await Secp256k1Keypair.create();
  const now = () => Date.parse('2026-12-23T12:00:00Z') + counter * 1000;
  const signer = {
    commitDidKey: async () => keypair.did(),
    signCommit: async ({ bytes }: { bytes: Uint8Array }) => keypair.sign(bytes)
  };
  const writer = new RepoWriter({ store, signer, now });
  await writer.createRepo({ did: DID, canonicalAccountId: ACCOUNT });
  return writer;
}

async function governed() {
  const writer = await host();
  await writer.spaceCreate({
    did: DID,
    spaceType: 'com.example.group',
    skey: 'self',
    policy: { $type: 'com.atproto.memberspace.policy', publishPolicy: true, publishMembers: true }
  });
  await writer.spacePutMembers({
    did: DID,
    space: SPACE,
    members: [
      { did: MEMBER, read: true, write: true },
      { did: OTHER, read: true, write: false }
    ]
  });
  await writer.spaceRecordWriter({ did: DID, space: SPACE, repo: MEMBER, repoRev: '3l3qo2vutsw2b', data: DIGEST });
  await writer.spaceApplyWrites({
    did: DID,
    space: SPACE,
    writes: [
      {
        action: 'create',
        collection: 'com.example.post',
        rkey: 'one',
        value: { $type: 'com.example.post', text: 'hi' }
      }
    ]
  });
  return writer;
}

async function records(writer: SpaceRecordLister, space: string) {
  const { records: list } = await writer.spaceListRecords({ did: DID, space, limit: 100 });
  return list.map(record => ({ path: `${record.collection}/${record.rkey}`, cid: record.cid, value: record.value }));
}

async function starOf(parts: AsyncIterable<Uint8Array>) {
  const chunks: Uint8Array[] = [];
  for await (const chunk of parts) chunks.push(chunk);
  return Buffer.concat(chunks);
}

describe('moving a space with its authority', () => {
  test('settings, members, writers and records arrive whole on the new host, and the repo still checks out', async () => {
    const from = await governed();
    const to = await host();

    const meta = await from.spaceExportMeta({ did: DID, space: SPACE });
    const archive = await readSpaceMetaStar([meta]);
    expect(archive.space).toBe(SPACE);
    expect(archive.policyState.map((entry: { key: string }) => entry.key).sort()).toEqual(
      [`com.atproto.memberspace.member/${MEMBER}`, `com.atproto.memberspace.member/${OTHER}`].sort()
    );
    expect(archive.writers.map((writer: { did: string }) => writer.did)).toContain(MEMBER);

    expect(await to.spaceImportMeta({ did: DID, star: meta })).toEqual({ space: SPACE });
    const repo = await from.spaceGetRepo({ did: DID, space: SPACE });
    const imported = await to.spaceImportRepo({ did: DID, star: repo.star });
    expect(imported.space).toBe(SPACE);

    expect(await to.spaceGet({ did: DID, space: SPACE })).toEqual(await from.spaceGet({ did: DID, space: SPACE }));
    expect((await to.spaceListMembers({ did: DID, space: SPACE })).members).toEqual(
      (await from.spaceListMembers({ did: DID, space: SPACE })).members
    );
    const writersFrom = (await from.spaceListWriters({ did: DID, space: SPACE })).repos.filter(
      (r: { repo: string }) => r.repo === MEMBER
    );
    const writersTo = (await to.spaceListWriters({ did: DID, space: SPACE })).repos.filter(
      (r: { repo: string }) => r.repo === MEMBER
    );
    expect(writersTo).toEqual(writersFrom);
    // Same records, published ones included, under one consistent commit.
    expect(await records(to, SPACE)).toEqual(await records(from, SPACE));
    const exported = await to.spaceGetRepo({ did: DID, space: SPACE });
    const check = await readRepoStar([exported.star]);
    let count = 0;
    // eslint-disable-next-line @typescript-eslint/no-unused-vars -- only the records are counted
    for await (const _ of check.records) count += 1;
    expect(count).toBe(4);
  });

  test('the published policy and member records come from the imported settings, not from the archive', async () => {
    const from = await governed();
    const to = await host();
    await to.spaceImportMeta({ did: DID, star: await from.spaceExportMeta({ did: DID, space: SPACE }) });
    // A forged archive, consistent with its own commit, whose policy record claims public writes and which lists a
    // member who is not one.
    const forgedRecords = [
      {
        collection: 'com.atproto.space.policy',
        rkey: 'self',
        value: {
          $type: 'com.atproto.space.policy',
          policy: { $type: 'com.atproto.memberspace.policy', publicWrite: true }
        }
      },
      {
        collection: 'com.atproto.memberspace.member',
        rkey: 'did:plc:cccccccccccccccccccccccc',
        value: { $type: 'com.atproto.memberspace.member', read: true, write: true }
      },
      { collection: 'com.example.post', rkey: 'two', value: { $type: 'com.example.post', text: 'moved' } }
    ];
    const serialized = [];
    for (const record of forgedRecords) {
      const bytes = encode(record.value);
      serialized.push({ collection: record.collection, rkey: record.rkey, bytes, cid: await cidForCbor(bytes) });
    }
    serialized.sort((a, b) => (`${a.collection}/${a.rkey}` < `${b.collection}/${b.rkey}` ? -1 : 1));
    const commit = RepoCommit.fromRecords(serialized).toCommit({ space: SPACE, repo: DID, rev: '3l3qo2vutsw2z' });
    const forged = await starOf(
      writeRepoStar(
        commit,
        serialized.map(({ collection, rkey, bytes }) => ({ collection, rkey, bytes }))
      )
    );
    await to.spaceImportRepo({ did: DID, star: forged });
    const after = await records(to, SPACE);
    expect(after.map(record => record.path).sort()).toEqual(
      [
        `com.atproto.memberspace.member/${MEMBER}`,
        `com.atproto.memberspace.member/${OTHER}`,
        'com.atproto.space.policy/self',
        'com.example.post/two'
      ].sort()
    );
    expect(after.find(record => record.path === 'com.atproto.space.policy/self')!.value.policy.publicWrite).toBe(false);

    // A real archive imports, and the published records are those the settings give.
    await to.spaceImportRepo({ did: DID, star: (await from.spaceGetRepo({ did: DID, space: SPACE })).star });
    await to.spaceRemoveMembers({ did: DID, space: SPACE, dids: [OTHER] });
    const paths = (await records(to, SPACE)).map(record => record.path).sort();
    expect(paths).toEqual([
      'com.atproto.memberspace.member/' + MEMBER,
      'com.atproto.space.policy/self',
      'com.example.post/one'
    ]);
  });

  test('a space repo of the account in someone else’s space moves too', async () => {
    const from = await host();
    await from.spaceApplyWrites({
      did: DID,
      space: THEIRS,
      writes: [
        { action: 'create', collection: 'com.example.note', rkey: 'a', value: { $type: 'com.example.note', n: 1 } }
      ]
    });
    const to = await host();
    const { star } = await from.spaceGetRepo({ did: DID, space: THEIRS });
    const imported = await to.spaceImportRepo({ did: DID, star });
    expect(imported.commit.repo).toBe(DID);
    expect(await records(to, THEIRS)).toEqual(await records(from, THEIRS));
    const spaces = (await to.spaceListSpaces({ did: DID })).spaces.map(
      (entry: { uri?: string; space?: string }) => entry.uri ?? entry.space
    );
    expect(spaces).toContain(THEIRS);
    // Importing the same repo again changes nothing but the rev.
    const again = await to.spaceImportRepo({ did: DID, star });
    expect(again.commit.data).toBe(imported.commit.data);
  });

  test('refusals: another authority’s space, another account’s repo, settings first, unknown state', async () => {
    const from = await governed();
    const to = await host();
    // Settings of a space someone else governs.
    const foreign = await starOf(
      writeSpaceMetaStar({
        space: THEIRS,
        policy: { $type: 'com.atproto.personalspace.policy' },
        policyState: [],
        writers: []
      })
    );
    await expect(to.spaceImportMeta({ did: DID, star: foreign })).rejects.toMatchObject({ type: 'NotAuthorized' });
    // A member list under a policy that keeps none.
    const odd = await starOf(
      writeSpaceMetaStar({
        space: SPACE,
        policy: { $type: 'com.atproto.personalspace.policy' },
        policyState: [
          {
            key: `com.atproto.memberspace.member/${MEMBER}`,
            value: { $type: 'com.atproto.memberspace.member', read: true, write: true }
          }
        ],
        writers: []
      })
    );
    await expect(to.spaceImportMeta({ did: DID, star: odd })).rejects.toMatchObject({ type: 'InvalidSpaceMeta' });
    // A repo of a space this account governs, before its settings.
    const repo = (await from.spaceGetRepo({ did: DID, space: SPACE })).star;
    await expect(to.spaceImportRepo({ did: DID, star: repo })).rejects.toMatchObject({ type: 'SpaceNotFound' });
    // Someone else's repo.
    const other = await host();
    await other.createRepo({ did: OTHER, canonicalAccountId: 'http://localhost:3000/bob' });
    await other.spaceApplyWrites({
      did: OTHER,
      space: `at:space/${MEMBER}/com.example.group/club`,
      writes: [{ action: 'create', collection: 'com.example.note', rkey: 'b', value: { $type: 'com.example.note' } }]
    });
    const theirs = (await other.spaceGetRepo({ did: OTHER, space: `at:space/${MEMBER}/com.example.group/club` })).star;
    await expect(to.spaceImportRepo({ did: DID, star: theirs })).rejects.toMatchObject({ type: 'RepoMismatch' });
    // Garbage.
    await expect(to.spaceImportRepo({ did: DID, star: Buffer.from('not a star') })).rejects.toMatchObject({
      type: 'InvalidRepoFile'
    });
    await expect(to.spaceImportMeta({ did: DID, star: Buffer.from('not a star') })).rejects.toMatchObject({
      type: 'InvalidSpaceMeta'
    });
  });

  test('over the internal HTTP service: export the settings, import them elsewhere', async () => {
    const from = await governed();
    const to = await host();
    const servers = [
      createRepoHttpServer({ writer: from, token: TOKEN }),
      createRepoHttpServer({ writer: to, token: TOKEN })
    ];
    await Promise.all(servers.map(server => new Promise(resolve => server.listen(0, '127.0.0.1', resolve))));
    try {
      const [a, b] = servers.map(server => `http://127.0.0.1:${server.address().port}/internal/atproto/repo/`);
      const headers = { authorization: `Bearer ${TOKEN}` };
      const exported = await fetch(
        `${a}spaceExportMeta?did=${encodeURIComponent(DID)}&space=${encodeURIComponent(SPACE)}`,
        { headers }
      );
      expect(exported.status).toBe(200);
      expect(exported.headers.get('content-type')).toBe('application/vnd.dasl.star');
      const star = Buffer.from(await exported.arrayBuffer());
      const wrongType = await fetch(`${b}spaceImportMeta?did=${encodeURIComponent(DID)}`, {
        method: 'POST',
        headers: { ...headers, 'content-type': 'application/json' },
        body: '{}'
      });
      expect(wrongType.status).toBe(415);
      const imported = await fetch(`${b}spaceImportMeta?did=${encodeURIComponent(DID)}`, {
        method: 'POST',
        headers: { ...headers, 'content-type': 'application/vnd.dasl.star' },
        body: star
      });
      expect(imported.status).toBe(200);
      expect(await imported.json()).toEqual({ space: SPACE });
    } finally {
      await Promise.all(servers.map(server => new Promise(resolve => server.close(resolve))));
    }
  });
});
