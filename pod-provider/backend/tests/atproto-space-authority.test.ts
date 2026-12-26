'use strict';

// Permissioned spaces, authority side (spaces step 3a): the spaces an account governs, kept in the Pod's repository
// file (lib/atproto-repo/space-authority.mts): policies, member lists, the writer set and syncer registrations, and the
// policy and member records published in the authority's own repo in the space, checked with @atproto/space.

import type { RepoWriter as Writer } from '../lib/atproto-repo/repo-writer.mts';

const fs: typeof import('node:fs') = require('node:fs');
const os: typeof import('node:os') = require('node:os');
const path: typeof import('node:path') = require('node:path');
const { TID } = require('@atproto/common-web');
const { Secp256k1Keypair } = require('@atproto/crypto');
const { parseCid } = require('@atproto/lex-data');
const { RepoCommit } = require('@atproto/space');
const { SqliteRepoStore } = require('../lib/atproto-repo/sqlite-repo-store.mts');
const { RepoWriter } = require('../lib/atproto-repo/repo-writer.mts');
const { createRepoHttpServer } = require('../lib/atproto-repo/repo-http.mts');
const { buildSpaceCredentialSigningInput } = require('../lib/atproto-signing-policy.mts');

const ACCOUNT = 'http://localhost:3000/alice';
const DID = 'did:plc:abcdefghijklmnopqrstuvwx';
const MEMBER = 'did:plc:zyxwvutsrqponmlkjihgfedc';
const OTHER = 'did:plc:bbbbbbbbbbbbbbbbbbbbbbbb';
const TOKEN = 't'.repeat(64);
const MEMBERSPACE = { $type: 'com.atproto.memberspace.policy' };
const DIGEST = Buffer.alloc(32, 7).toString('base64');

let tmpRoot: string;
let counter = 0;
beforeAll(() => {
  tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'atproto-space-authority-test-'));
});
afterAll(() => {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

async function setup() {
  counter += 1;
  const store = new SqliteRepoStore({ dir: path.join(tmpRoot, `shard-${counter}`) });
  const keypair = await Secp256k1Keypair.create();
  let clock = Date.parse('2026-12-23T12:00:00Z');
  const now = () => clock;
  const signer = {
    commitDidKey: async () => keypair.did(),
    signCommit: async ({ bytes }: { bytes: Uint8Array }) => keypair.sign(bytes)
  };
  const writer: Writer = new RepoWriter({ store, signer, now });
  await writer.createRepo({ did: DID, canonicalAccountId: ACCOUNT });
  return { writer, advance: (ms: number) => (clock += ms) };
}

async function publishedRecords(writer: Writer, space: string) {
  const { records } = await writer.spaceListRecords({ did: DID, space });
  return records.map(record => ({ path: `${record.collection}/${record.rkey}`, value: record.value }));
}

describe('spaces an account governs', () => {
  test('create, read and update a space; the policy is stored normalized and published when asked', async () => {
    const { writer } = await setup();
    const created = await writer.spaceCreate({
      did: DID,
      spaceType: 'com.example.group',
      skey: 'self',
      policy: { ...MEMBERSPACE, publicRead: true, publishPolicy: true, unknownField: 1 }
    });
    const space = `at:space/${DID}/com.example.group/self`;
    expect(created.space).toBe(space);
    const policy = {
      $type: 'com.atproto.memberspace.policy',
      publicRead: true,
      publicWrite: false,
      publishPolicy: true,
      publishMembers: false
    };
    expect(await writer.spaceGet({ did: DID, space })).toEqual({ space, policy });
    expect(await publishedRecords(writer, space)).toEqual([
      { path: 'com.atproto.space.policy/self', value: { $type: 'com.atproto.space.policy', policy } }
    ]);
    // The commit is over exactly the published record.
    const records = (await writer.spaceListRecords({ did: DID, space })).records;
    const data = Buffer.from(
      RepoCommit.fromRecords(
        records.map(record => ({ collection: 'com.atproto.space.policy', rkey: 'self', cid: parseCid(record.cid) }))
      ).toCommit({ space, repo: DID, rev: '2222222222222' }).data
    ).toString('base64');
    expect(created.commit!.data).toBe(data);

    await expect(
      writer.spaceCreate({ did: DID, spaceType: 'com.example.group', skey: 'self', policy: MEMBERSPACE })
    ).rejects.toMatchObject({ code: 400, type: 'SpaceAlreadyExists' });

    // Unpublishing withdraws the record.
    const updated = await writer.spaceUpdate({ did: DID, space, policy: { ...MEMBERSPACE } });
    expect(updated.commit).toMatchObject({ space, repo: DID });
    expect(await publishedRecords(writer, space)).toEqual([]);
    expect((await writer.spaceUpdate({ did: DID, space, policy: { ...MEMBERSPACE } })).commit).toBeNull();
  });

  test('refuses unsupported policies, malformed managing apps and spaces of another authority', async () => {
    const { writer } = await setup();
    await expect(
      writer.spaceCreate({ did: DID, spaceType: 'com.example.group', policy: { $type: 'com.example.policy' } })
    ).rejects.toMatchObject({ type: 'UnsupportedPolicy' });
    await expect(
      writer.spaceCreate({
        did: DID,
        spaceType: 'com.example.group',
        policy: { $type: 'com.atproto.managedspace.policy', managingApp: 'https://forum.example' }
      })
    ).rejects.toMatchObject({ code: 400 });
    const managed = await writer.spaceCreate({
      did: DID,
      spaceType: 'com.example.group',
      policy: { $type: 'com.atproto.managedspace.policy', managingApp: 'did:web:forum.example.com#atproto_forum' }
    });
    expect(managed.space).toMatch(new RegExp(`^at:space/${DID}/com.example.group/[a-z2-7]{13}$`));
    expect(managed.commit).toBeNull();
    await expect(
      writer.spaceGet({ did: DID, space: `at:space/${MEMBER}/com.example.group/self` })
    ).rejects.toMatchObject({ type: 'NotAuthorized' });
    // A member-side write cannot make a space of the account's own that does not exist.
    await expect(
      writer.spaceApplyWrites({
        did: DID,
        space: `at:space/${DID}/com.example.group/none`,
        writes: [{ action: 'create', collection: 'com.example.note', rkey: 'a', value: { $type: 'com.example.note' } }]
      })
    ).rejects.toMatchObject({ type: 'SpaceNotFound' });
  });

  test('members: put, list, remove; published member records follow; a member losing write leaves the writer set', async () => {
    const { writer } = await setup();
    const { space } = await writer.spaceCreate({
      did: DID,
      spaceType: 'com.example.group',
      skey: 'self',
      policy: { ...MEMBERSPACE, publishMembers: true }
    });
    const put = await writer.spacePutMembers({
      did: DID,
      space,
      members: [
        { did: MEMBER, read: true, write: false },
        { did: MEMBER, read: true, write: true },
        { did: OTHER, read: true, write: false }
      ]
    });
    expect(put.removedWriters).toEqual([]);
    expect(put.commit).toMatchObject({ space, repo: DID });
    expect(await writer.spaceListMembers({ did: DID, space })).toEqual({
      members: [
        { did: OTHER, read: true, write: false },
        { did: MEMBER, read: true, write: true }
      ]
    });
    expect(await writer.spaceGetMember({ did: DID, space, member: MEMBER })).toEqual({
      member: { read: true, write: true }
    });
    expect((await publishedRecords(writer, space)).map(record => record.path).sort()).toEqual([
      `com.atproto.memberspace.member/${OTHER}`,
      `com.atproto.memberspace.member/${MEMBER}`
    ]);

    const recorded = await writer.spaceRecordWriter({
      did: DID,
      space,
      repo: MEMBER,
      repoRev: '3l3qo2vutsw2b',
      data: DIGEST
    });
    expect(recorded.entry).toMatchObject({ repo: MEMBER, repoRev: '3l3qo2vutsw2b', data: DIGEST });
    const firstRev = recorded.entry!.spaceRev;

    const downgraded = await writer.spacePutMembers({
      did: DID,
      space,
      members: [{ did: MEMBER, read: true, write: false }]
    });
    expect(downgraded.removedWriters).toEqual([
      { repo: MEMBER, removed: true, spaceRev: expect.any(String), prevSpaceRev: firstRev }
    ]);

    const removed = await writer.spaceRemoveMembers({
      did: DID,
      space,
      dids: [OTHER, 'did:plc:cccccccccccccccccccccccc']
    });
    expect(removed.removedWriters).toEqual([]);
    expect(await publishedRecords(writer, space)).toEqual([
      {
        path: `com.atproto.memberspace.member/${MEMBER}`,
        value: { $type: 'com.atproto.memberspace.member', read: true, write: false }
      }
    ]);

    // Migrating to another policy discards the member list and withdraws its records.
    await writer.spaceUpdate({ did: DID, space, policy: { $type: 'com.atproto.personalspace.policy' } });
    expect(await publishedRecords(writer, space)).toEqual([]);
    await expect(writer.spaceListMembers({ did: DID, space })).rejects.toMatchObject({ type: 'PolicyMismatch' });
  });

  test('the writer set only moves forward, is sequenced by space rev and keeps removals', async () => {
    const { writer } = await setup();
    const { space } = await writer.spaceCreate({ did: DID, spaceType: 'com.example.group', policy: MEMBERSPACE });
    const a = (
      await writer.spaceRecordWriter({ did: DID, space, repo: MEMBER, repoRev: '3l3qo2vutsw2b', data: DIGEST })
    ).entry;
    expect(
      (await writer.spaceRecordWriter({ did: DID, space, repo: MEMBER, repoRev: '3l3qo2vutsw2b', data: DIGEST })).entry
    ).toBeNull();
    expect(
      (await writer.spaceRecordWriter({ did: DID, space, repo: MEMBER, repoRev: '2222222222222', data: DIGEST })).entry
    ).toBeNull();
    const b = (await writer.spaceRecordWriter({ did: DID, space, repo: OTHER, repoRev: '3l3qo2vutsw2b', data: DIGEST }))
      .entry;
    expect(b!.prevSpaceRev).toBe(a!.spaceRev);
    const gone = (await writer.spaceRemoveWriter({ did: DID, space, repo: MEMBER })).entry;
    expect(gone).toMatchObject({ repo: MEMBER, removed: true, prevSpaceRev: b!.spaceRev });
    expect((await writer.spaceRemoveWriter({ did: DID, space, repo: MEMBER })).entry).toBeNull();

    const all = await writer.spaceListWriters({ did: DID, space });
    expect(all.repos).toEqual([
      { repo: OTHER, spaceRev: b!.spaceRev, repoRev: '3l3qo2vutsw2b', data: DIGEST },
      { repo: MEMBER, spaceRev: gone!.spaceRev, removed: true }
    ]);
    expect((await writer.spaceListWriters({ did: DID, space, cursor: b!.spaceRev })).repos).toEqual([
      { repo: MEMBER, spaceRev: gone!.spaceRev, removed: true }
    ]);
    // A rev from far in the future would pin the writer: refused.
    await expect(
      writer.spaceRecordWriter({
        did: DID,
        space,
        repo: MEMBER,
        repoRev: TID.fromTime(Date.parse('2027-01-01T00:00:00Z') * 1000, 0).toString(),
        data: DIGEST
      })
    ).rejects.toMatchObject({ type: 'FutureRev' });
    await expect(
      writer.spaceRecordWriter({ did: DID, space, repo: MEMBER, repoRev: 'nope', data: DIGEST })
    ).rejects.toMatchObject({ code: 400 });
    await expect(
      writer.spaceRecordWriter({ did: DID, space, repo: MEMBER, repoRev: '3l3qo2vutsw2c', data: 'short' })
    ).rejects.toMatchObject({ code: 400 });
  });

  test('registrations: renew, claim each lapse once, and deletion leaves a tombstone owed to syncers', async () => {
    const { writer, advance } = await setup();
    const { space } = await writer.spaceCreate({ did: DID, spaceType: 'com.example.group', policy: MEMBERSPACE });
    const registration = { endpoint: 'https://sync.example', token: 'tok' };
    await expect(
      writer.spacePutNotifyRegistration({
        did: DID,
        space,
        endpoint: 'http://sync.example',
        token: 'tok',
        expiresAt: '2026-12-23T12:10:00Z'
      })
    ).rejects.toMatchObject({ code: 400 });
    await writer.spacePutNotifyRegistration({ did: DID, space, ...registration, expiresAt: '2026-12-23T12:10:00Z' });
    expect(await writer.spaceSyncState({ did: DID, space, ...registration })).toEqual({
      deleted: false,
      policy: expect.objectContaining({ $type: 'com.atproto.memberspace.policy' }),
      registered: true
    });
    expect(await writer.spaceClaimNotifyTargets({ did: DID, space })).toEqual({ active: [registration], lapsed: [] });
    advance(11 * 60 * 1000);
    expect(await writer.spaceClaimNotifyTargets({ did: DID, space })).toEqual({ active: [], lapsed: [registration] });
    expect(await writer.spaceClaimNotifyTargets({ did: DID, space })).toEqual({ active: [], lapsed: [] });

    const deleted = await writer.spaceDelete({ did: DID, space });
    expect(deleted).toEqual({ deleted: true, registrations: [registration] });
    expect(await writer.spaceDelete({ did: DID, space })).toEqual({ deleted: false, registrations: [] });
    expect(await writer.spaceSyncState({ did: DID, space })).toEqual({ deleted: true });
    await expect(writer.spaceGet({ did: DID, space })).rejects.toMatchObject({ type: 'SpaceNotFound' });
    await expect(
      writer.spacePutNotifyRegistration({ did: DID, space, ...registration, expiresAt: '2026-12-23T13:00:00Z' })
    ).rejects.toMatchObject({ type: 'SpaceDeleted' });
    // Its spaces list no longer shows it.
    expect((await writer.spaceListSpaces({ did: DID })).spaces).toEqual([]);
  });

  test('a space the provider hides refuses everyone but its authority until shown again, and keeps its data', async () => {
    const { writer } = await setup();
    const { space } = await writer.spaceCreate({ did: DID, spaceType: 'com.example.group', policy: MEMBERSPACE });
    await writer.spacePutMembers({ did: DID, space, members: [{ did: MEMBER, read: true, write: true }] });
    expect(await writer.spaceSetHidden({ did: DID, space, hidden: true })).toEqual({
      space,
      hidden: true,
      changed: true
    });
    expect(await writer.spaceSetHidden({ did: DID, space, hidden: true })).toMatchObject({ changed: false });
    // Its authority still sees it, marked hidden.
    expect(await writer.spaceGet({ did: DID, space })).toMatchObject({
      space,
      hidden: true,
      hiddenAt: expect.any(String)
    });
    // Credentials, member writes and member changes are refused.
    await expect(writer.spaceSyncState({ did: DID, space })).rejects.toMatchObject({ type: 'SpaceTakendown' });
    await expect(
      writer.spaceRecordWriter({ did: DID, space, repo: MEMBER, repoRev: TID.nextStr(), data: DIGEST })
    ).rejects.toMatchObject({ type: 'SpaceTakendown' });
    await expect(
      writer.spacePutMembers({ did: DID, space, members: [{ did: OTHER, read: true, write: false }] })
    ).rejects.toMatchObject({
      type: 'SpaceTakendown'
    });
    await expect(writer.spaceSetHidden({ did: DID, space, hidden: 'yes' as unknown as boolean })).rejects.toMatchObject(
      { code: 400 }
    );

    expect(await writer.spaceSetHidden({ did: DID, space, hidden: false })).toEqual({
      space,
      hidden: false,
      changed: true
    });
    expect(await writer.spaceGet({ did: DID, space })).not.toHaveProperty('hidden');
    expect((await writer.spaceGetMember({ did: DID, space, member: MEMBER })).member).toMatchObject({
      read: true,
      write: true
    });
    await expect(writer.spaceSyncState({ did: DID, space })).resolves.toMatchObject({ deleted: false });
  });

  test('the internal HTTP endpoint serves the authority methods', async () => {
    const { writer } = await setup();
    const server = createRepoHttpServer({ writer, token: TOKEN });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const base = `http://127.0.0.1:${server.address().port}/internal/atproto/repo/`;
    const headers = { authorization: `Bearer ${TOKEN}`, 'content-type': 'application/json' };
    try {
      const created = (await (
        await fetch(`${base}spaceCreate`, {
          method: 'POST',
          headers,
          body: JSON.stringify({ did: DID, spaceType: 'com.example.group', skey: 'self', policy: MEMBERSPACE })
        })
      ).json()) as { space: string };
      const params = new URLSearchParams({ did: DID, space: created.space });
      const got = (await (await fetch(`${base}spaceGet?${params}`, { headers })).json()) as {
        policy: { $type: string };
      };
      expect(got.policy.$type).toBe('com.atproto.memberspace.policy');
      const members = await fetch(`${base}spacePutMembers`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ did: DID, space: created.space, members: [{ did: MEMBER, read: true, write: true }] })
      });
      expect(members.status).toBe(200);
      const listed = (await (await fetch(`${base}spaceListMembers?${params}&limit=10`, { headers })).json()) as {
        members: unknown;
      };
      expect(listed.members).toEqual([{ did: MEMBER, read: true, write: true }]);
      const writers = await (await fetch(`${base}spaceListWriters?${params}`, { headers })).json();
      expect(writers).toEqual({ repos: [] });
      expect((await fetch(`${base}spaceGet?${params}`)).status).toBe(401);
    } finally {
      await new Promise(resolve => server.close(resolve));
    }
  });
});

describe('space credential signing input', () => {
  test('is signed only by the authority, for a P-256 key, as @atproto/space builds it', async () => {
    const { P256Keypair } = require('@atproto/crypto');
    const { parseSpaceToken } = require('@atproto/space');
    const holder = await P256Keypair.create();
    const space = `at:space/${DID}/com.example.group/self`;
    const { signingInput, exp } = buildSpaceCredentialSigningInput({
      iss: DID,
      space,
      keyId: holder.did(),
      nowSeconds: 1_800_000_000,
      jti: 'a'.repeat(32)
    });
    expect(exp).toBe(1_800_000_600);
    const parsed = parseSpaceToken('credential', `${signingInput}.sig`);
    expect(parsed.header).toEqual({ alg: 'ES256K', typ: 'atproto-space-credential+jwt', kid: '#atproto' });
    expect(parsed.payload).toMatchObject({ iss: DID, sub: space, cnf: { kid: holder.did() } });
    const bad = (overrides: Record<string, unknown>) => () =>
      buildSpaceCredentialSigningInput({
        iss: DID,
        space,
        keyId: holder.did(),
        nowSeconds: 1_800_000_000,
        jti: 'a'.repeat(32),
        ...overrides
      });
    expect(bad({ space: `at:space/${MEMBER}/com.example.group/self` })).toThrow();
    expect(bad({ keyId: (await Secp256k1Keypair.create()).did() })).toThrow();
    expect(bad({ space: 'https://example.com' })).toThrow();
  });
});
