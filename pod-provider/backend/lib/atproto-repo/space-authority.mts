/**
 * Permissioned spaces, authority side: the spaces this account governs (com.atproto.space createSpace, getSpace,
 * updateSpace, deleteSpace, removeWriter, listWriters; com.atproto.memberspace putMembers, removeMembers, listMembers).
 * They live in the Pod's own repository file, beside its repos in spaces (space-repo.mts), so a Pod that moves takes
 * the spaces it governs along.
 *
 * As the reference PDS (actor-store/space, space-policy):
 *  - a space is governed by one policy: personalspace (the authority alone), memberspace (a member list, with public
 *    read or write if asked) or managedspace (a managing app decides). The policy is stored as normalized, so what is
 *    stored is exactly what is enforced; unknown fields are dropped;
 *  - a policy may ask to be published to readers: the Pod then keeps a com.atproto.space.policy record, and with
 *    publishMembers one com.atproto.memberspace.member record per member, in the authority's own repo in the space;
 *  - the writer set records the latest repo state each member's host reported (notifyRepoUpdate), sequenced by a
 *    space rev (a TID) that only moves forward; a removed writer stays behind, marked removed, so syncers see the
 *    removal in listWriters;
 *  - a deleted space keeps its `space` row as a tombstone (authorizeSpaceSync answers SpaceDeleted), and everything else
 *    it held is deleted with it.
 *
 * Each change is planned, then applied. The plan (plan*) reads the current state and returns the published records'
 * writes; the caller prepares them (their CIDs are computed asynchronously) and then applies the change (the matching
 * function) in one better-sqlite3 transaction. Both run under the DID's write lock (repo-writer.mts), so the state
 * the plan read is still the state the change applies to.
 */
import { TID } from '@atproto/common-web';
import { SpaceRef, isValidDid, isValidNsid, isValidRecordKey, isValidTid } from '@atproto/syntax';
import { repoError } from './repo-paths.mts';
import type { Database } from './repo-schema.mts';
import {
  type SpaceCommitJson,
  applySpaceWrites,
  parseSpace,
  prepareSpaceWrites,
  type SpaceWriteInput,
  unlinkDeletedSpaceBlobs
} from './space-repo.mts';

export const POLICY_COLLECTION = 'com.atproto.space.policy';
export const MEMBER_COLLECTION = 'com.atproto.memberspace.member';
export const PUBLISHED_COLLECTIONS: readonly string[] = [POLICY_COLLECTION, MEMBER_COLLECTION];
export const MAX_MEMBERS_PER_CALL = 100;
export const MAX_AUTHORITY_LIST_LIMIT = 1000;
const MAX_ALLOWED_APPS = 100;
const MAX_REGISTRATIONS_PER_SPACE = 1000;
// A did#serviceId reference (atproto DIDs only), as @atproto/did isAtprotoDidRefAbsolute.
const SERVICE_REF_RE = /^did:(?:plc:[a-z2-7]{24}|web:[a-zA-Z0-9.-]+(?:%3A\d+)?)#[a-zA-Z][a-zA-Z0-9_-]{0,63}$/;

export type Policy =
  | { $type: 'com.atproto.personalspace.policy' }
  | {
      $type: 'com.atproto.memberspace.policy';
      publicRead: boolean;
      publicWrite: boolean;
      allowedApps?: string[];
      publishPolicy: boolean;
      publishMembers: boolean;
    }
  | { $type: 'com.atproto.managedspace.policy'; managingApp: string; publishPolicy: boolean };

export interface Member {
  did: string;
  read: boolean;
  write: boolean;
}

/** A sequenced change to a space's writer set (com.atproto.space.defs#repoWrite / #repoRemoved), base64 data. */
export interface WriterSetEntry {
  repo: string;
  spaceRev: string;
  prevSpaceRev?: string;
  repoRev?: string;
  data?: string;
  removed?: true;
}

function invalid(message: string, type = 'InvalidRequest'): never {
  throw repoError(message, 400, type);
}

function optionalBoolean(value: unknown, name: string): boolean {
  if (value === undefined) return false;
  if (typeof value !== 'boolean') invalid(`policy.${name} must be a boolean`);
  return value;
}

function isUri(value: unknown): value is string {
  if (typeof value !== 'string' || value.length > 2048) return false;
  try {
    return new URL(value).protocol.length > 1;
  } catch {
    return false;
  }
}

/** Check a requested policy is one this host implements, and fill in its defaults (policy.ts normalizePolicy). */
export function normalizePolicy(input: unknown): Policy {
  if (!input || typeof input !== 'object' || Array.isArray(input)) invalid('policy must be an object');
  const policy = input as Record<string, unknown>;
  switch (policy.$type) {
    case 'com.atproto.personalspace.policy':
      return { $type: 'com.atproto.personalspace.policy' };
    case 'com.atproto.memberspace.policy': {
      let allowedApps: string[] | undefined;
      if (policy.allowedApps !== undefined) {
        if (!Array.isArray(policy.allowedApps) || policy.allowedApps.length > MAX_ALLOWED_APPS) {
          invalid(`policy.allowedApps must be a list of at most ${MAX_ALLOWED_APPS} URIs`);
        }
        if (!policy.allowedApps.every(isUri)) invalid('policy.allowedApps must be a list of URIs');
        allowedApps = [...new Set(policy.allowedApps as string[])];
      }
      return {
        $type: 'com.atproto.memberspace.policy',
        publicRead: optionalBoolean(policy.publicRead, 'publicRead'),
        publicWrite: optionalBoolean(policy.publicWrite, 'publicWrite'),
        ...(allowedApps ? { allowedApps } : {}),
        publishPolicy: optionalBoolean(policy.publishPolicy, 'publishPolicy'),
        publishMembers: optionalBoolean(policy.publishMembers, 'publishMembers')
      };
    }
    case 'com.atproto.managedspace.policy': {
      if (typeof policy.managingApp !== 'string' || !SERVICE_REF_RE.test(policy.managingApp)) {
        invalid(`managingApp must be a did#serviceId reference, got: ${String(policy.managingApp).slice(0, 200)}`);
      }
      return {
        $type: 'com.atproto.managedspace.policy',
        managingApp: policy.managingApp,
        publishPolicy: optionalBoolean(policy.publishPolicy, 'publishPolicy')
      };
    }
    default:
      throw repoError(`Unsupported policy: ${String(policy.$type).slice(0, 200)}`, 400, 'UnsupportedPolicy');
  }
}

function isPolicyPublished(policy: Policy): boolean {
  return policy.$type !== 'com.atproto.personalspace.policy' && policy.publishPolicy === true;
}

function areMembersPublished(policy: Policy): boolean {
  return policy.$type === 'com.atproto.memberspace.policy' && policy.publishMembers === true;
}

function assertMemberspace(
  policy: Policy
): asserts policy is Extract<Policy, { $type: 'com.atproto.memberspace.policy' }> {
  if (policy.$type !== 'com.atproto.memberspace.policy') {
    invalid('Space is not governed by the memberspace policy', 'PolicyMismatch');
  }
}

/** This account's own space, refused unless the account is its authority. */
export function ownSpace(did: string, space: unknown): SpaceRef {
  const ref = parseSpace(space);
  if (ref.spaceDid !== did) invalid('Not the space authority', 'NotAuthorized');
  return ref;
}

function spaceRow(db: Database, space: string) {
  return (
    (db.prepare('SELECT uri, deleted_at, hidden_at FROM space WHERE uri = ?').get(space) as
      | { uri: string; deleted_at: string | null; hidden_at: string | null }
      | undefined) ?? null
  );
}

function storedPolicy(db: Database, space: string): Policy | null {
  const row = db.prepare('SELECT policy_json FROM space_policy WHERE uri = ?').get(space) as
    | { policy_json: string }
    | undefined;
  return row ? (JSON.parse(row.policy_json) as Policy) : null;
}

/**
 * The policy of a space this account governs, or SpaceNotFound when it has none (or was deleted). A space the
 * provider's moderators hid answers the lexicon's RepoTakendown, except where `allowHidden` (its authority reading it).
 */
export function activePolicy(db: Database, space: string, { allowHidden = false } = {}): Policy {
  const row = spaceRow(db, space);
  const policy = storedPolicy(db, space);
  if (!row || row.deleted_at || !policy) throw repoError('Space not found', 400, 'SpaceNotFound');
  if (row.hidden_at && !allowHidden) throw repoError('Space has been taken down', 400, 'RepoTakendown');
  return policy;
}

/**
 * The provider's moderators hide (or show again) a space this account governs. Reversible: nothing is deleted, and
 * while hidden, credentials, member writes and syncers are refused (activePolicy), as for a taken-down account.
 */
export function setSpaceHidden(db: Database, did: string, input: { space: unknown; hidden: unknown }, now: () => number) {
  const ref = ownSpace(did, input.space);
  const uri = ref.toString();
  if (typeof input.hidden !== 'boolean') invalid('hidden must be a boolean');
  activePolicy(db, uri, { allowHidden: true });
  const before = spaceRow(db, uri)?.hidden_at ?? null;
  if (input.hidden && !before) {
    db.prepare('UPDATE space SET hidden_at = ? WHERE uri = ?').run(new Date(now()).toISOString(), uri);
  } else if (!input.hidden && before) {
    db.prepare('UPDATE space SET hidden_at = NULL WHERE uri = ?').run(uri);
  }
  return { space: uri, hidden: input.hidden, changed: input.hidden !== Boolean(before) };
}

function didToRecordKey(did: string): string {
  return did.replace(/%3A/g, ':');
}

function recordExists(db: Database, ref: SpaceRef, collection: string, rkey: string): boolean {
  const uri = ref.recordUri(ref.spaceDid, collection as never, rkey as never).toString();
  return !!db.prepare('SELECT 1 FROM space_record WHERE uri = ?').get(uri);
}

/** The writes that publish, update or withdraw a published record to match `value` (null: withdraw). */
function publishWrite(
  db: Database,
  ref: SpaceRef,
  collection: string,
  rkey: string,
  value: Record<string, unknown> | null
): SpaceWriteInput[] {
  const exists = recordExists(db, ref, collection, rkey);
  if (value)
    return [{ action: exists ? 'update' : 'create', collection, rkey, value: { $type: collection, ...value } }];
  return exists ? [{ action: 'delete', collection, rkey }] : [];
}

function policyWrites(db: Database, ref: SpaceRef, policy: Policy): SpaceWriteInput[] {
  return publishWrite(db, ref, POLICY_COLLECTION, 'self', isPolicyPublished(policy) ? { policy } : null);
}

function memberWrites(db: Database, ref: SpaceRef, policy: Policy, did: string, access?: Omit<Member, 'did'>) {
  return publishWrite(
    db,
    ref,
    MEMBER_COLLECTION,
    didToRecordKey(did),
    access && areMembersPublished(policy) ? { read: access.read, write: access.write } : null
  );
}

function listAllMembers(db: Database, space: string): Member[] {
  return (
    db.prepare('SELECT did, read, write FROM memberspace_member WHERE space = ? ORDER BY did').all(space) as {
      did: string;
      read: number;
      write: number;
    }[]
  ).map(row => ({ did: row.did, read: !!row.read, write: !!row.write }));
}

export type PreparedWrites = Awaited<ReturnType<typeof prepareSpaceWrites>>['prepared'];

/** Prepare the published records' writes a plan returned (outside the transaction: CIDs are computed here). */
export async function preparePublished(ref: SpaceRef, writes: SpaceWriteInput[]): Promise<PreparedWrites> {
  if (writes.length === 0) return [];
  return (await prepareSpaceWrites(ref.spaceDid, ref.toString(), writes)).prepared;
}

/** Commit the published records' prepared writes to the authority's own repo in the space (null: nothing changed). */
function commitWrites(db: Database, ref: SpaceRef, prepared: PreparedWrites, now: () => number) {
  if (prepared.length === 0) return null;
  return applySpaceWrites(db, ref.spaceDid, ref, prepared, now)?.commit ?? null;
}

function nextSpaceRev(db: Database, space: string): { spaceRev: string; prevSpaceRev?: string } {
  const prev = currentSpaceRev(db, space);
  return { spaceRev: TID.nextStr(prev), ...(prev ? { prevSpaceRev: prev } : {}) };
}

function currentSpaceRev(db: Database, space: string): string | undefined {
  const row = db
    .prepare('SELECT space_rev FROM space_writer WHERE space = ? ORDER BY space_rev DESC LIMIT 1')
    .get(space) as { space_rev: string } | undefined;
  return row?.space_rev;
}

/** Remove a repo from the writer set at a new space rev; undefined when it is not in the set. */
function removeWriterRow(db: Database, space: string, repo: string, now: () => number) {
  const writer = db.prepare('SELECT removed_at FROM space_writer WHERE space = ? AND did = ?').get(space, repo) as
    | { removed_at: string | null }
    | undefined;
  if (!writer || writer.removed_at) return undefined;
  const sequence = nextSpaceRev(db, space);
  db.prepare('UPDATE space_writer SET space_rev = ?, removed_at = ? WHERE space = ? AND did = ?').run(
    sequence.spaceRev,
    new Date(now()).toISOString(),
    space,
    repo
  );
  return { repo, removed: true as const, ...sequence };
}

// ---------------------------------------------------------------------------------------------------------------
// The operations. Each takes the transaction's database; the published records' writes are prepared by the caller.
// ---------------------------------------------------------------------------------------------------------------

export function checkCreateInput(did: string, input: { spaceType?: unknown; skey?: unknown; policy?: unknown }) {
  if (typeof input.spaceType !== 'string' || !isValidNsid(input.spaceType)) invalid('spaceType must be an NSID');
  if (input.skey !== undefined && (typeof input.skey !== 'string' || !isValidRecordKey(input.skey))) {
    invalid('skey must be a record key');
  }
  const policy = normalizePolicy(input.policy);
  const skey = (input.skey as string | undefined) ?? TID.nextStr();
  const ref = new SpaceRef(did as never, input.spaceType as never, skey as never);
  return { ref, policy };
}

/** Plan com.atproto.space.createSpace. A deleted space's URI can be used again, as the reference PDS allows. */
export function planCreateSpace(db: Database, ref: SpaceRef, policy: Policy): SpaceWriteInput[] {
  if (storedPolicy(db, ref.toString())) invalid('Space already exists', 'SpaceAlreadyExists');
  return policyWrites(db, ref, policy);
}

export function createSpace(
  db: Database,
  ref: SpaceRef,
  policy: Policy,
  prepared: PreparedWrites,
  now: () => number
): SpaceCommitJson | null {
  const space = ref.toString();
  if (storedPolicy(db, space)) invalid('Space already exists', 'SpaceAlreadyExists');
  db.prepare(
    'INSERT INTO space (uri, type, created_at, deleted_at) VALUES (?, ?, ?, NULL) ON CONFLICT (uri) DO UPDATE SET deleted_at = NULL'
  ).run(space, ref.spaceType, new Date(now()).toISOString());
  db.prepare('INSERT INTO space_policy (uri, policy_json) VALUES (?, ?)').run(space, JSON.stringify(policy));
  return commitWrites(db, ref, prepared, now);
}

/** com.atproto.space.getSpace. */
export function getSpace(db: Database, did: string, space: unknown) {
  const ref = ownSpace(did, space);
  const uri = ref.toString();
  const policy = activePolicy(db, uri, { allowHidden: true });
  const hiddenAt = spaceRow(db, uri)?.hidden_at;
  return { space: uri, policy, ...(hiddenAt ? { hidden: true, hiddenAt } : {}) };
}

/**
 * Plan com.atproto.space.updateSpace: replaces the policy wholesale. A policy of another `$type` migrates the space,
 * and the member list of the previous policy is discarded (and its published records withdrawn).
 */
export function planUpdateSpace(db: Database, ref: SpaceRef, next: Policy): SpaceWriteInput[] {
  const space = ref.toString();
  const current = activePolicy(db, space);
  const writes = policyWrites(db, ref, next);
  const migrates = current.$type !== next.$type;
  if (migrates || areMembersPublished(current) !== areMembersPublished(next)) {
    for (const member of listAllMembers(db, space)) {
      writes.push(...memberWrites(db, ref, next, member.did, migrates ? undefined : member));
    }
  }
  return writes;
}

export function updateSpace(db: Database, ref: SpaceRef, next: Policy, prepared: PreparedWrites, now: () => number) {
  const space = ref.toString();
  const current = activePolicy(db, space);
  db.prepare('UPDATE space_policy SET policy_json = ? WHERE uri = ?').run(JSON.stringify(next), space);
  if (current.$type !== next.$type) db.prepare('DELETE FROM memberspace_member WHERE space = ?').run(space);
  return commitWrites(db, ref, prepared, now);
}

/**
 * com.atproto.space.deleteSpace: deletes the authority's own repo in the space and everything the space held; the
 * `space` row stays as a tombstone. Returns the syncers registered at the time (lapsed ones too), owed a deletion
 * notice, or null when the space was already deleted.
 */
export function deleteSpace(db: Database, did: string, space: unknown, now: () => number) {
  const ref = ownSpace(did, space);
  const uri = ref.toString();
  const row = spaceRow(db, uri);
  if (!row || !storedPolicy(db, uri)) {
    if (row?.deleted_at) return null;
    throw repoError('Space not found', 400, 'SpaceNotFound');
  }
  if (row.deleted_at) return null;
  const registrations = db
    .prepare('SELECT endpoint, token FROM space_notify_registration WHERE space = ?')
    .all(uri) as { endpoint: string; token: string }[];
  db.prepare('UPDATE space SET deleted_at = ? WHERE uri = ?').run(new Date(now()).toISOString(), uri);
  const blobs = unlinkDeletedSpaceBlobs(db, uri);
  for (const table of [
    'memberspace_member',
    'space_writer',
    'space_notify_registration',
    'space_record',
    'space_record_oplog',
    'space_repo'
  ]) {
    db.prepare(`DELETE FROM ${table} WHERE space = ?`).run(uri);
  }
  db.prepare('DELETE FROM space_policy WHERE uri = ?').run(uri);
  return { registrations, ...(blobs ? { blobs } : {}) };
}

export function checkMembers(members: unknown): Member[] {
  if (!Array.isArray(members) || members.length > MAX_MEMBERS_PER_CALL) {
    invalid(`members must be a list of at most ${MAX_MEMBERS_PER_CALL}`);
  }
  // Keyed by DID: a DID listed twice takes its last entry.
  const byDid = new Map<string, Member>();
  for (const [index, member] of members.entries()) {
    const { did, read, write } = (member ?? {}) as Record<string, unknown>;
    if (typeof did !== 'string' || !isValidDid(did)) invalid(`members[${index}].did must be a DID`);
    if (typeof read !== 'boolean' || typeof write !== 'boolean') {
      invalid(`members[${index}].read and .write must be booleans`);
    }
    byDid.set(did, { did, read, write });
  }
  return [...byDid.values()];
}

export function checkDids(dids: unknown): string[] {
  if (!Array.isArray(dids) || dids.length > MAX_MEMBERS_PER_CALL) {
    invalid(`dids must be a list of at most ${MAX_MEMBERS_PER_CALL}`);
  }
  if (!dids.every(did => typeof did === 'string' && isValidDid(did))) invalid('dids must be DIDs');
  return [...new Set(dids as string[])];
}

/** Plan com.atproto.memberspace.putMembers. */
export function planPutMembers(db: Database, ref: SpaceRef, members: Member[]): SpaceWriteInput[] {
  const policy = activePolicy(db, ref.toString());
  assertMemberspace(policy);
  return members.flatMap(member => memberWrites(db, ref, policy, member.did, member));
}

/** com.atproto.memberspace.putMembers: a member without write access leaves the writer set. */
export function putMembers(
  db: Database,
  ref: SpaceRef,
  members: Member[],
  prepared: PreparedWrites,
  now: () => number
) {
  const space = ref.toString();
  assertMemberspace(activePolicy(db, space));
  const removedWriters: WriterSetEntry[] = [];
  const put = db.prepare(
    'INSERT INTO memberspace_member (space, did, read, write) VALUES (?, ?, ?, ?) ON CONFLICT (space, did) DO UPDATE SET read = excluded.read, write = excluded.write'
  );
  for (const member of members) {
    put.run(space, member.did, member.read ? 1 : 0, member.write ? 1 : 0);
    if (!member.write) {
      const removed = removeWriterRow(db, space, member.did, now);
      if (removed) removedWriters.push(removed);
    }
  }
  return { commit: commitWrites(db, ref, prepared, now), removedWriters };
}

/** Plan com.atproto.memberspace.removeMembers: a DID that is not a member is ignored. */
export function planRemoveMembers(db: Database, ref: SpaceRef, dids: string[]): SpaceWriteInput[] {
  const space = ref.toString();
  const policy = activePolicy(db, space);
  assertMemberspace(policy);
  const isMember = db.prepare('SELECT 1 FROM memberspace_member WHERE space = ? AND did = ?');
  return dids.filter(did => isMember.get(space, did)).flatMap(did => memberWrites(db, ref, policy, did));
}

export function removeMembers(
  db: Database,
  ref: SpaceRef,
  dids: string[],
  prepared: PreparedWrites,
  now: () => number
) {
  const space = ref.toString();
  assertMemberspace(activePolicy(db, space));
  const removedWriters: WriterSetEntry[] = [];
  const remove = db.prepare('DELETE FROM memberspace_member WHERE space = ? AND did = ?');
  for (const did of dids) {
    if (remove.run(space, did).changes === 0) continue;
    const removed = removeWriterRow(db, space, did, now);
    if (removed) removedWriters.push(removed);
  }
  return { commit: commitWrites(db, ref, prepared, now), removedWriters };
}

function listLimit(value: unknown): number {
  return Math.min(MAX_AUTHORITY_LIST_LIMIT, Math.max(1, Math.floor(Number(value ?? 100)) || 100));
}

/** com.atproto.memberspace.listMembers, by DID. */
export function listMembers(db: Database, did: string, input: { space: unknown; limit?: unknown; cursor?: unknown }) {
  const ref = ownSpace(did, input.space);
  const space = ref.toString();
  assertMemberspace(activePolicy(db, space));
  const limit = listLimit(input.limit);
  if (input.cursor !== undefined && (typeof input.cursor !== 'string' || !isValidDid(input.cursor))) {
    invalid('Malformed cursor', 'InvalidCursor');
  }
  const rows = db
    .prepare(
      `SELECT did, read, write FROM memberspace_member WHERE space = ?${input.cursor ? ' AND did > ?' : ''} ORDER BY did LIMIT ?`
    )
    .all(...[space, ...(input.cursor ? [input.cursor] : []), limit]) as { did: string; read: number; write: number }[];
  const members = rows.map(row => ({ did: row.did, read: !!row.read, write: !!row.write }));
  const last = members[members.length - 1];
  return last && members.length === limit ? { members, cursor: last.did } : { members };
}

/** One member's access, for deciding a read or a write (null: not a member). */
export function getMember(db: Database, did: string, input: { space: unknown; member: unknown }) {
  const ref = ownSpace(did, input.space);
  if (typeof input.member !== 'string' || !isValidDid(input.member)) invalid('member must be a DID');
  const row = db
    .prepare('SELECT read, write FROM memberspace_member WHERE space = ? AND did = ?')
    .get(ref.toString(), input.member) as { read: number; write: number } | undefined;
  return { member: row ? { read: !!row.read, write: !!row.write } : null };
}

/**
 * Record a member repo's newer state (com.atproto.space.notifyRepoUpdate, once the caller has authorized the write)
 * at a new space rev. Returns the sequenced entry, or null when it is not newer than the state already recorded.
 */
export function recordWriter(
  db: Database,
  did: string,
  input: { space: unknown; repo: unknown; repoRev: unknown; data: unknown },
  now: () => number = Date.now
): WriterSetEntry | null {
  const ref = ownSpace(did, input.space);
  const space = ref.toString();
  activePolicy(db, space);
  if (typeof input.repo !== 'string' || !isValidDid(input.repo)) invalid('repo must be a DID');
  if (typeof input.repoRev !== 'string' || !isValidTid(input.repoRev)) invalid('repoRev must be a TID');
  // TIDs count microseconds: a rev more than five minutes ahead is refused, as the reference PDS refuses it.
  if (TID.fromStr(input.repoRev).timestamp() > (now() + 5 * 60 * 1000) * 1000) {
    invalid('Repo revision is in the future', 'FutureRev');
  }
  if (typeof input.data !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(input.data)) {
    invalid('data must be a base64 SHA-256 digest');
  }
  const data = Buffer.from(input.data, 'base64');
  const writer = db.prepare('SELECT repo_rev FROM space_writer WHERE space = ? AND did = ?').get(space, input.repo) as
    | { repo_rev: string }
    | undefined;
  if (writer && writer.repo_rev >= input.repoRev) return null;
  const sequence = nextSpaceRev(db, space);
  // A newer write from a removed writer adds it back to the writer set.
  db.prepare(
    `INSERT INTO space_writer (space, did, space_rev, repo_rev, data, removed_at) VALUES (?, ?, ?, ?, ?, NULL)
     ON CONFLICT (space, did) DO UPDATE SET space_rev = excluded.space_rev, repo_rev = excluded.repo_rev,
       data = excluded.data, removed_at = NULL`
  ).run(space, input.repo, sequence.spaceRev, input.repoRev, data);
  return { repo: input.repo, repoRev: input.repoRev, data: input.data, ...sequence };
}

/** com.atproto.space.removeWriter: null when the repo is not in the writer set. */
export function removeWriter(db: Database, did: string, input: { space: unknown; repo: unknown }, now: () => number) {
  const ref = ownSpace(did, input.space);
  const space = ref.toString();
  activePolicy(db, space);
  if (typeof input.repo !== 'string' || !isValidDid(input.repo)) invalid('repo must be a DID');
  return removeWriterRow(db, space, input.repo, now) ?? null;
}

/** com.atproto.space.listWriters, by space rev, removals included. */
export function listWriters(db: Database, did: string, input: { space: unknown; limit?: unknown; cursor?: unknown }) {
  const ref = ownSpace(did, input.space);
  const space = ref.toString();
  activePolicy(db, space);
  const limit = listLimit(input.limit);
  if (input.cursor !== undefined && (typeof input.cursor !== 'string' || !isValidTid(input.cursor))) {
    invalid('Malformed cursor', 'InvalidCursor');
  }
  const rows = db
    .prepare(
      `SELECT did, space_rev, repo_rev, data, removed_at FROM space_writer WHERE space = ?${
        input.cursor ? ' AND space_rev > ?' : ''
      } ORDER BY space_rev LIMIT ?`
    )
    .all(...[space, ...(input.cursor ? [input.cursor] : []), limit]) as {
    did: string;
    space_rev: string;
    repo_rev: string;
    data: Uint8Array;
    removed_at: string | null;
  }[];
  const repos: WriterSetEntry[] = rows.map(row =>
    row.removed_at
      ? { repo: row.did, spaceRev: row.space_rev, removed: true }
      : {
          repo: row.did,
          spaceRev: row.space_rev,
          repoRev: row.repo_rev,
          data: Buffer.from(row.data).toString('base64')
        }
  );
  const last = rows[rows.length - 1];
  return last ? { repos, cursor: last.space_rev } : { repos };
}

/**
 * The state authorizeSpaceSync needs: the space's policy (or that it was deleted, which is answered whatever the
 * request's authorization), its current space rev, and whether a registration is already confirmed.
 */
export function syncState(
  db: Database,
  did: string,
  input: { space: unknown; endpoint?: unknown; token?: unknown }
): { deleted: true } | { deleted: false; policy: Policy; spaceRev?: string; registered: boolean } {
  const ref = ownSpace(did, input.space);
  const space = ref.toString();
  const row = spaceRow(db, space);
  if (row?.deleted_at) return { deleted: true };
  const policy = activePolicy(db, space);
  const spaceRev = currentSpaceRev(db, space);
  let registered = false;
  if (typeof input.endpoint === 'string' && typeof input.token === 'string') {
    registered = !!db
      .prepare('SELECT 1 FROM space_notify_registration WHERE space = ? AND endpoint = ? AND token = ?')
      .get(space, input.endpoint, input.token);
  }
  return { deleted: false, policy, ...(spaceRev ? { spaceRev } : {}), registered };
}

function checkRegistration(input: { endpoint?: unknown; token?: unknown }) {
  if (
    typeof input.endpoint !== 'string' ||
    input.endpoint.length > 2048 ||
    !/^https:\/\/[^\s]+$/.test(input.endpoint)
  ) {
    invalid('notify.endpoint must be an https URL');
  }
  if (typeof input.token !== 'string' || input.token.length < 1 || input.token.length > 512) {
    invalid('notify.token must be a string of at most 512 characters');
  }
  return { endpoint: input.endpoint, token: input.token };
}

/**
 * Register (or renew) a syncer's endpoint for a space's notices until `expiresAt`, or withdraw it (`remove`).
 * Renewing clears its expiry notice.
 */
export function putNotifyRegistration(
  db: Database,
  did: string,
  input: { space: unknown; endpoint?: unknown; token?: unknown; expiresAt?: unknown; remove?: unknown }
) {
  const ref = ownSpace(did, input.space);
  const space = ref.toString();
  const { endpoint, token } = checkRegistration(input);
  if (input.remove === true) {
    db.prepare('DELETE FROM space_notify_registration WHERE space = ? AND endpoint = ? AND token = ?').run(
      space,
      endpoint,
      token
    );
    return { ok: true };
  }
  const row = spaceRow(db, space);
  if (row?.deleted_at) invalid('Space has been deleted', 'SpaceDeleted');
  activePolicy(db, space);
  if (typeof input.expiresAt !== 'string' || Number.isNaN(Date.parse(input.expiresAt))) {
    invalid('expiresAt must be a datetime');
  }
  const exists = db
    .prepare('SELECT 1 FROM space_notify_registration WHERE space = ? AND endpoint = ? AND token = ?')
    .get(space, endpoint, token);
  if (!exists) {
    const count = (
      db.prepare('SELECT COUNT(*) AS n FROM space_notify_registration WHERE space = ?').get(space) as { n: number }
    ).n;
    if (count >= MAX_REGISTRATIONS_PER_SPACE)
      invalid('Too many syncers registered for this space', 'RateLimitExceeded');
  }
  db.prepare(
    `INSERT INTO space_notify_registration (space, endpoint, token, expires_at, expiry_notified) VALUES (?, ?, ?, ?, 0)
     ON CONFLICT (space, endpoint, token) DO UPDATE SET expires_at = excluded.expires_at, expiry_notified = 0`
  ).run(space, endpoint, token, new Date(input.expiresAt).toISOString());
  return { ok: true };
}

/**
 * The registrations a writer-set update goes to: the active ones, and the lapsed ones not yet sent their expiry
 * notice, which are claimed here so each lapse is notified once.
 */
export function claimNotifyTargets(db: Database, did: string, input: { space: unknown }, now: () => number) {
  const ref = ownSpace(did, input.space);
  const space = ref.toString();
  const at = new Date(now()).toISOString();
  const active = db
    .prepare('SELECT endpoint, token FROM space_notify_registration WHERE space = ? AND expires_at > ?')
    .all(space, at) as { endpoint: string; token: string }[];
  const lapsed = db
    .prepare(
      'SELECT endpoint, token FROM space_notify_registration WHERE space = ? AND expires_at <= ? AND expiry_notified = 0'
    )
    .all(space, at) as { endpoint: string; token: string }[];
  if (lapsed.length > 0) {
    db.prepare(
      'UPDATE space_notify_registration SET expiry_notified = 1 WHERE space = ? AND expires_at <= ? AND expiry_notified = 0'
    ).run(space, at);
  }
  return { active, lapsed };
}

// ---------------------------------------------------------------------------------------------------------------
// Moving a space between hosts with its authority's account (reference PDS space-policy/manager.ts exportSpaceMeta,
// importSpaceMeta and space-policy/archive.ts). The archive carries the policy, the member list (memberspace only,
// one entry per member keyed as its published record would be) and the writer set, removals left out.
// ---------------------------------------------------------------------------------------------------------------

/** At most this many members or writers in one imported space. */
export const MAX_SPACE_META_ENTRIES = 100_000;
const MEMBER_KEY_PREFIX = `${MEMBER_COLLECTION}/`;

function recordKeyToDid(rkey: string): string {
  return rkey.replace(/^(did:web:[^:]+):(\d+)$/, '$1%3A$2');
}

export interface SpaceMetaArchiveJson {
  space: string;
  policy: Record<string, unknown>;
  policyState: { key: string; value: Record<string, unknown> }[];
  writers: { did: string; repoRev: string; data: Uint8Array; spaceRev: string }[];
}

/** com.atproto.space.exportSpaceMeta: the space's settings, members and writer set, as its authority holds them. */
export function exportSpaceMeta(db: Database, did: string, space: unknown): SpaceMetaArchiveJson {
  const ref = ownSpace(did, space);
  const uri = ref.toString();
  // A hidden space still moves with its authority's account: hiding is the provider's, the data is the account's.
  const policy = activePolicy(db, uri, { allowHidden: true });
  const members = policy.$type === 'com.atproto.memberspace.policy' ? listAllMembers(db, uri) : [];
  const writers = db
    .prepare('SELECT did, repo_rev, data, space_rev FROM space_writer WHERE space = ? AND removed_at IS NULL')
    .all(uri) as { did: string; repo_rev: string; data: Uint8Array; space_rev: string }[];
  return {
    space: uri,
    policy: { ...policy },
    policyState: members.map(member => ({
      key: `${MEMBER_KEY_PREFIX}${didToRecordKey(member.did)}`,
      value: { $type: MEMBER_COLLECTION, read: member.read, write: member.write }
    })),
    writers: writers.map(row => ({
      did: row.did,
      repoRev: row.repo_rev,
      data: new Uint8Array(row.data),
      spaceRev: row.space_rev
    }))
  };
}

export interface CheckedSpaceMeta {
  ref: SpaceRef;
  policy: Policy;
  members: Member[];
  writers: { did: string; repoRev: string; data: Buffer; spaceRev: string }[];
}

/**
 * Check an archive read by @atproto/space readSpaceMetaStar. Only the space's authority imports it, and a key or a
 * value the policy does not define is refused rather than dropped, since dropping it would quietly change who has
 * access to the space.
 */
export function checkSpaceMeta(did: string, archive: SpaceMetaArchiveJson): CheckedSpaceMeta {
  const ref = ownSpace(did, archive.space);
  let policy: Policy;
  try {
    policy = normalizePolicy(archive.policy);
  } catch (error) {
    throw repoError(`Invalid policy: ${(error as Error).message}`, 400, 'InvalidSpaceMeta');
  }
  if (archive.policyState.length > MAX_SPACE_META_ENTRIES || archive.writers.length > MAX_SPACE_META_ENTRIES) {
    throw repoError(`A space may carry at most ${MAX_SPACE_META_ENTRIES} members and writers`, 413, 'InvalidSpaceMeta');
  }
  const members = archive.policyState.map(({ key, value }) => {
    const did = key.startsWith(MEMBER_KEY_PREFIX) ? recordKeyToDid(key.slice(MEMBER_KEY_PREFIX.length)) : '';
    if (policy.$type !== 'com.atproto.memberspace.policy' || !isValidDid(did)) {
      throw repoError(`Unrecognized policy state: ${key.slice(0, 300)}`, 400, 'InvalidSpaceMeta');
    }
    const { read, write } = (value ?? {}) as Record<string, unknown>;
    if ((read !== undefined && typeof read !== 'boolean') || (write !== undefined && typeof write !== 'boolean')) {
      throw repoError(`Invalid member at ${key.slice(0, 300)}`, 400, 'InvalidSpaceMeta');
    }
    return { did, read: read === true, write: write === true };
  });
  const writers = archive.writers.map(writer => {
    if (!isValidDid(writer.did)) throw repoError('Invalid writer: did is not a DID', 400, 'InvalidSpaceMeta');
    if (!isValidTid(writer.repoRev) || !isValidTid(writer.spaceRev)) {
      throw repoError(`Invalid writer ${writer.did}: revs must be TIDs`, 400, 'InvalidSpaceMeta');
    }
    if (!(writer.data instanceof Uint8Array) || writer.data.length !== 32) {
      throw repoError(`Invalid writer ${writer.did}: data must be a SHA-256 digest`, 400, 'InvalidSpaceMeta');
    }
    return { did: writer.did, repoRev: writer.repoRev, data: Buffer.from(writer.data), spaceRev: writer.spaceRev };
  });
  return { ref, policy, members, writers };
}

/**
 * com.atproto.space.importSpaceMeta: govern the space here as its previous host did, replacing whatever this host
 * held for it. Nothing is published: the authority's own repo in the space arrives afterwards with importRepo, which
 * republishes the policy and member records from what is set here.
 */
export function importSpaceMeta(db: Database, meta: CheckedSpaceMeta, now: () => number = Date.now): void {
  const space = meta.ref.toString();
  db.prepare(
    'INSERT INTO space (uri, type, created_at, deleted_at) VALUES (?, ?, ?, NULL) ON CONFLICT (uri) DO UPDATE SET deleted_at = NULL'
  ).run(space, meta.ref.spaceType, new Date(now()).toISOString());
  db.prepare(
    'INSERT INTO space_policy (uri, policy_json) VALUES (?, ?) ON CONFLICT (uri) DO UPDATE SET policy_json = excluded.policy_json'
  ).run(space, JSON.stringify(meta.policy));
  db.prepare('DELETE FROM memberspace_member WHERE space = ?').run(space);
  const member = db.prepare('INSERT INTO memberspace_member (space, did, read, write) VALUES (?, ?, ?, ?)');
  for (const { did, read, write } of meta.members) member.run(space, did, read ? 1 : 0, write ? 1 : 0);
  db.prepare('DELETE FROM space_writer WHERE space = ?').run(space);
  const writer = db.prepare(
    'INSERT INTO space_writer (space, did, space_rev, repo_rev, data, removed_at) VALUES (?, ?, ?, ?, ?, NULL)'
  );
  for (const { did, repoRev, data, spaceRev } of meta.writers) writer.run(space, did, spaceRev, repoRev, data);
}

/**
 * Plan the writes that bring the published policy and member records of a space this account governs back in line
 * with its settings (after importRepo): each published record is created, updated or withdrawn as the policy says,
 * and a member record for someone no longer a member is withdrawn.
 */
export function planRepublish(db: Database, ref: SpaceRef): SpaceWriteInput[] {
  const space = ref.toString();
  const policy = activePolicy(db, space, { allowHidden: true });
  const members = listAllMembers(db, space);
  const listed = new Set(members.map(member => didToRecordKey(member.did)));
  const stale = (
    db.prepare('SELECT rkey FROM space_record WHERE space = ? AND collection = ?').all(space, MEMBER_COLLECTION) as {
      rkey: string;
    }[]
  )
    .filter(row => !listed.has(row.rkey))
    .map(row => ({ action: 'delete' as const, collection: MEMBER_COLLECTION, rkey: row.rkey }));
  return [
    ...policyWrites(db, ref, policy),
    ...members.flatMap(member => memberWrites(db, ref, policy, member.did, member)),
    ...stale
  ];
}

/** Commit planRepublish's prepared writes, leaving out updates that would not change a record. */
export function republish(db: Database, ref: SpaceRef, prepared: PreparedWrites, now: () => number = Date.now) {
  const cidOf = db.prepare('SELECT cid FROM space_record WHERE uri = ?');
  const changes = prepared.filter(
    write => write.action !== 'update' || (cidOf.get(write.uri) as { cid: string } | undefined)?.cid !== write.cid
  );
  return commitWrites(db, ref, changes, now);
}
