/**
 * Release-disabled, provider-authorized and bounded revision delta snapshot.
 *
 * Reads canonical membership and durable changed-member pointers in the
 * SAME TDB2 settings query snapshot, using only the indexed Group subject.
 * This is not an HTTP API, Group authority, or executable delivery plan.
 */
import * as rdf from './collective-membership-rdf.mts';
import type { GroupScope } from './collective-membership-rdf.mts';

export interface DeltaSnapshotScope {
  groupId: unknown;
  owner: unknown;
  maxDelta?: unknown;
}
export interface DeltaChange {
  readonly actorUri: string;
  readonly kind: 'upsert' | 'remove';
  readonly role?: string;
}
export interface DeltaSnapshot {
  readonly groupId: string;
  readonly baseRevision: number;
  readonly membershipRevision: number;
  readonly deltaCount: number;
  readonly changes: readonly DeltaChange[];
}
type Row = Record<string, unknown> | null | undefined;

export const MAX_DELTA = rdf.MAX_INDEX_DELTA;
const NS = 'http://activitypods.org/ns/core#';
function fail(code: string): never { throw new TypeError(code); }
function value(row: unknown, name: string): unknown {
  const v = (row as Row)?.[name];
  return typeof v === 'string' ? v : (v as { value?: unknown } | null | undefined)?.value;
}
function exactEpoch(valueString: unknown): number {
  if (typeof valueString !== 'string' || !/^[0-9]+$/u.test(valueString)) {
    fail('INDEX_DELTA_INVALID_REVISION');
  }
  const n = Number(valueString);
  if (!Number.isSafeInteger(n) || n < 0) fail('INDEX_DELTA_INVALID_REVISION');
  return n;
}
export function readDeltaSnapshotQuery({ groupId, owner, app }: GroupScope): string {
  const g = rdf.groupSubject(groupId);
  const base = rdf.readEpochQuery({ groupId, owner, app });
  const replaced = base.replace('SELECT ?epoch WHERE {',
    'SELECT ?epoch ?baseEpoch ?deltaCount ?member ?actor ?role ?status WHERE {');
  if (replaced === base || !replaced.endsWith('} LIMIT 2')) {
    fail('INDEX_DELTA_UNEXPECTED_AUTHORITY_QUERY');
  }
  return replaced.replace('} LIMIT 2',
    g + ' apods:collectiveIndexedMembershipEpoch ?baseEpoch ; ' +
    'apods:collectiveIndexDeltaCount ?deltaCount . ' +
    'FILTER(xsd:integer(?baseEpoch) <= xsd:integer(?epoch)) ' +
    'OPTIONAL { ' + g + ' apods:collectiveIndexChangedMember ?member . ' +
      '?member a apods:CollectiveMembershipV1 ; ' +
      'apods:collectiveMemberGroup ' + JSON.stringify(groupId) + ' ; ' +
      'apods:collectiveMemberActor ?actor ; ' +
      'apods:collectiveMemberRole ?role ; ' +
      'apods:collectiveMemberStatus ?status ; ' +
      'apods:collectiveChangedSinceIndex true . ' +
    '} } LIMIT ' + (MAX_DELTA + 2))
    .replace('PREFIX apods: <' + NS + '>',
      'PREFIX apods: <' + NS + '> PREFIX xsd: <http://www.w3.org/2001/XMLSchema#>');
}
export function decodeDeltaSnapshot(rows: unknown, { groupId, owner, maxDelta = MAX_DELTA }: DeltaSnapshotScope): DeltaSnapshot {
  rdf.validateId(groupId);
  const ownerUri = rdf.validateActor(owner);
  if (!Number.isSafeInteger(maxDelta) || (maxDelta as number) < 0 || (maxDelta as number) > MAX_DELTA ||
      !Array.isArray(rows) || rows.length < 1 || rows.length > (maxDelta as number) + 1) {
    fail('INDEX_DELTA_UNVERIFIED');
  }
  const first = rows[0];
  const epoch = exactEpoch(value(first, 'epoch'));
  const baseEpoch = exactEpoch(value(first, 'baseEpoch'));
  const count = exactEpoch(value(first, 'deltaCount'));
  if (epoch < 1 || baseEpoch < 1 || baseEpoch > epoch || count > (maxDelta as number) ||
      rows.some(row => value(row, 'epoch') !== String(epoch) ||
        value(row, 'baseEpoch') !== String(baseEpoch) ||
        value(row, 'deltaCount') !== String(count))) {
    fail('INDEX_DELTA_UNVERIFIED');
  }
  const changes: DeltaChange[] = [];
  const seenActors = new Set<string>();
  const seenSubjects = new Set<string>();
  for (const row of rows) {
    const subject = value(row, 'member');
    if (subject === undefined) {
      if (rows.length !== 1 || count !== 0) fail('INDEX_DELTA_INCOMPLETE');
      continue;
    }
    const uri = rdf.validateActor(value(row, 'actor'));
    const role = value(row, 'role');
    const status = value(row, 'status');
    if (typeof subject !== 'string' ||
        !subject.startsWith('urn:apods:collective-member:') ||
        uri === ownerUri || !rdf.ROLES.has(role as string) ||
        !rdf.STATUSES.has(status as string) ||
        seenActors.has(uri) || seenSubjects.has(subject) ||
        subject !== rdf.memberSubject(groupId, uri).slice(1, -1)) {
      fail('INDEX_DELTA_CORRUPT');
    }
    seenActors.add(uri);
    seenSubjects.add(subject);
    changes.push(status === 'active'
      ? { actorUri: uri, kind: 'upsert', role: role as string }
      : { actorUri: uri, kind: 'remove' });
  }
  if (changes.length !== count) fail('INDEX_DELTA_INCOMPLETE');
  changes.sort((a, b) => a.actorUri < b.actorUri ? -1 : 1);
  return Object.freeze({
    groupId: groupId as string, baseRevision: baseEpoch, membershipRevision: epoch,
    deltaCount: count,
    changes: Object.freeze(changes.map(change => Object.freeze(change)))
  });
}
