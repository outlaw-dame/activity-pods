/**
 * G2 read-only, revision-fenced materialized membership pages.
 *
 * The authoritative membership/consent/account state is still the existing
 * ActivityPods TDB2 settings dataset. This is a candidate read projection,
 * NOT a second membership authority, public route, delivery queue, or writer.
 *
 * Publishing must only be done by a trusted, authenticated provider worker
 * after complete authoritative snapshot verification. Incomplete staging
 * records cannot be read: readers require an epoch-bound publish marker.
 */
import crypto from 'node:crypto';
import * as rdf from './collective-membership-rdf.mts';
import type { GroupScope } from './collective-membership-rdf.mts';

export interface IndexMember {
  actorUri: string;
  role: unknown;
}
export interface IndexPagePayload {
  version: 1;
  groupId: unknown;
  revision: unknown;
  cursor: unknown;
  members: IndexMember[];
  hasMore: boolean;
  nextCursor: string | null;
}
export interface IndexPage extends Readonly<IndexPagePayload> {
  readonly json: string;
  readonly digest: string;
  readonly subject: string;
}
export interface EncodePageInput {
  groupId: unknown;
  revision: unknown;
  cursor?: unknown;
  members: unknown;
  hasMore: unknown;
}
export interface PackPageInput {
  groupId: unknown;
  revision: unknown;
  cursor?: unknown;
  members: unknown;
  sourceHasMore?: unknown;
}
export interface PackedPage {
  readonly page: IndexPage;
  readonly consumedCount: number;
}
export interface ReadPageQueryInput extends GroupScope {
  revision: unknown;
  cursor?: unknown;
}
export interface PublishQueryInput extends GroupScope {
  revision: unknown;
}
export interface DecodeReadScope {
  groupId: unknown;
  revision: unknown;
  cursor?: unknown;
}
export interface DecodedIndexPage {
  readonly groupId: unknown;
  readonly membershipRevision: unknown;
  readonly members: IndexMember[];
  readonly nextCursor: string | null;
  readonly hasMore: boolean;
}
interface MemberInput {
  actorUri?: unknown;
  role?: unknown;
}

export const PAGE_LIMIT = 100;
export const MAX_PAGE_BYTES = 32768;
const NS = 'http://activitypods.org/ns/core#';
function reject(code: string): never { throw new TypeError(code); }
function hash(data: string): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}
function validateRevision(revision: unknown): number {
  if (!Number.isSafeInteger(revision) || (revision as number) < 1) reject('INVALID_MEMBERSHIP_REVISION');
  return revision as number;
}
export function pageSubject(groupId: unknown, revision: unknown, cursor: unknown): string {
  rdf.validateId(groupId);
  validateRevision(revision);
  if (cursor !== null) rdf.validateActor(cursor);
  const key = hash(JSON.stringify([groupId, revision, cursor]));
  return '<urn:apods:collective-membership-index-page:' + key + '>';
}
function normalizeMembers(input: unknown): IndexMember[] {
  if (!Array.isArray(input) || input.length === 0 || input.length > PAGE_LIMIT) {
    reject('INVALID_MEMBERSHIP_INDEX_PAGE_SIZE');
  }
  let previous = '';
  return input.map((item: MemberInput | null | undefined): IndexMember => {
    const actorUri = rdf.validateActor(item?.actorUri);
    if (actorUri <= previous) reject('INVALID_MEMBERSHIP_INDEX_ORDER');
    previous = actorUri;
    if (item!.role !== 'owner' && !rdf.ROLES.has(item!.role as string)) {
      reject('INVALID_MEMBERSHIP_INDEX_ROLE');
    }
    return { actorUri, role: item!.role };
  });
}
export function encodePage({ groupId, revision, cursor = null, members, hasMore }: EncodePageInput): IndexPage {
  rdf.validateId(groupId);
  validateRevision(revision);
  if (cursor !== null) rdf.validateActor(cursor);
  const items = normalizeMembers(members);
  if (cursor !== null && items[0]!.actorUri <= (cursor as string)) reject('INVALID_MEMBERSHIP_INDEX_CURSOR');
  if (typeof hasMore !== 'boolean') reject('INVALID_MEMBERSHIP_INDEX_TERMINAL');
  const nextCursor = hasMore ? items[items.length - 1]!.actorUri : null;
  const payload: IndexPagePayload = { version: 1, groupId, revision, cursor, members: items,
    hasMore, nextCursor };
  const json = JSON.stringify(payload);
  if (Buffer.byteLength(json, 'utf8') > MAX_PAGE_BYTES) reject('MEMBERSHIP_INDEX_PAGE_TOO_LARGE');
  return Object.freeze({ ...payload, json, digest: hash(json),
    subject: pageSubject(groupId, revision, cursor) });
}
/**
 * Pack a bounded (at most 101 actors) authoritative, sorted read window
 * without silently dropping actors whose long valid URLs would overflow a
 * 32-KiB literal. Binary search avoids repeated O(100^2) full serializations.
 *
 * The caller must resume from returned nextCursor and verify the same
 * membership revision throughout the complete index construction.
 */
export function packPage({ groupId, revision, cursor = null, members, sourceHasMore = false }: PackPageInput): PackedPage {
  if (!Array.isArray(members) || members.length < 1 ||
      members.length > PAGE_LIMIT + 1 || typeof sourceHasMore !== 'boolean') {
    reject('INVALID_MEMBERSHIP_INDEX_WINDOW');
  }
  // This checks actor/order/role without requiring <=100 entries.
  let prior = (cursor ?? '') as string;
  for (const m of members as (MemberInput | null | undefined)[]) {
    const actorUri = rdf.validateActor(m?.actorUri);
    if (actorUri <= prior) reject('INVALID_MEMBERSHIP_INDEX_ORDER');
    prior = actorUri;
    if (m!.role !== 'owner' && !rdf.ROLES.has(m!.role as string)) {
      reject('INVALID_MEMBERSHIP_INDEX_ROLE');
    }
  }
  const windowMembers = members as unknown[];
  let lo = 1;
  let hi = Math.min(windowMembers.length, PAGE_LIMIT);
  let best: IndexPage | null = null;
  let count = 0;
  while (lo <= hi) {
    const mid = Math.floor((lo + hi) / 2);
    try {
      const candidate = encodePage({
        groupId, revision, cursor, members: windowMembers.slice(0, mid),
        hasMore: sourceHasMore || windowMembers.length > mid
      });
      best = candidate;
      count = mid;
      lo = mid + 1;
    } catch (error) {
      if ((error as Error | null | undefined)?.message !== 'MEMBERSHIP_INDEX_PAGE_TOO_LARGE') throw error;
      hi = mid - 1;
    }
  }
  if (best === null) reject('MEMBERSHIP_INDEX_ACTOR_TOO_LARGE');
  return Object.freeze({ page: best, consumedCount: count });
}
export function stagePageQuery(stagedPage: unknown): string {
  const page = stagedPage as IndexPage | null | undefined;
  if (!page || page.digest !== hash(page.json) ||
      page.subject !== pageSubject(page.groupId, page.revision, page.cursor)) {
    reject('INVALID_MEMBERSHIP_INDEX_STAGE');
  }
  // Only append immutable, unique revision/cursor page content. A conflicting
  // existing page is detected by a separate publisher verification step.
  return 'PREFIX apods: <' + NS + '> INSERT DATA { ' +
    page.subject + ' apods:collectiveIndexPageJson ' + JSON.stringify(page.json) +
    ' ; apods:collectiveIndexPageDigest ' + JSON.stringify(page.digest) + ' . }';
}
export function readPageQuery({ groupId, owner, app, revision, cursor = null }: ReadPageQueryInput): string {
  const page = pageSubject(groupId, revision, cursor);
  const g = rdf.groupSubject(groupId);
  const base = rdf.readEpochQuery({ groupId, owner, app });
  const select = base.replace('SELECT ?epoch WHERE {',
    'SELECT ?epoch ?pageJson ?pageDigest WHERE {');
  if (select === base || !select.endsWith('} LIMIT 2')) reject('UNEXPECTED_AUTHORITY_TEMPLATE');
  return select.replace('} LIMIT 2',
    g + ' apods:collectiveIndexedMembershipEpoch ?epoch . ' +
    page + ' apods:collectiveIndexPageJson ?pageJson ; ' +
    'apods:collectiveIndexPageDigest ?pageDigest . } LIMIT 2');
}
export function publishQuery({ groupId, owner, app, revision }: PublishQueryInput): string {
  validateRevision(revision);
  const g = rdf.groupSubject(groupId);
  const base = rdf.readEpochQuery({ groupId, owner, app });
  const whereStart = base.indexOf('WHERE {');
  if (whereStart < 0 || !base.endsWith('} LIMIT 2')) reject('UNEXPECTED_AUTHORITY_TEMPLATE');
  const authorizedWhere = base.slice(whereStart + 7, -9);
  // The epoch equality and account/SAI ledger authorization participate
  // in the same Fuseki TDB2 transaction as publishing the version pointer.
  return 'PREFIX apods: <' + NS + '> PREFIX xsd: <http://www.w3.org/2001/XMLSchema#> ' +
    'DELETE { ' + g + ' apods:collectiveIndexedMembershipEpoch ?oldIndexEpoch ; ' +
    'apods:collectiveIndexDeltaCount ?oldDeltaCount . ' +
    g + ' apods:collectiveIndexChangedMember ?changedMember . ' +
    '?changedMember apods:collectiveChangedSinceIndex true . } ' +
    'INSERT { ' + g + ' apods:collectiveIndexedMembershipEpoch ?epoch ; ' +
    'apods:collectiveIndexDeltaCount "0"^^xsd:integer . } ' +
    'WHERE { ' + authorizedWhere +
    ' FILTER(xsd:integer(?epoch) = ' + (revision as number) + ') ' +
    'OPTIONAL { ' + g +
    ' apods:collectiveIndexedMembershipEpoch ?oldIndexEpoch . } ' +
    'OPTIONAL { ' + g + ' apods:collectiveIndexDeltaCount ?oldDeltaCount . } ' +
    'OPTIONAL { ' + g + ' apods:collectiveIndexChangedMember ?changedMember . ' +
      '?changedMember apods:collectiveMemberGroup ' +
      JSON.stringify(groupId) + ' ; apods:collectiveChangedSinceIndex true . } }';
}
function value(row: unknown, key: string): unknown {
  const v = (row as Record<string, unknown> | null | undefined)?.[key];
  return typeof v === 'string' ? v : (v as { value?: unknown } | null | undefined)?.value;
}
export function decodeRead(rows: unknown, { groupId, revision, cursor = null }: DecodeReadScope): DecodedIndexPage {
  if (!Array.isArray(rows) || rows.length !== 1 ||
      Number(value(rows[0], 'epoch')) !== revision) {
    reject('MEMBERSHIP_INDEX_UNAVAILABLE');
  }
  const json = value(rows[0], 'pageJson');
  const digest = value(rows[0], 'pageDigest');
  if (typeof json !== 'string' || Buffer.byteLength(json, 'utf8') > MAX_PAGE_BYTES ||
      typeof digest !== 'string' || digest !== hash(json)) {
    reject('MEMBERSHIP_INDEX_CORRUPT');
  }
  let page: Record<string, unknown> & EncodePageInput;
  try { page = JSON.parse(json); } catch { reject('MEMBERSHIP_INDEX_CORRUPT'); }
  try {
    const checked = encodePage(page);
    if (page.version !== 1 || page.groupId !== groupId ||
        page.revision !== revision || page.cursor !== cursor ||
        page.nextCursor !== checked.nextCursor ||
        page.hasMore !== checked.hasMore || checked.json !== json) {
      reject('MEMBERSHIP_INDEX_CORRUPT');
    }
    return Object.freeze({
      groupId, membershipRevision: revision, members: checked.members,
      nextCursor: checked.nextCursor, hasMore: checked.hasMore
    });
  } catch {
    reject('MEMBERSHIP_INDEX_CORRUPT');
  }
}
