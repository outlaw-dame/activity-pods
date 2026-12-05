/**
 * G2 membership cursor-chain validator for INTERNAL authoritative snapshots.
 * It cannot authenticate the page producer: the future Group membership
 * service must do that before passing any page to this pure verifier.
 * This module creates no membership records, activities or delivery jobs.
 *
 * Page cursor is the exact last actor URI (stable keyset), never OFFSET.
 * Pages are sorted globally by exact actor URI, including across Pod cells.
 */
import crypto from 'node:crypto';

export const MAX_PAGE = 1000;
const MAX_PAGES = 100000;

export interface GroupSnapshotState {
  readonly version: 'paper.groups.membership-snapshot-chain.v1';
  readonly groupActorUri: string;
  readonly membershipRevision: number;
  readonly lastActor: string | null;
  readonly pageCount: number;
  readonly recipientCount: number;
  readonly completed: boolean;
  readonly digest: string;
}

export interface GroupSnapshotStart {
  groupActorUri: unknown;
  membershipRevision: unknown;
}

function fail(message: string): never { throw new TypeError('Invalid Group membership snapshot: ' + message); }
function actorUri(raw: unknown): string {
  if (typeof raw !== 'string' || raw.length > 2048 ||
      // eslint-disable-next-line no-control-regex -- Deliberately match individual control or ignorable code points at this input boundary.
      /[\u0000- \u007f\\]/u.test(raw)) fail('invalid actor URI');
  let parsed: URL;
  try { parsed = new URL(raw); } catch { fail('invalid actor URI'); }
  if (parsed.protocol !== 'https:' || parsed.href !== raw || parsed.username ||
      parsed.password || parsed.search || parsed.hash) fail('invalid actor URI');
  return raw;
}
export function initialGroupSnapshot({ groupActorUri, membershipRevision }: GroupSnapshotStart): GroupSnapshotState {
  actorUri(groupActorUri);
  if (!Number.isSafeInteger(membershipRevision) || (membershipRevision as number) < 1) {
    fail('invalid membership revision');
  }
  return Object.freeze({
    version: 'paper.groups.membership-snapshot-chain.v1',
    groupActorUri: groupActorUri as string, membershipRevision: membershipRevision as number, lastActor: null,
    pageCount: 0, recipientCount: 0, completed: false,
    digest: crypto.createHash('sha256')
      .update(JSON.stringify(['paper.groups.membership-snapshot-chain.v1',
        groupActorUri, membershipRevision])).digest('hex')
  });
}
interface GroupSnapshotPage {
  groupActorUri?: unknown;
  membershipRevision?: unknown;
  actorUris?: unknown;
  hasMore?: unknown;
  nextCursor?: unknown;
}

export function acceptGroupSnapshotPage(state: unknown, page: unknown): GroupSnapshotState {
  const s = state as GroupSnapshotState | null | undefined;
  const p = page as GroupSnapshotPage | null | undefined;
  if (!s || s.version !== 'paper.groups.membership-snapshot-chain.v1' ||
      !p || typeof p !== 'object' || Array.isArray(p) ||
      s.completed || s.pageCount >= MAX_PAGES) fail('invalid or completed page chain');
  if (p.groupActorUri !== s.groupActorUri ||
      p.membershipRevision !== s.membershipRevision) {
    fail('Group identity or membership revision changed during scan');
  }
  if (!Array.isArray(p.actorUris) || p.actorUris.length > MAX_PAGE ||
      typeof p.hasMore !== 'boolean') fail('page size or continuation invalid');
  if (p.actorUris.length === 0 && (p.hasMore || s.pageCount > 0)) {
    // A single empty first page is valid for an empty Group snapshot.
    fail('empty or silently truncated page');
  }
  let cursor = s.lastActor;
  for (let i = 0; i < p.actorUris.length; i++) {
    if (!Object.hasOwn(p.actorUris, i)) fail('sparse membership page');
    const next = actorUri(p.actorUris[i]);
    if (cursor !== null && next <= cursor) fail('unsorted, duplicate or overlapping membership page');
    cursor = next;
  }
  const requiredCursor = p.hasMore ? cursor : null;
  if (p.nextCursor !== requiredCursor) fail('page cursor mismatch');
  const digest = crypto.createHash('sha256')
    .update(JSON.stringify([s.digest, p.actorUris, p.hasMore, requiredCursor]))
    .digest('hex');
  return Object.freeze({
    ...s, pageCount: s.pageCount + 1,
    recipientCount: s.recipientCount + p.actorUris.length,
    lastActor: cursor, completed: !p.hasMore, digest
  });
}
