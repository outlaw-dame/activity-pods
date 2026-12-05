/**
 * Bounded LSM-style delta merge for immutable indexed membership base pages.
 * This is an IO-free candidate for amortizing O(N) baseline construction,
 * not a second authority or a public route.
 *
 * A provider worker must atomically couple each delta to the canonical
 * membership epoch, authorize page access and fence compaction publication.
 */
import * as rdf from './collective-membership-rdf.mts';

export interface MembershipChange {
  actorUri: string;
  kind: 'upsert' | 'remove';
  role?: unknown;
}
export interface MembershipEntry {
  actorUri: string;
  role: unknown;
}
export interface MergeWindowInput {
  groupId: unknown;
  pages: unknown;
  delta: unknown;
  after?: unknown;
  limit?: unknown;
  baseRevision: unknown;
  currentRevision: unknown;
}
export interface MergeWindow {
  readonly baseRevision: number;
  readonly membershipRevision: number;
  readonly members: MembershipEntry[];
  readonly hasMore: boolean;
  readonly nextCursor: string | null;
  readonly basePageCount: number;
  readonly deltaCount: number;
}
interface BasePage {
  groupId?: unknown;
  revision?: unknown;
  members: { actorUri?: unknown; role?: unknown }[];
  hasMore?: unknown;
  nextCursor?: unknown;
  cursor?: unknown;
}
interface ChangeInput {
  actorUri?: unknown;
  kind?: unknown;
  role?: unknown;
}

export const PAGE_SIZE = 100;
export const MAX_DELTA = 512;
export const MAX_BASE_PAGES = 8;
function fail(code: string): never { throw new TypeError(code); }
export function validateDelta(changes: unknown): MembershipChange[] {
  if (!Array.isArray(changes) || changes.length > MAX_DELTA) {
    fail('INVALID_MEMBERSHIP_DELTA_SIZE');
  }
  let previous = '';
  return changes.map((change: ChangeInput | null | undefined): MembershipChange => {
    const actorUri = rdf.validateActor(change?.actorUri);
    if (actorUri <= previous) fail('INVALID_MEMBERSHIP_DELTA_ORDER');
    previous = actorUri;
    const item = change as ChangeInput;
    if (item.kind === 'remove') {
      if (item.role !== undefined) fail('INVALID_MEMBERSHIP_DELTA_REMOVE');
      return { actorUri, kind: 'remove' };
    }
    if (item.kind !== 'upsert' || !rdf.ROLES.has(item.role as string)) {
      fail('INVALID_MEMBERSHIP_DELTA_ROLE');
    }
    return { actorUri, kind: 'upsert', role: item.role };
  });
}
export function mergeWindow({ groupId, pages: pagesInput, delta, after = null, limit: limitInput = PAGE_SIZE,
  baseRevision, currentRevision }: MergeWindowInput): MergeWindow {
  rdf.validateId(groupId);
  if (!Number.isSafeInteger(baseRevision) || (baseRevision as number) < 1 ||
      !Number.isSafeInteger(currentRevision) || (currentRevision as number) < (baseRevision as number) ||
      !Number.isSafeInteger(limitInput) || (limitInput as number) < 1 || (limitInput as number) > PAGE_SIZE ||
      !Array.isArray(pagesInput) || pagesInput.length < 1 || pagesInput.length > MAX_BASE_PAGES) {
    fail('INVALID_MEMBERSHIP_MERGE_INPUT');
  }
  const pages = pagesInput as BasePage[];
  const limit = limitInput as number;
  if (after !== null) rdf.validateActor(after);
  const changes = validateDelta(delta);
  const base: MembershipEntry[] = [];
  let prior = '';
  for (let i = 0; i < pages.length; i++) {
    const page = pages[i]!;
    if (page.groupId !== groupId || page.revision !== baseRevision ||
        !Array.isArray(page.members) ||
        page.members.length < 1 || page.members.length > PAGE_SIZE ||
        typeof page.hasMore !== 'boolean' ||
        (i > 0 && pages[i - 1]!.nextCursor !== page.cursor) ||
        (i > 0 && pages[i - 1]!.hasMore !== true)) {
      fail('INVALID_MEMBERSHIP_BASE_PAGE');
    }
    for (const entry of page.members) {
      const actorUri = rdf.validateActor(entry?.actorUri);
      if (actorUri <= prior || (entry.role !== 'owner' && !rdf.ROLES.has(entry.role as string))) {
        fail('INVALID_MEMBERSHIP_BASE_ORDER');
      }
      prior = actorUri;
      base.push({ actorUri, role: entry.role });
    }
    if (page.nextCursor !== (page.hasMore
      ? page.members[page.members.length - 1]!.actorUri : null)) {
      fail('INVALID_MEMBERSHIP_BASE_CURSOR');
    }
  }
  let i = 0, j = 0;
  const result: MembershipEntry[] = [];
  const finalPage = pages[pages.length - 1]!;
  // Bound useful work to <= 8*100 base items + 512 changed actors. No DB,
  // resolver, broker or per-recipient network work occurs here.
  // When the loaded base window is incomplete, unread base actors may sort
  // before any change past its last actor, so merging stops at that boundary
  // (every change at or before it is merged with the base it sorts among).
  while (i < base.length || (j < changes.length && !finalPage.hasMore)) {
    const existing = base[i];
    const changed = changes[j];
    let selected: MembershipEntry | null = null;
    if (changed && (!existing || changed.actorUri < existing.actorUri)) {
      if (changed.kind === 'upsert') selected = {
        actorUri: changed.actorUri, role: changed.role
      };
      j++;
    } else if (existing && (!changed || existing.actorUri < changed.actorUri)) {
      selected = existing;
      i++;
    } else {
      if (changed!.kind === 'upsert') selected = {
        actorUri: changed!.actorUri, role: changed!.role
      };
      i++; j++;
    }
    if (selected && (after === null || selected.actorUri > (after as string))) {
      result.push(selected);
      if (result.length > limit) break;
    }
  }
  if (result.length <= limit && finalPage.hasMore) {
    fail('MEMBERSHIP_MERGE_NEEDS_MORE_BASE_PAGES');
  }
  const members = result.slice(0, limit);
  return Object.freeze({
    baseRevision: baseRevision as number, membershipRevision: currentRevision as number, members,
    hasMore: result.length > limit,
    nextCursor: result.length > limit ? members[members.length - 1]!.actorUri : null,
    basePageCount: pages.length, deltaCount: changes.length
  });
}
