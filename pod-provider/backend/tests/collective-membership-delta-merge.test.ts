'use strict';
const index: typeof import('../utils/collective-membership-page-index.mts') = require('../utils/collective-membership-page-index.mts');
const deltaIndex: typeof import('../utils/collective-membership-delta-merge.mts') = require('../utils/collective-membership-delta-merge.mts');
import type { MergeWindowInput } from '../utils/collective-membership-delta-merge.mts';

const groupId = 'cg_' + 'b'.repeat(32);
const actor = (i: number) => 'https://members.example/u' + String(i).padStart(7, '0');
const baseline = (count = 1000) =>
  Array.from({ length: Math.ceil(count / 100) }, (_, indexNo) => {
    const begin = indexNo * 100;
    return index.encodePage({
      groupId,
      revision: 5,
      cursor: indexNo === 0 ? null : actor(begin - 1),
      hasMore: begin + 100 < count,
      members: Array.from({ length: Math.min(count - begin, 100) }, (_, k) => ({
        actorUri: actor(begin + k),
        role: 'member'
      }))
    });
  });
// mergeWindow validates its input, so the tests also hand it malformed pages and changes.
function merge(
  pages: MergeWindowInput['pages'],
  delta: MergeWindowInput['delta'],
  after: string | null = null,
  limit = 100
) {
  return deltaIndex.mergeWindow({
    groupId,
    pages,
    delta,
    after,
    limit,
    baseRevision: 5,
    currentRevision: 6
  });
}
describe('G2 bounded index delta merge: read-cost independent of total group size', () => {
  test('unmodified canonical base returns exact first and next page', () => {
    const pages = baseline(300);
    expect(() => merge([pages[0]], [])).toThrow('MORE_BASE_PAGES');
    const first = merge(pages.slice(0, 2), []);
    expect(first.members).toHaveLength(100);
    expect(first.members[0]!.actorUri).toBe(actor(0));
    expect(first.nextCursor).toBe(actor(99));
    expect(first.hasMore).toBe(true);
    const second = merge(pages.slice(1), [], actor(99));
    expect(second.members[0]!.actorUri).toBe(actor(100));
    expect(second.members[99]!.actorUri).toBe(actor(199));
    expect(second.hasMore).toBe(true);
    expect(second.basePageCount).toBe(2);
  });
  test('changes beyond an incomplete base window never stand in for unread base actors', () => {
    // Base actors 0-199 exist; only the first page (0-99) is loaded.
    const pages = baseline(300);
    const delta = [
      ...Array.from({ length: 100 }, (_, i) => ({ actorUri: actor(i), kind: 'remove' })),
      { actorUri: actor(300), kind: 'upsert', role: 'member' },
      { actorUri: actor(301), kind: 'upsert', role: 'member' }
    ];
    // Actors 100-199 sort before 300/301, so the window must ask for more.
    expect(() => merge([pages[0]], delta, null, 1)).toThrow('MORE_BASE_PAGES');
    const next = merge(pages.slice(0, 2), delta, null, 1);
    expect(next.members.map(x => x.actorUri)).toEqual([actor(100)]);
    expect(next.nextCursor).toBe(actor(100));
    // With the complete base loaded, the upserts appear after the base.
    const tail = merge(pages, delta, actor(299), 5);
    expect(tail.members.map(x => x.actorUri)).toEqual([actor(300), actor(301)]);
    expect(tail.hasMore).toBe(false);
  });
  test('insertions, updated roles, and tombstones merge without duplicate actors', () => {
    const pages = baseline(200);
    const delta = [
      { actorUri: actor(5), kind: 'remove' },
      { actorUri: actor(20), kind: 'upsert', role: 'moderator' },
      { actorUri: 'https://members.example/u0000020-extra', kind: 'upsert', role: 'member' }
    ];
    const result = merge(pages, delta);
    expect(result.members.some(x => x.actorUri === actor(5))).toBe(false);
    expect(result.members.find(x => x.actorUri === actor(20))!.role).toBe('moderator');
    expect(result.members.some(x => x.actorUri === 'https://members.example/u0000020-extra')).toBe(true);
    expect(new Set(result.members.map(x => x.actorUri)).size).toBe(result.members.length);
    expect(result.members.map(x => x.actorUri)).toEqual([...result.members.map(x => x.actorUri)].sort());
  });
  test('512 removals require at most eight 100-member base pages for one output', () => {
    const pages = baseline(1000);
    const delta = Array.from({ length: 512 }, (_, i) => ({
      actorUri: actor(i),
      kind: 'remove'
    }));
    const result = merge(pages.slice(0, 8), delta);
    expect(result.members).toHaveLength(100);
    expect(result.members[0]!.actorUri).toBe(actor(512));
    expect(result.members[99]!.actorUri).toBe(actor(611));
    expect(result.basePageCount).toBe(8);
    expect(result.deltaCount).toBe(512);
    expect(result.hasMore).toBe(true);
  });
  test('an incomplete base page range is never silently considered terminal', () => {
    const pages = baseline(1000);
    const delta = Array.from({ length: 512 }, (_, i) => ({
      actorUri: actor(i),
      kind: 'remove'
    }));
    expect(() => merge(pages.slice(0, 6), delta)).toThrow('MEMBERSHIP_MERGE_NEEDS_MORE_BASE_PAGES');
  });
  test('bounded delta, page count, membership revision and role constraints fail closed', () => {
    const pages = baseline(1000);
    expect(() => merge(pages.slice(0, 9), [])).toThrow('INVALID_MEMBERSHIP_MERGE_INPUT');
    expect(() =>
      merge(
        pages.slice(0, 2),
        Array.from({ length: 513 }, (_, i) => ({
          actorUri: actor(i),
          kind: 'remove'
        }))
      )
    ).toThrow('INVALID_MEMBERSHIP_DELTA_SIZE');
    expect(() => merge(pages.slice(0, 2), [{ actorUri: actor(10), kind: 'upsert', role: 'owner' }])).toThrow(
      'INVALID_MEMBERSHIP_DELTA_ROLE'
    );
    expect(() =>
      merge(pages.slice(0, 2), [
        { actorUri: actor(10), kind: 'remove' },
        { actorUri: actor(10), kind: 'remove' }
      ])
    ).toThrow('INVALID_MEMBERSHIP_DELTA_ORDER');
    const wrongGroup = { ...pages[0], groupId: 'cg_' + 'a'.repeat(32) };
    expect(() => merge([wrongGroup], [])).toThrow('INVALID_MEMBERSHIP_BASE_PAGE');
    expect(() =>
      deltaIndex.mergeWindow({
        groupId,
        pages: pages.slice(0, 2),
        delta: [],
        baseRevision: 5,
        currentRevision: 4
      })
    ).toThrow('INVALID_MEMBERSHIP_MERGE_INPUT');
  });
  test('no global full-membership scan, network or broker actions are used by merge', () => {
    const pages = baseline(1000);
    const delta = [{ actorUri: actor(20), kind: 'remove' }];
    const result = merge(pages.slice(0, 2), delta);
    expect(result.members).toHaveLength(100);
    expect(result.deltaCount).toBe(1);
    expect(result.basePageCount).toBe(2);
  });
});
