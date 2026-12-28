/**
 * Stories gathered by person: someone can post on both networks, and one app can write the same story in several
 * formats.
 */
import { TID } from '../lib/stories.mts';

export interface StoryItem {
  /** The author's address, their ATProto identity or both. */
  uri: string | null;
  did: string | null;
  /** The story's own address, on either network. */
  address: string;
  view: Record<string, unknown> & { createdAt: string };
}

/** Up to when each author's stories were seen; null for the account's own, which are never new to it. */
export type SeenTo = Map<string, number> | null;

export interface PersonView {
  account: { uri: string | null; did: string | null };
  unseen: boolean;
  items: Record<string, unknown>[];
}

const partOf = (address: string, index: number) => address.split('/').at(index);
const fileOf = ({ view }: StoryItem) => (view.media as { url?: unknown } | null | undefined)?.url;

/**
 * Two of a person's stories are one when each network's copy has the same id, or when an app wrote the same file in
 * two ATProto formats. The same file posted twice in one format is two stories.
 */
function sameStory(a: StoryItem, b: StoryItem): boolean {
  const id = partOf(a.address, -1)!;
  if (TID.test(id) && id === partOf(b.address, -1)) return true;
  const bothRecords = a.address.startsWith('at://') && b.address.startsWith('at://');
  return bothRecords && partOf(a.address, 3) !== partOf(b.address, 3) && !!fileOf(a) && fileOf(a) === fileOf(b);
}

/** Of two copies the one that warns, or else describes itself, says more. */
const saysMore = (a: StoryItem, b: StoryItem) =>
  (a.view.warning ? 2 : 0) + (a.view.alt ? 1 : 0) > (b.view.warning ? 2 : 0) + (b.view.alt ? 1 : 0);

function once(items: StoryItem[]): StoryItem[] {
  const kept: StoryItem[] = [];
  for (const item of items) {
    const place = kept.findIndex(other => sameStory(item, other));
    if (place < 0) kept.push(item);
    else if (saysMore(item, kept[place]!)) kept[place] = item;
  }
  return kept;
}

/**
 * One entry for each person, the newest first, with their stories oldest first. `pairs` are the two identities of
 * people known to be one.
 */
export function personViews(
  items: StoryItem[],
  pairs: { uri: string | null; did: string | null }[],
  seenTo: SeenTo
): PersonView[] {
  const uriOf = new Map<string, string>();
  const didOf = new Map<string, string>();
  for (const { uri, did } of [...pairs, ...items]) {
    if (!uri || !did) continue;
    uriOf.set(did, uri);
    didOf.set(uri, did);
  }
  const people = new Map<string, StoryItem[]>();
  for (const item of items) {
    const key = item.uri ?? uriOf.get(item.did!) ?? item.did!;
    people.set(key, [...(people.get(key) ?? []), item]);
  }
  return [...people]
    .map(([key, theirs]) => {
      const sorted = once(theirs).sort((a, b) => a.view.createdAt.localeCompare(b.view.createdAt));
      const did = theirs.find(item => item.did)?.did ?? didOf.get(key) ?? null;
      const seen = seenTo ? Math.max(seenTo.get(key) ?? 0, (did && seenTo.get(did)) || 0) : Infinity;
      const isNew = ({ view }: StoryItem) => new Date(view.createdAt).getTime() > seen;
      return {
        newest: sorted[sorted.length - 1]!.view.createdAt,
        person: {
          account: { uri: key === did ? null : key, did },
          unseen: sorted.some(isNew),
          items: sorted.map(item => ({ ...item.view, unseen: isNew(item) }))
        }
      };
    })
    .sort((a, b) => b.newest.localeCompare(a.newest))
    .map(({ person }) => person);
}
