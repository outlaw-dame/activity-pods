/**
 * One list of DM conversations across both networks. An ActivityPub conversation (encrypted with MLS, kept on
 * this device) and an ATProto one (on Bluesky's chat service) are listed the same way, newest activity first,
 * with neither network ahead of the other.
 */
import type { BskyConvo } from './atprotoChat.ts';
import type { StoredGroup } from './store.ts';

export type DmProtocol = 'activitypub' | 'atproto';

export interface DmConversation {
  protocol: DmProtocol;
  /** The MLS conversation URI, or the Bluesky convo id. */
  id: string;
  /** Actor URIs (ActivityPub) or DIDs (ATProto), the viewer included. */
  members: string[];
  lastActivityAt?: string;
  unreadCount?: number;
  muted?: boolean;
}

export function fromMlsGroups(groups: StoredGroup[]): DmConversation[] {
  return groups.map(g => ({
    protocol: 'activitypub',
    id: g.conversation,
    members: [...g.members],
    lastActivityAt: new Date(g.lastActivityAt).toISOString()
  }));
}

export function fromBskyConvos(convos: BskyConvo[]): DmConversation[] {
  return convos.map(c => {
    const sentAt = (c.lastMessage as { sentAt?: string } | undefined)?.sentAt;
    return {
      protocol: 'atproto',
      id: c.id,
      members: c.members.map(m => m.did),
      lastActivityAt: sentAt && !Number.isNaN(Date.parse(sentAt)) ? new Date(sentAt).toISOString() : undefined,
      unreadCount: c.unreadCount,
      muted: c.muted
    };
  });
}

/** Newest activity first; ones with no activity yet last; ties keep their order. */
export function mergeConversations(...lists: DmConversation[][]): DmConversation[] {
  const all = lists.flat();
  const time = (c: DmConversation) => (c.lastActivityAt ? Date.parse(c.lastActivityAt) : -Infinity);
  return all
    .map((c, i) => ({ c, i }))
    .sort((a, b) => time(b.c) - time(a.c) || a.i - b.i)
    .map(({ c }) => c);
}
