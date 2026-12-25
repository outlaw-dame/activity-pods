/**
 * Who is on the lists an owner blocks, for the Pod's own block checks.
 *
 * A block of a list (a Settings blocks entry with subjectProtocol activitypub-list or atproto-list, published or
 * private) blocks each of its members. activitypub.block-enforcement and atproto.block-enforcement ask here, beside
 * their own check of the accounts blocked one by one, so that a member's replies, follows, messages and signed reads
 * are refused as those of someone blocked by name.
 *
 *  - An owner's subscriptions are read from their Pod and kept a minute (`forget` drops them at once on every node).
 *  - A list's members come from moderation-lists.membersOf and are kept five minutes, then read again behind the
 *    answer: a list already read is never waited for. The first read of a list is waited for a few seconds at most;
 *    until it answers, `settled` is false, and callers hold what they are deciding and ask again. That ends two
 *    minutes after the first try: a list whose server is gone must not hold its owner's mail for good. A list that
 *    can't be read keeps the members it had: a server that is away doesn't lift a block.
 *  - Someone with an account here is matched by both of their ids, whichever one the list names.
 *  - Never the owner, who can be on a list they block.
 */

import { getDatasetFromUri } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import { sanitizeSparqlQuery } from '@semapps/triplestore';
import { sameIri, sameOrigin } from '../lib/actor-binding.mts';
import { isAtprotoListProtocol } from '../lib/atproto-block-enforcement.mts';
import { errorMessage, isHttpUri, uriVariants } from '../lib/block-enforcement.mts';

/** moderation-lists' CHANGED_EVENT (named here so as not to load that service). */
export const CHANGED_EVENT = 'moderation-lists.changed';
export const FORGET_EVENT = 'blocked-list-members.forget';
export const LIST_CHANGED_EVENT = 'blocked-list-members.list-changed';

const SUBSCRIPTIONS_TTL_MS = 60 * 1000;
const MEMBERS_TTL_MS = 5 * 60 * 1000;
const RETRY_MS = 30 * 1000;
/** A list read only in part: the sidecar is still reading the rest of it, which takes seconds. */
const PARTIAL_RETRY_MS = 5 * 1000;
const ALIAS_TTL_MS = 5 * 60 * 1000;
const FIRST_READ_WAIT_MS = 5 * 1000;
/** How long a list that has never answered may leave checks unsettled, and how soon it is asked again meanwhile. */
const UNREAD_HOLD_MS = 2 * 60 * 1000;
const UNREAD_RETRY_MS = 10 * 1000;
const MAX_OWNERS = 10000;
const MAX_ALIASES = 10000;
/** Members kept over all lists; past it, the lists asked for longest ago go. */
const MAX_MEMBERS_KEPT = 1000000;

interface Subscription {
  protocol: string;
  uri: string;
}
interface KeptList {
  uri: string;
  /** Actor URIs (as named and normalised) and DIDs; null until a read has answered. */
  members: Set<string> | null;
  readAt: number;
  /** When it was first asked for. */
  askedAt: number;
  reading: Promise<void> | null;
}
interface Answer {
  /** How many lists the owner blocks. */
  lists: number;
  /** The ids asked about (as given) that are on one of them. */
  blocked: string[];
  /** False while a list has not been read once, for UNREAD_HOLD_MS at most. */
  settled: boolean;
}
interface Caller {
  call: <T = unknown>(action: string, params?: object, options?: object) => Promise<T>;
}
interface Ctx extends Caller {
  params: { ownerUri: string; ids: string[]; fresh?: boolean; listUri?: unknown };
}
interface Self {
  broker: Caller & { broadcast: (event: string, payload: object) => unknown };
  logger: { warn: (message: string, detail?: unknown) => void };
  settings: { firstReadWaitMs: number; unreadHoldMs: number; membersTtlMs: number; subscriptionsTtlMs: number };
  subscriptions: Map<string, { at: number; value: Subscription[] }>;
  lists: Map<string, KeptList>;
  aliases: Map<string, { at: number; value: string | null }>;
  generation: number;
  subscriptionsOf: (ctx: Caller, ownerUri: string, fresh: boolean) => Promise<Subscription[]>;
  listOf: (ownerUri: string, subscription: Subscription) => KeptList;
  readMembers: (list: KeptList, ownerUri: string, subscription: Subscription) => Promise<void>;
  aliasOf: (ctx: Caller, id: string) => Promise<string | null>;
  trimLists: () => void;
}

const SYSTEM = { meta: { webId: 'system', dataset: undefined } };

/** The forms an id is compared in: a DID as it is, an actor URI as stored and normalised. */
const formsOf = (id: string): string[] => (isHttpUri(id) ? [...uriVariants(id)] : [id]);

function keep<T>(map: Map<string, T>, key: string, value: T, max: number) {
  map.delete(key);
  map.set(key, value);
  if (map.size > max) map.delete(map.keys().next().value!);
}

export const BlockedListMembersService = {
  name: 'blocked-list-members',
  settings: {
    firstReadWaitMs: FIRST_READ_WAIT_MS,
    unreadHoldMs: UNREAD_HOLD_MS,
    membersTtlMs: MEMBERS_TTL_MS,
    subscriptionsTtlMs: SUBSCRIPTIONS_TTL_MS
  },
  created(this: Self) {
    this.subscriptions = new Map();
    this.lists = new Map();
    this.aliases = new Map();
    // Bumped by every `forget`, so that subscriptions read before a change are not kept after it.
    this.generation = 0;
  },
  actions: {
    /** Which of these ids (actor URIs, DIDs) are on a list the local owner blocks. Throws when the Pod can't say. */
    among: {
      visibility: 'public',
      params: {
        ownerUri: { type: 'string', min: 1 },
        ids: { type: 'array', items: 'string' },
        fresh: { type: 'boolean', optional: true }
      },
      async handler(this: Self, ctx: Ctx): Promise<Answer> {
        const { ownerUri, ids, fresh } = ctx.params;
        const subscribed = await this.subscriptionsOf(ctx, ownerUri, fresh === true);
        if (subscribed.length === 0) return { lists: 0, blocked: [], settled: true };

        const lists = subscribed.map(subscription => this.listOf(ownerUri, subscription));
        const waiting = lists.filter(list => !list.members && list.reading).map(list => list.reading);
        if (waiting.length > 0) {
          let timer: NodeJS.Timeout | undefined;
          await Promise.race([
            Promise.all(waiting),
            new Promise<void>(resolve => {
              timer = setTimeout(resolve, this.settings.firstReadWaitMs);
            })
          ]);
          clearTimeout(timer);
        }
        const known = lists.map(list => list.members).filter((members): members is Set<string> => members !== null);
        const settled = lists.every(
          list => list.members !== null || Date.now() - list.askedAt >= this.settings.unreadHoldMs
        );
        const listed = (id: string) => formsOf(id).some(form => known.some(members => members.has(form)));

        const ownIds = new Set(formsOf(ownerUri));
        const ownDid = known.length > 0 ? await this.aliasOf(ctx, ownerUri) : null;
        if (ownDid) ownIds.add(ownDid);
        const blocked: string[] = [];
        for (const id of new Set(ids)) {
          if (known.length === 0 || formsOf(id).some(form => ownIds.has(form))) continue;
          if (listed(id)) {
            blocked.push(id);
            continue;
          }
          // eslint-disable-next-line no-await-in-loop
          const alias = isHttpUri(id) && !sameOrigin(id, ownerUri) ? null : await this.aliasOf(ctx, id);
          if (alias && listed(alias)) blocked.push(id);
        }
        return { lists: lists.length, blocked, settled };
      }
    },
    /** The owner blocked or unblocked a list: every node reads their subscriptions again. */
    forget: {
      visibility: 'public',
      params: { ownerUri: { type: 'string', min: 1 } },
      async handler(this: Self, ctx: Ctx) {
        await this.broker.broadcast(FORGET_EVENT, { ownerUri: ctx.params.ownerUri });
      }
    }
  },
  events: {
    [FORGET_EVENT](this: Self, ctx: Ctx) {
      this.generation += 1;
      this.subscriptions.delete(ctx.params?.ownerUri);
    },
    /** A list kept here changed (one node is told): every node reads it again. */
    [CHANGED_EVENT](this: Self, ctx: Ctx) {
      if (typeof ctx.params?.listUri === 'string') {
        this.broker.broadcast(LIST_CHANGED_EVENT, { listUri: ctx.params.listUri });
      }
    },
    [LIST_CHANGED_EVENT](this: Self, ctx: Ctx) {
      for (const list of this.lists.values()) {
        if (sameIri(list.uri, ctx.params?.listUri as string)) list.readAt = 0;
      }
      // Apps keep the members too: those known here to block this list are named to them.
      const ownerUris: string[] = [];
      for (const [ownerUri, { value }] of this.subscriptions) {
        if (value.some(({ uri }) => sameIri(uri, ctx.params?.listUri as string))) ownerUris.push(ownerUri);
      }
      if (ownerUris.length === 0) return;
      this.broker.call('atproto.block-enforcement.noteChanged', { ownerUris }).catch((error: unknown) => {
        this.logger.warn('[blocked-list-members] apps were not told about a changed list', errorMessage(error));
      });
    }
  },
  methods: {
    async subscriptionsOf(this: Self, ctx: Caller, ownerUri: string, fresh: boolean) {
      const kept = this.subscriptions.get(ownerUri);
      if (!fresh && kept && Date.now() - kept.at < this.settings.subscriptionsTtlMs) return kept.value;
      const { generation } = this;
      const base = new URL(ownerUri);
      base.hash = '';
      const dataContainer = `${base.toString().replace(/\/?$/u, '/')}data/`;
      const rows = await ctx.call<Record<string, { value?: string }>[]>('triplestore.query', {
        query: sanitizeSparqlQuery`
          PREFIX apods: <https://activitypods.org/ns/core#>
          SELECT DISTINCT ?protocol ?list ?expires
          WHERE {
            ?entry a apods:Block ;
                   apods:subjectProtocol ?protocol ;
                   apods:subjectCanonicalId ?list .
            OPTIONAL { ?entry apods:expiresAt ?expires }
            FILTER(STRSTARTS(STR(?entry), "${dataContainer}"))
            FILTER(LCASE(STR(?protocol)) IN ("activitypub-list", "atproto-list"))
            FILTER NOT EXISTS {
              ?entry apods:enforcement ?enforcement .
              FILTER(STR(?enforcement) = "settings-only")
            }
          }
        `,
        accept: MIME_TYPES.JSON,
        dataset: getDatasetFromUri(ownerUri),
        webId: 'system'
      });
      const found = new Map<string, Subscription>();
      for (const row of Array.isArray(rows) ? rows : []) {
        const protocol = String(row.protocol?.value || '').toLowerCase();
        const uri = String(row.list?.value || '').trim();
        const ends = Date.parse(row.expires?.value || '');
        if (uri && !(ends <= Date.now())) found.set(`${protocol} ${uri}`, { protocol, uri });
      }
      const value = [...found.values()];
      if (generation === this.generation) keep(this.subscriptions, ownerUri, { at: Date.now(), value }, MAX_OWNERS);
      return value;
    },

    /** The list's kept members, with a read of them started when there are none or they are old. */
    listOf(this: Self, ownerUri: string, subscription: Subscription) {
      // A fediverse server may answer each account differently, so its lists are kept per reader.
      const key = `${isAtprotoListProtocol(subscription.protocol) ? '' : ownerUri} ${subscription.uri}`;
      let list = this.lists.get(key);
      if (!list) list = { uri: subscription.uri, members: null, readAt: 0, askedAt: Date.now(), reading: null };
      this.lists.delete(key);
      this.lists.set(key, list);
      if (!list.reading && Date.now() - list.readAt >= this.settings.membersTtlMs) {
        const reading = this.readMembers(list, ownerUri, subscription);
        list.reading = reading;
      }
      return list;
    },

    async readMembers(this: Self, list: KeptList, ownerUri: string, subscription: Subscription) {
      const startedAt = Date.now();
      list.readAt = startedAt;
      // A change or a failure since the read started leaves the list due again.
      let dueAt = startedAt;
      try {
        const answer = await this.broker.call<{ members?: { subjectCanonicalId?: unknown }[]; complete?: boolean }>(
          'moderation-lists.membersOf',
          { ownerWebId: ownerUri, protocol: subscription.protocol, uri: subscription.uri },
          SYSTEM
        );
        const members = new Set<string>();
        for (const member of Array.isArray(answer?.members) ? answer.members : []) {
          if (typeof member?.subjectCanonicalId === 'string') {
            for (const form of formsOf(member.subjectCanonicalId)) members.add(form);
          }
        }
        if (answer?.complete === false) {
          // Read only in part: who was on it before stays on it, and the rest is asked for again soon.
          for (const id of list.members || []) members.add(id);
          dueAt = startedAt - this.settings.membersTtlMs + PARTIAL_RETRY_MS;
        }
        list.members = members;
      } catch (error) {
        dueAt = startedAt - this.settings.membersTtlMs + (list.members ? RETRY_MS : UNREAD_RETRY_MS);
        // Gone for good (deleted, or no list): it blocks nobody any more.
        if (Number((error as { code?: unknown })?.code) === 404) list.members = new Set();
        else {
          this.logger.warn('[blocked-list-members] a blocked list could not be read', {
            listUri: subscription.uri,
            kept: list.members ? list.members.size : null,
            error: errorMessage(error)
          });
        }
      } finally {
        list.reading = null;
        if (list.readAt === startedAt) list.readAt = dueAt;
        this.trimLists();
      }
    },

    trimLists(this: Self) {
      let total = 0;
      for (const list of this.lists.values()) total += list.members?.size || 0;
      for (const [key, list] of this.lists) {
        if (total <= MAX_MEMBERS_KEPT || this.lists.size === 1) return;
        total -= list.members?.size || 0;
        this.lists.delete(key);
      }
    },

    /** The other id of an account of this provider: its DID for its actor URI, its actor URI for its DID. */
    async aliasOf(this: Self, ctx: Caller, id: string) {
      const kept = this.aliases.get(id);
      if (kept && Date.now() - kept.at < ALIAS_TTL_MS) return kept.value;
      let value: string | null = null;
      try {
        const binding = isHttpUri(id)
          ? await ctx.call<{ atprotoDid?: string | null } | null>(
              'identitybindings.getByCanonicalAccountId',
              { canonicalAccountId: id },
              SYSTEM
            )
          : await ctx.call<{ canonicalAccountId?: string | null } | null>(
              'identitybindings.getByDid',
              { atprotoDid: id },
              SYSTEM
            );
        value =
          (isHttpUri(id)
            ? (binding as { atprotoDid?: string | null } | null)?.atprotoDid
            : (binding as { canonicalAccountId?: string | null } | null)?.canonicalAccountId) || null;
      } catch (error) {
        const code = Number((error as { code?: unknown })?.code);
        // Not an account here. Any other failure is asked again next time.
        if (code !== 404) return null;
      }
      keep(this.aliases, id, { at: Date.now(), value }, MAX_ALIASES);
      return value;
    }
  }
};

export default BlockedListMembersService;
