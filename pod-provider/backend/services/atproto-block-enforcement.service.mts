// ATProto block enforcement at the Pod, next to activitypub.block-enforcement (ActivityPub). Each protocol keeps
// its own semantics: an ActivityPub Block severs follows; an ATProto block (an app.bsky.graph.block record in the
// blocker's repo) leaves follows alone and stops interactions between the two accounts, whichever side blocked.
//
//  - relationship / filterRecipients: does the owner block this DID, or does this DID block the owner? The
//    fedify-sidecar answers from the ATProto side (records in our users' repos and blocks of our users seen on
//    the network); an ATProto entry in the owner's Settings "blocks" list counts as a block too. Cached for a
//    short while, dropped on every node as soon as either side changes. The canonical-notification ingest uses it
//    to keep ATProto interactions (replies, quotes, mentions, likes, reposts, follows, DMs) from blocked or
//    blocking accounts away from the owner.
//  - blockFromSettings / unblockFromSettings: an ATProto entry added to (removed from) Settings writes (deletes)
//    the block record in the owner's own repo, through the sidecar's write path.
//  - listRepoBlocks: the owner's own block records, for keeping Settings in step with the repo.
//  - findLinkedSubject: the same person's account on the other protocol, only when both sides name each other
//    (ActivityPub actor alsoKnownAs lists at://<did> AND the DID document's alsoKnownAs lists the actor URL).
//  - subscribeListFromSettings / unsubscribeListFromSettings / listRepoListBlocks: Bluesky block lists
//    (app.bsky.graph.listblock records in the owner's repo). A subscription blocks every member of the moderation
//    list, mutually, like a block; the sidecar reads the members from the list owner's repo and folds them into
//    its relationships answer, so the checks here cover list blocks unchanged.
//  - getPreferences / setLabelers / setModerationPreferences / setMutedWords: the owner's ATProto preferences, kept by the sidecar
//    for accounts hosted there (app.bsky.actor.getPreferences), the labelers chosen in Settings, and the label
//    preferences (contentLabelPref, adultContentPref) set in Settings.
//  - POST /api/internal/atproto-blocks/notify: the sidecar's notice of a block record change, a block-list
//    subscription change, a change of a subscribed list's members, or a preferences change.
//  - POST /api/internal/atproto-moderation/mutes[/add|/remove]: the sidecar serves app.bsky.graph.muteActor,
//    unmuteActor and getMutes from the owner's private Settings mutes (one-directional, never a repo record); the
//    /mutes answer also names the muted Bluesky lists (`lists`), and /mutes/lists/add|remove serve muteActorList
//    and unmuteActorList (Settings mutes entries with subjectProtocol atproto-list).
//  - listMembers: the members of any Bluesky moderation list, for the lists an owner subscribes to.
//
//  - Apps keep their own copies of an owner's blocks (Memory hides two people from each other with them). Whenever
//    an owner's blocks change, on either protocol, the sidecar is told whose, never whom, and passes it on.
//
// On by default; POD_BLOCK_ENFORCEMENT=false turns enforcement, record writes and linking off. A check that cannot
// run is answered as unknown: the callers hold the interaction and ask again (lib/block-enforcement.mts).
import crypto from 'crypto';
import moleculerWeb from 'moleculer-web';
import { sidecarBaseUrl } from '../utils/sidecar-base-url.mts';
import { getDatasetFromUri } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import { sanitizeSparqlQuery } from '@semapps/triplestore';
import {
  INVALIDATE_EVENT as ACTIVITYPUB_INVALIDATE_EVENT,
  errorMessage,
  idOf,
  isEnabled,
  isHttpUri
} from '../lib/block-enforcement.mts';
import {
  INVALIDATE_EVENT,
  isAtprotoProtocol,
  isDid,
  listUriOf,
  normalizeAtSubject,
  protocolFamily
} from '../lib/atproto-block-enforcement.mts';

/**
 * moleculer-web's errors, as the route hooks use them. Its declarations give UnAuthorizedError two parameters;
 * the hooks pass a third, which the constructor ignores.
 */
interface WebErrorsUsed {
  UnAuthorizedError: new (type: string, data: unknown, message: string) => Error;
  ERR_INVALID_TOKEN: string;
}
/** A JSON answer of the sidecar. */
type SidecarPayload = Record<string, unknown>;
/** Whether the owner blocks a DID and whether the DID blocks the owner. */
interface Relationship {
  blocking: boolean;
  blockedBy: boolean;
}
/** A cached value and when it expires. */
interface CacheEntry<T> {
  value: T;
  expiresAt: number;
}
/** The same person's account on the other protocol. */
interface LinkedSubject {
  protocol: string;
  subjectCanonicalId: string;
  did: string;
  actorUri: string;
}
/** A Settings entry, as blockFromSettingsEntry and unblockFromSettingsEntry read it. */
interface SettingsEntryInput {
  ownerUri: string;
  subjectCanonicalId: string;
  subjectProtocol?: string;
}
/** What findLinkedSubject takes. */
interface LinkInput {
  subjectCanonicalId: string;
  subjectProtocol: string;
  subjectActorUri?: string;
  fresh?: boolean;
}
/** A sidecar notice, as the notice handlers read it. */
type NoticeParams = Record<string, unknown>;
/** The parts of the HTTP request the route hooks read. */
interface RouteRequest {
  headers: { authorization?: string; Authorization?: string };
}
/** The parameters of the actions and of the event. */
interface AtprotoBlockEnforcementParams extends Record<string, unknown> {
  ownerUri: string;
  ownerUris: string[];
  did: string;
  fresh?: boolean;
  recipients: string[];
  subject: string;
  subjectCanonicalId: string;
  subjectProtocol: string;
  subjectActorUri?: string;
  list: string;
  labelers: string[];
  canonicalAccountId?: unknown;
  type?: string;
  value?: string;
  pinned?: boolean;
  remove?: boolean;
}
/** The parts of a Moleculer Context the route hooks, the actions, the event handler and the methods use. */
interface AtprotoBlockEnforcementContext {
  params: AtprotoBlockEnforcementParams;
  meta: { $statusCode?: number; $responseHeaders?: Record<string, string> };
  call: <T = unknown>(action: string, params?: object, opts?: object) => Promise<T>;
  broadcast: (event: string, payload: object) => Promise<unknown>;
}
/** The parts of the service the lifecycle handlers, the actions, the event handler and the methods use. */
interface AtprotoBlockEnforcementServiceThis {
  settings: {
    sidecarBaseUrl: string;
    token: string;
    timeoutMs: number;
    cacheTtlMs: number;
    linkCacheTtlMs: number;
    routePath: string;
    moderationRoutePath: string;
  };
  broker: { call: (action: string, params: object) => Promise<unknown> };
  logger: { warn: (message: string, detail?: Record<string, unknown>) => void };
  relationCache: Map<string, Map<string, CacheEntry<Relationship>>>;
  relationCacheGeneration: number;
  linkCache: Map<string, CacheEntry<LinkedSubject | null>>;
  fetchImpl: typeof fetch;
  /** Owners whose blocks changed and who have not been named to the sidecar yet. */
  changedOwners: Set<string>;
  changedTimer: NodeJS.Timeout | null;
  noteBlocksChanged: (ownerUri: unknown) => void;
  tellBlocksChanged: (failures?: number) => Promise<void>;
  requireOwnerParam: (ctx: AtprotoBlockEnforcementContext) => string | null;
  parseBearerToken: (authHeader: unknown) => string | null | undefined;
  safeTokenEquals: (expected: unknown, provided: unknown) => boolean;
  sidecarRequest: (method: string, path: string, body?: object) => Promise<SidecarPayload>;
  cacheGet: (ownerUri: string, did: string) => Relationship | undefined;
  cacheSet: (ownerUri: string, did: string, value: Relationship) => void;
  dropCachedOwner: (ownerUri: string) => void;
  invalidateOwner: (ctx: AtprotoBlockEnforcementContext, ownerUri: unknown) => Promise<void>;
  settingsListsDid: (ctx: AtprotoBlockEnforcementContext, ownerUri: string, did: string) => Promise<boolean>;
  relationshipOf: (
    ctx: AtprotoBlockEnforcementContext,
    ownerUri: string,
    did: string,
    options?: { fresh?: boolean; complete?: boolean }
  ) => Promise<Relationship>;
  blockFromSettingsEntry: (ctx: AtprotoBlockEnforcementContext, input: SettingsEntryInput) => Promise<unknown>;
  unblockFromSettingsEntry: (ctx: AtprotoBlockEnforcementContext, input: SettingsEntryInput) => Promise<unknown>;
  resolveActorUri: (ctx: AtprotoBlockEnforcementContext, subject: unknown) => Promise<string | null>;
  fetchActor: (ctx: AtprotoBlockEnforcementContext, actorUri: string) => Promise<Record<string, unknown> | null>;
  actorClaimsDid: (ctx: AtprotoBlockEnforcementContext, actorUri: string, did: string) => Promise<boolean>;
  linkCacheGet: (key: string) => LinkedSubject | null | undefined;
  linkCacheSet: (key: string, value: LinkedSubject | null) => void;
  findLinkedSubject: (ctx: AtprotoBlockEnforcementContext, input: LinkInput) => Promise<LinkedSubject | null>;
  receiveNotification: (ctx: AtprotoBlockEnforcementContext, params: NoticeParams) => Promise<unknown>;
  dropCachedOwners: (ctx: AtprotoBlockEnforcementContext, owners: unknown[]) => Promise<void>;
  receiveBlockNotice: (ctx: AtprotoBlockEnforcementContext, params: NoticeParams) => Promise<unknown>;
  receiveListBlockNotice: (ctx: AtprotoBlockEnforcementContext, params: NoticeParams) => Promise<unknown>;
  receiveListMembersNotice: (ctx: AtprotoBlockEnforcementContext, params: NoticeParams) => Promise<unknown>;
  receivePreferencesNotice: (ctx: AtprotoBlockEnforcementContext, params: NoticeParams) => Promise<unknown>;
}

const { Errors: WebErrors } = moleculerWeb as unknown as { Errors: WebErrorsUsed };

const DEFAULT_CACHE_TTL_MS = 60 * 1000;
const CHANGED_DELAY_MS = 500;
const CHANGED_RETRY_MS = [2000, 10000, 30000];
const CHANGED_BATCH = 100;
const CHANGED_MAX_OWNERS = 10000;
const DEFAULT_LINK_CACHE_TTL_MS = 10 * 60 * 1000;
const CACHE_MAX_OWNERS = 5000;
const CACHE_MAX_DIDS_PER_OWNER = 2000;
const LINK_CACHE_MAX = 5000;
const BLOCK_EVENTS = new Set(['block.created', 'block.deleted']);
const LIST_BLOCK_EVENTS = new Set(['listblock.created', 'listblock.deleted']);
/**
 * Accounts checked at once for one owner. The sidecar reads at most 16 other servers' records at a time and answers
 * "not blocked" for what it had no room to read (AtRemoteRepoReader), so this stays well below that.
 */
const RELATIONSHIPS_CONCURRENCY = 10;
const MAX_NOTICE_OWNERS = 500;

function positiveInteger(raw: string | undefined, fallback: number) {
  return /^[1-9]\d*$/u.test(String(raw || '')) ? Number(raw) : fallback;
}

function toStringList(value: unknown) {
  const list = Array.isArray(value) ? value : [value];
  return list
    .map(entry => (typeof entry === 'string' ? entry : idOf(entry)))
    .filter(entry => typeof entry === 'string' && entry.length > 0) as string[];
}

class SidecarError extends Error {
  declare status: number;
  declare code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = 'SidecarError';
    this.status = status;
    this.code = code;
  }
}

export const AtprotoBlockEnforcementService = {
  name: 'atproto.block-enforcement',
  settings: {
    sidecarBaseUrl: sidecarBaseUrl(process.env, ['ATPROTO_BLOCKS_SIDECAR_URL', 'MRF_ADMIN_BASE_URL']),
    token: process.env.ACTIVITYPODS_TOKEN || process.env.INTERNAL_API_TOKEN || process.env.SIDECAR_TOKEN || '',
    timeoutMs: positiveInteger(process.env.ATPROTO_BLOCKS_TIMEOUT_MS, 5000),
    cacheTtlMs: positiveInteger(process.env.POD_BLOCK_ENFORCEMENT_CACHE_TTL_MS, DEFAULT_CACHE_TTL_MS),
    linkCacheTtlMs: DEFAULT_LINK_CACHE_TTL_MS,
    routePath: '/api/internal/atproto-blocks',
    moderationRoutePath: '/api/internal/atproto-moderation'
  },
  created(this: AtprotoBlockEnforcementServiceThis) {
    // ownerUri -> Map(did -> { value, expiresAt })
    this.relationCache = new Map();
    this.relationCacheGeneration = 0;
    // `${family}:${subject}` -> { value, expiresAt }
    this.linkCache = new Map();
    this.fetchImpl = (...args: Parameters<typeof fetch>) => fetch(...args);
    this.changedOwners = new Set();
    this.changedTimer = null;
  },
  stopped(this: AtprotoBlockEnforcementServiceThis) {
    if (this.changedTimer) clearTimeout(this.changedTimer);
  },
  dependencies: ['api'],
  async started(this: AtprotoBlockEnforcementServiceThis) {
    const bearerToken = this.settings.token;
    if (!bearerToken) {
      this.logger.warn('[atproto-block-enforcement] No internal bearer token configured; block notices are refused');
    }
    await this.broker.call('api.addRoute', {
      route: {
        name: 'atproto-blocks-internal',
        path: this.settings.routePath,
        authorization: false,
        authentication: false,
        bodyParsers: { json: { strict: false, limit: '32kb' } },
        onBeforeCall: (ctx: AtprotoBlockEnforcementContext, route: unknown, req: RouteRequest) => {
          const authHeader = (req.headers.authorization || req.headers.Authorization || '').trim();
          if (!this.safeTokenEquals(bearerToken, this.parseBearerToken(authHeader))) {
            throw new WebErrors.UnAuthorizedError(WebErrors.ERR_INVALID_TOKEN, null, 'Unauthorized');
          }
          ctx.meta.$responseHeaders = { ...(ctx.meta.$responseHeaders || {}), 'Cache-Control': 'no-store' };
        },
        aliases: {
          'POST /notify': 'atproto.block-enforcement.receiveNotification'
        }
      },
      toBottom: false
    });
    // The sidecar's app.bsky.graph mutes read and write the owner's Settings mutes.
    await this.broker.call('api.addRoute', {
      route: {
        name: 'atproto-moderation-internal',
        path: this.settings.moderationRoutePath,
        authorization: false,
        authentication: false,
        bodyParsers: { json: { strict: true, limit: '16kb' } },
        onBeforeCall: (ctx: AtprotoBlockEnforcementContext, route: unknown, req: RouteRequest) => {
          const authHeader = (req.headers.authorization || req.headers.Authorization || '').trim();
          if (!this.safeTokenEquals(bearerToken, this.parseBearerToken(authHeader))) {
            throw new WebErrors.UnAuthorizedError(WebErrors.ERR_INVALID_TOKEN, null, 'Unauthorized');
          }
          ctx.meta.$responseHeaders = { ...(ctx.meta.$responseHeaders || {}), 'Cache-Control': 'no-store' };
        },
        aliases: {
          'POST /mutes': 'atproto.block-enforcement.sidecarListMutes',
          'POST /mutes/add': 'atproto.block-enforcement.sidecarAddMute',
          'POST /mutes/remove': 'atproto.block-enforcement.sidecarRemoveMute',
          'POST /mutes/lists/add': 'atproto.block-enforcement.sidecarAddMuteList',
          'POST /mutes/lists/remove': 'atproto.block-enforcement.sidecarRemoveMuteList'
        }
      },
      toBottom: false
    });
  },
  actions: {
    relationship: {
      visibility: 'public',
      params: {
        ownerUri: { type: 'string', min: 1 },
        did: { type: 'string', min: 1 },
        fresh: { type: 'boolean', optional: true },
        // Throw rather than answer from part of the sources (for a caller that must not fail open).
        complete: { type: 'boolean', optional: true }
      },
      async handler(this: AtprotoBlockEnforcementServiceThis, ctx: AtprotoBlockEnforcementContext) {
        const { ownerUri, did, fresh, complete } = ctx.params;
        return this.relationshipOf(ctx, ownerUri, did, { fresh: fresh === true, complete: complete === true });
      }
    },
    /** relationship for many DIDs of one owner (at most 100): { [did]: { blocking, blockedBy } }. */
    relationships: {
      visibility: 'public',
      params: {
        ownerUri: { type: 'string', min: 1 },
        dids: { type: 'array', items: 'string', max: 100 },
        fresh: { type: 'boolean', optional: true },
        complete: { type: 'boolean', optional: true }
      },
      async handler(this: AtprotoBlockEnforcementServiceThis, ctx: AtprotoBlockEnforcementContext) {
        const { ownerUri, dids, fresh, complete } = ctx.params as unknown as {
          ownerUri: string;
          dids: string[];
          fresh?: boolean;
          complete?: boolean;
        };
        const answers: Record<string, Relationship> = {};
        // An answer not cached yet may take the sidecar a read of that account's own server (up to 3 s).
        const waiting = [...new Set(dids)];
        const work = async () => {
          for (let did = waiting.shift(); did !== undefined; did = waiting.shift()) {
            answers[did] = await this.relationshipOf(ctx, ownerUri, did, {
              fresh: fresh === true,
              complete: complete === true
            });
          }
        };
        await Promise.all(Array.from({ length: Math.min(RELATIONSHIPS_CONCURRENCY, waiting.length) }, work));
        return answers;
      }
    },
    filterRecipients: {
      visibility: 'public',
      params: {
        did: { type: 'string', min: 1 },
        recipients: { type: 'array', items: 'string' }
      },
      async handler(this: AtprotoBlockEnforcementServiceThis, ctx: AtprotoBlockEnforcementContext) {
        const { did, recipients } = ctx.params;
        const blocked: string[] = [];
        const unknown: string[] = [];
        for (const ownerUri of [...new Set(recipients)]) {
          try {
            const relationship = await this.relationshipOf(ctx, ownerUri, did, { complete: true });
            if (relationship.blocking || relationship.blockedBy) blocked.push(ownerUri);
          } catch (error) {
            unknown.push(ownerUri);
            this.logger.warn('[atproto-block-enforcement] block check failed', {
              ownerUri,
              did,
              error: errorMessage(error)
            });
          }
        }
        return { blocked, unknown };
      }
    },
    blockFromSettings: {
      visibility: 'public',
      params: {
        ownerUri: { type: 'string', min: 1 },
        subjectCanonicalId: { type: 'string', min: 1 },
        subjectProtocol: { type: 'string', optional: true }
      },
      async handler(this: AtprotoBlockEnforcementServiceThis, ctx: AtprotoBlockEnforcementContext) {
        return this.blockFromSettingsEntry(ctx, ctx.params);
      }
    },
    unblockFromSettings: {
      visibility: 'public',
      params: {
        ownerUri: { type: 'string', min: 1 },
        subjectCanonicalId: { type: 'string', min: 1 },
        subjectProtocol: { type: 'string', optional: true }
      },
      async handler(this: AtprotoBlockEnforcementServiceThis, ctx: AtprotoBlockEnforcementContext) {
        return this.unblockFromSettingsEntry(ctx, ctx.params);
      }
    },
    describeSubject: {
      visibility: 'public',
      params: { subject: { type: 'string', min: 1 } },
      async handler(this: AtprotoBlockEnforcementServiceThis, ctx: AtprotoBlockEnforcementContext) {
        return this.sidecarRequest('POST', '/api/internal/atproto/identity/describe', {
          subject: normalizeAtSubject(ctx.params.subject)
        });
      }
    },
    /** Whom these owners block changed in a way the invalidate events don't tell (a list they block did). */
    noteChanged: {
      visibility: 'public',
      params: { ownerUris: { type: 'array', items: 'string' } },
      handler(this: AtprotoBlockEnforcementServiceThis, ctx: AtprotoBlockEnforcementContext) {
        for (const ownerUri of ctx.params.ownerUris) this.noteBlocksChanged(ownerUri);
      }
    },
    listRepoBlocks: {
      visibility: 'public',
      params: { ownerUri: { type: 'string', min: 1 } },
      async handler(this: AtprotoBlockEnforcementServiceThis, ctx: AtprotoBlockEnforcementContext) {
        return this.sidecarRequest(
          'GET',
          `/api/internal/atproto/blocks?canonicalAccountId=${encodeURIComponent(ctx.params.ownerUri)}`
        );
      }
    },
    findLinkedSubject: {
      visibility: 'public',
      params: {
        subjectCanonicalId: { type: 'string', min: 1 },
        subjectProtocol: { type: 'string', min: 1 },
        // ActivityPub: the actor the subject was already resolved to (a Settings entry's subjectActorUri).
        subjectActorUri: { type: 'string', optional: true },
        fresh: { type: 'boolean', optional: true }
      },
      async handler(this: AtprotoBlockEnforcementServiceThis, ctx: AtprotoBlockEnforcementContext) {
        return this.findLinkedSubject(ctx, ctx.params);
      }
    },
    subscribeListFromSettings: {
      visibility: 'public',
      params: {
        ownerUri: { type: 'string', min: 1 },
        list: { type: 'string', min: 1, max: 2048 }
      },
      async handler(this: AtprotoBlockEnforcementServiceThis, ctx: AtprotoBlockEnforcementContext) {
        const { ownerUri, list } = ctx.params;
        if (!isEnabled()) return { written: false, reason: 'disabled' };
        const result = await this.sidecarRequest('POST', '/api/internal/atproto/blocks/lists', {
          canonicalAccountId: ownerUri,
          list: list.trim()
        });
        await this.invalidateOwner(ctx, ownerUri);
        return {
          written: result.created === true,
          reason: result.created === true ? undefined : 'already-subscribed',
          listUri: listUriOf(result.listUri),
          name: typeof result.name === 'string' ? result.name : null,
          uri: result.uri || null
        };
      }
    },
    unsubscribeListFromSettings: {
      visibility: 'public',
      params: {
        ownerUri: { type: 'string', min: 1 },
        list: { type: 'string', min: 1, max: 2048 }
      },
      async handler(this: AtprotoBlockEnforcementServiceThis, ctx: AtprotoBlockEnforcementContext) {
        const { ownerUri, list } = ctx.params;
        if (!isEnabled()) return { deleted: 0, reason: 'disabled' };
        const result = await this.sidecarRequest('POST', '/api/internal/atproto/blocks/lists/remove', {
          canonicalAccountId: ownerUri,
          list: list.trim()
        });
        await this.invalidateOwner(ctx, ownerUri);
        return { deleted: Number(result.deleted) || 0, listUri: listUriOf(result.listUri) };
      }
    },
    listRepoListBlocks: {
      visibility: 'public',
      params: { ownerUri: { type: 'string', min: 1 } },
      async handler(this: AtprotoBlockEnforcementServiceThis, ctx: AtprotoBlockEnforcementContext) {
        return this.sidecarRequest(
          'GET',
          `/api/internal/atproto/blocks/lists?canonicalAccountId=${encodeURIComponent(ctx.params.ownerUri)}`
        );
      }
    },
    getPreferences: {
      visibility: 'public',
      params: { ownerUri: { type: 'string', min: 1 } },
      async handler(this: AtprotoBlockEnforcementServiceThis, ctx: AtprotoBlockEnforcementContext) {
        return this.sidecarRequest(
          'GET',
          `/api/internal/atproto/preferences?canonicalAccountId=${encodeURIComponent(ctx.params.ownerUri)}`
        );
      }
    },
    getSavedFeeds: {
      visibility: 'public',
      params: { ownerUri: { type: 'string', min: 1 } },
      async handler(this: AtprotoBlockEnforcementServiceThis, ctx: AtprotoBlockEnforcementContext) {
        return this.sidecarRequest(
          'GET',
          `/api/internal/atproto/preferences/saved-feeds?canonicalAccountId=${encodeURIComponent(ctx.params.ownerUri)}`
        );
      }
    },
    updateSavedFeed: {
      visibility: 'public',
      params: {
        ownerUri: { type: 'string', min: 1 },
        type: { type: 'enum', values: ['feed', 'list', 'timeline'] },
        value: { type: 'string', min: 1, max: 2048 },
        pinned: { type: 'boolean', optional: true },
        remove: { type: 'boolean', optional: true }
      },
      async handler(this: AtprotoBlockEnforcementServiceThis, ctx: AtprotoBlockEnforcementContext) {
        const { ownerUri, type, value, pinned, remove } = ctx.params;
        return this.sidecarRequest('POST', '/api/internal/atproto/preferences/saved-feeds', {
          canonicalAccountId: ownerUri,
          type,
          value,
          ...(remove === true ? { remove: true } : { pinned })
        });
      }
    },
    setLabelers: {
      visibility: 'public',
      params: {
        ownerUri: { type: 'string', min: 1 },
        labelers: { type: 'array', items: 'string', max: 100 }
      },
      async handler(this: AtprotoBlockEnforcementServiceThis, ctx: AtprotoBlockEnforcementContext) {
        return this.sidecarRequest('POST', '/api/internal/atproto/preferences/labelers', {
          canonicalAccountId: ctx.params.ownerUri,
          labelers: ctx.params.labelers
        });
      }
    },
    /**
     * The keyword filters the owner shares with other apps, as Bluesky muted words: the sidecar replaces the
     * account's mutedWordsPref with these ([] removes it), keeping every other preference (not announced back).
     */
    setMutedWords: {
      visibility: 'public',
      params: {
        ownerUri: { type: 'string', min: 1 },
        items: { type: 'array', items: 'object', max: 1000 }
      },
      async handler(this: AtprotoBlockEnforcementServiceThis, ctx: AtprotoBlockEnforcementContext) {
        return this.sidecarRequest('POST', '/api/internal/atproto/preferences/muted-words', {
          canonicalAccountId: ctx.params.ownerUri,
          items: ctx.params.items
        });
      }
    },
    /**
     * The owner's label preferences from Settings: the sidecar replaces the account's contentLabelPref items and its
     * adultContentPref with these, keeping every other preference (not announced back: the Pod is the origin).
     */
    setModerationPreferences: {
      visibility: 'public',
      params: {
        ownerUri: { type: 'string', min: 1 },
        contentLabelPrefs: { type: 'array', items: 'object', max: 200 },
        adultContentEnabled: { type: 'boolean' }
      },
      async handler(this: AtprotoBlockEnforcementServiceThis, ctx: AtprotoBlockEnforcementContext) {
        return this.sidecarRequest('POST', '/api/internal/atproto/preferences/moderation', {
          canonicalAccountId: ctx.params.ownerUri,
          contentLabelPrefs: ctx.params.contentLabelPrefs,
          adultContentEnabled: ctx.params.adultContentEnabled
        });
      }
    },
    sidecarListMutes: {
      async handler(this: AtprotoBlockEnforcementServiceThis, ctx: AtprotoBlockEnforcementContext) {
        const webId = this.requireOwnerParam(ctx);
        if (!webId) return { error: 'invalid_request', message: 'canonicalAccountId is required' };
        return ctx.call('user-settings-api.listAtprotoMuteDids', { webId });
      }
    },
    sidecarAddMute: {
      async handler(this: AtprotoBlockEnforcementServiceThis, ctx: AtprotoBlockEnforcementContext) {
        const webId = this.requireOwnerParam(ctx);
        const did = ctx.params && ctx.params.did;
        if (!webId || !isDid(did)) {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'canonicalAccountId and did are required' };
        }
        return ctx.call('user-settings-api.addAtprotoMute', { webId, did });
      }
    },
    sidecarRemoveMute: {
      async handler(this: AtprotoBlockEnforcementServiceThis, ctx: AtprotoBlockEnforcementContext) {
        const webId = this.requireOwnerParam(ctx);
        const did = ctx.params && ctx.params.did;
        if (!webId || !isDid(did)) {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'canonicalAccountId and did are required' };
        }
        try {
          return await ctx.call('user-settings-api.removeAtprotoMute', { webId, did });
        } catch (error) {
          // An entry naming a handle could not be resolved: nothing was removed. Retryable, never { deleted: 0 }.
          if ((error as { type?: string })?.type === 'ATPROTO_MUTE_UNRESOLVED') {
            ctx.meta.$statusCode = 503;
            return { error: 'TemporarilyUnavailable', message: (error as Error).message, retryable: true };
          }
          throw error;
        }
      }
    },
    /**
     * Mute lists (app.bsky.graph.muteActorList / unmuteActorList): a Settings mutes entry naming a Bluesky list
     * (subjectProtocol atproto-list). The sidecar has resolved the list to its at:// URI and, to mute, checked that
     * it is a moderation list.
     */
    sidecarAddMuteList: {
      async handler(this: AtprotoBlockEnforcementServiceThis, ctx: AtprotoBlockEnforcementContext) {
        const webId = this.requireOwnerParam(ctx);
        const listUri = listUriOf(ctx.params && ctx.params.list);
        if (!webId || !listUri) {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'canonicalAccountId and list (an at:// list URI) are required' };
        }
        return ctx.call('user-settings-api.addAtprotoMuteList', { webId, list: listUri });
      }
    },
    sidecarRemoveMuteList: {
      async handler(this: AtprotoBlockEnforcementServiceThis, ctx: AtprotoBlockEnforcementContext) {
        const webId = this.requireOwnerParam(ctx);
        const listUri = listUriOf(ctx.params && ctx.params.list);
        if (!webId || !listUri) {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'canonicalAccountId and list (an at:// list URI) are required' };
        }
        return ctx.call('user-settings-api.removeAtprotoMuteList', { webId, list: listUri });
      }
    },
    /**
     * The members of any Bluesky list (an at:// URI or a bsky.app list link), read by the sidecar from the list
     * owner's repo: { listUri, name, purpose, members: DID[], memberCount, complete }. Only a moderation list has
     * members (any other answers none). For the moderation lists an owner subscribes to (services/moderation-lists).
     */
    listMembers: {
      visibility: 'public',
      params: {
        list: { type: 'string', min: 1, max: 2048 },
        limit: { type: 'number', integer: true, positive: true, max: 20000, optional: true }
      },
      async handler(this: AtprotoBlockEnforcementServiceThis, ctx: AtprotoBlockEnforcementContext) {
        const limit = ctx.params.limit as number | undefined;
        return this.sidecarRequest('POST', '/api/internal/atproto/lists/members', {
          list: ctx.params.list.trim(),
          ...(limit ? { limit } : {})
        });
      }
    },
    invalidate: {
      visibility: 'public',
      params: { ownerUri: { type: 'string', min: 1 } },
      async handler(this: AtprotoBlockEnforcementServiceThis, ctx: AtprotoBlockEnforcementContext) {
        await this.invalidateOwner(ctx, ctx.params.ownerUri);
      }
    },
    receiveNotification: {
      async handler(this: AtprotoBlockEnforcementServiceThis, ctx: AtprotoBlockEnforcementContext) {
        return this.receiveNotification(ctx, ctx.params || {});
      }
    }
  },
  events: {
    [INVALIDATE_EVENT](this: AtprotoBlockEnforcementServiceThis, ctx: AtprotoBlockEnforcementContext) {
      const ownerUri = ctx.params && ctx.params.ownerUri;
      if (typeof ownerUri === 'string') this.dropCachedOwner(ownerUri);
      this.noteBlocksChanged(ownerUri);
    },
    [ACTIVITYPUB_INVALIDATE_EVENT](this: AtprotoBlockEnforcementServiceThis, ctx: AtprotoBlockEnforcementContext) {
      this.noteBlocksChanged(ctx.params && ctx.params.ownerUri);
    }
  },
  methods: {
    requireOwnerParam(ctx: AtprotoBlockEnforcementContext) {
      const webId = ctx.params && ctx.params.canonicalAccountId;
      if (isHttpUri(webId)) return webId;
      ctx.meta.$statusCode = 400;
      return null;
    },
    parseBearerToken(authHeader: unknown) {
      const match = /^Bearer\s+(\S+)$/iu.exec(String(authHeader || '').trim());
      return match ? match[1] : null;
    },
    safeTokenEquals(expected: unknown, provided: unknown) {
      if (!expected || !provided) return false;
      const a = Buffer.from(String(expected), 'utf8');
      const b = Buffer.from(String(provided), 'utf8');
      return a.length === b.length && crypto.timingSafeEqual(a, b);
    },

    // ----------------------------------------------------------------------------------------------- sidecar

    async sidecarRequest(this: AtprotoBlockEnforcementServiceThis, method: string, path: string, body?: object) {
      if (!this.settings.token) throw new SidecarError(503, 'NotConfigured', 'No internal token for the sidecar');
      const response = await this.fetchImpl(`${this.settings.sidecarBaseUrl}${path}`, {
        method,
        headers: {
          Authorization: `Bearer ${this.settings.token}`,
          Accept: 'application/json',
          ...(body ? { 'Content-Type': 'application/json' } : {})
        },
        ...(body ? { body: JSON.stringify(body) } : {}),
        signal: AbortSignal.timeout(this.settings.timeoutMs)
      });
      const text = await response.text();
      let payload: SidecarPayload = {};
      try {
        payload = text ? JSON.parse(text) : {};
      } catch {
        payload = {};
      }
      if (!response.ok) {
        throw new SidecarError(
          response.status,
          (payload.error || 'SidecarError') as string,
          (payload.message || `The sidecar answered ${response.status}`) as string
        );
      }
      return payload;
    },

    /** Names an owner to the sidecar shortly: one change often comes as several events. */
    noteBlocksChanged(this: AtprotoBlockEnforcementServiceThis, ownerUri: unknown) {
      if (!isHttpUri(ownerUri) || !this.settings.token || !isEnabled()) return;
      if (this.changedOwners.size >= CHANGED_MAX_OWNERS) return;
      this.changedOwners.add(ownerUri);
      if (this.changedTimer) return;
      this.changedTimer = setTimeout(() => {
        this.tellBlocksChanged();
      }, CHANGED_DELAY_MS);
      this.changedTimer.unref();
    },
    /** Never throws. What can't be delivered is tried again a few times; apps also read blocks again on their own. */
    async tellBlocksChanged(this: AtprotoBlockEnforcementServiceThis, failures = 0) {
      this.changedTimer = null;
      const owners = [...this.changedOwners].slice(0, CHANGED_BATCH);
      for (const ownerUri of owners) this.changedOwners.delete(ownerUri);
      let failed = 0;
      try {
        if (owners.length > 0) {
          await this.sidecarRequest('POST', '/api/internal/atproto/blocks/changed', { canonicalAccountIds: owners });
        }
      } catch (error) {
        // 404: a sidecar from before this notice.
        if ((error as { status?: unknown })?.status !== 404) {
          failed = failures + 1;
          if (failed <= CHANGED_RETRY_MS.length) for (const ownerUri of owners) this.changedOwners.add(ownerUri);
          else {
            this.logger.warn('[atproto-block-enforcement] apps were not told about changed blocks', {
              owners: owners.length,
              error: errorMessage(error)
            });
            failed = 0;
          }
        }
      }
      if (this.changedOwners.size === 0) return;
      // A change noted meanwhile set a timer of its own.
      if (this.changedTimer) clearTimeout(this.changedTimer);
      this.changedTimer = setTimeout(
        () => {
          this.tellBlocksChanged(failed);
        },
        failed > 0 ? CHANGED_RETRY_MS[failed - 1] : CHANGED_DELAY_MS
      );
      this.changedTimer.unref();
    },

    // ------------------------------------------------------------------------------------------ relationships

    cacheGet(this: AtprotoBlockEnforcementServiceThis, ownerUri: string, did: string) {
      const byDid = this.relationCache.get(ownerUri);
      const entry = byDid && byDid.get(did);
      if (!entry) return undefined;
      if (entry.expiresAt <= Date.now()) {
        byDid!.delete(did);
        return undefined;
      }
      return entry.value;
    },
    cacheSet(this: AtprotoBlockEnforcementServiceThis, ownerUri: string, did: string, value: Relationship) {
      let byDid = this.relationCache.get(ownerUri);
      if (!byDid) {
        if (this.relationCache.size >= CACHE_MAX_OWNERS) {
          this.relationCache.delete(this.relationCache.keys().next().value!);
        }
        byDid = new Map();
        this.relationCache.set(ownerUri, byDid);
      }
      if (byDid.size >= CACHE_MAX_DIDS_PER_OWNER) byDid.delete(byDid.keys().next().value!);
      byDid.set(did, { value, expiresAt: Date.now() + this.settings.cacheTtlMs });
    },
    dropCachedOwner(this: AtprotoBlockEnforcementServiceThis, ownerUri: string) {
      this.relationCacheGeneration += 1;
      this.relationCache.delete(ownerUri);
    },
    async invalidateOwner(
      this: AtprotoBlockEnforcementServiceThis,
      ctx: AtprotoBlockEnforcementContext,
      ownerUri: unknown
    ) {
      if (typeof ownerUri !== 'string') return;
      this.dropCachedOwner(ownerUri);
      await ctx.broadcast(INVALIDATE_EVENT, { ownerUri });
    },

    /**
     * Is there an ATProto entry for this DID in the owner's Settings "blocks" list? One ASK in the owner's pod.
     * An app's settings-only entry does not count: as on ActivityPub, it is recorded in Settings only.
     */
    async settingsListsDid(ctx: AtprotoBlockEnforcementContext, ownerUri: string, did: string) {
      const base = new URL(ownerUri);
      base.hash = '';
      const dataContainer = `${base.toString().replace(/\/?$/u, '/')}data/`;
      const result = await ctx.call<boolean | string | { boolean?: unknown } | null>('triplestore.query', {
        query: sanitizeSparqlQuery`
          PREFIX apods: <https://activitypods.org/ns/core#>
          ASK WHERE {
            ?entry a apods:Block ;
                   apods:subjectProtocol ?protocol .
            { ?entry apods:subjectDid ?subject } UNION { ?entry apods:subjectCanonicalId ?subject }
            FILTER(STRSTARTS(STR(?entry), "${dataContainer}"))
            FILTER(LCASE(STR(?protocol)) IN ("atproto", "at"))
            FILTER(STR(?subject) = "${did}" || STR(?subject) = "at://${did}")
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
      return result === true || result === 'true' || (result as { boolean?: unknown })?.boolean === true;
    },

    /**
     * { blocking, blockedBy } between the local owner and a DID. A partial answer (Settings only, the sidecar
     * unreachable) is used but not cached; with `complete`, one that found no block throws instead. Without it, only
     * a check that could read nothing throws.
     */
    async relationshipOf(
      this: AtprotoBlockEnforcementServiceThis,
      ctx: AtprotoBlockEnforcementContext,
      ownerUri: string,
      did: string,
      { fresh = false, complete = false }: { fresh?: boolean; complete?: boolean } = {}
    ) {
      const none: Relationship = { blocking: false, blockedBy: false };
      if (!isHttpUri(ownerUri) || !isDid(did)) return none;
      if (!fresh) {
        const cached = this.cacheGet(ownerUri, did);
        if (cached !== undefined) return cached;
      }
      const generation = this.relationCacheGeneration;

      // The owner's own Settings and lists are read while the sidecar answers: each is needed, neither needs the other.
      const inPod = async () => {
        let listed = false;
        let listedKnown = false;
        let settled = true;
        let failure: unknown = null;
        try {
          listed = await this.settingsListsDid(ctx, ownerUri, did);
          listedKnown = true;
        } catch (error) {
          failure = error;
        }
        if (!listed) {
          // On a list the owner blocks: a fediverse list, or a Bluesky list blocked privately, has no record the
          // sidecar could know of (services/blocked-list-members.service.mts).
          try {
            const lists = await ctx.call<{ blocked: string[]; settled: boolean }>('blocked-list-members.among', {
              ownerUri,
              ids: [did],
              ...(fresh ? { fresh } : {})
            });
            listed = lists.blocked.length > 0;
            settled = listed || lists.settled;
            if (!settled) failure = new Error('A blocked list has not been read yet');
          } catch (error) {
            settled = false;
            failure = error;
          }
        }
        return { listed, listedKnown, settled, failure };
      };
      const atSidecar = async (): Promise<{ remote: Relationship | null; failure: unknown }> => {
        try {
          const answer = await this.sidecarRequest('POST', '/api/internal/atproto/blocks/relationships', {
            canonicalAccountId: ownerUri,
            dids: [did]
          });
          const remote = ((answer.relationships && (answer.relationships as Record<string, Relationship>)[did]) ||
            none) as Relationship;
          return { remote, failure: null };
        } catch (error) {
          // An owner with no ATProto account has no ATProto blocks but their Settings entries.
          if (error && (error as SidecarError).status === 404 && (error as SidecarError).code === 'AccountNotFound')
            return { remote: none, failure: null };
          return { remote: null, failure: error };
        }
      };
      const [pod, sidecar] = await Promise.all([inPod(), atSidecar()]);
      const { listed, listedKnown, settled } = pod;
      const { remote } = sidecar;
      const failure = sidecar.failure ?? pod.failure;
      if (!remote && !listedKnown) throw failure;

      const value = {
        blocking: listed || Boolean(remote && remote.blocking),
        blockedBy: Boolean(remote && remote.blockedBy)
      };
      if (complete && failure && !value.blocking && !value.blockedBy) throw failure;
      if (remote && listedKnown && settled && generation === this.relationCacheGeneration)
        this.cacheSet(ownerUri, did, value);
      if (failure) {
        this.logger.warn('[atproto-block-enforcement] block check was partial', {
          ownerUri,
          did,
          error: errorMessage(failure)
        });
      }
      return value;
    },

    // --------------------------------------------------------------------------------------- Settings entries

    async blockFromSettingsEntry(
      this: AtprotoBlockEnforcementServiceThis,
      ctx: AtprotoBlockEnforcementContext,
      { ownerUri, subjectCanonicalId, subjectProtocol }: SettingsEntryInput
    ) {
      if (!isEnabled()) return { written: false, reason: 'disabled' };
      if (!isAtprotoProtocol(subjectProtocol)) return { written: false, reason: 'not-atproto' };
      const subject = normalizeAtSubject(subjectCanonicalId);
      if (!subject) return { written: false, reason: 'unresolved' };
      let result: SidecarPayload;
      try {
        result = await this.sidecarRequest('POST', '/api/internal/atproto/blocks', {
          canonicalAccountId: ownerUri,
          subject
        });
      } finally {
        // Also when the write fails: the Settings entry already counts, and a cached "not blocking" must go.
        await this.invalidateOwner(ctx, ownerUri);
      }
      return {
        written: result.created === true,
        reason: result.created === true ? undefined : 'already-blocked',
        subjectDid: result.subjectDid,
        uri: result.uri || null
      };
    },

    async unblockFromSettingsEntry(
      this: AtprotoBlockEnforcementServiceThis,
      ctx: AtprotoBlockEnforcementContext,
      { ownerUri, subjectCanonicalId, subjectProtocol }: SettingsEntryInput
    ) {
      if (!isEnabled()) return { deleted: 0, reason: 'disabled' };
      if (!isAtprotoProtocol(subjectProtocol)) return { deleted: 0, reason: 'not-atproto' };
      const subject = normalizeAtSubject(subjectCanonicalId);
      if (!subject) return { deleted: 0, reason: 'unresolved' };
      let result: SidecarPayload;
      try {
        result = await this.sidecarRequest('POST', '/api/internal/atproto/blocks/remove', {
          canonicalAccountId: ownerUri,
          subject
        });
      } finally {
        await this.invalidateOwner(ctx, ownerUri);
      }
      return { deleted: Number(result.deleted) || 0, subjectDid: result.subjectDid };
    },

    // ------------------------------------------------------------------------------------------------ linking

    /**
     * The actor an ActivityPub subject (user@host handle or URI) names, through the resolver block enforcement
     * uses for Settings (activitypub.block-enforcement.resolveSubject: https only, every hop checked against
     * private addresses, one deadline). A URI that could not be read is kept as typed: the link check reads the
     * actor document again and links nothing unless it is that actor.
     */
    async resolveActorUri(
      this: AtprotoBlockEnforcementServiceThis,
      ctx: AtprotoBlockEnforcementContext,
      subject: unknown
    ) {
      const value = String(subject || '').trim();
      if (!value) return null;
      try {
        const resolved = await ctx.call<{ actorUri?: unknown } | null>('activitypub.block-enforcement.resolveSubject', {
          subject: value
        });
        if (resolved && isHttpUri(resolved.actorUri)) return resolved.actorUri as string;
      } catch (error) {
        this.logger.warn('[atproto-block-enforcement] could not resolve an ActivityPub subject for a link check', {
          error: errorMessage(error)
        });
      }
      return null;
    },

    async fetchActor(this: AtprotoBlockEnforcementServiceThis, ctx: AtprotoBlockEnforcementContext, actorUri: string) {
      try {
        const actor = await ctx.call<Record<string, unknown> | null>(
          'activitypub.actor.get',
          { actorUri },
          { meta: { dataset: undefined, webId: 'system' } }
        );
        return actor && typeof actor === 'object' ? actor : null;
      } catch (error) {
        this.logger.warn('[atproto-block-enforcement] could not fetch an actor for a link check', {
          actorUri,
          error: errorMessage(error)
        });
        return null;
      }
    },

    /** The actor document at actorUri, only when it is that actor and it lists at://<did> in alsoKnownAs. */
    async actorClaimsDid(
      this: AtprotoBlockEnforcementServiceThis,
      ctx: AtprotoBlockEnforcementContext,
      actorUri: string,
      did: string
    ) {
      const actor = await this.fetchActor(ctx, actorUri);
      if (!actor || idOf(actor) !== actorUri) return false;
      return toStringList(actor.alsoKnownAs).includes(`at://${did}`);
    },

    linkCacheGet(this: AtprotoBlockEnforcementServiceThis, key: string) {
      const entry = this.linkCache.get(key);
      if (!entry) return undefined;
      if (entry.expiresAt <= Date.now()) {
        this.linkCache.delete(key);
        return undefined;
      }
      return entry.value;
    },
    linkCacheSet(this: AtprotoBlockEnforcementServiceThis, key: string, value: LinkedSubject | null) {
      if (this.linkCache.size >= LINK_CACHE_MAX) this.linkCache.delete(this.linkCache.keys().next().value!);
      this.linkCache.set(key, { value, expiresAt: Date.now() + this.settings.linkCacheTtlMs });
    },

    /**
     * The same person's account on the other protocol, or null. Mutual claims only: the ActivityPub actor's
     * alsoKnownAs must list at://<did> AND the DID document's alsoKnownAs must list the actor URL. A one-sided
     * claim never links (anyone can claim to be someone else). Cached; `fresh` checks again.
     */
    async findLinkedSubject(
      this: AtprotoBlockEnforcementServiceThis,
      ctx: AtprotoBlockEnforcementContext,
      { subjectCanonicalId, subjectProtocol, subjectActorUri, fresh = false }: LinkInput
    ) {
      if (!isEnabled()) return null;
      const family = protocolFamily(subjectProtocol);
      if (!family) return null;
      const subject = family === 'atproto' ? normalizeAtSubject(subjectCanonicalId) : String(subjectCanonicalId).trim();
      if (!subject) return null;
      const key = `${family}:${subject}`;
      if (!fresh) {
        const cached = this.linkCacheGet(key);
        if (cached !== undefined) return cached;
      }

      let link: LinkedSubject | null = null;
      if (family === 'ap') {
        const actorUri = isHttpUri(subjectActorUri) ? subjectActorUri : await this.resolveActorUri(ctx, subject);
        const actor = actorUri ? await this.fetchActor(ctx, actorUri) : null;
        if (actor && idOf(actor) === actorUri) {
          const dids = toStringList(actor.alsoKnownAs)
            .filter(alias => alias.startsWith('at://'))
            .map(alias => alias.slice(5).replace(/\/+$/u, ''))
            .filter(isDid);
          for (const did of [...new Set(dids)]) {
            const described = await this.sidecarRequest('POST', '/api/internal/atproto/identity/describe', {
              subject: did
            }).catch(() => null);
            if (described && described.did === did && toStringList(described.alsoKnownAs).includes(actorUri!)) {
              link = { protocol: 'atproto', subjectCanonicalId: did, did, actorUri: actorUri! };
              break;
            }
          }
        }
      } else {
        const described = await this.sidecarRequest('POST', '/api/internal/atproto/identity/describe', {
          subject
        }).catch(() => null);
        if (described && isDid(described.did)) {
          const candidates = toStringList(described.alsoKnownAs).filter(isHttpUri);
          for (const actorUri of [...new Set(candidates)]) {
            if (await this.actorClaimsDid(ctx, actorUri, described.did)) {
              link = { protocol: 'ap', subjectCanonicalId: actorUri, did: described.did, actorUri };
              break;
            }
          }
        }
      }
      this.linkCacheSet(key, link);
      return link;
    },

    // --------------------------------------------------------------------------------------- sidecar notices

    async receiveNotification(
      this: AtprotoBlockEnforcementServiceThis,
      ctx: AtprotoBlockEnforcementContext,
      params: NoticeParams
    ) {
      const event = params && params.event;
      if (BLOCK_EVENTS.has(event as string)) return this.receiveBlockNotice(ctx, params);
      if (LIST_BLOCK_EVENTS.has(event as string)) return this.receiveListBlockNotice(ctx, params);
      if (event === 'list.members.changed') return this.receiveListMembersNotice(ctx, params);
      if (event === 'preferences.updated') return this.receivePreferencesNotice(ctx, params);
      ctx.meta.$statusCode = 400;
      return { error: 'invalid_request', message: 'Unknown event' };
    },

    async dropCachedOwners(
      this: AtprotoBlockEnforcementServiceThis,
      ctx: AtprotoBlockEnforcementContext,
      owners: unknown[]
    ) {
      for (const ownerUri of [...new Set(owners.filter(isHttpUri))].slice(0, MAX_NOTICE_OWNERS)) {
        await this.invalidateOwner(ctx, ownerUri).catch((error: unknown) => {
          this.logger.warn('[atproto-block-enforcement] could not drop cached block state', {
            ownerUri,
            error: errorMessage(error)
          });
        });
      }
    },

    async receiveBlockNotice(
      this: AtprotoBlockEnforcementServiceThis,
      ctx: AtprotoBlockEnforcementContext,
      params: NoticeParams
    ) {
      const { event, blockerDid, subjectDid, blockerCanonicalAccountId, subjectCanonicalAccountId } = params;
      if (!isDid(blockerDid) || !isDid(subjectDid)) {
        ctx.meta.$statusCode = 400;
        return { error: 'invalid_request', message: 'event, blockerDid and subjectDid are required' };
      }
      await this.dropCachedOwners(ctx, [blockerCanonicalAccountId, subjectCanonicalAccountId]);
      // A block record in one of our users' own repos (for instance written by an ATProto app): the Settings
      // list follows it.
      let settings: unknown = null;
      if (isHttpUri(blockerCanonicalAccountId)) {
        try {
          settings = await ctx.call('user-settings-api.applyRepoBlockChange', {
            webId: blockerCanonicalAccountId,
            did: subjectDid,
            change: event === 'block.created' ? 'created' : 'deleted',
            ...(typeof params.rkey === 'string' && params.rkey ? { rkey: params.rkey } : {})
          });
        } catch (error) {
          this.logger.warn('[atproto-block-enforcement] could not update Settings from a repo block change', {
            ownerUri: blockerCanonicalAccountId,
            subjectDid,
            error: errorMessage(error)
          });
        }
        // Again once Settings changed (or may have, on a failure part-way): a check that ran between the first
        // drop and the Settings change read the old entry with the new repo state and must not stay cached
        // (each drop also moves the generation, so a check still in flight does not cache its answer).
        await this.dropCachedOwners(ctx, [blockerCanonicalAccountId]);
      }
      ctx.meta.$statusCode = 202;
      return { ok: true, settings };
    },

    /** One of our users subscribed to (or left) a block list in their repo: Settings follows. */
    async receiveListBlockNotice(
      this: AtprotoBlockEnforcementServiceThis,
      ctx: AtprotoBlockEnforcementContext,
      params: NoticeParams
    ) {
      const { event, subscriberDid, subscriberCanonicalAccountId } = params;
      const listUri = listUriOf(params.listUri);
      if (!isDid(subscriberDid) || !listUri) {
        ctx.meta.$statusCode = 400;
        return { error: 'invalid_request', message: 'event, subscriberDid and listUri are required' };
      }
      await this.dropCachedOwners(ctx, [subscriberCanonicalAccountId]);
      let settings: unknown = null;
      if (isHttpUri(subscriberCanonicalAccountId)) {
        try {
          settings = await ctx.call('user-settings-api.applyRepoListBlockChange', {
            webId: subscriberCanonicalAccountId,
            listUri,
            change: event === 'listblock.created' ? 'created' : 'deleted'
          });
        } catch (error) {
          this.logger.warn('[atproto-block-enforcement] could not update Settings from a block-list change', {
            ownerUri: subscriberCanonicalAccountId,
            listUri,
            error: errorMessage(error)
          });
        }
        // Again once Settings changed: see receiveBlockNotice.
        await this.dropCachedOwners(ctx, [subscriberCanonicalAccountId]);
      }
      ctx.meta.$statusCode = 202;
      return { ok: true, settings };
    },

    /**
     * A subscribed list's members changed: answers cached for its subscribers and the members are stale. Nothing
     * in Settings changes here (the members are the sidecar's), so one drop is enough: it moves the generation, so
     * a check already in flight with the old membership does not cache its answer.
     */
    async receiveListMembersNotice(
      this: AtprotoBlockEnforcementServiceThis,
      ctx: AtprotoBlockEnforcementContext,
      params: NoticeParams
    ) {
      if (!listUriOf(params.listUri)) {
        ctx.meta.$statusCode = 400;
        return { error: 'invalid_request', message: 'listUri is required' };
      }
      const owners = [
        ...(Array.isArray(params.subscriberCanonicalAccountIds) ? params.subscriberCanonicalAccountIds : []),
        ...(Array.isArray(params.memberCanonicalAccountIds) ? params.memberCanonicalAccountIds : [])
      ];
      await this.dropCachedOwners(ctx, owners);
      ctx.meta.$statusCode = 202;
      return { ok: true };
    },

    /** The owner changed their ATProto preferences in an ATProto app: Settings follows (labelers). */
    async receivePreferencesNotice(
      this: AtprotoBlockEnforcementServiceThis,
      ctx: AtprotoBlockEnforcementContext,
      params: NoticeParams
    ) {
      const webId = params.canonicalAccountId;
      if (!isHttpUri(webId) || !isDid(params.did)) {
        ctx.meta.$statusCode = 400;
        return { error: 'invalid_request', message: 'canonicalAccountId and did are required' };
      }
      let settings: unknown = null;
      try {
        settings = await ctx.call('user-settings-api.applyAtprotoPreferencesChange', { webId });
      } catch (error) {
        this.logger.warn('[atproto-block-enforcement] could not update Settings from a preferences change', {
          ownerUri: webId,
          error: errorMessage(error)
        });
      }
      ctx.meta.$statusCode = 202;
      return { ok: true, settings };
    }
  }
};

// Moleculer's service loader reads the default export.
export default AtprotoBlockEnforcementService;
