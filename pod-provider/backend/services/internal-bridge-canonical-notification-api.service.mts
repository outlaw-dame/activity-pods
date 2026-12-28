import crypto from 'crypto';
import { createRequire } from 'node:module';
import moleculer from 'moleculer';
import moleculerWeb from 'moleculer-web';
import { didOfActorRef, splitAtprotoRecipients } from '../lib/atproto-block-enforcement.mts';
import { isLocalAccount } from '../lib/local-account.mts';
import { alertDid } from '../utils/alerts-store.mts';
import { excerptOf, groupKeyFor } from '../utils/notifications-classifier.mts';
import type { NotificationDraft, NotificationKind } from '../utils/notifications-classifier.mts';

/**
 * moleculer-web's errors, as the route hook uses them. Its declarations give UnAuthorizedError two parameters;
 * the hook passes a third, which the constructor ignores.
 */
interface WebErrorsUsed {
  UnAuthorizedError: new (type: string, data: unknown, message: string) => Error;
  ERR_INVALID_TOKEN: string;
}

const require = createRequire(import.meta.url);
const { MoleculerError } = moleculer.Errors;
const { Errors: WebErrors } = moleculerWeb as unknown as { Errors: WebErrorsUsed };
// config/config.js is still CommonJS.
const CONFIG = require('../config/config.js') as { BASE_URL?: string };

/** An at://did/collection/rkey record URI, or null. */
const AT_RECORD_URI_RE =
  /^at:\/\/(did:plc:[a-z2-7]{24}|did:web:[a-zA-Z0-9.%-]{1,253})\/[a-zA-Z][a-zA-Z0-9-]*(\.[a-zA-Z0-9-]+)+\/[A-Za-z0-9._:~-]{1,512}$/;
export function atRecordUri(value: unknown): string | null {
  return typeof value === 'string' && value.length <= 2048 && AT_RECORD_URI_RE.test(value) ? value : null;
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const VALID_KINDS = new Set([
  'PostCreate',
  'PostEdit',
  'PostDelete',
  'ReactionAdd',
  'ReactionRemove',
  'ShareAdd',
  'ShareRemove',
  'FollowAdd',
  'FollowRemove',
  'ProfileUpdate',
  'AccountState',
  'DirectMessage'
]);

const NOTIFICATION_KINDS = new Set(['ReactionAdd', 'ShareAdd', 'FollowAdd', 'PostCreate', 'DirectMessage']);

const VALID_PROTOCOLS = new Set(['activitypub', 'atproto']);

/** The sidecar's durable receipt allows at most this many recipients (its mention bound). */
const MAX_DURABLE_RECIPIENTS = 64;

/**
 * How long an interaction is held (503, sent again by the sidecar, which waits for it before the next ones) while the
 * blocks of one of its recipients can't be read. Past it, that recipient is left out until their blocks answer
 * again, so that one account's trouble does not stop everyone's notifications.
 */
const BLOCK_CHECK_HOLD_MS = 2 * 60 * 1000;
const BLOCK_CHECK_HELD = 'BLOCKS_UNREADABLE';
const MAX_HELD_OWNERS = 10000;
/** A post that mentions more people than this says little about any of them. */
const MAX_TIED_MENTIONS = 10;

const AS_CONTEXT = 'https://www.w3.org/ns/activitystreams';

// Max actor URI length to accept (prevents excessively large inputs)
const MAX_URI_LENGTH = 2048;

/** A JSON-LD resource or reference, as the methods read it. */
type LdObject = Record<string, unknown>;
/** A canonical actor reference (CanonicalV1ActorRef), as the sidecar sends it. */
interface ActorRef {
  activityPubActorUri?: string;
  webId?: string;
  did?: unknown;
  handle?: unknown;
}
/** A canonical object reference, as the sidecar sends it. */
interface ObjectRef {
  activityPubObjectId?: string;
  atUri?: string;
  canonicalUrl?: string;
}
/** A canonical notification, as the sidecar posts it. */
interface CanonicalPayload {
  canonicalIntentId?: unknown;
  kind?: unknown;
  sourceProtocol?: unknown;
  /** The event's own id where it came from: for ATProto, the at:// URI of the like, repost, follow or post. */
  sourceEventId?: unknown;
  actor?: unknown;
  createdAt?: unknown;
  subject?: unknown;
  object?: unknown;
  mentions?: unknown;
  recipient?: unknown;
  /** The post a PostCreate replies to; its owner is notified (sidecar adds it). */
  inReplyTo?: unknown;
  /** The post a PostCreate quotes; its owner is notified (sidecar adds it). */
  quoteOf?: unknown;
  content?: { text?: string; html?: string } | null;
  text?: unknown;
}
/** An error as a Moleculer call throws it. */
interface ErrorLike {
  message?: string;
  code?: unknown;
  type?: unknown;
}
/** The parts of a Moleculer Context the action and the methods use. */
interface NotificationContext {
  params?: CanonicalPayload;
  meta: { $statusCode?: number; $responseHeaders?: Record<string, string> };
  call: <T = unknown>(
    action: string,
    params: Record<string, unknown>,
    opts?: { meta: Record<string, unknown> }
  ) => Promise<T>;
}
/** An HTTP request, as the route hook reads it. */
interface RouteRequest {
  headers: Record<string, string | undefined>;
}
/** A log method of the service's logger. */
type LogMethod = (message: string, details?: Record<string, unknown>) => void;
/** The parts of the service the action, the methods, created() and started() use. */
interface NotificationServiceThis {
  settings: { auth: { bearerToken: string }; routePath: string; dedupeMaxEntries: number; baseUrl: string };
  processedIds: Set<string>;
  /** Accounts whose blocks can't be read now -> since when. */
  heldSince: Map<string, number>;
  unblockedRecipients: (did: string, recipients: string[]) => Promise<string[]>;
  broker: { call: (action: string, params?: object, opts?: object) => Promise<unknown> };
  logger: { info: LogMethod; warn: LogMethod; error: LogMethod; debug: LogMethod };
  parseBearerToken: (authHeader: string) => string | null;
  safeTokenEquals: (expected: string, provided: string | null) => boolean;
  isHttpUrl: (value: unknown) => boolean;
  isValidIso8601: (value: unknown) => boolean;
  trimDedupeSet: () => void;
  resolveActorUri: (ctx: NotificationContext, actorRef: unknown) => Promise<string | null>;
  resolveLocalRecipients: (ctx: NotificationContext, payload: CanonicalPayload) => Promise<string[]>;
  resolveObjectOwner: (ctx: NotificationContext, objectRef: unknown) => Promise<string | null>;
  resolveWebIdForDid: (ctx: NotificationContext, did: string) => Promise<string | null>;
  ownerOfRef: (ctx: NotificationContext, objectRef: unknown) => Promise<string | null>;
  countTies: (ctx: NotificationContext, params: CanonicalPayload, intentId: string, kind: string) => Promise<void>;
  buildDrafts: (
    payload: CanonicalPayload,
    recipients: string[],
    actorUri: string | null,
    owners: { replyOwner: string | null; quoteOwner: string | null; alertAccounts?: Set<string> }
  ) => { account: string; drafts: NotificationDraft[] }[];
  recordAlerts: (
    ctx: NotificationContext,
    params: CanonicalPayload,
    canonicalIntentId: string,
    actorUri: string | null,
    actorDid: string,
    already: Set<string>
  ) => Promise<void>;
  ingestDurable: (
    ctx: NotificationContext,
    params: CanonicalPayload,
    canonicalIntentId: string,
    kind: string
  ) => Promise<Record<string, unknown>>;
  buildBridgeActivity: (payload: CanonicalPayload, recipientWebId: string, actorUri: string) => LdObject;
  extractObjectId: (objectRef: unknown) => string | null;
  deliverToLocalInboxes: (
    ctx: NotificationContext,
    payload: CanonicalPayload,
    localRecipients: string[],
    actorUri: string
  ) => Promise<string[]>;
}

// ---------------------------------------------------------------------------
// Service definition
// ---------------------------------------------------------------------------

export const InternalBridgeCanonicalNotificationApiService = {
  name: 'internal-bridge-canonical-notification-api',

  dependencies: ['api', 'activitypub.actor', 'activitypub.inbox', 'internal-identity-projection'],

  settings: {
    auth: {
      bearerToken: process.env.ACTIVITYPODS_TOKEN || process.env.INTERNAL_API_TOKEN || process.env.SIDECAR_TOKEN || ''
    },
    routePath: '/api/internal/bridge',
    dedupeMaxEntries: Number(process.env.CANONICAL_NOTIFICATION_DEDUPE_MAX || 10000),
    baseUrl: (CONFIG.BASE_URL || process.env.SEMAPPS_HOME_URL || '').replace(/\/$/, '')
  },

  created(this: NotificationServiceThis) {
    // In-memory idempotency set. Capped at dedupeMaxEntries to prevent unbounded growth.
    this.processedIds = new Set();
    this.heldSince = new Map();
  },

  async started(this: NotificationServiceThis) {
    const bearerToken = this.settings.auth.bearerToken;

    if (!bearerToken) {
      this.logger.warn('[CanonicalNotificationApi] No internal bearer token configured; all requests will be rejected');
    }

    if (!this.settings.baseUrl) {
      this.logger.warn(
        '[CanonicalNotificationApi] BASE_URL / SEMAPPS_HOME_URL is not set; bridge activity IDs will be relative'
      );
    }

    await this.broker.call('api.addRoute', {
      route: {
        name: 'canonical-notification-internal',
        path: this.settings.routePath,
        authorization: false,
        authentication: false,
        bodyParsers: { json: { strict: false, limit: '256kb' } },
        onBeforeCall: (ctx: NotificationContext, route: unknown, req: RouteRequest) => {
          const authHeader = (req.headers.authorization || req.headers.Authorization || '').trim();
          const token = this.parseBearerToken(authHeader);
          if (!this.safeTokenEquals(bearerToken, token)) {
            throw new WebErrors.UnAuthorizedError(WebErrors.ERR_INVALID_TOKEN, null, 'Unauthorized');
          }
          // Prevent caching and information leakage
          ctx.meta.$responseHeaders = {
            ...(ctx.meta.$responseHeaders || {}),
            'Cache-Control': 'no-store',
            Pragma: 'no-cache',
            'X-Content-Type-Options': 'nosniff',
            'X-Frame-Options': 'DENY'
          };
        },
        aliases: {
          'POST /canonical-notification': 'internal-bridge-canonical-notification-api.ingest'
        }
      },
      toBottom: false
    });

    this.logger.info('[CanonicalNotificationApi] Internal routes registered under /api/internal/bridge');
  },

  actions: {
    ingest: {
      async handler(this: NotificationServiceThis, ctx: NotificationContext) {
        const params: CanonicalPayload = ctx.params || {};

        // --------------- Validate required fields ---------------
        const canonicalIntentId = String(params.canonicalIntentId || '').trim();
        if (!canonicalIntentId || canonicalIntentId.length > 512) {
          throw new MoleculerError('Missing or oversized canonicalIntentId', 400, 'INVALID_INPUT');
        }

        const kind = String(params.kind || '').trim();
        if (!VALID_KINDS.has(kind)) {
          throw new MoleculerError(
            `Invalid kind: "${kind}". Must be one of: ${[...VALID_KINDS].join(', ')}`,
            400,
            'INVALID_INPUT'
          );
        }

        const sourceProtocol = String(params.sourceProtocol || '').trim();
        if (!VALID_PROTOCOLS.has(sourceProtocol)) {
          throw new MoleculerError(
            `Invalid sourceProtocol: "${sourceProtocol}". Must be one of: ${[...VALID_PROTOCOLS].join(', ')}`,
            400,
            'INVALID_INPUT'
          );
        }

        if (!params.actor || typeof params.actor !== 'object' || Array.isArray(params.actor)) {
          throw new MoleculerError('Missing or invalid actor object', 400, 'INVALID_INPUT');
        }

        const createdAt = String(params.createdAt || '').trim();
        if (!createdAt || !this.isValidIso8601(createdAt)) {
          throw new MoleculerError('Missing or invalid createdAt (must be ISO 8601)', 400, 'INVALID_INPUT');
        }

        // --------------- Durable path: the Pod's notification record ---------------
        // With Postgres configured, the intent and its notifications are committed in one
        // transaction before the answer, so the sidecar commits its Redpanda offset only on a
        // durable receipt (its REQUIRE_CANONICAL_NOTIFICATION_PG_ACK), and a replay gets 409.
        const durable = await ctx.call<boolean>('notifications.isDurable', {}).catch(() => false);
        if (durable) {
          return this.ingestDurable(ctx, params, canonicalIntentId, kind);
        }

        // --------------- Idempotency check ---------------
        if (this.processedIds.has(canonicalIntentId)) {
          ctx.meta.$statusCode = 409;
          return { ok: true, duplicate: true };
        }

        // --------------- Ignore non-notification kinds early ---------------
        if (!NOTIFICATION_KINDS.has(kind)) {
          this.processedIds.add(canonicalIntentId);
          this.trimDedupeSet();
          ctx.meta.$statusCode = 202;
          return { ok: true, delivered: false, recipients: [], duplicate: false, reason: 'non-notification kind' };
        }

        // --------------- Resolve recipients and deliver ---------------
        let delivered = false;
        let deliveredRecipients: string[] = [];

        try {
          const actorUri = await this.resolveActorUri(ctx, params.actor);
          let localRecipients = await this.resolveLocalRecipients(ctx, params);
          const resolved = localRecipients.length;

          // ATProto blocks are mutual: nothing from an account a recipient blocked, or that blocked the
          // recipient, reaches them (replies, quotes, mentions, likes, reposts, follows, DMs).
          const actorDid = didOfActorRef(params.actor);
          if (actorDid && localRecipients.length > 0) {
            const allowed = await this.unblockedRecipients(actorDid, localRecipients);
            if (allowed.length < resolved) {
              this.logger.info('[CanonicalNotificationApi] Dropped an ATProto interaction across a block', {
                canonicalIntentId,
                kind,
                actorDid,
                dropped: resolved - allowed.length
              });
            }
            localRecipients = allowed;
          }

          if (localRecipients.length > 0 && actorUri) {
            deliveredRecipients = await this.deliverToLocalInboxes(ctx, params, localRecipients, actorUri);
            delivered = deliveredRecipients.length > 0;
          }
        } catch (err) {
          if ((err as ErrorLike | null | undefined)?.type === BLOCK_CHECK_HELD) throw err;
          // Log but don't fail — the sidecar treats non-2xx as an error and won't commit offset
          this.logger.error('[CanonicalNotificationApi] Delivery error', {
            canonicalIntentId,
            kind,
            error: (err as ErrorLike | null | undefined)?.message || String(err)
          });
        }

        // Mark as processed even if delivery partially failed, to prevent duplicate processing
        this.processedIds.add(canonicalIntentId);
        this.trimDedupeSet();

        this.logger.info('[CanonicalNotificationApi] Canonical notification processed', {
          canonicalIntentId,
          kind,
          sourceProtocol,
          delivered,
          recipientCount: deliveredRecipients.length
        });

        ctx.meta.$statusCode = 202;
        return {
          ok: true,
          delivered,
          recipients: deliveredRecipients,
          duplicate: false
        };
      }
    }
  },

  methods: {
    // ---------------------------------------------------------------------------
    // Auth helpers
    // ---------------------------------------------------------------------------

    parseBearerToken(authHeader: string) {
      if (!authHeader || typeof authHeader !== 'string') return null;
      // Case-insensitive Bearer scheme; single non-whitespace token value
      const match = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
      if (!match) return null;
      return match[1] as string;
    },

    safeTokenEquals(expected: string, provided: string | null) {
      if (!expected || !provided) return false;
      const exp = Buffer.from(String(expected), 'utf8');
      const got = Buffer.from(String(provided), 'utf8');
      // Use fixed-length comparison to avoid timing oracle; pad shorter buffer to equal length
      // then AND results to ensure both conditions must hold
      const maxLen = Math.max(exp.length, got.length);
      const expPadded = Buffer.alloc(maxLen, 0);
      const gotPadded = Buffer.alloc(maxLen, 0);
      exp.copy(expPadded);
      got.copy(gotPadded);
      const lengthMatch = exp.length === got.length;
      const contentMatch = crypto.timingSafeEqual(expPadded, gotPadded);
      return lengthMatch && contentMatch;
    },

    // ---------------------------------------------------------------------------
    // Validation helpers
    // ---------------------------------------------------------------------------

    isHttpUrl(value: unknown): value is string {
      if (!value || typeof value !== 'string') return false;
      if (value.length > MAX_URI_LENGTH) return false;
      const trimmed = value.trim();
      return trimmed.startsWith('http://') || trimmed.startsWith('https://');
    },

    isValidIso8601(value: unknown) {
      if (!value || typeof value !== 'string') return false;
      return !Number.isNaN(Date.parse(value));
    },

    // ---------------------------------------------------------------------------
    // Idempotency set management
    // ---------------------------------------------------------------------------

    trimDedupeSet(this: NotificationServiceThis) {
      const max = this.settings.dedupeMaxEntries;
      while (this.processedIds.size > max) {
        const oldest = this.processedIds.values().next().value as string;
        this.processedIds.delete(oldest);
      }
    },

    // ---------------------------------------------------------------------------
    // Actor URI resolution: ATProto actor → ActivityPub actor URI
    // ---------------------------------------------------------------------------

    async resolveActorUri(this: NotificationServiceThis, ctx: NotificationContext, actorRef: unknown) {
      if (!actorRef || typeof actorRef !== 'object') return null;

      // 1. Native AP actor – use directly
      const apUri = (actorRef as ActorRef).activityPubActorUri || (actorRef as ActorRef).webId;
      if (apUri && this.isHttpUrl(apUri)) return apUri.trim();

      // 2. Have a DID – look up projection
      const did = typeof (actorRef as ActorRef).did === 'string' ? ((actorRef as ActorRef).did as string).trim() : null;
      if (did) {
        try {
          const proj = await ctx.call<{ activityPubActorId?: string } | null | undefined>(
            'internal-identity-projection.getByDid',
            { atprotoDid: did }
          );
          if (proj?.activityPubActorId && this.isHttpUrl(proj.activityPubActorId)) {
            return proj.activityPubActorId;
          }
        } catch (err) {
          this.logger.debug('[CanonicalNotificationApi] Projection lookup by DID failed', {
            did,
            error: (err as ErrorLike | null | undefined)?.message
          });
        }
        // Fallback: canonical bsky.app profile URL for the DID (treated as remote AP actor)
        return `https://bsky.app/profile/${encodeURIComponent(did)}`;
      }

      // 3. Have a handle – look up projection
      const handle =
        typeof (actorRef as ActorRef).handle === 'string'
          ? ((actorRef as ActorRef).handle as string).trim().toLowerCase()
          : null;
      if (handle) {
        try {
          const proj = await ctx.call<{ activityPubActorId?: string } | null | undefined>(
            'internal-identity-projection.getByHandle',
            {
              atprotoHandle: handle
            }
          );
          if (proj?.activityPubActorId && this.isHttpUrl(proj.activityPubActorId)) {
            return proj.activityPubActorId;
          }
        } catch (err) {
          this.logger.debug('[CanonicalNotificationApi] Projection lookup by handle failed', {
            handle,
            error: (err as ErrorLike | null | undefined)?.message
          });
        }
        return `https://bsky.app/profile/${encodeURIComponent(handle)}`;
      }

      // 4. canonicalAccountId fallback – cannot map to AP URI without more info
      this.logger.warn('[CanonicalNotificationApi] Could not resolve actor URI – insufficient actor ref fields', {
        actorRef
      });
      return null;
    },

    // ---------------------------------------------------------------------------
    // Local recipient resolution (kind-specific)
    // ---------------------------------------------------------------------------

    async resolveLocalRecipients(this: NotificationServiceThis, ctx: NotificationContext, payload: CanonicalPayload) {
      const kind = payload.kind;
      const candidates = new Set<string>();

      try {
        if (kind === 'FollowAdd') {
          // subject is the CanonicalV1ActorRef of the person being followed
          const subjectRef = payload.subject;
          if (subjectRef && typeof subjectRef === 'object') {
            const subjectUri = (subjectRef as ActorRef).activityPubActorUri || (subjectRef as ActorRef).webId;
            if (subjectUri && this.isHttpUrl(subjectUri)) candidates.add(subjectUri.trim());
          } else if (typeof subjectRef === 'string' && this.isHttpUrl(subjectRef)) {
            // Backwards-compat: accept plain strings sent by older sidecar versions
            candidates.add(subjectRef.trim());
          }
        } else if (kind === 'ReactionAdd' || kind === 'ShareAdd') {
          // Notify the post owner: by the post's ActivityPub id, or by the DID in its AT URI.
          const ownerUri = await this.ownerOfRef(ctx, payload.object);
          if (ownerUri && this.isHttpUrl(ownerUri)) candidates.add(ownerUri.trim());
        } else if (kind === 'PostCreate') {
          // Notify each mentioned actor: an ActivityPub URI, or a DID (a Bluesky mention) mapped to its WebID.
          const mentions = payload.mentions;
          if (Array.isArray(mentions)) {
            for (const m of mentions.slice(0, MAX_DURABLE_RECIPIENTS)) {
              if (typeof m === 'string' && this.isHttpUrl(m) && m.length <= MAX_URI_LENGTH) {
                candidates.add(m.trim());
              } else if (typeof m === 'string' && /^did:[a-z0-9]+:[A-Za-z0-9._:%-]{1,256}$/.test(m)) {
                const webId = await this.resolveWebIdForDid(ctx, m);
                if (webId) candidates.add(webId);
              }
            }
          }
        } else if (kind === 'DirectMessage') {
          // Recipient is a CanonicalActorRef describing the intended receiver
          const recipientRef = payload.recipient;
          if (recipientRef && typeof recipientRef === 'object' && !Array.isArray(recipientRef)) {
            const recipientUri = (recipientRef as ActorRef).activityPubActorUri || (recipientRef as ActorRef).webId;
            if (recipientUri && typeof recipientUri === 'string' && this.isHttpUrl(recipientUri)) {
              candidates.add(recipientUri.trim());
            }
          }
        }
      } catch (err) {
        this.logger.warn('[CanonicalNotificationApi] resolveLocalRecipients error', {
          kind,
          error: (err as ErrorLike | null | undefined)?.message || String(err)
        });
      }

      const locals: string[] = [];
      for (const actorUri of candidates) {
        try {
          if (await isLocalAccount(ctx, actorUri, this.settings.baseUrl)) locals.push(actorUri);
        } catch (err) {
          this.logger.warn('[CanonicalNotificationApi] isLocal check failed', {
            actorUri,
            error: (err as ErrorLike | null | undefined)?.message || String(err)
          });
        }
      }

      return locals;
    },

    // ---------------------------------------------------------------------------
    // For ReactionAdd / ShareAdd: find post owner from object reference
    // ---------------------------------------------------------------------------

    async resolveObjectOwner(this: NotificationServiceThis, ctx: NotificationContext, objectRef: unknown) {
      if (!objectRef || typeof objectRef !== 'object') return null;

      const apId = (objectRef as ObjectRef).activityPubObjectId;
      if (!apId || !this.isHttpUrl(apId)) return null;

      try {
        const resource = await ctx.call<LdObject | null | undefined>('ldp.resource.get', {
          resourceUri: apId,
          accept: 'application/ld+json',
          webId: 'system'
        });
        if (!resource) return null;

        // Check common AP / JSON-LD attributedTo forms
        const attr =
          resource.attributedTo ||
          resource['as:attributedTo'] ||
          resource['https://www.w3.org/ns/activitystreams#attributedTo'];

        if (typeof attr === 'string' && this.isHttpUrl(attr)) return attr;
        if (attr && typeof attr === 'object') {
          const id = (attr as LdObject)['@id'] || (attr as LdObject).id;
          if (typeof id === 'string' && this.isHttpUrl(id)) return id;
        }
        // Array form
        if (Array.isArray(attr)) {
          for (const a of attr) {
            if (typeof a === 'string' && this.isHttpUrl(a)) return a;
            if (a && typeof a === 'object') {
              const id = (a as LdObject)['@id'] || (a as LdObject).id;
              if (typeof id === 'string' && this.isHttpUrl(id)) return id;
            }
          }
        }
      } catch (err) {
        this.logger.warn('[CanonicalNotificationApi] resolveObjectOwner failed', {
          apId,
          error: (err as ErrorLike | null | undefined)?.message || String(err)
        });
      }

      return null;
    },

    // ---------------------------------------------------------------------------
    // Bridge activity construction
    // ---------------------------------------------------------------------------

    buildBridgeActivity(
      this: NotificationServiceThis,
      payload: CanonicalPayload,
      recipientWebId: string,
      actorUri: string
    ) {
      const { canonicalIntentId, kind, createdAt, object } = payload;
      const baseUrl = this.settings.baseUrl || 'http://localhost:3000';

      // Activity ID contains '#' so activitypub.inbox.post takes the transient path:
      // it emits activitypub.collection.added (for websocket/push delivery) without
      // attempting ldp.remote.store on an unresolvable URL.
      const activityId = `${baseUrl}/_bridge/canonical/${encodeURIComponent(canonicalIntentId as string)}#event`;

      const base = {
        '@context': AS_CONTEXT,
        id: activityId,
        actor: actorUri,
        published: createdAt
      };

      switch (kind) {
        case 'FollowAdd':
          // Follow: actor follows the recipient (the subject)
          return {
            ...base,
            type: 'Follow',
            object: recipientWebId,
            to: [recipientWebId]
          };

        case 'ReactionAdd': {
          const objectId = this.extractObjectId(object);
          return {
            ...base,
            type: 'Like',
            object: objectId || recipientWebId,
            to: [recipientWebId]
          };
        }

        case 'ShareAdd': {
          const objectId = this.extractObjectId(object);
          return {
            ...base,
            type: 'Announce',
            object: objectId || recipientWebId,
            to: [recipientWebId]
          };
        }

        case 'PostCreate': {
          const content =
            (payload.content && typeof payload.content === 'object'
              ? payload.content.text || payload.content.html || ''
              : '') || '';
          const noteId = `${baseUrl}/_bridge/canonical/${encodeURIComponent(canonicalIntentId as string)}#note`;
          const mentions = Array.isArray(payload.mentions)
            ? payload.mentions.filter(m => typeof m === 'string' && this.isHttpUrl(m))
            : [];
          return {
            ...base,
            type: 'Create',
            to: mentions.length > 0 ? mentions : [recipientWebId],
            object: {
              '@context': AS_CONTEXT,
              type: 'Note',
              id: noteId,
              attributedTo: actorUri,
              content: content.length > 8192 ? content.slice(0, 8192) : content,
              to: mentions.length > 0 ? mentions : [recipientWebId],
              tag: mentions.map(href => ({ type: 'Mention', href }))
            }
          };
        }

        case 'DirectMessage': {
          const text = typeof payload.text === 'string' ? payload.text : '';
          const noteId = `${baseUrl}/_bridge/canonical/${encodeURIComponent(canonicalIntentId as string)}#note`;
          return {
            ...base,
            type: 'Create',
            to: [recipientWebId],
            cc: [],
            object: {
              '@context': AS_CONTEXT,
              id: noteId,
              type: 'Note',
              attributedTo: actorUri,
              to: [recipientWebId],
              cc: [],
              content: text.length > 8192 ? text.slice(0, 8192) : text,
              published: createdAt
            }
          };
        }

        default:
          // Non-delivery kind — should not reach here after NOTIFICATION_KINDS gate
          return { ...base, type: 'Note', name: `Bridge notification: ${kind}` };
      }
    },

    extractObjectId(this: NotificationServiceThis, objectRef: unknown) {
      if (!objectRef || typeof objectRef !== 'object') return null;
      const id = (objectRef as ObjectRef).activityPubObjectId || (objectRef as ObjectRef).canonicalUrl;
      return id && this.isHttpUrl(id) ? id : null;
    },

    // ---------------------------------------------------------------------------
    // Durable notification record
    // ---------------------------------------------------------------------------

    /**
     * The recipients with no block between them and the ATProto account, either way. Throws a 503 while the blocks
     * of one can't be read, for BLOCK_CHECK_HOLD_MS per recipient; then leaves that recipient out.
     */
    async unblockedRecipients(this: NotificationServiceThis, did: string, recipients: string[]) {
      const { allowed, blocked, unknown } = await splitAtprotoRecipients(this.broker, this.logger, { did, recipients });
      for (const owner of [...allowed, ...blocked]) this.heldSince.delete(owner);
      const now = Date.now();
      for (const owner of unknown) if (!this.heldSince.has(owner)) this.heldSince.set(owner, now);
      while (this.heldSince.size > MAX_HELD_OWNERS) this.heldSince.delete(this.heldSince.keys().next().value!);
      if (unknown.some(owner => now - (this.heldSince.get(owner) ?? now) < BLOCK_CHECK_HOLD_MS)) {
        throw new MoleculerError('Blocks could not be read, try again later', 503, BLOCK_CHECK_HELD);
      }
      if (unknown.length > 0) {
        this.logger.warn('[CanonicalNotificationApi] Left out recipients whose blocks cannot be read', {
          actorDid: did,
          recipients: unknown.length
        });
      }
      return allowed;
    },

    async ingestDurable(
      this: NotificationServiceThis,
      ctx: NotificationContext,
      params: CanonicalPayload,
      canonicalIntentId: string,
      kind: string
    ) {
      const receipt = (duplicate: boolean, queuedRecipients: number) => {
        ctx.meta.$statusCode = duplicate ? 409 : 202;
        return {
          ok: true,
          durable: true,
          canonicalIntentId,
          duplicate,
          delivered: false,
          queuedRecipients: Math.min(MAX_DURABLE_RECIPIENTS, Math.max(0, queuedRecipients))
        };
      };

      void this.countTies(ctx, params, canonicalIntentId, kind).catch(err =>
        this.logger.warn('[CanonicalNotificationApi] Interactions not counted for Stories', {
          canonicalIntentId,
          error: (err as ErrorLike | null | undefined)?.message
        })
      );

      // ActivityPub-origin intents are our own users' posts, mirrored to ATProto. Their local
      // recipients already got the real activity in their inbox, and the inbox writer recorded it;
      // a second notification from here would be a duplicate.
      if (params.sourceProtocol !== 'atproto' || !NOTIFICATION_KINDS.has(kind)) return receipt(false, 0);

      const actorUri = await this.resolveActorUri(ctx, params.actor);
      let recipients = await this.resolveLocalRecipients(ctx, params);
      const replyOwner = kind === 'PostCreate' ? await this.ownerOfRef(ctx, params.inReplyTo) : null;
      const quoteOwner = kind === 'PostCreate' ? await this.ownerOfRef(ctx, params.quoteOf) : null;
      for (const owner of [replyOwner, quoteOwner]) {
        if (owner && !recipients.includes(owner)) recipients.push(owner);
      }
      const actorDid = didOfActorRef(params.actor);
      if (actorDid && recipients.length > 0) {
        // Throws (503) while a recipient's blocks can't be read, as a failure to record does.
        recipients = await this.unblockedRecipients(actorDid, recipients);
      }
      // Never notify someone about their own action.
      recipients = recipients.filter(r => r !== actorUri).slice(0, MAX_DURABLE_RECIPIENTS);

      const perAccount = this.buildDrafts(params, recipients, actorUri, { replyOwner, quoteOwner });
      // A failure here throws (503): the sidecar keeps its offset and retries.
      const { duplicate, recipients: recorded } = await ctx.call<{ duplicate: boolean; recipients: number }>(
        'notifications.recordIntent',
        { intentId: canonicalIntentId, perAccount }
      );
      // A new post from someone local accounts get alerts from (Bluesky's activity subscriptions): kept apart
      // from the receipt, which counts mentions only; a redelivery writes nothing twice.
      if (kind === 'PostCreate' && actorDid) {
        await this.recordAlerts(ctx, params, canonicalIntentId, actorUri, actorDid, new Set(recipients)).catch(err =>
          this.logger.warn('[CanonicalNotificationApi] Account alerts not recorded', {
            canonicalIntentId,
            error: (err as ErrorLike | null | undefined)?.message
          })
        );
      }
      if (duplicate) return receipt(true, recorded);

      // Apps subscribed to the inbox through Solid webhooks still get the stand-in activity, as before.
      if (actorUri && perAccount.length > 0) {
        await this.deliverToLocalInboxes(
          ctx,
          params,
          perAccount.map(p => p.account),
          actorUri
        ).catch(err =>
          this.logger.warn('[CanonicalNotificationApi] Stand-in inbox delivery failed after the record', {
            canonicalIntentId,
            error: (err as ErrorLike | null | undefined)?.message
          })
        );
      }
      return receipt(false, perAccount.length);
    },

    /**
     * What an account here did to someone who isn't here counts for how close they are, for the people in its Stories
     * (utils/ties-store.mts). Someone here gets a notification of it, which counts by itself.
     */
    async countTies(
      this: NotificationServiceThis,
      ctx: NotificationContext,
      params: CanonicalPayload,
      intentId: string,
      kind: string
    ) {
      const did = didOfActorRef(params.actor);
      const known = (params.actor as ActorRef | null | undefined)?.activityPubActorUri;
      const account = known && this.isHttpUrl(known) ? known : did && (await this.resolveWebIdForDid(ctx, did));
      if (!account || !(await isLocalAccount(ctx, account, this.settings.baseUrl))) return;

      const ties = new Map<string, NotificationKind>();
      const add = (person: unknown, tie: NotificationKind) => {
        if (typeof person !== 'string' || person.length > MAX_URI_LENGTH || ties.has(person)) return;
        if (alertDid(person) || (this.isHttpUrl(person) && !person.startsWith(`${this.settings.baseUrl}/`))) {
          ties.set(person, tie);
        }
      };
      /** The post's owner, by whichever network it is on. */
      const addOwner = async (ref: unknown, tie: NotificationKind) => {
        const { atUri } = (ref && typeof ref === 'object' ? ref : {}) as ObjectRef;
        const owner = typeof atUri === 'string' ? /^at:\/\/(did:[^/]+)\//u.exec(atUri)?.[1] : undefined;
        add(owner ?? (await this.resolveObjectOwner(ctx, ref)), tie);
      };
      if (kind === 'ReactionAdd') await addOwner(params.object, 'favourite');
      else if (kind === 'ShareAdd') await addOwner(params.object, 'reblog');
      else if (kind === 'PostCreate') {
        await addOwner(params.inReplyTo, 'reply');
        await addOwner(params.quoteOf, 'quote');
        for (const person of (Array.isArray(params.mentions) ? params.mentions : []).slice(0, MAX_TIED_MENTIONS)) {
          add(person, 'mention');
        }
      }
      const elsewhere: { person: string; kind: NotificationKind }[] = [];
      for (const [person, tie] of ties) {
        // An account here is known by its address; its notification counts.
        if (alertDid(person) && (await this.resolveWebIdForDid(ctx, person))) continue;
        elsewhere.push({ person, kind: tie });
      }
      if (elsewhere.length > 0) await ctx.call('notifications.countTies', { intentId, account, ties: elsewhere });
    },

    /** Writes `status` rows for the local accounts that get alerts from this post's author and may. */
    async recordAlerts(
      this: NotificationServiceThis,
      ctx: NotificationContext,
      params: CanonicalPayload,
      canonicalIntentId: string,
      actorUri: string | null,
      actorDid: string,
      already: Set<string>
    ) {
      const isReply = !!params.inReplyTo && typeof params.inReplyTo === 'object';
      const accounts = await ctx.call<string[]>('notifications.alertRecipients', { did: actorDid, actorUri, isReply });
      let extra = (Array.isArray(accounts) ? accounts : []).filter(a => !already.has(a) && a !== actorUri);
      if (extra.length === 0) return;
      const { allowed } = await splitAtprotoRecipients(this.broker, this.logger, { did: actorDid, recipients: extra });
      extra = allowed;
      if (extra.length === 0) return;
      const perAccount = this.buildDrafts(params, extra, actorUri, {
        replyOwner: null,
        quoteOwner: null,
        alertAccounts: new Set(extra)
      });
      await ctx.call('notifications.recordIntent', { intentId: `${canonicalIntentId}:alerts`, perAccount });
    },

    buildDrafts(
      this: NotificationServiceThis,
      payload: CanonicalPayload,
      recipients: string[],
      actorUri: string | null,
      owners: { replyOwner: string | null; quoteOwner: string | null; alertAccounts?: Set<string> }
    ) {
      const kind = String(payload.kind);
      const createdAt = new Date(String(payload.createdAt)).toISOString();
      const actor = (payload.actor && typeof payload.actor === 'object' ? payload.actor : {}) as ActorRef;
      const object = (payload.object && typeof payload.object === 'object' ? payload.object : {}) as ObjectRef;
      const objectUri = this.extractObjectId(payload.object);
      const atUri = typeof object.atUri === 'string' && object.atUri.startsWith('at://') ? object.atUri : null;
      const dedupeKey = `intent:${String(payload.canonicalIntentId)}`;
      const text =
        payload.content && typeof payload.content === 'object'
          ? payload.content.text || payload.content.html || ''
          : typeof payload.text === 'string'
            ? payload.text
            : '';
      const base = {
        protocol: 'atproto' as const,
        actorUri,
        actorDid: typeof actor.did === 'string' ? actor.did : null,
        actorHandle: typeof actor.handle === 'string' ? actor.handle : null,
        // The record behind it, so Bluesky apps can be given this notification (notifications.atprotoList).
        activityUri: atRecordUri(payload.sourceEventId),
        dedupeKey,
        createdAt
      };

      return recipients.map(account => {
        let draftKind: NotificationKind;
        let subjectUri: string | null = null;
        let subjectAtUri: string | null = null;
        let statusUri: string | null = null;
        let excerpt: string | null = null;
        if (kind === 'ReactionAdd' || kind === 'ShareAdd') {
          draftKind = kind === 'ReactionAdd' ? 'favourite' : 'reblog';
          subjectUri = objectUri;
          subjectAtUri = atUri;
        } else if (kind === 'FollowAdd') {
          draftKind = 'follow';
        } else if (kind === 'DirectMessage') {
          draftKind = 'direct';
          statusUri = objectUri ?? atUri;
          excerpt = excerptOf(text);
        } else {
          statusUri = objectUri ?? atUri;
          excerpt = excerptOf(text);
          if (owners.replyOwner === account) {
            draftKind = 'reply';
            const ref = payload.inReplyTo as ObjectRef | undefined;
            subjectUri = this.extractObjectId(ref) ?? null;
            subjectAtUri = typeof ref?.atUri === 'string' ? ref.atUri : null;
          } else if (owners.quoteOwner === account) {
            draftKind = 'quote';
            const ref = payload.quoteOf as ObjectRef | undefined;
            subjectUri = this.extractObjectId(ref) ?? null;
            subjectAtUri = typeof ref?.atUri === 'string' ? ref.atUri : null;
          } else {
            draftKind = owners.alertAccounts?.has(account) ? 'status' : 'mention';
          }
        }
        const draft: NotificationDraft = {
          ...base,
          kind: draftKind,
          subjectUri,
          subjectAtUri,
          statusUri,
          excerpt,
          groupKey: groupKeyFor(draftKind, subjectUri ?? subjectAtUri, createdAt, dedupeKey)
        };
        return { account, drafts: [draft] };
      });
    },

    /** The local owner of a post reference: its ActivityPub id when stored here, else its AT URI's DID. */
    async ownerOfRef(this: NotificationServiceThis, ctx: NotificationContext, objectRef: unknown) {
      if (!objectRef || typeof objectRef !== 'object') return null;
      const ref = objectRef as ObjectRef;
      let owner: string | null = null;
      if (ref.activityPubObjectId && this.isHttpUrl(ref.activityPubObjectId)) {
        owner = await this.resolveObjectOwner(ctx, ref);
      }
      if (!owner && typeof ref.atUri === 'string') {
        const did = /^at:\/\/(did:[a-z0-9]+:[A-Za-z0-9._:%-]+)\//.exec(ref.atUri)?.[1];
        if (did) owner = await this.resolveWebIdForDid(ctx, did);
      }
      if (!owner) return null;
      return (await isLocalAccount(ctx, owner, this.settings.baseUrl)) ? owner : null;
    },

    async resolveWebIdForDid(this: NotificationServiceThis, ctx: NotificationContext, did: string) {
      try {
        const proj = await ctx.call<{ webId?: string; activityPubActorId?: string } | null | undefined>(
          'internal-identity-projection.getByDid',
          { atprotoDid: did }
        );
        const uri = proj?.webId || proj?.activityPubActorId;
        return uri && this.isHttpUrl(uri) ? uri : null;
      } catch {
        return null;
      }
    },

    // ---------------------------------------------------------------------------
    // Inbox delivery
    // ---------------------------------------------------------------------------

    async deliverToLocalInboxes(
      this: NotificationServiceThis,
      ctx: NotificationContext,
      payload: CanonicalPayload,
      localRecipients: string[],
      actorUri: string
    ) {
      const delivered: string[] = [];

      for (const recipientWebId of localRecipients) {
        try {
          // Get local actor document to find their inbox URI
          const actorDoc = await ctx.call<{ inbox?: string } | null | undefined>('activitypub.actor.get', {
            actorUri: recipientWebId,
            webId: 'system'
          });

          if (!actorDoc) {
            this.logger.warn('[CanonicalNotificationApi] Local actor not found', { recipientWebId });
            continue;
          }

          const inboxUri = actorDoc.inbox;
          if (!inboxUri || !this.isHttpUrl(inboxUri)) {
            this.logger.warn('[CanonicalNotificationApi] Local actor has no resolvable inbox', {
              recipientWebId,
              inbox: inboxUri
            });
            continue;
          }

          const activity = this.buildBridgeActivity(payload, recipientWebId, actorUri);

          // Post to inbox. meta.webId = actorUri ensures the actor check in inbox.post passes.
          // skipSignatureValidation is safe here because this is an internal API call
          // from a trusted bridge service that has already authenticated with the bearer token.
          await ctx.call(
            'activitypub.inbox.post',
            { collectionUri: inboxUri, ...activity },
            { meta: { webId: actorUri, skipSignatureValidation: true } }
          );

          delivered.push(recipientWebId);

          this.logger.debug('[CanonicalNotificationApi] Delivered bridge activity to inbox', {
            recipientWebId,
            inboxUri,
            kind: payload.kind,
            actorUri
          });
        } catch (err) {
          this.logger.error('[CanonicalNotificationApi] Failed to deliver to inbox', {
            recipientWebId,
            kind: payload.kind,
            error: (err as ErrorLike | null | undefined)?.message || String(err),
            code: (err as ErrorLike | null | undefined)?.code,
            type: (err as ErrorLike | null | undefined)?.type
          });
          // Continue to next recipient; partial delivery is better than none
        }
      }

      return delivered;
    }
  }
};

// Moleculer's service loader reads the default export.
export default InternalBridgeCanonicalNotificationApiService;
