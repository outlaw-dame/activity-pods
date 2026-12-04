'use strict';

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
//  - POST /api/internal/atproto-blocks/notify: the sidecar's notice of a block record change.
//
// On by default; POD_BLOCK_ENFORCEMENT=false turns enforcement, record writes and linking off. Fails open: when
// a check cannot run, the interaction goes through and a warning is logged.
const crypto = require('crypto');
const { Errors: WebErrors } = require('moleculer-web');
const { getDatasetFromUri } = require('@semapps/ldp');
const { MIME_TYPES } = require('@semapps/mime-types');
const { sanitizeSparqlQuery } = require('@semapps/triplestore');
const { errorMessage, idOf, isEnabled, isHttpUri } = require('../lib/block-enforcement');
const {
  INVALIDATE_EVENT,
  isAtprotoProtocol,
  isDid,
  normalizeAtSubject,
  protocolFamily
} = require('../lib/atproto-block-enforcement');

const ACCOUNT_HANDLE_RE = /^@?([^@\s/]+)@([^@\s/]+\.[^@\s/]+)$/u;
const DEFAULT_CACHE_TTL_MS = 60 * 1000;
const DEFAULT_LINK_CACHE_TTL_MS = 10 * 60 * 1000;
const CACHE_MAX_OWNERS = 5000;
const CACHE_MAX_DIDS_PER_OWNER = 2000;
const LINK_CACHE_MAX = 5000;
const NOTIFY_EVENTS = new Set(['block.created', 'block.deleted']);

function positiveInteger(raw, fallback) {
  return /^[1-9]\d*$/u.test(String(raw || '')) ? Number(raw) : fallback;
}

function toStringList(value) {
  const list = Array.isArray(value) ? value : [value];
  return list
    .map(entry => (typeof entry === 'string' ? entry : idOf(entry)))
    .filter(entry => typeof entry === 'string' && entry.length > 0);
}

class SidecarError extends Error {
  constructor(status, code, message) {
    super(message);
    this.name = 'SidecarError';
    this.status = status;
    this.code = code;
  }
}

module.exports = {
  name: 'atproto.block-enforcement',
  settings: {
    sidecarBaseUrl: (
      process.env.ATPROTO_BLOCKS_SIDECAR_URL ||
      process.env.MRF_ADMIN_BASE_URL ||
      process.env.SIDECAR_WEBHOOK_URL ||
      'http://fedify-sidecar:8080'
    ).replace(/\/$/u, ''),
    token: process.env.ACTIVITYPODS_TOKEN || process.env.INTERNAL_API_TOKEN || process.env.SIDECAR_TOKEN || '',
    timeoutMs: positiveInteger(process.env.ATPROTO_BLOCKS_TIMEOUT_MS, 5000),
    cacheTtlMs: positiveInteger(process.env.POD_BLOCK_ENFORCEMENT_CACHE_TTL_MS, DEFAULT_CACHE_TTL_MS),
    linkCacheTtlMs: DEFAULT_LINK_CACHE_TTL_MS,
    routePath: '/api/internal/atproto-blocks'
  },
  created() {
    // ownerUri -> Map(did -> { value, expiresAt })
    this.relationCache = new Map();
    this.relationCacheGeneration = 0;
    // `${family}:${subject}` -> { value, expiresAt }
    this.linkCache = new Map();
    this.fetchImpl = (...args) => fetch(...args);
  },
  dependencies: ['api'],
  async started() {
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
        onBeforeCall: (ctx, route, req) => {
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
  },
  actions: {
    relationship: {
      visibility: 'public',
      params: {
        ownerUri: { type: 'string', min: 1 },
        did: { type: 'string', min: 1 },
        fresh: { type: 'boolean', optional: true }
      },
      async handler(ctx) {
        const { ownerUri, did, fresh } = ctx.params;
        return this.relationshipOf(ctx, ownerUri, did, { fresh: fresh === true });
      }
    },
    filterRecipients: {
      visibility: 'public',
      params: {
        did: { type: 'string', min: 1 },
        recipients: { type: 'array', items: 'string' }
      },
      async handler(ctx) {
        const { did, recipients } = ctx.params;
        const blocked = [];
        for (const ownerUri of [...new Set(recipients)]) {
          try {
            const relationship = await this.relationshipOf(ctx, ownerUri, did);
            if (relationship.blocking || relationship.blockedBy) blocked.push(ownerUri);
          } catch (error) {
            // Fail open for this recipient.
            this.logger.warn('[atproto-block-enforcement] block check failed, delivering normally', {
              ownerUri,
              did,
              error: errorMessage(error)
            });
          }
        }
        return { blocked };
      }
    },
    blockFromSettings: {
      visibility: 'public',
      params: {
        ownerUri: { type: 'string', min: 1 },
        subjectCanonicalId: { type: 'string', min: 1 },
        subjectProtocol: { type: 'string', optional: true }
      },
      async handler(ctx) {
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
      async handler(ctx) {
        return this.unblockFromSettingsEntry(ctx, ctx.params);
      }
    },
    describeSubject: {
      visibility: 'public',
      params: { subject: { type: 'string', min: 1 } },
      async handler(ctx) {
        return this.sidecarRequest('POST', '/api/internal/atproto/identity/describe', {
          subject: normalizeAtSubject(ctx.params.subject)
        });
      }
    },
    listRepoBlocks: {
      visibility: 'public',
      params: { ownerUri: { type: 'string', min: 1 } },
      async handler(ctx) {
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
        fresh: { type: 'boolean', optional: true }
      },
      async handler(ctx) {
        return this.findLinkedSubject(ctx, ctx.params);
      }
    },
    invalidate: {
      visibility: 'public',
      params: { ownerUri: { type: 'string', min: 1 } },
      async handler(ctx) {
        await this.invalidateOwner(ctx, ctx.params.ownerUri);
      }
    },
    receiveNotification: {
      async handler(ctx) {
        return this.receiveNotification(ctx, ctx.params || {});
      }
    }
  },
  events: {
    [INVALIDATE_EVENT](ctx) {
      const ownerUri = ctx.params && ctx.params.ownerUri;
      if (typeof ownerUri === 'string') this.dropCachedOwner(ownerUri);
    }
  },
  methods: {
    parseBearerToken(authHeader) {
      const match = /^Bearer\s+(\S+)$/iu.exec(String(authHeader || '').trim());
      return match ? match[1] : null;
    },
    safeTokenEquals(expected, provided) {
      if (!expected || !provided) return false;
      const a = Buffer.from(String(expected), 'utf8');
      const b = Buffer.from(String(provided), 'utf8');
      return a.length === b.length && crypto.timingSafeEqual(a, b);
    },

    // ----------------------------------------------------------------------------------------------- sidecar

    async sidecarRequest(method, path, body) {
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
      let payload = {};
      try {
        payload = text ? JSON.parse(text) : {};
      } catch {
        payload = {};
      }
      if (!response.ok) {
        throw new SidecarError(
          response.status,
          payload.error || 'SidecarError',
          payload.message || `The sidecar answered ${response.status}`
        );
      }
      return payload;
    },

    // ------------------------------------------------------------------------------------------ relationships

    cacheGet(ownerUri, did) {
      const byDid = this.relationCache.get(ownerUri);
      const entry = byDid && byDid.get(did);
      if (!entry) return undefined;
      if (entry.expiresAt <= Date.now()) {
        byDid.delete(did);
        return undefined;
      }
      return entry.value;
    },
    cacheSet(ownerUri, did, value) {
      let byDid = this.relationCache.get(ownerUri);
      if (!byDid) {
        if (this.relationCache.size >= CACHE_MAX_OWNERS) {
          this.relationCache.delete(this.relationCache.keys().next().value);
        }
        byDid = new Map();
        this.relationCache.set(ownerUri, byDid);
      }
      if (byDid.size >= CACHE_MAX_DIDS_PER_OWNER) byDid.delete(byDid.keys().next().value);
      byDid.set(did, { value, expiresAt: Date.now() + this.settings.cacheTtlMs });
    },
    dropCachedOwner(ownerUri) {
      this.relationCacheGeneration += 1;
      this.relationCache.delete(ownerUri);
    },
    async invalidateOwner(ctx, ownerUri) {
      if (typeof ownerUri !== 'string') return;
      this.dropCachedOwner(ownerUri);
      await ctx.broadcast(INVALIDATE_EVENT, { ownerUri });
    },

    /** Is there an ATProto entry for this DID in the owner's Settings "blocks" list? One ASK in the owner's pod. */
    async settingsListsDid(ctx, ownerUri, did) {
      const base = new URL(ownerUri);
      base.hash = '';
      const dataContainer = `${base.toString().replace(/\/?$/u, '/')}data/`;
      const result = await ctx.call('triplestore.query', {
        query: sanitizeSparqlQuery`
          PREFIX apods: <https://activitypods.org/ns/core#>
          ASK WHERE {
            ?entry a apods:Block ;
                   apods:subjectProtocol ?protocol .
            { ?entry apods:subjectDid ?subject } UNION { ?entry apods:subjectCanonicalId ?subject }
            FILTER(STRSTARTS(STR(?entry), "${dataContainer}"))
            FILTER(LCASE(STR(?protocol)) IN ("atproto", "at"))
            FILTER(STR(?subject) = "${did}" || STR(?subject) = "at://${did}")
          }
        `,
        accept: MIME_TYPES.JSON,
        dataset: getDatasetFromUri(ownerUri),
        webId: 'system'
      });
      return result === true || result === 'true' || result?.boolean === true;
    },

    /**
     * { blocking, blockedBy } between the local owner and a DID. Throws only when nothing could be checked (the
     * caller fails open); a partial answer (Settings only, the sidecar unreachable) is used but not cached.
     */
    async relationshipOf(ctx, ownerUri, did, { fresh = false } = {}) {
      const none = { blocking: false, blockedBy: false };
      if (!isHttpUri(ownerUri) || !isDid(did)) return none;
      if (!fresh) {
        const cached = this.cacheGet(ownerUri, did);
        if (cached !== undefined) return cached;
      }
      const generation = this.relationCacheGeneration;

      let listed = false;
      let listedKnown = false;
      let remote = null;
      let failure = null;
      try {
        listed = await this.settingsListsDid(ctx, ownerUri, did);
        listedKnown = true;
      } catch (error) {
        failure = error;
      }
      try {
        const answer = await this.sidecarRequest('POST', '/api/internal/atproto/blocks/relationships', {
          canonicalAccountId: ownerUri,
          dids: [did]
        });
        remote = (answer.relationships && answer.relationships[did]) || none;
      } catch (error) {
        // An owner with no ATProto account has no ATProto blocks but their Settings entries.
        if (error && error.status === 404 && error.code === 'AccountNotFound') remote = none;
        else failure = error;
      }
      if (!remote && !listedKnown) throw failure;

      const value = {
        blocking: listed || Boolean(remote && remote.blocking),
        blockedBy: Boolean(remote && remote.blockedBy)
      };
      if (remote && listedKnown && generation === this.relationCacheGeneration) this.cacheSet(ownerUri, did, value);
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

    async blockFromSettingsEntry(ctx, { ownerUri, subjectCanonicalId, subjectProtocol }) {
      if (!isEnabled()) return { written: false, reason: 'disabled' };
      if (!isAtprotoProtocol(subjectProtocol)) return { written: false, reason: 'not-atproto' };
      const subject = normalizeAtSubject(subjectCanonicalId);
      if (!subject) return { written: false, reason: 'unresolved' };
      const result = await this.sidecarRequest('POST', '/api/internal/atproto/blocks', {
        canonicalAccountId: ownerUri,
        subject
      });
      await this.invalidateOwner(ctx, ownerUri);
      return {
        written: result.created === true,
        reason: result.created === true ? undefined : 'already-blocked',
        subjectDid: result.subjectDid,
        uri: result.uri || null
      };
    },

    async unblockFromSettingsEntry(ctx, { ownerUri, subjectCanonicalId, subjectProtocol }) {
      if (!isEnabled()) return { deleted: 0, reason: 'disabled' };
      if (!isAtprotoProtocol(subjectProtocol)) return { deleted: 0, reason: 'not-atproto' };
      const subject = normalizeAtSubject(subjectCanonicalId);
      if (!subject) return { deleted: 0, reason: 'unresolved' };
      const result = await this.sidecarRequest('POST', '/api/internal/atproto/blocks/remove', {
        canonicalAccountId: ownerUri,
        subject
      });
      await this.invalidateOwner(ctx, ownerUri);
      return { deleted: Number(result.deleted) || 0, subjectDid: result.subjectDid };
    },

    // ------------------------------------------------------------------------------------------------ linking

    async resolveActorUri(ctx, subject) {
      const value = String(subject || '').trim();
      if (isHttpUri(value)) return value;
      const handle = ACCOUNT_HANDLE_RE.exec(value);
      if (!handle) return null;
      const resolved = await ctx.call('webfinger.getRemoteUri', { account: `${handle[1]}@${handle[2]}` });
      return isHttpUri(resolved) ? resolved : null;
    },

    async fetchActor(ctx, actorUri) {
      try {
        const actor = await ctx.call(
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
    async actorClaimsDid(ctx, actorUri, did) {
      const actor = await this.fetchActor(ctx, actorUri);
      if (!actor || idOf(actor) !== actorUri) return false;
      return toStringList(actor.alsoKnownAs).includes(`at://${did}`);
    },

    linkCacheGet(key) {
      const entry = this.linkCache.get(key);
      if (!entry) return undefined;
      if (entry.expiresAt <= Date.now()) {
        this.linkCache.delete(key);
        return undefined;
      }
      return entry.value;
    },
    linkCacheSet(key, value) {
      if (this.linkCache.size >= LINK_CACHE_MAX) this.linkCache.delete(this.linkCache.keys().next().value);
      this.linkCache.set(key, { value, expiresAt: Date.now() + this.settings.linkCacheTtlMs });
    },

    /**
     * The same person's account on the other protocol, or null. Mutual claims only: the ActivityPub actor's
     * alsoKnownAs must list at://<did> AND the DID document's alsoKnownAs must list the actor URL. A one-sided
     * claim never links (anyone can claim to be someone else). Cached; `fresh` checks again.
     */
    async findLinkedSubject(ctx, { subjectCanonicalId, subjectProtocol, fresh = false }) {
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

      let link = null;
      if (family === 'ap') {
        const actorUri = await this.resolveActorUri(ctx, subject);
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
            if (described && described.did === did && toStringList(described.alsoKnownAs).includes(actorUri)) {
              link = { protocol: 'atproto', subjectCanonicalId: did, did, actorUri };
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

    async receiveNotification(ctx, params) {
      const { event, blockerDid, subjectDid, blockerCanonicalAccountId, subjectCanonicalAccountId } = params;
      if (!NOTIFY_EVENTS.has(event) || !isDid(blockerDid) || !isDid(subjectDid)) {
        ctx.meta.$statusCode = 400;
        return { error: 'invalid_request', message: 'event, blockerDid and subjectDid are required' };
      }
      const owners = [blockerCanonicalAccountId, subjectCanonicalAccountId].filter(isHttpUri);
      for (const ownerUri of owners) {
        await this.invalidateOwner(ctx, ownerUri).catch(error => {
          this.logger.warn('[atproto-block-enforcement] could not drop cached block state', {
            ownerUri,
            error: errorMessage(error)
          });
        });
      }
      // A block record in one of our users' own repos (for instance written by an ATProto app): the Settings
      // list follows it.
      let settings = null;
      if (isHttpUri(blockerCanonicalAccountId)) {
        try {
          settings = await ctx.call('user-settings-api.applyRepoBlockChange', {
            webId: blockerCanonicalAccountId,
            did: subjectDid,
            change: event === 'block.created' ? 'created' : 'deleted'
          });
        } catch (error) {
          this.logger.warn('[atproto-block-enforcement] could not update Settings from a repo block change', {
            ownerUri: blockerCanonicalAccountId,
            subjectDid,
            error: errorMessage(error)
          });
        }
      }
      ctx.meta.$statusCode = 202;
      return { ok: true, settings };
    }
  }
};
