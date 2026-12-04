'use strict';

// Pod-side block enforcement. A block used to be recorded only: activitypub.blocked adds the owner's Block
// activities to the FEP-c648 blocked collection, and nothing else happened. This service makes it bite:
//
//  - When the owner blocks an actor (any Block through the owner's outbox), the actor is removed from the
//    owner's followers, and if the owner follows the actor (or has a Follow pending), that Follow is undone
//    with an Undo(Follow) through the outbox (Mastodon semantics: a block breaks both directions).
//    Undo(Block) restores nothing.
//  - isBlocked / filterRecipients: one indexed ASK per (owner, actor), cached for a short while and
//    dropped as soon as the owner blocks or unblocks (broadcast to every node). middlewares/block-enforcement.js
//    uses it to drop inbound activities from blocked actors on every path that stores an activity for a
//    recipient, and to answer signed GETs from them with a 404.
//  - rejectFollow: a Follow from a blocked actor is answered with a Reject (Mastodon does the same).
//  - blockFromSettings / unblockFromSettings: an ActivityPub entry added to (removed from) the dashboard
//    "blocks" list sends the Block (its Undo) through the owner's outbox, so all of the above runs.
//
// On by default; POD_BLOCK_ENFORCEMENT=false turns it all off (the blocked collection is still recorded).
const { ActivitiesHandlerMixin, ACTIVITY_TYPES } = require('@semapps/activitypub');
const { getDatasetFromUri } = require('@semapps/ldp');
const { MIME_TYPES } = require('@semapps/mime-types');
const { sanitizeSparqlQuery } = require('@semapps/triplestore');
const { INVALIDATE_EVENT, errorMessage, hasType, idOf, isEnabled, isHttpUri } = require('../lib/block-enforcement');

const AS_CONTEXT = 'https://www.w3.org/ns/activitystreams';
const BLOCKED_PREDICATE = 'https://purl.archive.org/socialweb/blocked#blocked';
const AP_SUBJECT_PROTOCOLS = new Set(['ap', 'activitypub']);
const ACCOUNT_HANDLE_RE = /^@?([^@\s/]+)@([^@\s/]+\.[^@\s/]+)$/u;
const DEFAULT_CACHE_TTL_MS = 60 * 1000;
const DEFAULT_CACHE_MAX_OWNERS = 5000;
const CACHE_MAX_ACTORS_PER_OWNER = 2000;

function positiveInteger(raw, fallback) {
  return /^[1-9]\d*$/u.test(String(raw || '')) ? Number(raw) : fallback;
}

// The pod (dataset) a local actor URI belongs to.
function datasetOf(actorUri) {
  const dataset = getDatasetFromUri(actorUri);
  if (!dataset) throw new Error(`No pod dataset for ${actorUri}`);
  return dataset;
}

module.exports = {
  name: 'activitypub.block-enforcement',
  mixins: [ActivitiesHandlerMixin],
  settings: {
    cacheTtlMs: positiveInteger(process.env.POD_BLOCK_ENFORCEMENT_CACHE_TTL_MS, DEFAULT_CACHE_TTL_MS),
    cacheMaxOwners: DEFAULT_CACHE_MAX_OWNERS
  },
  dependencies: ['activitypub.blocked', 'activitypub.follow', 'activitypub.outbox', 'triplestore'],
  created() {
    // ownerUri -> Map(actorUri -> { blocked, expiresAt })
    this.blockCache = new Map();
    // Bumped on every invalidation, so that a check started before a block or unblock is not cached after it.
    this.blockCacheGeneration = 0;
  },
  actions: {
    isBlocked: {
      visibility: 'public',
      params: {
        ownerUri: { type: 'string', min: 1 },
        actorUri: { type: 'string', min: 1 },
        fresh: { type: 'boolean', optional: true }
      },
      async handler(ctx) {
        const { ownerUri, actorUri, fresh } = ctx.params;
        return this.isBlockedBy(ctx, ownerUri, actorUri, { fresh: fresh === true });
      }
    },
    filterRecipients: {
      visibility: 'public',
      params: {
        actorUri: { type: 'string', min: 1 },
        recipients: { type: 'array', items: 'string' }
      },
      async handler(ctx) {
        const { actorUri, recipients } = ctx.params;
        const blocked = [];
        for (const ownerUri of [...new Set(recipients)]) {
          if (ownerUri === actorUri) continue;
          try {
            if (await this.isBlockedBy(ctx, ownerUri, actorUri)) blocked.push(ownerUri);
          } catch (error) {
            // Fail open for this recipient: losing mail is worse than letting one activity through.
            this.logger.warn('[block-enforcement] blocked-actor check failed, delivering normally', {
              ownerUri,
              actorUri,
              error: errorMessage(error)
            });
          }
        }
        return { blocked };
      }
    },
    rejectFollow: {
      visibility: 'public',
      params: {
        ownerUri: { type: 'string', min: 1 },
        activity: 'object'
      },
      async handler(ctx) {
        return this.rejectFollowFrom(ctx, ctx.params.ownerUri, ctx.params.activity);
      }
    },
    invalidate: {
      visibility: 'public',
      params: { ownerUri: { type: 'string', min: 1 } },
      async handler(ctx) {
        await this.invalidateOwner(ctx, ctx.params.ownerUri);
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
    }
  },
  events: {
    [INVALIDATE_EVENT](ctx) {
      const ownerUri = ctx.params && ctx.params.ownerUri;
      if (typeof ownerUri === 'string') this.dropCachedOwner(ownerUri);
    }
  },
  activities: {
    // Runs after activitypub.blocked (priority 10) has added the Block to the blocked collection.
    enforceBlock: {
      priority: 20,
      async match(activity) {
        return { match: hasType(activity, ACTIVITY_TYPES.BLOCK), dereferencedActivity: activity };
      },
      async onEmit(ctx, activity, emitterUri) {
        // Never throw: an error here would make the outbox delete the Block it just stored.
        try {
          await this.invalidateOwner(ctx, emitterUri);
          if (!isEnabled()) return;
          const blockedUri = idOf(activity && activity.object);
          if (!isHttpUri(blockedUri) || blockedUri === emitterUri) return;
          await this.severFollows(ctx, emitterUri, blockedUri);
        } catch (error) {
          this.logger.warn('[block-enforcement] could not apply a block to follows', {
            ownerUri: emitterUri,
            blockId: idOf(activity),
            error: errorMessage(error)
          });
        }
      }
    },
    // Unblocking only drops the cached answer: nothing that the block removed is restored.
    invalidateOnUndoBlock: {
      priority: 20,
      async match(activity) {
        const undoesBlock =
          hasType(activity, ACTIVITY_TYPES.UNDO) &&
          (typeof (activity && activity.object) === 'string' || hasType(activity.object, ACTIVITY_TYPES.BLOCK));
        return { match: undoesBlock, dereferencedActivity: activity };
      },
      async onEmit(ctx, activity, emitterUri) {
        try {
          await this.invalidateOwner(ctx, emitterUri);
        } catch (error) {
          this.logger.warn('[block-enforcement] could not drop cached block state', {
            ownerUri: emitterUri,
            error: errorMessage(error)
          });
        }
      }
    }
  },
  methods: {
    cacheGet(ownerUri, actorUri) {
      const byActor = this.blockCache.get(ownerUri);
      const entry = byActor && byActor.get(actorUri);
      if (!entry) return undefined;
      if (entry.expiresAt <= Date.now()) {
        byActor.delete(actorUri);
        return undefined;
      }
      return entry.blocked;
    },
    cacheSet(ownerUri, actorUri, blocked) {
      let byActor = this.blockCache.get(ownerUri);
      if (!byActor) {
        if (this.blockCache.size >= this.settings.cacheMaxOwners) {
          // Drop the oldest owner; a miss only costs one ASK.
          this.blockCache.delete(this.blockCache.keys().next().value);
        }
        byActor = new Map();
        this.blockCache.set(ownerUri, byActor);
      }
      if (byActor.size >= CACHE_MAX_ACTORS_PER_OWNER) byActor.delete(byActor.keys().next().value);
      byActor.set(actorUri, { blocked, expiresAt: Date.now() + this.settings.cacheTtlMs });
    },
    dropCachedOwner(ownerUri) {
      this.blockCacheGeneration += 1;
      this.blockCache.delete(ownerUri);
    },
    async invalidateOwner(ctx, ownerUri) {
      if (typeof ownerUri !== 'string') return;
      this.dropCachedOwner(ownerUri);
      // Every node keeps its own cache.
      await ctx.broadcast(INVALIDATE_EVENT, { ownerUri });
    },
    /**
     * Is actorUri in the blocked collection of the local actor ownerUri? One ASK in the owner's dataset;
     * the collection is found through the owner's bl:blocked link, so no actor lookup is needed.
     * Throws when the check cannot run (the caller decides to fail open).
     */
    async isBlockedBy(ctx, ownerUri, actorUri, { fresh = false } = {}) {
      if (!isHttpUri(ownerUri) || !isHttpUri(actorUri) || ownerUri === actorUri) return false;
      if (!fresh) {
        const cached = this.cacheGet(ownerUri, actorUri);
        if (cached !== undefined) return cached;
      }
      const generation = this.blockCacheGeneration;
      const result = await ctx.call('triplestore.query', {
        query: sanitizeSparqlQuery`
          PREFIX as: <https://www.w3.org/ns/activitystreams#>
          ASK WHERE {
            <${ownerUri}> <${BLOCKED_PREDICATE}> ?blocked .
            ?blocked as:items ?block .
            ?block a as:Block ;
                   as:object <${actorUri}> .
          }
        `,
        accept: MIME_TYPES.JSON,
        dataset: datasetOf(ownerUri),
        webId: 'system'
      });
      const blocked = result === true || result === 'true' || result?.boolean === true;
      if (generation === this.blockCacheGeneration) this.cacheSet(ownerUri, actorUri, blocked);
      return blocked;
    },
    async getOwnerActor(ctx, ownerUri) {
      return ctx.call(
        'activitypub.actor.get',
        { actorUri: ownerUri, webId: ownerUri },
        { meta: { dataset: datasetOf(ownerUri), webId: ownerUri } }
      );
    },
    async postToOutbox(ctx, ownerUri, outboxUri, activity) {
      return ctx.call(
        'activitypub.outbox.post',
        { collectionUri: outboxUri, '@context': AS_CONTEXT, actor: ownerUri, ...activity },
        { meta: { webId: ownerUri, dataset: datasetOf(ownerUri) } }
      );
    },
    async collectionIncludes(ctx, ownerUri, collectionUri, itemUri) {
      if (!collectionUri) return false;
      return Boolean(
        await ctx.call(
          'activitypub.collection.includes',
          { collectionUri, itemUri },
          { meta: { dataset: datasetOf(ownerUri), webId: 'system' } }
        )
      );
    },
    /** The latest Follow of targetUri in the outbox that has not been undone, if any. */
    async findPendingFollowId(ctx, ownerUri, outboxUri, targetUri) {
      if (!outboxUri) return null;
      const rows = await ctx.call('triplestore.query', {
        query: sanitizeSparqlQuery`
          PREFIX as: <https://www.w3.org/ns/activitystreams#>
          SELECT ?follow
          WHERE {
            <${outboxUri}> as:items ?follow .
            ?follow a as:Follow ;
                    as:object <${targetUri}> .
            OPTIONAL { ?follow as:published ?published . }
            FILTER NOT EXISTS {
              <${outboxUri}> as:items ?undo .
              ?undo a as:Undo ;
                    as:object ?follow .
            }
          }
          ORDER BY DESC(?published)
          LIMIT 1
        `,
        accept: MIME_TYPES.JSON,
        dataset: datasetOf(ownerUri),
        webId: 'system'
      });
      return (Array.isArray(rows) && rows[0]?.follow?.value) || null;
    },
    /** Block both directions: the blocked actor stops following the owner, the owner stops following them. */
    async severFollows(ctx, ownerUri, blockedUri) {
      const owner = await this.getOwnerActor(ctx, ownerUri);
      if (!owner || typeof owner !== 'object') return;

      if (await this.collectionIncludes(ctx, ownerUri, owner.followers, blockedUri)) {
        await ctx.call('activitypub.follow.removeFollower', { follower: blockedUri, following: ownerUri });
        this.logger.info('[block-enforcement] removed a blocked actor from followers', { ownerUri, blockedUri });
      }

      const following = await this.collectionIncludes(ctx, ownerUri, owner.following, blockedUri);
      const followId = await this.findPendingFollowId(ctx, ownerUri, owner.outbox, blockedUri);
      if ((following || followId) && owner.outbox) {
        // The Undo goes through the outbox: SemApps' undoFollow side effect removes the actor from following,
        // and the blocked actor's server is told.
        await this.postToOutbox(ctx, ownerUri, owner.outbox, {
          type: ACTIVITY_TYPES.UNDO,
          object: {
            ...(followId ? { id: followId } : {}),
            type: ACTIVITY_TYPES.FOLLOW,
            actor: ownerUri,
            object: blockedUri
          },
          to: blockedUri
        });
        this.logger.info('[block-enforcement] undid the follow of a blocked actor', { ownerUri, blockedUri });
      }
    },
    async rejectFollowFrom(ctx, ownerUri, followActivity) {
      if (!isEnabled() || !hasType(followActivity, ACTIVITY_TYPES.FOLLOW)) return { rejected: false };
      const followerUri = idOf(followActivity.actor);
      if (!isHttpUri(followerUri) || followerUri === ownerUri) return { rejected: false };
      const owner = await this.getOwnerActor(ctx, ownerUri);
      if (!owner?.outbox) return { rejected: false };
      const followObject = { ...followActivity };
      delete followObject['@context'];
      await this.postToOutbox(ctx, ownerUri, owner.outbox, {
        type: ACTIVITY_TYPES.REJECT,
        object: followObject,
        to: followerUri
      });
      return { rejected: true };
    },
    isActivityPubSubject(subjectProtocol) {
      return AP_SUBJECT_PROTOCOLS.has(
        String(subjectProtocol || '')
          .trim()
          .toLowerCase()
      );
    },
    /** The actor URI of a dashboard entry: an http(s) URI as is, or a user@host handle through WebFinger. */
    async resolveSubjectActorUri(ctx, subjectCanonicalId) {
      const subject = String(subjectCanonicalId || '').trim();
      if (isHttpUri(subject)) return subject;
      const handle = ACCOUNT_HANDLE_RE.exec(subject);
      if (!handle) return null;
      const resolved = await ctx.call('webfinger.getRemoteUri', { account: `${handle[1]}@${handle[2]}` });
      return isHttpUri(resolved) ? resolved : null;
    },
    /** Ids of the owner's Block activities against actorUri that are in the blocked collection now. */
    async findActiveBlockIds(ctx, ownerUri, actorUri) {
      const rows = await ctx.call('triplestore.query', {
        query: sanitizeSparqlQuery`
          PREFIX as: <https://www.w3.org/ns/activitystreams#>
          SELECT DISTINCT ?block
          WHERE {
            <${ownerUri}> <${BLOCKED_PREDICATE}> ?blocked .
            ?blocked as:items ?block .
            ?block a as:Block ;
                   as:object <${actorUri}> .
          }
        `,
        accept: MIME_TYPES.JSON,
        dataset: datasetOf(ownerUri),
        webId: 'system'
      });
      return (Array.isArray(rows) ? rows : []).map(row => row?.block?.value).filter(Boolean);
    },
    async blockFromSettingsEntry(ctx, { ownerUri, subjectCanonicalId, subjectProtocol }) {
      if (!isEnabled()) return { sent: false, reason: 'disabled' };
      if (!this.isActivityPubSubject(subjectProtocol)) return { sent: false, reason: 'not-activitypub' };
      const actorUri = await this.resolveSubjectActorUri(ctx, subjectCanonicalId);
      if (!actorUri) return { sent: false, reason: 'unresolved' };
      if (actorUri === ownerUri) return { sent: false, reason: 'self' };
      // Idempotent: a Block already in the collection (for instance one an import just sent) is not sent again.
      if (await this.isBlockedBy(ctx, ownerUri, actorUri, { fresh: true })) {
        return { sent: false, reason: 'already-blocked', actorUri };
      }
      const owner = await this.getOwnerActor(ctx, ownerUri);
      if (!owner?.outbox) return { sent: false, reason: 'no-outbox', actorUri };
      await this.postToOutbox(ctx, ownerUri, owner.outbox, {
        type: ACTIVITY_TYPES.BLOCK,
        object: actorUri,
        to: actorUri
      });
      return { sent: true, actorUri };
    },
    async unblockFromSettingsEntry(ctx, { ownerUri, subjectCanonicalId, subjectProtocol }) {
      if (!isEnabled()) return { sent: 0, reason: 'disabled' };
      if (!this.isActivityPubSubject(subjectProtocol)) return { sent: 0, reason: 'not-activitypub' };
      const actorUri = await this.resolveSubjectActorUri(ctx, subjectCanonicalId);
      if (!actorUri) return { sent: 0, reason: 'unresolved' };
      const blockIds = await this.findActiveBlockIds(ctx, ownerUri, actorUri);
      if (blockIds.length === 0) return { sent: 0, reason: 'not-blocked', actorUri };
      const owner = await this.getOwnerActor(ctx, ownerUri);
      if (!owner?.outbox) return { sent: 0, reason: 'no-outbox', actorUri };
      for (const blockId of blockIds) {
        // activitypub.blocked removes the Block named by the Undo's object id from the blocked collection.
        await this.postToOutbox(ctx, ownerUri, owner.outbox, {
          type: ACTIVITY_TYPES.UNDO,
          object: { id: blockId, type: ACTIVITY_TYPES.BLOCK, actor: ownerUri, object: actorUri },
          to: actorUri
        });
      }
      return { sent: blockIds.length, actorUri };
    }
  }
};
