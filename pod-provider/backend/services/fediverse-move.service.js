'use strict';

/**
 * FEP-7628 "Move actor" — account migration compatible with Mastodon and GoToSocial.
 *
 * Receiving side (someone moves *to* this pod):
 *   POST /api/fediverse-move/aliases          { alias }  add an old account to alsoKnownAs
 *   POST /api/fediverse-move/aliases/remove   { alias }  remove it again
 *   The person then presses "Move followers" on their old server, which sends a
 *   Move to their followers; the followers' servers check this pod's alsoKnownAs.
 *
 * Sending side (this pod moves out):
 *   POST /api/fediverse-move/move             { target } set movedTo, send Move + Update
 *   POST /api/fediverse-move/move/cancel                 clear movedTo, send Update
 *   GET  /api/fediverse-move/status                      aliases, movedTo, cooldown
 *
 * Inbound Move (an actor followed by a local pod moves):
 *   The inbox only accepts activities whose actor is the HTTP-signature signer
 *   (activitypub.inbox.post / v6-inbox-receiver / internal bridge). Here we also
 *   require actor === object, fetch the target fresh and require its alsoKnownAs
 *   to list the moved actor, then Follow the target and Undo the old Follow.
 */

const fetch = require('node-fetch');
const { MoleculerError } = require('moleculer').Errors;
const { ActivitiesHandlerMixin } = require('@semapps/activitypub');
const dataModel = require('@rdfjs/data-model').default || require('@rdfjs/data-model');
const { assertSafeTarget } = require('../utils/oauth-http');
const { retryWithBackoff } = require('../utils/backoff');
const {
  AS_ALSO_KNOWN_AS,
  AS_MOVED_TO,
  FEP_7628_NAMESPACE,
  MAX_ALIASES,
  idOf,
  normalizeHttpIri,
  isMoveActivity,
  isActorDocument,
  extractAliases,
  extractMovedTo,
  parseAccountHandle,
  extractActivityPubHref,
  validateInboundMove,
  verifyTargetAliases,
  evaluateMoveCooldown,
  buildLastMoveQuery,
  buildBlockLookupQuery,
  buildFollowLookupQuery
} = require('../utils/fediverse-move');

const AS_PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';
const ACTIVITY_ACCEPT =
  'application/activity+json, application/ld+json; profile="https://www.w3.org/ns/activitystreams"';
const JRD_ACCEPT = 'application/jrd+json, application/json';
const USER_AGENT = 'ActivityPods (FEP-7628 account move)';

const namedNode = value => dataModel.namedNode(value);
const triple = (subject, predicate, object) =>
  dataModel.triple
    ? dataModel.triple(namedNode(subject), namedNode(predicate), namedNode(object))
    : dataModel.quad(namedNode(subject), namedNode(predicate), namedNode(object));

const isTransientError = error => {
  const status = Number(error?.status || error?.code);
  if (status === 429 || (status >= 500 && status < 600)) return true;
  const message = String(error?.message || '').toLowerCase();
  return ['timeout', 'econnreset', 'econnrefused', 'etimedout', 'socket hang up', 'network'].some(part =>
    message.includes(part)
  );
};

/**
 * Small insertion-ordered map with per-entry expiry and a hard size cap, used
 * for dedupe markers and rate-limit windows so memory stays bounded.
 */
class BoundedTtlMap {
  constructor(maxEntries) {
    this.maxEntries = maxEntries;
    this.entries = new Map();
  }

  get(key, now = Date.now()) {
    const entry = this.entries.get(key);
    if (!entry) return undefined;
    if (entry.expiresAt <= now) {
      this.entries.delete(key);
      return undefined;
    }
    return entry.value;
  }

  set(key, value, ttlMs, now = Date.now()) {
    this.entries.delete(key);
    this.entries.set(key, { value, expiresAt: now + ttlMs });
    while (this.entries.size > this.maxEntries) {
      this.entries.delete(this.entries.keys().next().value);
    }
  }

  delete(key) {
    this.entries.delete(key);
  }
}

module.exports = {
  name: 'fediverse-move',
  mixins: [ActivitiesHandlerMixin],
  dependencies: ['api', 'ldp.resource', 'ontologies', 'activitypub.outbox', 'activitypub.follow'],

  settings: {
    baseUrl: process.env.SEMAPPS_HOME_URL || '',
    // Development only: permits http:// and private-network targets (local multi-pod testing).
    allowInsecureTargets: process.env.FEDIVERSE_MOVE_ALLOW_INSECURE_TARGETS === 'true',
    requestTimeoutMs: 8000,
    maxResponseBytes: 512 * 1024,
    maxRedirects: 3,
    fetchRetries: 2,
    verificationCacheTtlMs: 10 * 60 * 1000,
    // Inbound Move verification attempts allowed per moved (old) actor per window.
    inboundRateLimit: { windowMs: 60 * 60 * 1000, max: 5 },
    // A processed (recipient, old actor, target) triple is ignored for this long.
    processedTtlMs: 7 * 24 * 60 * 60 * 1000,
    maxTrackedEntries: 10000
  },

  created() {
    this.verifiedTargets = new BoundedTtlMap(this.settings.maxTrackedEntries);
    this.verificationAttempts = new BoundedTtlMap(this.settings.maxTrackedEntries);
    this.processedMoves = new BoundedTtlMap(this.settings.maxTrackedEntries);
    this.inFlight = new Map();
  },

  async started() {
    // Mastodon reads `movedTo` as a plain compact term, and the cached
    // ActivityStreams context does not define it. Registering it in the local
    // context makes as:movedTo compact to `movedTo` with an IRI value.
    try {
      await this.broker.call('ontologies.register', {
        prefix: 'fep7628',
        namespace: FEP_7628_NAMESPACE,
        jsonldContext: {
          movedTo: { '@id': AS_MOVED_TO, '@type': '@id' }
        }
      });
    } catch (error) {
      this.logger.warn('[fediverse-move] unable to register the movedTo JSON-LD term', { error: error.message });
    }

    await this.broker.call('api.addRoute', {
      route: {
        path: '/api/fediverse-move',
        authorization: true,
        authentication: true,
        bodyParsers: { json: { strict: true, limit: '16kb' } },
        aliases: {
          'GET /status': 'fediverse-move.getStatus',
          'POST /aliases': 'fediverse-move.addAlias',
          'POST /aliases/remove': 'fediverse-move.removeAlias',
          'POST /move': 'fediverse-move.moveTo',
          'POST /move/cancel': 'fediverse-move.cancelMove'
        }
      },
      toBottom: false
    });
  },

  actions: {
    getStatus: {
      async handler(ctx) {
        const webId = this.requireWebId(ctx);
        const { actor, dataset } = await this.getLocalActor(ctx, webId);
        const lastMoveAt = await this.getLastMoveAt(ctx, actor, dataset);
        const cooldown = evaluateMoveCooldown(lastMoveAt);
        return {
          actorUri: webId,
          aliases: extractAliases(actor),
          movedTo: extractMovedTo(actor),
          lastMoveAt,
          nextMoveAllowedAt: cooldown.retryAt
        };
      }
    },

    addAlias: {
      params: {
        alias: { type: 'string', min: 3, max: 2048, trim: true }
      },
      async handler(ctx) {
        const webId = this.requireWebId(ctx);
        const { actor, dataset } = await this.getLocalActor(ctx, webId);
        const aliases = extractAliases(actor);

        const resolved = await this.resolveActorIdentifier(ctx, ctx.params.alias, webId).catch(error => {
          throw new MoleculerError(
            `Could not find an ActivityPub account at ${ctx.params.alias}: ${error.message}`,
            422,
            'ALIAS_NOT_RESOLVABLE'
          );
        });
        const aliasUri = resolved.actorUri;

        if (aliasUri === webId) {
          throw new MoleculerError('An account cannot be an alias of itself', 400, 'ALIAS_IS_SELF');
        }
        if (aliases.includes(aliasUri)) {
          return { aliases, added: false };
        }
        if (aliases.length >= MAX_ALIASES) {
          throw new MoleculerError(`At most ${MAX_ALIASES} aliases are allowed`, 400, 'TOO_MANY_ALIASES');
        }

        await this.patchActor(ctx, webId, dataset, { add: [triple(webId, AS_ALSO_KNOWN_AS, aliasUri)] });
        await this.announceActorUpdate(ctx, actor);
        return { aliases: [...aliases, aliasUri], added: true };
      }
    },

    removeAlias: {
      params: {
        alias: { type: 'string', min: 3, max: 2048, trim: true }
      },
      async handler(ctx) {
        const webId = this.requireWebId(ctx);
        const { actor, dataset } = await this.getLocalActor(ctx, webId);
        const aliases = extractAliases(actor);

        // Removal works on the stored value; a handle is matched by resolving it.
        let aliasUri = aliases.find(alias => alias === ctx.params.alias) || null;
        if (!aliasUri && parseAccountHandle(ctx.params.alias)) {
          const resolved = await this.resolveActorIdentifier(ctx, ctx.params.alias, webId).catch(() => null);
          aliasUri = resolved && aliases.includes(resolved.actorUri) ? resolved.actorUri : null;
        }
        if (!aliasUri) {
          return { aliases, removed: false };
        }

        await this.patchActor(ctx, webId, dataset, { remove: [triple(webId, AS_ALSO_KNOWN_AS, aliasUri)] });
        await this.announceActorUpdate(ctx, actor);
        return { aliases: aliases.filter(alias => alias !== aliasUri), removed: true };
      }
    },

    moveTo: {
      params: {
        target: { type: 'string', min: 3, max: 2048, trim: true }
      },
      async handler(ctx) {
        const webId = this.requireWebId(ctx);
        return this.withLock(`outbound:${webId}`, () => this.performOutboundMove(ctx, webId, ctx.params.target));
      }
    },

    cancelMove: {
      async handler(ctx) {
        const webId = this.requireWebId(ctx);
        return this.withLock(`outbound:${webId}`, async () => {
          const { actor, dataset } = await this.getLocalActor(ctx, webId);
          const movedTo = extractMovedTo(actor);
          if (!movedTo) return { movedTo: null, cancelled: false };

          await this.patchActor(ctx, webId, dataset, { remove: [triple(webId, AS_MOVED_TO, movedTo)] });
          await this.announceActorUpdate(ctx, actor);
          return { movedTo: null, cancelled: true };
        });
      }
    },

    /**
     * Resolves a handle (@user@host) or an actor URI to a freshly fetched actor
     * document. Shared with the Mastodon CSV importer.
     */
    resolveActor: {
      visibility: 'public',
      params: {
        identifier: { type: 'string', min: 3, max: 2048, trim: true },
        signAs: { type: 'string', optional: true }
      },
      async handler(ctx) {
        return this.resolveActorIdentifier(ctx, ctx.params.identifier, ctx.params.signAs);
      }
    }
  },

  activities: {
    move: {
      async match(activity) {
        return { match: isMoveActivity(activity), dereferencedActivity: activity };
      },
      async onReceive(ctx, activity, recipientUri) {
        try {
          return await this.handleInboundMove(ctx, activity, recipientUri);
        } catch (error) {
          this.logger.warn('[fediverse-move] inbound Move processing failed', {
            recipientUri,
            activityId: idOf(activity?.id || activity?.['@id']),
            error: error.message
          });
          return { status: 'error' };
        }
      }
    }
  },

  methods: {
    requireWebId(ctx) {
      const webId = ctx.meta.webId;
      if (!webId || webId === 'anon' || webId === 'system') {
        throw new MoleculerError('Authentication required', 401, 'UNAUTHORIZED');
      }
      return webId;
    },

    isLocalUri(uri) {
      const base = this.settings.baseUrl;
      if (!base || typeof uri !== 'string') return false;
      try {
        return new URL(uri).origin === new URL(base).origin;
      } catch {
        return false;
      }
    },

    async withLock(key, fn) {
      if (this.inFlight.has(key)) {
        return this.inFlight.get(key);
      }
      const promise = Promise.resolve()
        .then(fn)
        .finally(() => this.inFlight.delete(key));
      this.inFlight.set(key, promise);
      return promise;
    },

    async getLocalActor(ctx, actorUri) {
      const account = await ctx.call('auth.account.findByWebId', { webId: actorUri });
      const dataset = account?.username;
      if (!dataset) {
        throw new MoleculerError(`No local account for ${actorUri}`, 404, 'ACCOUNT_NOT_FOUND');
      }
      const actor = await ctx.call('activitypub.actor.get', { actorUri, webId: 'system' }, { meta: { dataset } });
      if (!actor) throw new MoleculerError(`Actor not found: ${actorUri}`, 404, 'ACTOR_NOT_FOUND');
      return { actor, dataset };
    },

    async patchActor(ctx, actorUri, dataset, { add = [], remove = [] }) {
      await ctx.call(
        'ldp.resource.patch',
        {
          resourceUri: actorUri,
          ...(add.length > 0 ? { triplesToAdd: add } : {}),
          ...(remove.length > 0 ? { triplesToRemove: remove } : {}),
          webId: 'system'
        },
        // The explicit Update below replaces the generic object-watcher announcement.
        { meta: { dataset, skipObjectsWatcher: true } }
      );
    },

    /**
     * Best-effort Update(actor) to followers so remote servers refetch the actor.
     * The object is the actor URI (not an embedded copy): SemApps then does not
     * rewrite the local actor, and receivers such as Mastodon dereference it.
     */
    async announceActorUpdate(ctx, actor) {
      const actorUri = idOf(actor?.id || actor?.['@id']);
      const outbox = idOf(actor?.outbox);
      const followers = idOf(actor?.followers);
      if (!actorUri || !outbox) return;
      try {
        await ctx.call('activitypub.outbox.post', {
          collectionUri: outbox,
          '@context': 'https://www.w3.org/ns/activitystreams',
          type: 'Update',
          actor: actorUri,
          object: actorUri,
          to: followers ? [followers, AS_PUBLIC] : [AS_PUBLIC]
        });
      } catch (error) {
        this.logger.warn('[fediverse-move] could not send actor Update', { actorUri, error: error.message });
      }
    },

    async getLastMoveAt(ctx, actor, dataset) {
      const actorUri = idOf(actor?.id || actor?.['@id']);
      const outbox = normalizeHttpIri(actor?.outbox, { allowHttp: true });
      if (!actorUri || !outbox) return null;
      const result = await ctx.call('triplestore.query', {
        query: buildLastMoveQuery(outbox, actorUri),
        webId: 'system',
        dataset
      });
      return result?.[0]?.published?.value || null;
    },

    async performOutboundMove(ctx, webId, targetInput) {
      const { actor, dataset } = await this.getLocalActor(ctx, webId);

      const currentMovedTo = extractMovedTo(actor);
      if (currentMovedTo) {
        throw new MoleculerError(
          'This account has already moved. Cancel the existing move before moving again.',
          409,
          'ALREADY_MOVED',
          { movedTo: currentMovedTo }
        );
      }

      const cooldown = evaluateMoveCooldown(await this.getLastMoveAt(ctx, actor, dataset));
      if (!cooldown.allowed) {
        throw new MoleculerError('An account can only be moved once every 30 days', 429, 'MOVE_COOLDOWN', {
          retryAt: cooldown.retryAt
        });
      }

      const resolved = await this.resolveActorIdentifier(ctx, targetInput, webId).catch(error => {
        throw new MoleculerError(
          `Could not find an ActivityPub account at ${targetInput}: ${error.message}`,
          422,
          'TARGET_NOT_RESOLVABLE'
        );
      });
      const targetUri = resolved.actorUri;
      if (targetUri === webId) {
        throw new MoleculerError('An account cannot move to itself', 400, 'TARGET_IS_SELF');
      }

      const verification = verifyTargetAliases(resolved.actor, targetUri, webId);
      if (!verification.ok) {
        throw new MoleculerError(
          'The new account must list this account as an alias ("Move from an account") before moving',
          422,
          'TARGET_MISSING_ALIAS',
          { reason: verification.reason }
        );
      }

      const followers = idOf(actor.followers);
      if (!followers || !idOf(actor.outbox)) {
        throw new MoleculerError('This actor has no followers collection or outbox', 409, 'ACTOR_NOT_MOVABLE');
      }

      await this.patchActor(ctx, webId, dataset, { add: [triple(webId, AS_MOVED_TO, targetUri)] });

      let moveActivity;
      try {
        moveActivity = await ctx.call('activitypub.outbox.post', {
          collectionUri: idOf(actor.outbox),
          '@context': 'https://www.w3.org/ns/activitystreams',
          type: 'Move',
          actor: webId,
          object: webId,
          target: targetUri,
          to: followers
        });
      } catch (error) {
        // Do not leave a redirect in place when no Move went out.
        await this.patchActor(ctx, webId, dataset, { remove: [triple(webId, AS_MOVED_TO, targetUri)] }).catch(
          rollbackError =>
            this.logger.error('[fediverse-move] movedTo rollback failed', { webId, error: rollbackError.message })
        );
        throw error;
      }

      await this.announceActorUpdate(ctx, actor);

      return {
        movedTo: targetUri,
        moveActivity: idOf(moveActivity?.id || moveActivity?.['@id'])
      };
    },

    /**
     * Inbound Move. Returns a status string for tests and logs; never throws for
     * a Move that simply fails verification (those are ignored).
     */
    async handleInboundMove(ctx, activity, recipientUri) {
      const check = validateInboundMove(activity);
      if (!check.ok) {
        this.logger.info('[fediverse-move] ignoring invalid Move', { reason: check.reason, recipientUri });
        return { status: 'ignored', reason: check.reason };
      }

      const allowHttp = this.settings.allowInsecureTargets;
      const oldActor = normalizeHttpIri(check.objectUri, { allowHttp: allowHttp || this.isLocalUri(check.objectUri) });
      const targetUri = normalizeHttpIri(check.targetUri, { allowHttp: allowHttp || this.isLocalUri(check.targetUri) });
      if (!oldActor || !targetUri) return { status: 'ignored', reason: 'invalid_iri' };
      if (!recipientUri || recipientUri === oldActor || recipientUri === targetUri) {
        return { status: 'ignored', reason: 'recipient_is_party' };
      }

      const processedKey = `${recipientUri}\n${oldActor}\n${targetUri}`;
      if (this.processedMoves.get(processedKey)) return { status: 'duplicate' };

      return this.withLock(`inbound:${processedKey}`, async () => {
        if (this.processedMoves.get(processedKey)) return { status: 'duplicate' };

        const verification = await this.verifyInboundTarget(ctx, oldActor, targetUri, recipientUri);
        if (!verification.ok) {
          this.logger.info('[fediverse-move] ignoring unverified Move', {
            oldActor,
            targetUri,
            reason: verification.reason
          });
          return { status: 'ignored', reason: verification.reason };
        }

        const result = await this.migrateFollow(ctx, recipientUri, oldActor, targetUri);
        this.processedMoves.set(processedKey, result.status, this.settings.processedTtlMs);
        return result;
      });
    },

    /**
     * Fetches the target once per (old actor, target) for all local recipients,
     * with a per-old-actor attempt limit so a remote cannot make us refetch in a loop.
     */
    async verifyInboundTarget(ctx, oldActor, targetUri, signAs) {
      const cacheKey = `${oldActor}\n${targetUri}`;
      const cached = this.verifiedTargets.get(cacheKey);
      if (cached) return cached;

      return this.withLock(`verify:${cacheKey}`, async () => {
        const again = this.verifiedTargets.get(cacheKey);
        if (again) return again;

        const { windowMs, max } = this.settings.inboundRateLimit;
        const attempts = this.verificationAttempts.get(oldActor) || 0;
        if (attempts >= max) {
          this.logger.warn('[fediverse-move] Move verification rate limit reached', { oldActor });
          return { ok: false, reason: 'rate_limited' };
        }
        this.verificationAttempts.set(oldActor, attempts + 1, windowMs);

        let targetDocument;
        try {
          targetDocument = await this.fetchActorDocument(ctx, targetUri, signAs);
        } catch (error) {
          this.logger.info('[fediverse-move] could not fetch Move target', { targetUri, error: error.message });
          return { ok: false, reason: 'target_unreachable' };
        }

        const verdict = verifyTargetAliases(targetDocument, targetUri, oldActor);
        // Only successes are cached; a failure may be fixed by the target adding the alias.
        if (verdict.ok) this.verifiedTargets.set(cacheKey, verdict, this.settings.verificationCacheTtlMs);
        return verdict;
      });
    },

    async migrateFollow(ctx, recipientUri, oldActor, targetUri) {
      const { actor: recipient, dataset } = await this.getLocalActor(ctx, recipientUri);

      const followsOld = await this.isFollowing(ctx, recipientUri, oldActor, dataset);
      if (!followsOld) return { status: 'not_following' };

      if (await this.isBlocking(ctx, recipient, targetUri, dataset)) {
        // Keep the existing relationship rather than following an account this person blocked.
        return { status: 'target_blocked' };
      }

      const outbox = idOf(recipient.outbox);
      let followed = false;
      if (!(await this.isFollowing(ctx, recipientUri, targetUri, dataset))) {
        await ctx.call('activitypub.outbox.post', {
          collectionUri: outbox,
          '@context': 'https://www.w3.org/ns/activitystreams',
          type: 'Follow',
          actor: recipientUri,
          object: targetUri,
          to: targetUri
        });
        followed = true;
      }

      const originalFollow = await this.findFollowActivity(ctx, outbox, oldActor, dataset);
      await ctx.call('activitypub.outbox.post', {
        collectionUri: outbox,
        '@context': 'https://www.w3.org/ns/activitystreams',
        type: 'Undo',
        actor: recipientUri,
        // SemApps' undoFollow side effect reads object.object, so embed the Follow.
        object: {
          ...(originalFollow ? { id: originalFollow } : {}),
          type: 'Follow',
          actor: recipientUri,
          object: oldActor
        },
        to: oldActor
      });

      this.logger.info('[fediverse-move] migrated follow', { recipientUri, oldActor, targetUri, followed });
      return { status: 'migrated', followed };
    },

    async isFollowing(ctx, follower, following, dataset) {
      return Boolean(await ctx.call('activitypub.follow.isFollowing', { follower, following }, { meta: { dataset } }));
    },

    async isBlocking(ctx, recipient, targetUri, dataset) {
      const blocked = normalizeHttpIri(recipient?.blocked, { allowHttp: true });
      const target = normalizeHttpIri(targetUri, { allowHttp: true });
      if (!blocked || !target) return false;
      try {
        const rows = await ctx.call('triplestore.query', {
          query: buildBlockLookupQuery(blocked, target),
          webId: 'system',
          dataset
        });
        return Array.isArray(rows) && rows.length > 0;
      } catch (error) {
        this.logger.warn('[fediverse-move] block lookup failed', { error: error.message });
        return false;
      }
    },

    async findFollowActivity(ctx, outbox, followedUri, dataset) {
      const outboxUri = normalizeHttpIri(outbox, { allowHttp: true });
      const followed = normalizeHttpIri(followedUri, { allowHttp: true });
      if (!outboxUri || !followed) return null;
      try {
        const rows = await ctx.call('triplestore.query', {
          query: buildFollowLookupQuery(outboxUri, followed),
          webId: 'system',
          dataset
        });
        return rows?.[0]?.follow?.value || null;
      } catch (error) {
        this.logger.warn('[fediverse-move] Follow lookup failed', { error: error.message });
        return null;
      }
    },

    /**
     * identifier: actor URI or @user@host. Returns { actorUri, actor } where the
     * actor document was fetched fresh and is a valid ActivityPub actor.
     */
    async resolveActorIdentifier(ctx, identifier, signAs) {
      const value = String(identifier || '').trim();
      let actorUri;

      const handle = value.startsWith('http://') || value.startsWith('https://') ? null : parseAccountHandle(value);
      if (handle) {
        actorUri = await this.webfinger(ctx, handle);
      } else {
        actorUri = value;
      }

      const allowHttp = this.settings.allowInsecureTargets || this.isLocalUri(actorUri);
      const safeUri = normalizeHttpIri(actorUri, { allowHttp });
      if (!safeUri) throw new Error('not an https:// ActivityPub actor URI or @user@host handle');

      const actor = await this.fetchActorDocument(ctx, safeUri, signAs);
      if (!isActorDocument(actor)) throw new Error('the document is not an ActivityPub actor');
      if (idOf(actor.id || actor['@id']) !== safeUri) throw new Error('the actor id does not match its URI');
      return { actorUri: safeUri, actor };
    },

    async webfinger(ctx, handle) {
      const localHost = this.settings.baseUrl ? new URL(this.settings.baseUrl).host.toLowerCase() : null;
      const resource = `acct:${handle.acct}`;

      let jrd;
      if (localHost && handle.domain === localHost) {
        jrd = await ctx.call('webfinger.get', { resource });
      } else {
        const url = `https://${handle.domain}/.well-known/webfinger?resource=${encodeURIComponent(resource)}`;
        jrd = await this.safeFetchJson(ctx, url, { accept: JRD_ACCEPT });
      }

      const href = extractActivityPubHref(jrd);
      if (!href) throw new Error('WebFinger returned no ActivityPub actor link');
      return href;
    },

    async fetchActorDocument(ctx, actorUri, signAs) {
      if (this.isLocalUri(actorUri)) {
        const account = await ctx.call('auth.account.findByWebId', { webId: actorUri }).catch(() => null);
        if (account?.username) {
          const { actor } = await this.getLocalActor(ctx, actorUri);
          return actor;
        }
      }
      return this.safeFetchJson(ctx, actorUri, { accept: ACTIVITY_ACCEPT, signAs });
    },

    /**
     * GET a JSON document from the network with SSRF guards: https only, every
     * hop's host must resolve to public addresses, redirects are followed by
     * hand (max 3, re-validated), bounded size and time, transient retries.
     * When signAs is a local actor the request carries an HTTP signature so
     * servers in authorized-fetch mode answer.
     */
    async safeFetchJson(ctx, url, { accept, signAs } = {}) {
      return retryWithBackoff(() => this.safeFetchJsonOnce(ctx, url, { accept, signAs }), {
        maxRetries: this.settings.fetchRetries,
        baseDelayMs: 250,
        maxDelayMs: 2000,
        retryIf: isTransientError
      });
    },

    async safeFetchJsonOnce(ctx, url, { accept, signAs }) {
      let currentUrl = url;
      for (let hop = 0; hop <= this.settings.maxRedirects; hop += 1) {
        await this.assertFetchable(currentUrl);

        const headers = { Accept: accept || 'application/json', 'User-Agent': USER_AGENT };
        if (signAs && this.isLocalUri(signAs)) {
          try {
            const signatureHeaders = await ctx.call('signature.generateSignatureHeaders', {
              url: currentUrl,
              method: 'GET',
              actorUri: signAs
            });
            Object.assign(headers, signatureHeaders);
          } catch (error) {
            this.logger.debug('[fediverse-move] unsigned fetch (signature unavailable)', { error: error.message });
          }
        }

        const response = await fetch(currentUrl, {
          method: 'GET',
          headers,
          redirect: 'manual',
          timeout: this.settings.requestTimeoutMs,
          size: this.settings.maxResponseBytes
        });

        if (response.status >= 300 && response.status < 400) {
          const location = response.headers.get('location');
          if (!location) throw Object.assign(new Error(`redirect without location`), { status: response.status });
          currentUrl = new URL(location, currentUrl).href;
          continue;
        }
        if (!response.ok) {
          throw Object.assign(new Error(`remote server answered ${response.status}`), { status: response.status });
        }
        return response.json();
      }
      throw new Error('too many redirects');
    },

    async assertFetchable(url) {
      if (this.settings.allowInsecureTargets) return;
      const safe = normalizeHttpIri(url);
      if (!safe) throw new Error('only https:// URLs can be fetched');
      await assertSafeTarget(safe, false);
    }
  }
};
