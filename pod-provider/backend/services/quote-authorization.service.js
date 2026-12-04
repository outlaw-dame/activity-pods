'use strict';

/**
 * FEP-044f: Consent-respecting quote posts — QuoteRequest auto-accept service.
 *
 * When a remote actor wants to quote one of our posts, they send a QuoteRequest
 * activity. This service accepts it automatically, sending back an Accept
 * activity whose `result` contains a QuoteAuthorization stamp, only when the
 * quoted post's author allows it:
 *  - the quoted post is the recipient's own (on their Pod, attributed to them);
 *  - the requester is not blocked by the recipient;
 *  - the post's quote policy (`interactionPolicy.canQuote.automaticApproval`,
 *    GoToSocial / FEP-044f vocabulary) names the public, the requester, or a
 *    collection the requester is in. Posts here carry no such policy yet, so
 *    without one only public posts are quoted automatically.
 * Any other QuoteRequest is left unanswered (there is no manual approval yet).
 * Off switch for these checks: POD_ACTOR_BINDING_CHECK=false (accepts all, as before).
 *
 * FEP-044f activity flow (and the earlier form this service also understands):
 *   Requester → QuoteRequest { object: quotedObjectUri, instrument: quotePost }
 *   Requester → QuoteRequest { object: quotePostUri, target: quotedObjectUri }
 *   Us        → Accept { object: quoteRequestId, result: { type: QuoteAuthorization, ... } }
 *
 * Revocation (Delete QuoteAuthorization) is handled as well: if we receive
 * Delete(QuoteAuthorization) from a remote server, we log it and ignore it
 * (the canonical authority over an authorization is its issuer, i.e. us).
 */

const { ActivitiesHandlerMixin } = require('@semapps/activitypub');
const { MIME_TYPES } = require('@semapps/mime-types');
const {
  isEnabled: isActorBindingEnabled,
  idOf,
  listOf,
  isObject,
  isOnActorPod,
  isSparqlSafeIri,
  names,
  sameIri
} = require('../lib/actor-binding');

const QUOTE_REQUEST_TYPE = 'https://w3id.org/fep/044f#QuoteRequest';
const QUOTE_AUTHORIZATION_TYPE = 'https://w3id.org/fep/044f#QuoteAuthorization';
const FEP044F_CONTEXT = 'https://w3id.org/fep/044f';

const AS = 'https://www.w3.org/ns/activitystreams#';
const GTS = 'https://gotosocial.org/ns#';
const PUBLIC_ADDRESSES = [`${AS}Public`, 'as:Public', 'Public'];
const BLOCKED_PREDICATE = 'https://purl.archive.org/socialweb/blocked#blocked';

/** The value of a property given in compact, prefixed or expanded form. */
const valueOf = (resource, keys) => {
  if (!isObject(resource)) return undefined;
  for (const key of keys) {
    if (resource[key] !== undefined) return resource[key];
  }
  return undefined;
};

const isPublicAddress = value => PUBLIC_ADDRESSES.includes(idOf(value));

/** The quote policy's automaticApproval list of a post, or null when the post states no quote policy. */
const automaticQuoteApprovalOf = object => {
  const policy = listOf(valueOf(object, ['interactionPolicy', 'gts:interactionPolicy', `${GTS}interactionPolicy`]))[0];
  const canQuote = listOf(valueOf(policy, ['canQuote', 'gts:canQuote', `${GTS}canQuote`]))[0];
  if (!isObject(canQuote)) return null;
  return listOf(valueOf(canQuote, ['automaticApproval', 'gts:automaticApproval', `${GTS}automaticApproval`]));
};

const normalizeIri = value => {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
};

/**
 * Returns true when the activity has a type matching QuoteRequest
 * (either the full IRI or the compact term, depending on JSON-LD processing).
 */
const isQuoteRequestType = type => {
  if (Array.isArray(type)) {
    return type.some(t => t === QUOTE_REQUEST_TYPE || t === 'QuoteRequest');
  }
  return type === QUOTE_REQUEST_TYPE || type === 'QuoteRequest';
};

module.exports = {
  name: 'activitypub.quote-authorization',
  mixins: [ActivitiesHandlerMixin],

  activities: {
    /**
     * Inbound QuoteRequest → auto-Accept with a QuoteAuthorization stamp.
     */
    quoteRequest: {
      async match(activity) {
        const type = activity?.type || activity?.['@type'];
        const matched = isQuoteRequestType(type);
        return { match: matched, dereferencedActivity: activity };
      },

      async onReceive(ctx, activity, recipientUri) {
        const recipient = await ctx.call('activitypub.actor.get', { actorUri: recipientUri }).catch(() => null);
        if (!recipient || !normalizeIri(recipient.outbox)) return;

        const requestorUri = normalizeIri(typeof activity.actor === 'string' ? activity.actor : activity.actor?.id);
        // FEP-044f: object is the quoted post, instrument the quote. Earlier form: object is the quote, target
        // the quoted post.
        const fep044f = activity.instrument !== undefined && activity.instrument !== null;
        const quotePostUri = normalizeIri(idOf(fep044f ? activity.instrument : activity.object));
        const quotedObjectUri = normalizeIri(idOf(fep044f ? activity.object : activity.target));
        const requestId = normalizeIri(activity.id || activity['@id']);

        if (!requestorUri || !quotePostUri || !requestId) return;

        if (isActorBindingEnabled()) {
          const reason = await this.automaticApprovalRefusalReason(ctx, {
            recipient,
            recipientUri,
            requestorUri,
            quotedObjectUri
          });
          if (reason) {
            this.logger.info(`[quote-authorization] not accepting a QuoteRequest automatically: ${reason}`, {
              request: requestId,
              requestor: requestorUri,
              quoted: quotedObjectUri,
              recipient: recipientUri
            });
            return;
          }
        }

        // FEP-044f §QuoteAuthorization: the stamp records what was authorized.
        const stamp = {
          '@context': FEP044F_CONTEXT,
          type: QUOTE_AUTHORIZATION_TYPE,
          attributedTo: recipientUri,
          interactingObject: quotePostUri,
          ...(quotedObjectUri ? { interactionTarget: quotedObjectUri } : {})
        };

        await ctx.call('activitypub.outbox.post', {
          collectionUri: recipient.outbox,
          '@context': ['https://www.w3.org/ns/activitystreams', FEP044F_CONTEXT],
          type: 'Accept',
          actor: recipientUri,
          object: requestId,
          result: stamp,
          to: requestorUri
        });
      }
    }
  },

  methods: {
    /**
     * Why a QuoteRequest must not be accepted automatically, or null when the quoted post's author allows it.
     * Every lookup that fails refuses (nothing is accepted on a doubt).
     */
    async automaticApprovalRefusalReason(ctx, { recipient, recipientUri, requestorUri, quotedObjectUri }) {
      if (!quotedObjectUri) return 'the request names no quoted post';
      if (!isOnActorPod(quotedObjectUri, recipientUri)) return "the quoted post is not on the recipient's Pod";

      let quoted;
      try {
        quoted = await ctx.call('ldp.resource.get', {
          resourceUri: quotedObjectUri,
          accept: MIME_TYPES.JSON,
          webId: 'system'
        });
      } catch (error) {
        return `the quoted post could not be read (${error && error.message})`;
      }
      if (!isObject(quoted)) return 'the quoted post could not be read';

      const authors = listOf(valueOf(quoted, ['attributedTo', 'as:attributedTo', `${AS}attributedTo`]));
      if (authors.length > 0 && !authors.every(author => sameIri(idOf(author), recipientUri))) {
        return 'the quoted post is not by the recipient';
      }

      try {
        if (await this.isBlockedBy(ctx, recipient, requestorUri)) return 'the requester is blocked';
      } catch (error) {
        return `the blocks could not be checked (${error && error.message})`;
      }

      const automaticApproval = automaticQuoteApprovalOf(quoted);
      if (automaticApproval === null) {
        // No quote policy on the post: only a public post is quoted automatically.
        const audience = ['to', 'cc'].flatMap(field =>
          listOf(valueOf(quoted, [field, `as:${field}`, `${AS}${field}`]))
        );
        return audience.some(isPublicAddress) ? null : 'the quoted post is not public and states no quote policy';
      }
      if (automaticApproval.some(isPublicAddress)) return null;
      if (names(automaticApproval, requestorUri)) return null;
      for (const entry of automaticApproval) {
        const collectionUri = idOf(entry);
        if (!collectionUri || !isOnActorPod(collectionUri, recipientUri)) continue;
        try {
          if (await ctx.call('activitypub.collection.includes', { collectionUri, itemUri: requestorUri })) return null;
        } catch (error) {
          this.logger.warn('[quote-authorization] could not read a collection of the quote policy', {
            collectionUri,
            error: error && error.message
          });
        }
      }
      return "the quoted post's quote policy does not allow the requester";
    },

    /** True when the recipient has blocked the actor (a Block of it is in their blocked collection). */
    async isBlockedBy(ctx, recipient, actorUri) {
      const blockedUri = idOf(valueOf(recipient, ['blocked', 'bl:blocked', BLOCKED_PREDICATE]));
      if (!blockedUri) return false;
      if (!isSparqlSafeIri(blockedUri) || !isSparqlSafeIri(actorUri)) throw new Error('unsafe IRI');
      const result = await ctx.call('triplestore.query', {
        query: `
          PREFIX as: <${AS}>
          ASK { <${blockedUri}> as:items ?block . ?block as:object <${actorUri}> . }
        `,
        accept: MIME_TYPES.JSON,
        webId: 'system'
      });
      return result === true || (isObject(result) && result.boolean === true);
    }
  }
};
