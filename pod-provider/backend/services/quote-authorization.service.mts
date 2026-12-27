/**
 * FEP-044f: Consent-respecting quote posts — answering QuoteRequests.
 *
 * A remote (or local) actor that wants to quote one of our users' posts sends them a QuoteRequest. It is answered
 * automatically, from the post's author's outbox:
 *
 *  - Accept { object: <QuoteRequest id>, result: <stamp URI> } when the author allows the quote. The stamp is a
 *    QuoteAuthorization stored on the author's Pod and readable by anyone
 *    (services/quote-authorization-stamps.service.mts): quoting servers dereference `result` and check that it is a
 *    QuoteAuthorization by the quoted author, for this quoting post and this quoted post, and fetch it again
 *    regularly (a stamp that cannot be fetched counts as revoked). A repeated request for the same quote gets the
 *    same stamp. When the stamp cannot be stored, nothing is sent: the requester may ask again later.
 *  - Reject { object: <QuoteRequest id> } when the author does not allow it (FEP-044f: the author SHOULD Reject;
 *    Mastodon always answers): the requester is blocked (or their domain is), the post is not public (then only
 *    its author may quote it), its quote policy does not allow the requester, or the quoting post is not by the
 *    requester or does not quote this post.
 *  - Nothing, when the answer cannot be known yet (a lookup failed: the requester may ask again) or the request
 *    is not the recipient's to answer (no quoted post, a post that is not theirs).
 *
 * The author is allowed to quote when:
 *  - the quoted post is the recipient's own (on their Pod, attributed to them);
 *  - the quoting post (instrument; in the earlier form, object) is by the requester, on the requester's server,
 *    and quotes this post (`quote`, `quoteUrl`, `quoteUri` or `_misskey_quote`, in any form). It is fetched,
 *    signed as the recipient; when the fetch fails, a copy embedded in the request is used if it comes from the
 *    requester's own server (as Mastodon does: a post that is not public may not be fetchable by the recipient);
 *  - neither the requester nor their domain is blocked by the recipient (the blocked collection, through
 *    activitypub.block-enforcement, and the recipient's domain-blocklist trust sources);
 *  - the post is public or unlisted (otherwise only its author may quote it), and its quote policy
 *    (`interactionPolicy.canQuote.automaticApproval`, GoToSocial / FEP-044f vocabulary) names the public, the
 *    requester, or a collection the requester is in. A post without a quote policy may be quoted by anyone.
 *  - The author may always quote their own post (the quote's checks above still apply, the policy does not).
 * There is no manual approval yet.
 * Off switch for these checks: POD_ACTOR_BINDING_CHECK=false (every request is accepted, with a stamp, as before).
 *
 * FEP-044f activity flow (and the earlier form this service also understands):
 *   Requester → QuoteRequest { object: quotedObjectUri, instrument: quotePost }
 *   Requester → QuoteRequest { object: quotePostUri, target: quotedObjectUri }
 *   Us        → Accept { object: quoteRequestId, result: stampUri }   or   Reject { object: quoteRequestId }
 *
 * Revocation is not handled: an incoming Delete of one of our stamps is not processed (we are their only
 * authority), and our users cannot revoke a stamp yet (deleting it and sending Delete is future work).
 */

import { createRequire } from 'node:module';
import { ActivitiesHandlerMixin } from '@semapps/activitypub';
import { getDatasetFromUri } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import {
  isEnabled as isActorBindingEnabled,
  idOf,
  isObject,
  isOnActorPod,
  isSparqlSafeIri,
  names,
  sameIri,
  sameOrigin
} from '../lib/actor-binding.mts';
import {
  STAMPS_SERVICE,
  authorsOf,
  automaticQuoteApprovalOf,
  isPublicAddress,
  isPubliclyAddressed,
  isQuoteRequestType,
  namesOfPost,
  quoteAuthorizationContext,
  quotedIrisOf
} from '../lib/quote-authorization.mts';

/** An activity, a post or an actor, as the handlers read them. */
type ApDocument = Record<string, unknown>;
/** Calls made as a Pod's owner, for the answer that owner's policy gives (no app or person token comes with it). */
const ownerMeta = (ownerUri: string) => ({ webId: ownerUri, impersonatedUser: undefined, dataset: getDatasetFromUri(ownerUri) });

/** Why a QuoteRequest is not accepted: `final` ones are answered with a Reject, the others with nothing. */
interface Refusal {
  reason: string;
  final: boolean;
}
/** The parts of a Moleculer Context the activity handler and the methods use. */
interface QuoteAuthorizationContext {
  call: <T = unknown>(action: string, params: object, opts?: object) => Promise<T>;
}
/** What the Reject names. */
interface RejectInput {
  recipient: ApDocument;
  recipientUri: string;
  requestorUri: string;
  requestId: string;
}
/** The request automaticApprovalRefusalReason checks. */
interface ApprovalInput {
  recipientUri: string;
  requestorUri: string;
  quotePostUri: string;
  quotedObjectUri: string | null;
  embeddedQuotePost?: ApDocument | null;
}
/** The parts of the service the activity handler and the methods use. */
interface QuoteAuthorizationServiceThis {
  logger: {
    info: (message: string, detail: Record<string, unknown>) => void;
    warn: (message: string, detail: Record<string, unknown>) => void;
  };
  automaticApprovalRefusalReason: (ctx: QuoteAuthorizationContext, input: ApprovalInput) => Promise<Refusal | null>;
  sendReject: (ctx: QuoteAuthorizationContext, input: RejectInput) => Promise<void>;
  policyRefusalReason: (
    ctx: QuoteAuthorizationContext,
    input: { recipientUri: string; requestorUri: string; quoted: ApDocument }
  ) => Promise<Refusal | null>;
  quotePostRefusalReason: (
    ctx: QuoteAuthorizationContext,
    input: {
      recipientUri: string;
      requestorUri: string;
      quotePostUri: string;
      quotedObjectUri: string;
      quoted: ApDocument;
      embeddedQuotePost: ApDocument | null;
    }
  ) => Promise<Refusal | null>;
  fetchQuotePost: (ctx: QuoteAuthorizationContext, quotePostUri: string, recipientUri: string) => Promise<unknown>;
  isBlockedBy: (ctx: QuoteAuthorizationContext, ownerUri: string, actorUri: string) => Promise<boolean>;
  isDomainBlockedBy: (ctx: QuoteAuthorizationContext, recipientUri: string, actorUri: string) => Promise<boolean>;
}

// middlewares/trust-evaluator.mts is read with require(), as before.
const require = createRequire(import.meta.url);
const { findActorDomainBlock } = require('../middlewares/trust-evaluator.mts') as {
  findActorDomainBlock: (
    ctx: QuoteAuthorizationContext,
    webId: string,
    actorUri: string,
    options: { strict: boolean }
  ) => Promise<unknown>;
};

const AS_CONTEXT = 'https://www.w3.org/ns/activitystreams';
const FETCH_TIMEOUT_MS = 10000;

const normalizeIri = (value: unknown) => {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
};

const errorMessage = (error: unknown) => (error && (error as Error).message) || String(error);

/** A refusal: `final` ones are answered with a Reject, the others with nothing. */
const final = (reason: string): Refusal => ({ reason, final: true });
const silent = (reason: string): Refusal => ({ reason, final: false });

function withTimeout<T>(promise: Promise<T>, ms: number, label: string) {
  let timer: NodeJS.Timeout | undefined;
  return Promise.race([
    promise,
    new Promise<never>((resolve, reject) => {
      timer = setTimeout(() => reject(new Error(`${label} timed out`)), ms);
      if (typeof timer.unref === 'function') timer.unref();
    })
  ]).finally(() => clearTimeout(timer));
}

export const QuoteAuthorizationService = {
  name: 'activitypub.quote-authorization',
  mixins: [ActivitiesHandlerMixin],

  activities: {
    /**
     * Inbound QuoteRequest → Accept with a QuoteAuthorization stamp, Reject, or nothing (see above).
     */
    quoteRequest: {
      async match(activity: ApDocument | null | undefined) {
        const type = activity?.type || activity?.['@type'];
        return { match: isQuoteRequestType(type), dereferencedActivity: activity };
      },

      async onReceive(
        this: QuoteAuthorizationServiceThis,
        ctx: QuoteAuthorizationContext,
        activity: ApDocument,
        recipientUri: string
      ) {
        const recipient = await ctx
          .call<ApDocument | null>('activitypub.actor.get', { actorUri: recipientUri })
          .catch(() => null);
        if (!recipient || !normalizeIri(recipient.outbox)) return;

        const requestorUri = normalizeIri(idOf(activity.actor));
        // FEP-044f: object is the quoted post, instrument the quote. Earlier form: object is the quote, target
        // the quoted post.
        const fep044f = activity.instrument !== undefined && activity.instrument !== null;
        const quotePost = fep044f ? activity.instrument : activity.object;
        const quotePostUri = normalizeIri(idOf(quotePost));
        const quotedObjectUri = normalizeIri(idOf(fep044f ? activity.object : activity.target));
        const requestId = normalizeIri(activity.id || activity['@id']);

        if (!requestorUri || !quotePostUri || !requestId) return;
        const context = {
          request: requestId,
          requestor: requestorUri,
          quoted: quotedObjectUri,
          recipient: recipientUri
        };

        if (isActorBindingEnabled()) {
          const refusal = await this.automaticApprovalRefusalReason(ctx, {
            recipientUri,
            requestorUri,
            quotePostUri,
            quotedObjectUri,
            embeddedQuotePost: isObject(quotePost) ? quotePost : null
          });
          if (refusal) {
            if (!refusal.final) {
              this.logger.info(`[quote-authorization] not answering a QuoteRequest: ${refusal.reason}`, context);
              return;
            }
            this.logger.info(`[quote-authorization] rejecting a QuoteRequest: ${refusal.reason}`, context);
            await this.sendReject(ctx, { recipient, recipientUri, requestorUri, requestId });
            return;
          }
        } else if (!quotedObjectUri) {
          // Even with the checks off, a stamp names the quoted post.
          return;
        }

        let stampUri: unknown;
        try {
          stampUri = await ctx.call(`${STAMPS_SERVICE}.issue`, {
            authorUri: recipientUri,
            quotePostUri,
            quotedObjectUri
          });
        } catch (error) {
          // Not an answer: without a stamp to point to, no Accept; the requester may ask again.
          this.logger.warn('[quote-authorization] could not store a QuoteAuthorization; not answering yet', {
            ...context,
            error: errorMessage(error)
          });
          return;
        }

        // Sent as the quoted post's author: the inbox runs as the system, and the outbox takes activities only
        // from a Pod's owner or the apps it registered (middlewares/app-control.mts).
        await ctx.call(
          'activitypub.outbox.post',
          {
            collectionUri: recipient.outbox,
            '@context': quoteAuthorizationContext(),
            type: 'Accept',
            actor: recipientUri,
            object: requestId,
            result: stampUri,
            to: requestorUri
          },
          { meta: ownerMeta(recipientUri) }
        );
      }
    }
  },

  methods: {
    async sendReject(
      ctx: QuoteAuthorizationContext,
      { recipient, recipientUri, requestorUri, requestId }: RejectInput
    ) {
      await ctx.call(
        'activitypub.outbox.post',
        {
          collectionUri: recipient.outbox,
          '@context': AS_CONTEXT,
          type: 'Reject',
          actor: recipientUri,
          object: requestId,
          to: requestorUri
        },
        { meta: ownerMeta(recipientUri) }
      );
    },

    /**
     * Why a QuoteRequest must not be accepted automatically, or null when the quoted post's author allows it.
     * Returns { reason, final }: a final refusal is the author's answer (Reject); any other (a lookup that failed,
     * a request that is not the recipient's to answer) gets no answer. Nothing is accepted on a doubt.
     */
    async automaticApprovalRefusalReason(
      this: QuoteAuthorizationServiceThis,
      ctx: QuoteAuthorizationContext,
      { recipientUri, requestorUri, quotePostUri, quotedObjectUri, embeddedQuotePost = null }: ApprovalInput
    ) {
      if (!quotedObjectUri) return silent('the request names no quoted post');
      if (!isOnActorPod(quotedObjectUri, recipientUri)) return silent("the quoted post is not on the recipient's Pod");
      for (const iri of [requestorUri, quotePostUri, quotedObjectUri]) {
        if (!isSparqlSafeIri(iri)) return final(`not a usable IRI: ${iri}`);
      }

      let quoted: unknown;
      try {
        quoted = await ctx.call('ldp.resource.get', {
          resourceUri: quotedObjectUri,
          accept: MIME_TYPES.JSON,
          webId: 'system'
        });
      } catch (error) {
        return silent(`the quoted post could not be read (${errorMessage(error)})`);
      }
      if (!isObject(quoted)) return silent('the quoted post could not be read');

      const authors = authorsOf(quoted);
      if (authors.length > 0 && !authors.every(author => sameIri(author, recipientUri))) {
        return silent('the quoted post is not by the recipient');
      }

      // The quoting post must come from the requester's server (their own Pod, for a requester on this server).
      const local = sameOrigin(requestorUri, recipientUri);
      if (local ? !isOnActorPod(quotePostUri, requestorUri) : !sameOrigin(quotePostUri, requestorUri)) {
        return final("the quoting post is not on the requester's server");
      }

      // The author may always quote their own post; the policy, the audience and the blocks are for others.
      if (!sameIri(requestorUri, recipientUri)) {
        const refusal = await this.policyRefusalReason(ctx, { recipientUri, requestorUri, quoted });
        if (refusal) return refusal;
      }

      return this.quotePostRefusalReason(ctx, {
        recipientUri,
        requestorUri,
        quotePostUri,
        quotedObjectUri,
        quoted,
        embeddedQuotePost
      });
    },

    /** Blocks, audience and quote policy of the quoted post, for a requester who is not its author. */
    async policyRefusalReason(
      this: QuoteAuthorizationServiceThis,
      ctx: QuoteAuthorizationContext,
      { recipientUri, requestorUri, quoted }: { recipientUri: string; requestorUri: string; quoted: ApDocument }
    ) {
      try {
        if (await this.isBlockedBy(ctx, recipientUri, requestorUri)) return final('the requester is blocked');
      } catch (error) {
        return silent(`the blocks could not be checked (${errorMessage(error)})`);
      }
      try {
        if (await this.isDomainBlockedBy(ctx, recipientUri, requestorUri)) {
          return final("the requester's domain is blocked");
        }
      } catch (error) {
        return silent(`the domain blocks could not be checked (${errorMessage(error)})`);
      }

      // Whatever the policy says, a post that is not public is its author's alone to quote: a policy cannot
      // give more than the post's audience.
      if (!isPubliclyAddressed(quoted)) return final('the quoted post is not public (only its author may quote it)');

      const automaticApproval = automaticQuoteApprovalOf(quoted);
      // No quote policy on the post: a public post may be quoted by anyone.
      if (automaticApproval === null) return null;
      if (automaticApproval.some(isPublicAddress)) return null;
      if (names(automaticApproval, requestorUri)) return null;
      let lookupFailed = false;
      for (const entry of automaticApproval) {
        const collectionUri = idOf(entry);
        if (!collectionUri || !isOnActorPod(collectionUri, recipientUri)) continue;
        try {
          // eslint-disable-next-line no-await-in-loop
          if (await ctx.call('activitypub.collection.includes', { collectionUri, itemUri: requestorUri })) return null;
        } catch (error) {
          lookupFailed = true;
          this.logger.warn('[quote-authorization] could not read a collection of the quote policy', {
            collectionUri,
            error: errorMessage(error)
          });
        }
      }
      if (lookupFailed) return silent("the quote policy's collections could not be read");
      return final("the quoted post's quote policy does not allow the requester");
    },

    /** The quoting post must be the requester's and quote the quoted post. */
    async quotePostRefusalReason(
      this: QuoteAuthorizationServiceThis,
      ctx: QuoteAuthorizationContext,
      {
        recipientUri,
        requestorUri,
        quotePostUri,
        quotedObjectUri,
        quoted,
        embeddedQuotePost
      }: {
        recipientUri: string;
        requestorUri: string;
        quotePostUri: string;
        quotedObjectUri: string;
        quoted: ApDocument;
        embeddedQuotePost: ApDocument | null;
      }
    ) {
      let quotePost: unknown;
      try {
        quotePost = await withTimeout(
          this.fetchQuotePost(ctx, quotePostUri, recipientUri),
          FETCH_TIMEOUT_MS,
          'quoting post fetch'
        );
      } catch (error) {
        // A post the recipient may not fetch (not public) is still known through the copy embedded in the
        // request, when that copy comes from the requester's own server (the request is theirs).
        if (
          isObject(embeddedQuotePost) &&
          sameIri(idOf(embeddedQuotePost), quotePostUri) &&
          sameOrigin(quotePostUri, requestorUri)
        ) {
          quotePost = embeddedQuotePost;
        } else {
          return silent(`the quoting post could not be fetched (${errorMessage(error)})`);
        }
      }
      if (!isObject(quotePost)) return silent('the quoting post could not be fetched');
      // A document that names no id (or another one) is not that post, wherever it was served from (a fetch
      // follows redirects).
      if (!sameIri(idOf(quotePost), quotePostUri)) return final('the quoting post is not served under its id');

      const authors = authorsOf(quotePost);
      if (authors.length === 0 || !authors.every(author => sameIri(author, requestorUri))) {
        return final('the quoting post is not by the requester');
      }
      const quotedNames = namesOfPost(quoted, quotedObjectUri);
      if (!quotedIrisOf(quotePost).some(iri => quotedNames.some(name => sameIri(iri, name)))) {
        return final('the quoting post does not quote this post');
      }
      return null;
    },

    /**
     * The quoting post: read from the Pod when it is local, otherwise fetched from its server, signed as the
     * recipient. Never from the recipient's copy of remote data (ldp.remote.get reads it first by default): any
     * triple stored under that id counts as a copy, and an inbound activity stores the nodes it embeds under the
     * ids it gives them, so anyone could decide what the quoting post says.
     */
    async fetchQuotePost(ctx: QuoteAuthorizationContext, quotePostUri: string, recipientUri: string) {
      if (sameOrigin(quotePostUri, recipientUri)) {
        return ctx.call(
          'ldp.resource.get',
          { resourceUri: quotePostUri, accept: MIME_TYPES.JSON, webId: 'system' },
          { meta: { webId: 'system', dataset: getDatasetFromUri(quotePostUri) } }
        );
      }
      return ctx.call(
        'ldp.remote.get',
        { resourceUri: quotePostUri, accept: MIME_TYPES.JSON, webId: recipientUri, strategy: 'networkOnly' },
        { meta: { webId: recipientUri, dataset: getDatasetFromUri(recipientUri) } }
      );
    },

    /** True when the recipient has blocked the actor (activitypub.block-enforcement: their blocked collection). */
    async isBlockedBy(ctx: QuoteAuthorizationContext, ownerUri: string, actorUri: string) {
      return Boolean(await ctx.call('activitypub.block-enforcement.isBlocked', { ownerUri, actorUri, fresh: true }));
    },

    /** True when one of the recipient's domain-blocklist trust sources covers the actor's host. */
    async isDomainBlockedBy(ctx: QuoteAuthorizationContext, recipientUri: string, actorUri: string) {
      return Boolean(await findActorDomainBlock(ctx, recipientUri, actorUri, { strict: true }));
    }
  }
};

// Moleculer's service loader reads the default export.
export default QuoteAuthorizationService;
