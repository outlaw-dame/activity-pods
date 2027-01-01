/**
 * Answering GoToSocial's ReplyRequests (docs.gotosocial.org, federation, interaction controls).
 *
 * When a post limits who may reply, a server that follows the protocol asks before it shows or sends on a reply:
 *
 *   Requester → ReplyRequest { object: our post, instrument: the reply }
 *   Us        → Accept { object: <request>, result: <ReplyAuthorization stamp> }   or   Reject { object: <request> }
 *
 * The answer follows the post's own reply policy (reply-policies.precheckInboundReply, the same check a reply that
 * just arrives gets), after the author's blocks. Nothing is sent when it can't be known: the requester may ask again.
 * The reply itself then arrives as any other, and is checked and recorded there.
 */
import { ActivitiesHandlerMixin } from '@semapps/activitypub';
import { getDatasetFromUri } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import { idOf, isObject, isOnActorPod, isSparqlSafeIri, sameIri, sameOrigin } from '../lib/actor-binding.mts';
import { authorsOf, iriOf, isPubliclyAddressed, namesOfPost, valuesOf } from '../lib/quote-authorization.mts';
import { REPLY_STAMPS_SERVICE, isReplyRequestType, replyAuthorizationContext } from '../lib/reply-authorization.mts';
import { QuoteAuthorizationService } from './quote-authorization.service.mts';

type ApDocument = Record<string, unknown>;
interface Context {
  call: <T = unknown>(action: string, params: object, opts?: object) => Promise<T>;
}
type Answer = 'accept' | 'reject' | 'none';
interface ReplyInput {
  recipientUri: string;
  requestorUri: string;
  replyUri: string;
  postUri: string;
  embedded: ApDocument | null;
}
interface ServiceThis {
  logger: {
    info: (message: string, detail: Record<string, unknown>) => void;
    warn: (message: string, detail: Record<string, unknown>) => void;
  };
  answerTo: (ctx: Context, input: ReplyInput) => Promise<{ answer: Answer; reason: string }>;
  isBlockedBy: (ctx: Context, ownerUri: string, actorUri: string) => Promise<boolean>;
  isDomainBlockedBy: (ctx: Context, ownerUri: string, actorUri: string) => Promise<boolean>;
  fetchQuotePost: (ctx: Context, postUri: string, recipientUri: string) => Promise<unknown>;
}

const AS = 'https://www.w3.org/ns/activitystreams#';
const ownerMeta = (ownerUri: string) => ({
  webId: ownerUri,
  impersonatedUser: undefined,
  dataset: getDatasetFromUri(ownerUri)
});
const errorMessage = (error: unknown) => (error && (error as Error).message) || String(error);
const inReplyToOf = (post: unknown) =>
  valuesOf(post, ['inReplyTo', 'as:inReplyTo', `${AS}inReplyTo`])
    .map(iriOf)
    .filter((iri): iri is string => Boolean(iri));

const { isBlockedBy, isDomainBlockedBy, fetchQuotePost } = QuoteAuthorizationService.methods;

export const ReplyAuthorizationService = {
  name: 'activitypub.reply-authorization',
  mixins: [ActivitiesHandlerMixin],
  dependencies: ['reply-policies'],

  activities: {
    replyRequest: {
      async match(activity: ApDocument | null | undefined) {
        return { match: isReplyRequestType(activity?.type ?? activity?.['@type']), dereferencedActivity: activity };
      },

      async onReceive(this: ServiceThis, ctx: Context, activity: ApDocument, recipientUri: string) {
        const requestorUri = idOf(activity.actor);
        const replyUri = idOf(activity.instrument);
        const postUri = idOf(activity.object);
        const requestId = idOf(activity);
        if (!requestorUri || !replyUri || !postUri || !requestId) return;
        const detail = { request: requestId, requestor: requestorUri, post: postUri, recipient: recipientUri };
        const recipient = await ctx
          .call<ApDocument | null>('activitypub.actor.get', { actorUri: recipientUri })
          .catch(() => null);
        if (typeof recipient?.outbox !== 'string') return;

        let verdict: { answer: Answer; reason: string };
        let stampUri: unknown;
        try {
          verdict = await this.answerTo(ctx, {
            recipientUri,
            requestorUri,
            replyUri,
            postUri,
            embedded: isObject(activity.instrument) ? activity.instrument : null
          });
          if (verdict.answer === 'accept') {
            stampUri = await ctx.call(`${REPLY_STAMPS_SERVICE}.issue`, {
              authorUri: recipientUri,
              quotePostUri: replyUri,
              quotedObjectUri: postUri
            });
          }
        } catch (error) {
          this.logger.warn('[reply-authorization] could not answer a ReplyRequest yet', {
            ...detail,
            error: errorMessage(error)
          });
          return;
        }
        this.logger.info(`[reply-authorization] ${verdict.answer}: ${verdict.reason}`, detail);
        if (verdict.answer === 'none') return;
        await ctx.call(
          'activitypub.outbox.post',
          {
            collectionUri: recipient.outbox,
            '@context': replyAuthorizationContext(),
            type: verdict.answer === 'accept' ? 'Accept' : 'Reject',
            actor: recipientUri,
            object: requestId,
            ...(verdict.answer === 'accept' ? { result: stampUri } : {}),
            to: requestorUri
          },
          { meta: ownerMeta(recipientUri) }
        );
      }
    }
  },

  methods: {
    isBlockedBy,
    isDomainBlockedBy,
    fetchQuotePost,

    /** The answer, and why. A lookup that fails throws. */
    async answerTo(this: ServiceThis, ctx: Context, input: ReplyInput): Promise<{ answer: Answer; reason: string }> {
      const { recipientUri, requestorUri, replyUri, postUri, embedded } = input;
      for (const iri of [requestorUri, replyUri, postUri]) {
        if (!isSparqlSafeIri(iri)) return { answer: 'none', reason: 'not a usable IRI' };
      }
      if (!isOnActorPod(postUri, recipientUri))
        return { answer: 'none', reason: "the post is not on the recipient's Pod" };
      const post = await ctx.call('ldp.resource.get', {
        resourceUri: postUri,
        accept: MIME_TYPES.JSON,
        webId: 'system'
      });
      if (!isObject(post) || !authorsOf(post).every(author => sameIri(author, recipientUri))) {
        return { answer: 'none', reason: "the post is not the recipient's" };
      }

      const local = sameOrigin(requestorUri, recipientUri);
      if (local ? !isOnActorPod(replyUri, requestorUri) : !sameOrigin(replyUri, requestorUri)) {
        return { answer: 'reject', reason: "the reply is not on the requester's server" };
      }
      if (await this.isBlockedBy(ctx, recipientUri, requestorUri)) return { answer: 'reject', reason: 'blocked' };
      if (await this.isDomainBlockedBy(ctx, recipientUri, requestorUri)) {
        return { answer: 'reject', reason: 'domain blocked' };
      }
      // Who a post for fewer people than everyone reached isn't known here for certain, so a request about one is left.
      if (!isPubliclyAddressed(post)) return { answer: 'none', reason: 'the post is not public' };

      // The reply is usually not served before it is approved, so the copy in the request counts, as its server sent it.
      let reply: unknown =
        embedded && sameIri(idOf(embedded), replyUri) && inReplyToOf(embedded).length > 0 ? embedded : null;
      if (!reply) reply = await this.fetchQuotePost(ctx, replyUri, recipientUri);
      if (!isObject(reply) || !sameIri(idOf(reply), replyUri))
        return { answer: 'none', reason: 'the reply could not be read' };
      const authors = authorsOf(reply);
      if (authors.length === 0 || !authors.every(author => sameIri(author, requestorUri))) {
        return { answer: 'reject', reason: 'the reply is not by the requester' };
      }
      const names = namesOfPost(post, postUri);
      if (!inReplyToOf(reply).some(parent => names.some(name => sameIri(parent, name)))) {
        return { answer: 'reject', reason: 'the reply does not answer this post' };
      }

      const verdict = await ctx.call<{ accepted?: boolean; reason?: string }>('reply-policies.precheckInboundReply', {
        activity: {
          type: 'Create',
          actor: requestorUri,
          object: { id: replyUri, type: 'Note', attributedTo: requestorUri, inReplyTo: postUri }
        },
        replyActorUri: requestorUri
      });
      return { answer: verdict.accepted === true ? 'accept' : 'reject', reason: verdict.reason ?? 'policy' };
    }
  }
};

// Moleculer's service loader reads the default export.
export default ReplyAuthorizationService;
