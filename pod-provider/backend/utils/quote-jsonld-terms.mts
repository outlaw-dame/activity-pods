/**
 * JSON-LD terms for quote posts and interaction policies, registered as an ontology so they are part of every
 * context the pod uses (services/core/ontologies.mts). Spelled as Mastodon's context (app/helpers/context_helper.rb)
 * spells them, which GoToSocial, Misskey and Fedify read the same way.
 *
 * Without them the pod's context maps these keys to `_:` blank-node predicates (context-as.json has
 * "@vocab": "_:"), so a post's quote and its quote policy were dropped when stored, or, given with their own inline
 * context, came back under their full IRIs, which Mastodon does not read:
 *
 *   quote, quoteUrl, quoteUri, _misskey_quote   the post a post quotes (FEP-044f, Misskey, Fedibird); a quote
 *                                               made in a Pod app reached other servers as a plain post
 *   quoteAuthorization, QuoteRequest,           the request to quote and the stamp that approves it (FEP-044f)
 *   QuoteAuthorization
 *   interactionPolicy, canQuote, canLike,       who may quote, like or boost a post (GoToSocial's vocabulary,
 *   canAnnounce, automaticApproval,             FEP-044f). Mastodon 4.5 lets its users quote a post only when
 *   manualApproval                              its policy says so.
 *
 *   canReply                                    who may reply (GoToSocial, inside interactionPolicy;
 *                                               utils/reply-interaction-policy.mts). The older canReply at the top
 *                                               of a post (toot:canReply, utils/reply-policies.mts) brings its own
 *                                               context, which comes after this one and so names it there
 *   ReplyRequest, ReplyAuthorization,           the request to reply, and the stamp that approves it (GoToSocial)
 *   replyAuthorization
 */
export const GTS = 'https://gotosocial.org/ns#';
export const FEP044F = 'https://w3id.org/fep/044f#';

export const quoteJsonldTerms = Object.freeze({
  gts: GTS,
  quote: Object.freeze({ '@id': `${FEP044F}quote`, '@type': '@id' }),
  quoteAuthorization: Object.freeze({ '@id': `${FEP044F}quoteAuthorization`, '@type': '@id' }),
  QuoteRequest: `${FEP044F}QuoteRequest`,
  QuoteAuthorization: `${FEP044F}QuoteAuthorization`,
  quoteUrl: 'https://www.w3.org/ns/activitystreams#quoteUrl',
  quoteUri: 'http://fedibird.com/ns#quoteUri',
  _misskey_quote: 'https://misskey-hub.net/ns#_misskey_quote',
  interactionPolicy: Object.freeze({ '@id': 'gts:interactionPolicy', '@type': '@id' }),
  canQuote: Object.freeze({ '@id': 'gts:canQuote', '@type': '@id' }),
  canReply: Object.freeze({ '@id': 'gts:canReply', '@type': '@id' }),
  ReplyRequest: 'gts:ReplyRequest',
  ReplyAuthorization: 'gts:ReplyAuthorization',
  replyAuthorization: Object.freeze({ '@id': 'gts:replyAuthorization', '@type': '@id' }),
  canLike: Object.freeze({ '@id': 'gts:canLike', '@type': '@id' }),
  canAnnounce: Object.freeze({ '@id': 'gts:canAnnounce', '@type': '@id' }),
  automaticApproval: Object.freeze({ '@id': 'gts:automaticApproval', '@type': '@id' }),
  manualApproval: Object.freeze({ '@id': 'gts:manualApproval', '@type': '@id' })
});

export const quoteTerms = {
  prefix: 'gts',
  namespace: GTS,
  jsonldContext: quoteJsonldTerms
};
