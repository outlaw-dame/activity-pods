'use strict';

// FEP-044f quote authorizations: what the QuoteRequest handler (services/quote-authorization.service.js) and the
// container that keeps the stamps (services/quote-authorization-stamps.service.js) share.
//
// A stamp is the QuoteAuthorization the quoted post's author issues for one quote of one post. Mastodon (and the
// other FEP-044f implementations) take the `result` of our Accept as the stamp's URI, dereference it, and keep
// dereferencing it about weekly: a stamp that cannot be fetched counts as revoked. They read it in compact form,
// with the ActivityStreams context, so it is served exactly as Mastodon serves its own:
//
//   { "@context": ["https://www.w3.org/ns/activitystreams", { QuoteAuthorization, gts, interactingObject,
//     interactionTarget }], "type": "QuoteAuthorization", "id", "attributedTo", "interactingObject",
//     "interactionTarget" }

const { idOf, isObject, listOf } = require('./actor-binding');

const AS_CONTEXT = 'https://www.w3.org/ns/activitystreams';
const AS = 'https://www.w3.org/ns/activitystreams#';
const GTS = 'https://gotosocial.org/ns#';
const FEP044F = 'https://w3id.org/fep/044f#';

const QUOTE_REQUEST_TYPE = `${FEP044F}QuoteRequest`;
const QUOTE_AUTHORIZATION_TYPE = `${FEP044F}QuoteAuthorization`;
const INTERACTING_OBJECT = `${GTS}interactingObject`;
const INTERACTION_TARGET = `${GTS}interactionTarget`;

// The FEP-044f terms, as Mastodon's context for a stamp defines them.
const FEP044F_TERMS = Object.freeze({
  QuoteAuthorization: QUOTE_AUTHORIZATION_TYPE,
  QuoteRequest: QUOTE_REQUEST_TYPE,
  gts: GTS,
  interactingObject: Object.freeze({ '@id': 'gts:interactingObject', '@type': '@id' }),
  interactionTarget: Object.freeze({ '@id': 'gts:interactionTarget', '@type': '@id' })
});

/** The context stamps are stored and served with, and the context of our Accept. */
const QUOTE_AUTHORIZATION_CONTEXT = Object.freeze([AS_CONTEXT, FEP044F_TERMS]);

/** A copy of QUOTE_AUTHORIZATION_CONTEXT, for a resource or a call that may change what it is given. */
const quoteAuthorizationContext = () => JSON.parse(JSON.stringify(QUOTE_AUTHORIZATION_CONTEXT));

// The container (one per Pod, under <pod>/data) holding the Pod owner's stamps.
const STAMPS_SERVICE = 'quote-authorization-stamps';
const STAMPS_PATH = '/quote-authorizations';

const PUBLIC_ADDRESSES = [`${AS}Public`, 'as:Public', 'Public'];

// Where a post names the post it quotes: FEP-044f `quote`, `quoteUrl` (as: extension, Misskey), Fedibird's
// `quoteUri` and Misskey's `_misskey_quote`, each compact, prefixed or expanded (a fetched post is compacted with
// the Pod's own context, which defines none of them).
const QUOTE_KEYS = [
  'quote',
  `${FEP044F}quote`,
  'quoteUrl',
  'as:quoteUrl',
  `${AS}quoteUrl`,
  'quoteUri',
  'fedibird:quoteUri',
  'http://fedibird.com/ns#quoteUri',
  '_misskey_quote',
  'misskey:_misskey_quote',
  'https://misskey-hub.net/ns#_misskey_quote'
];

/** The value of a property given in compact, prefixed or expanded form. */
function valueOf(resource, keys) {
  if (!isObject(resource)) return undefined;
  for (const key of keys) {
    if (resource[key] !== undefined) return resource[key];
  }
  return undefined;
}

/** Every value of a property, in any of its forms. */
function valuesOf(resource, keys) {
  if (!isObject(resource)) return [];
  return keys.flatMap(key => listOf(resource[key]));
}

/** An IRI given as a string, a node ({ id } / { @id }) or a literal ({ @value }). */
function iriOf(value) {
  if (isObject(value) && typeof value['@value'] === 'string') return value['@value'] || null;
  return idOf(value);
}

const isPublicAddress = value => PUBLIC_ADDRESSES.includes(iriOf(value));

/** True when the post is addressed to the public (in `to` or `cc`: public or unlisted). */
function isPubliclyAddressed(post) {
  return ['to', 'cc'].some(field => valuesOf(post, [field, `as:${field}`, `${AS}${field}`]).some(isPublicAddress));
}

/** The authors of a post (attributedTo), as IRIs. */
function authorsOf(post) {
  return valuesOf(post, ['attributedTo', 'as:attributedTo', `${AS}attributedTo`])
    .map(iriOf)
    .filter(Boolean);
}

/** The IRIs a post says it quotes. */
function quotedIrisOf(post) {
  return valuesOf(post, QUOTE_KEYS).map(iriOf).filter(Boolean);
}

/** The ids and urls a post can be named by (a quote may give the quoted post's url). */
function namesOfPost(post, uri) {
  const urls = valuesOf(post, ['url', 'as:url', `${AS}url`]).map(value =>
    isObject(value) ? iriOf(value.href) || iriOf(value) : iriOf(value)
  );
  return [uri, idOf(post), ...urls].filter(Boolean);
}

/** The quote policy's automaticApproval list of a post, or null when the post states no quote policy. */
function automaticQuoteApprovalOf(post) {
  const policy = listOf(valueOf(post, ['interactionPolicy', 'gts:interactionPolicy', `${GTS}interactionPolicy`]))[0];
  const canQuote = listOf(valueOf(policy, ['canQuote', 'gts:canQuote', `${GTS}canQuote`]))[0];
  if (!isObject(canQuote)) return null;
  return listOf(valueOf(canQuote, ['automaticApproval', 'gts:automaticApproval', `${GTS}automaticApproval`]));
}

/** True when the activity's type is QuoteRequest (compact term or full IRI). */
function isQuoteRequestType(type) {
  return listOf(type).some(t => t === QUOTE_REQUEST_TYPE || t === 'QuoteRequest');
}

/** The stamp, as stored (its id is given by the container). */
function stampResource({ authorUri, quotePostUri, quotedObjectUri }) {
  return {
    '@context': quoteAuthorizationContext(),
    type: 'QuoteAuthorization',
    attributedTo: authorUri,
    interactingObject: quotePostUri,
    interactionTarget: quotedObjectUri
  };
}

module.exports = {
  AS,
  AS_CONTEXT,
  GTS,
  FEP044F,
  FEP044F_TERMS,
  QUOTE_AUTHORIZATION_CONTEXT,
  quoteAuthorizationContext,
  QUOTE_AUTHORIZATION_TYPE,
  QUOTE_REQUEST_TYPE,
  INTERACTING_OBJECT,
  INTERACTION_TARGET,
  STAMPS_SERVICE,
  STAMPS_PATH,
  QUOTE_KEYS,
  valueOf,
  valuesOf,
  iriOf,
  isPublicAddress,
  isPubliclyAddressed,
  authorsOf,
  quotedIrisOf,
  namesOfPost,
  automaticQuoteApprovalOf,
  isQuoteRequestType,
  stampResource
};
