/**
 * The JSON-LD term for an actor's own statement of its address (FEP-2c59), registered as an ontology so it is part of
 * every context the Pod uses (services/core/ontologies.mts). Mastodon reads it from 4.6.
 *
 * It is written only by services/fediverse-address.service.mts, for an address on a domain of the person's own.
 */
export const WEBFINGER_NS = 'https://purl.archive.org/socialweb/webfinger#';
export const WEBFINGER_PREDICATE = `${WEBFINGER_NS}webfinger`;

export const webfingerTerms = {
  prefix: 'wf',
  namespace: WEBFINGER_NS,
  jsonldContext: Object.freeze({
    wf: WEBFINGER_NS,
    webfinger: 'wf:webfinger'
  })
};
