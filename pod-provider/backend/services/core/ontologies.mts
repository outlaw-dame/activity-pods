import { createRequire } from 'node:module';
import {
  OntologiesService,
  as,
  sec,
  dc,
  did,
  pair,
  void as voidOntology,
  interop,
  notify,
  oidc,
  solid,
  apods,
  pim,
  vcard
} from '@semapps/ontologies';
import { mediaTerms } from '../../utils/media-jsonld-terms.mts';
import { mlsTerms } from '../../utils/mls-jsonld-terms.mts';
import { featuredCollectionsTerms } from '../../utils/featured-collections-jsonld-terms.mts';
import { quoteTerms } from '../../utils/quote-jsonld-terms.mts';
import { oldPostsTerms } from '../../utils/old-posts-jsonld-terms.mts';
import { webfingerTerms } from '../../utils/webfinger-jsonld-terms.mts';

// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../../config/config.js') as { AUTH_ACCOUNTS_DATASET: string };

export const ProviderOntologiesService = {
  // Don't specify name/dependencies - the mixin provides them
  mixins: [OntologiesService],
  settings: {
    // TODO remove pair from core ontologies
    // These are mandatory actor semantics in every Pod cell, not ephemeral
    // registrations that may land on a sibling while a replica is starting.
    // Declare them in the local ontology baseline before other services use
    // jsonld.parser/ldp.registry, including during four-cell startup.
    ontologies: [as, sec, apods, interop, notify, oidc, solid, dc, pair, vcard, pim, voidOntology, did, mediaTerms, mlsTerms, featuredCollectionsTerms, quoteTerms, webfingerTerms, oldPostsTerms],
    persistRegistry: true,
    settingsDataset: CONFIG.AUTH_ACCOUNTS_DATASET
  }
};

// Moleculer's service loader reads the default export.
export default ProviderOntologiesService;
