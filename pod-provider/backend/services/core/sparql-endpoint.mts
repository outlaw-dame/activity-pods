import { SparqlEndpointService } from '@semapps/sparql-endpoint';

export const ProviderSparqlEndpointService = {
  mixins: [SparqlEndpointService],
  settings: {
    podProvider: true,
    defaultAccept: 'application/ld+json'
  }
};

// Moleculer's service loader reads the default export.
export default ProviderSparqlEndpointService;
