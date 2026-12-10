import { OntologiesRegistryService } from '@semapps/ontologies';

export const ProviderOntologiesRegistryService = {
  // Don't specify name/dependencies - the mixin provides them
  mixins: [OntologiesRegistryService]
};

// Moleculer's service loader reads the default export.
export default ProviderOntologiesRegistryService;
