import { VerifiableCredentialsService } from '@semapps/crypto';

export const ProviderVerifiableCredentialsService = {
  mixins: [VerifiableCredentialsService],
  settings: {
    podProvider: true
  }
};

// Moleculer's service loader reads the default export.
export default ProviderVerifiableCredentialsService;
