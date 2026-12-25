import { SignatureService } from '@semapps/crypto';

export const ProviderSignatureService = {
  mixins: [SignatureService]
};

// Moleculer's service loader reads the default export.
export default ProviderSignatureService;
