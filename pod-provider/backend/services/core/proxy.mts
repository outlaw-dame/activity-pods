import { ProxyService } from '@semapps/crypto';

export const ProviderProxyService = {
  mixins: [ProxyService],
  settings: {
    podProvider: true
  }
};

// Moleculer's service loader reads the default export.
export default ProviderProxyService;
