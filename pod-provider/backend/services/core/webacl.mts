import { createRequire } from 'node:module';
import { WebAclService } from '@semapps/webacl';

// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../../config/config.js') as { BASE_URL: string };

export const ProviderWebAclService = {
  mixins: [WebAclService],
  settings: {
    baseUrl: CONFIG.BASE_URL,
    podProvider: true
  }
};

// Moleculer's service loader reads the default export.
export default ProviderWebAclService;
