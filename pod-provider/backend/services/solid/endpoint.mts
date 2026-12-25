import { createRequire } from 'node:module';
import { EndpointService } from '@semapps/solid';

// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../../config/config.js') as { BASE_URL: string; AUTH_ACCOUNTS_DATASET: string };

export const SolidEndpointService = {
  mixins: [EndpointService],
  settings: {
    baseUrl: CONFIG.BASE_URL,
    settingsDataset: CONFIG.AUTH_ACCOUNTS_DATASET
  }
};

// Moleculer's service loader reads the default export.
export default SolidEndpointService;
