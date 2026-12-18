import { createRequire } from 'node:module';
import path from 'path';
import { JsonLdService } from '@semapps/jsonld';

// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../../config/config.js') as { BASE_URL: string };

export const ProviderJsonLdService = {
  // Don't specify name/dependencies - the mixin provides them
  mixins: [JsonLdService],
  settings: {
    baseUri: CONFIG.BASE_URL,
    cachedContextFiles: [
      {
        uri: 'https://www.w3.org/ns/activitystreams',
        file: path.resolve(import.meta.dirname, '../../config/context-as.json')
      },
      {
        uri: 'https://purl.archive.org/socialweb/blocked',
        file: path.resolve(import.meta.dirname, '../../config/context-blocked.json')
      },
      {
        uri: 'https://purl.archive.org/socialweb/mls',
        file: path.resolve(import.meta.dirname, '../../config/context-mls.json')
      }
    ]
  }
};

// Moleculer's service loader reads the default export.
export default ProviderJsonLdService;
