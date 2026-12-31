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
      },
      // Every sign-up reads the new account's keys with this context, so without a copy here nobody could sign up
      // on a node that has just started while w3id.org doesn't answer.
      {
        uri: 'https://w3id.org/security/multikey/v1',
        file: path.resolve(import.meta.dirname, '../../config/context-multikey-v1.json')
      },
      // Most actors and activities of other servers name this one.
      {
        uri: 'https://w3id.org/security/v1',
        file: path.resolve(import.meta.dirname, '../../config/context-security-v1.json')
      }
    ]
  }
};

// Moleculer's service loader reads the default export.
export default ProviderJsonLdService;
