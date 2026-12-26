import { createRequire } from 'node:module';
import moleculer from 'moleculer';
import { withoutTrailingSlash } from '../../utils/oauth-security.mts';

/** The parts of the service the action uses. */
interface ProtectedResourceMetadataServiceThis {
  settings: { resource: string; authorizationServer: string };
}

const { MoleculerError } = moleculer.Errors;
// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../../config/config.js') as { BASE_URL?: string };

const baseUrl = process.env.SEMAPPS_HOME_URL || CONFIG.BASE_URL || '';

export const OauthProtectedResourceMetadataService = {
  name: 'oauth-protected-resource-metadata',

  settings: {
    // Origins without a trailing slash: ATProto clients refuse an issuer that ends in one, and stop signing in.
    resource: withoutTrailingSlash(process.env.OAUTH_PROTECTED_RESOURCE_URL || baseUrl),
    authorizationServer: withoutTrailingSlash(
      process.env.OAUTH_AUTHORIZATION_SERVER_URL || process.env.OAUTH_ISSUER || baseUrl
    )
  },

  actions: {
    getMetadata: {
      async handler(this: ProtectedResourceMetadataServiceThis) {
        if (!this.settings.resource || !this.settings.authorizationServer) {
          throw new MoleculerError(
            'Protected resource metadata misconfigured',
            500,
            'OAUTH_METADATA_MISCONFIGURED'
          );
        }

        return {
          resource: this.settings.resource,
          authorization_servers: [this.settings.authorizationServer],
          bearer_methods_supported: ['header'],
          dpop_signing_alg_values_supported: ['ES256']
        };
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default OauthProtectedResourceMetadataService;
