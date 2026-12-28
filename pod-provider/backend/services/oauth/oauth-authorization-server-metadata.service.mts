import { createRequire } from 'node:module';
import moleculer from 'moleculer';
import { withoutTrailingSlash } from '../../utils/oauth-security.mts';

/** The parts of the service the action uses. */
interface AuthorizationServerMetadataServiceThis {
  settings: {
    issuer: string;
    authorizationEndpoint: string;
    tokenEndpoint: string;
    parEndpoint: string;
    revocationEndpoint: string;
    dpopNonceEndpoint: string;
    scopesSupported: string[];
  };
}

const { MoleculerError } = moleculer.Errors;
// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../../config/config.js') as { BASE_URL?: string };

const baseUrl = process.env.SEMAPPS_HOME_URL || CONFIG.BASE_URL || '';
const normalizedBaseUrl = withoutTrailingSlash(baseUrl);

// The fixed scopes, and the widest form of each granular one this server takes (https://atproto.com/specs/permission).
// Granular rpc: and space: scopes are taken too, but have no single widest form to list.
const DEFAULT_SCOPES = 'atproto,transition:generic,transition:chat.bsky,repo:*,blob:*/*,identity:*';

function joinUrl(base: unknown, path: unknown) {
  const cleanBase = String(base || '').replace(/\/+$/, '');
  const cleanPath = String(path || '').startsWith('/') ? String(path) : `/${String(path || '')}`;
  return cleanBase ? `${cleanBase}${cleanPath}` : '';
}

export const OauthAuthorizationServerMetadataService = {
  name: 'oauth-authorization-server-metadata',

  settings: {
    issuer: withoutTrailingSlash(process.env.OAUTH_ISSUER || normalizedBaseUrl),
    authorizationEndpoint: process.env.OAUTH_AUTHORIZATION_ENDPOINT || joinUrl(normalizedBaseUrl, '/oauth/authorize'),
    tokenEndpoint: process.env.OAUTH_TOKEN_ENDPOINT || joinUrl(normalizedBaseUrl, '/oauth/token'),
    parEndpoint: process.env.OAUTH_PAR_ENDPOINT || joinUrl(normalizedBaseUrl, '/oauth/par'),
    // RFC 7009: apps find where to sign themselves out (POST /oauth/revoke), as on Bluesky's servers.
    revocationEndpoint: process.env.OAUTH_REVOCATION_ENDPOINT || joinUrl(normalizedBaseUrl, '/oauth/revoke'),
    dpopNonceEndpoint: process.env.OAUTH_DPOP_NONCE_ENDPOINT || joinUrl(normalizedBaseUrl, '/oauth/dpop-nonce'),
    scopesSupported: String(process.env.OAUTH_SCOPES_SUPPORTED || DEFAULT_SCOPES).split(',').map(v => v.trim()).filter(Boolean)
  },

  actions: {
    getMetadata: {
      async handler(this: AuthorizationServerMetadataServiceThis) {
        const required = [
          ['OAUTH_ISSUER', this.settings.issuer],
          ['OAUTH_AUTHORIZATION_ENDPOINT', this.settings.authorizationEndpoint],
          ['OAUTH_TOKEN_ENDPOINT', this.settings.tokenEndpoint],
          ['OAUTH_PAR_ENDPOINT', this.settings.parEndpoint],
          ['OAUTH_DPOP_NONCE_ENDPOINT', this.settings.dpopNonceEndpoint]
        ];

        const missing = required.filter(([, value]) => !value).map(([key]) => key);
        if (missing.length > 0) {
          throw new MoleculerError(
            `OAuth metadata misconfigured: missing ${missing.join(', ')}`,
            500,
            'OAUTH_METADATA_MISCONFIGURED'
          );
        }

        return {
          issuer: this.settings.issuer,
          authorization_endpoint: this.settings.authorizationEndpoint,
          token_endpoint: this.settings.tokenEndpoint,
          pushed_authorization_request_endpoint: this.settings.parEndpoint,
          revocation_endpoint: this.settings.revocationEndpoint || undefined,
          dpop_nonce_endpoint: this.settings.dpopNonceEndpoint,
          response_types_supported: ['code'],
          response_modes_supported: ['query', 'fragment'],
          require_pushed_authorization_requests: true,
          authorization_response_iss_parameter_supported: true,
          grant_types_supported: ['authorization_code', 'refresh_token'],
          code_challenge_methods_supported: ['S256'],
          token_endpoint_auth_methods_supported: ['none', 'private_key_jwt'],
          dpop_signing_alg_values_supported: ['ES256'],
          scopes_supported: this.settings.scopesSupported,
          client_id_metadata_document_supported: true
        };
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default OauthAuthorizationServerMetadataService;
