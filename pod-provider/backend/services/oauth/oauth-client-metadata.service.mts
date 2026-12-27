import Redis from 'ioredis';
import moleculer from 'moleculer';
import { fetchJsonWithRetry } from '../../utils/oauth-http.mts';
import {
  sha256,
  nowEpochSec,
  parseBoolean,
  parseIntWithBounds,
  assertHttpsUrl
} from '../../utils/oauth-security.mts';
import { assertRedirectUris, RedirectUriError } from '../../utils/oauth-redirect-uri.mts';

/** A client metadata document, as fetched from the client. */
type ClientMetadata = Record<string, unknown>;
/** The parameters of the actions. */
interface ClientMetadataParams {
  clientId: string;
  hash: string;
}
/** The parts of a Moleculer Context the actions use. */
interface ClientMetadataContext {
  params: ClientMetadataParams;
}
/** The parts of the service the actions, the methods and the lifecycle handlers use. */
interface ClientMetadataServiceThis {
  settings: {
    redisUrl: string;
    cachePrefix: string;
    cacheTtlSec: number;
    timeoutMs: number;
    maxAttempts: number;
    allowLocalhostHttp: boolean;
  };
  redis: Redis;
  validateAndNormalizeMetadata: (metadata: ClientMetadata | null | undefined, clientId: string) => ClientMetadata;
}

const { MoleculerError } = moleculer.Errors;

export const OauthClientMetadataService = {
  name: 'oauth-client-metadata',

  settings: {
    redisUrl: process.env.SEMAPPS_REDIS_CACHE_URL || 'redis://localhost:6379',
    cachePrefix: 'oauth:clientmeta',
    cacheTtlSec: parseIntWithBounds(process.env.OAUTH_CLIENT_METADATA_CACHE_TTL_SECONDS, 3600, 30, 86400, 'OAUTH_CLIENT_METADATA_CACHE_TTL_SECONDS'),
    timeoutMs: parseIntWithBounds(process.env.OAUTH_CLIENT_METADATA_TIMEOUT_MS, 5000, 500, 20000, 'OAUTH_CLIENT_METADATA_TIMEOUT_MS'),
    maxAttempts: parseIntWithBounds(process.env.OAUTH_CLIENT_METADATA_MAX_ATTEMPTS, 5, 1, 8, 'OAUTH_CLIENT_METADATA_MAX_ATTEMPTS'),
    allowLocalhostHttp: parseBoolean(process.env.OAUTH_ENABLE_LOCALHOST_DEV, false)
  },

  created(this: ClientMetadataServiceThis) {
    this.redis = new Redis(this.settings.redisUrl);
  },

  async stopped(this: ClientMetadataServiceThis) {
    if (this.redis) {
      await this.redis.quit().catch(() => this.redis.disconnect());
    }
  },

  actions: {
    resolveClientMetadata: {
      params: {
        clientId: { type: 'string', min: 1 }
      },
      async handler(this: ClientMetadataServiceThis, ctx: ClientMetadataContext) {
        const clientId = String(ctx.params.clientId).trim();
        const parsedUrl = assertHttpsUrl(clientId, {
          allowLocalhostHttp: this.settings.allowLocalhostHttp,
          field: 'client_id'
        });

        const cacheKey = `${this.settings.cachePrefix}:${sha256(clientId)}`;
        const cached = await this.redis.get(cacheKey);
        if (cached) {
          const parsed = JSON.parse(cached);
          if (parsed && parsed.metadata) {
            return parsed.metadata;
          }
        }

        let metadata: unknown;
        try {
          metadata = await fetchJsonWithRetry(parsedUrl.toString(), {
            timeoutMs: this.settings.timeoutMs,
            maxAttempts: this.settings.maxAttempts,
            baseDelayMs: 250,
            maxDelayMs: 5000,
            allowLocalhostHttp: this.settings.allowLocalhostHttp
          });
        } catch (error) {
          const named = error as { name?: unknown } | null | undefined;
          const type = String(named && named.name ? named.name : 'Error').toLowerCase();
          if (type.includes('abort')) {
            throw new MoleculerError('Client metadata fetch timed out', 504, 'CLIENT_METADATA_TIMEOUT');
          }
          throw new MoleculerError('Client metadata fetch failed', 502, 'CLIENT_METADATA_FETCH_FAILED');
        }

        const normalized = this.validateAndNormalizeMetadata(metadata as ClientMetadata | null | undefined, clientId);

        const now = nowEpochSec();
        const envelope = {
          client_id: clientId,
          metadata: normalized,
          fetchedAt: now,
          expiresAt: now + this.settings.cacheTtlSec
        };

        await this.redis.set(cacheKey, JSON.stringify(envelope), 'EX', this.settings.cacheTtlSec);

        return normalized;
      }
    },

    getCachedByHash: {
      params: {
        hash: { type: 'string', min: 8 }
      },
      async handler(this: ClientMetadataServiceThis, ctx: ClientMetadataContext) {
        const key = `${this.settings.cachePrefix}:${String(ctx.params.hash).trim()}`;
        const cached = await this.redis.get(key);
        if (!cached) return null;
        const parsed = JSON.parse(cached);
        return parsed || null;
      }
    }
  },

  methods: {
    validateAndNormalizeMetadata(this: ClientMetadataServiceThis, metadata: ClientMetadata | null | undefined, clientId: string) {
      if (!metadata || typeof metadata !== 'object') {
        throw new MoleculerError('Invalid client metadata payload', 400, 'INVALID_CLIENT_METADATA');
      }

      if (String(metadata.client_id || '').trim() !== clientId) {
        throw new MoleculerError('client_id must match metadata URL', 400, 'INVALID_CLIENT_METADATA');
      }

      const grantTypes = Array.isArray(metadata.grant_types) ? metadata.grant_types.map(String) : [];
      const responseTypes = Array.isArray(metadata.response_types) ? metadata.response_types.map(String) : [];
      const redirectUris = Array.isArray(metadata.redirect_uris) ? metadata.redirect_uris.map(v => String(v).trim()) : [];
      const scope = String(metadata.scope || '');

      if (!grantTypes.includes('authorization_code')) {
        throw new MoleculerError('grant_types must include authorization_code', 400, 'INVALID_CLIENT_METADATA');
      }
      if (!responseTypes.includes('code')) {
        throw new MoleculerError('response_types must include code', 400, 'INVALID_CLIENT_METADATA');
      }
      if (!scope.split(/\s+/).filter(Boolean).includes('atproto')) {
        throw new MoleculerError('scope must include atproto', 400, 'INVALID_CLIENT_METADATA');
      }
      if (redirectUris.length === 0) {
        throw new MoleculerError('redirect_uris must not be empty', 400, 'INVALID_CLIENT_METADATA');
      }

      const applicationType = metadata.application_type === undefined ? 'web' : metadata.application_type;
      if (applicationType !== 'web' && applicationType !== 'native') {
        throw new MoleculerError('application_type must be web or native', 400, 'INVALID_CLIENT_METADATA');
      }
      // Phone and desktop apps may use their own URI scheme or a loopback address (RFC 8252).
      try {
        assertRedirectUris(redirectUris, applicationType, clientId, {
          allowLocalhostHttp: this.settings.allowLocalhostHttp
        });
      } catch (error) {
        if (error instanceof RedirectUriError) {
          throw new MoleculerError(error.message, 400, 'INVALID_REDIRECT_URI');
        }
        throw error;
      }

      if (metadata.dpop_bound_access_tokens !== true) {
        throw new MoleculerError('dpop_bound_access_tokens must be true', 400, 'INVALID_CLIENT_METADATA');
      }

      const authMethod = metadata.token_endpoint_auth_method
        ? String(metadata.token_endpoint_auth_method)
        : 'none';

      // Native apps can't keep a secret, so they are public clients (RFC 8252 §8.4).
      if (applicationType === 'native' && authMethod !== 'none') {
        throw new MoleculerError('Native clients must use token_endpoint_auth_method none', 400, 'INVALID_CLIENT_METADATA');
      }

      if (authMethod === 'private_key_jwt' && !metadata.jwks && !metadata.jwks_uri) {
        throw new MoleculerError('private_key_jwt clients must publish jwks or jwks_uri', 400, 'INVALID_CLIENT_METADATA');
      }

      return {
        ...metadata,
        client_id: clientId,
        grant_types: grantTypes,
        response_types: responseTypes,
        application_type: applicationType,
        redirect_uris: redirectUris,
        scope,
        token_endpoint_auth_method: authMethod
      };
    }
  }
};

// Moleculer's service loader reads the default export.
export default OauthClientMetadataService;
