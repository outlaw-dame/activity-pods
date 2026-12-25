/**
 * HMAC key for OAuth owner browser-session cookies. oauth-api signs them and
 * internal-streaming-principal-api verifies them, so both must use the same
 * value.
 *
 * OAUTH_SESSION_SECRET is the only source. It used to fall back to
 * ACTIVITYPODS_TOKEN and then to a built-in development value, which is
 * public, so:
 * - production refuses to start unless it holds its own random value of at
 *   least 32 bytes that is not one of the other secrets and not retired
 *   (a retired value is refused in every environment);
 * - outside production an unset secret gets a random key for this process
 *   (shared by every service in the process, so signing and verifying still
 *   agree) and a warning; OAuth browser sessions then end on restart.
 */

import crypto from 'crypto';
import { INTERNAL_TOKEN_ENV_NAMES, isRetiredInternalToken } from './internal-bearer-token.mts';

export interface ResolveOauthSessionSecretOptions {
  secret?: unknown;
  env?: NodeJS.ProcessEnv;
  production?: boolean;
}
export interface OauthSessionSecret {
  secret: string;
  ephemeral: boolean;
  warnings: string[];
}

export const MIN_PRODUCTION_SECRET_BYTES = 32;
// Reusing one of these would tie rotations together: rotating the other
// secret would silently sign everyone out, and a leak of one would let an
// attacker forge owner sessions.
const MUST_DIFFER_FROM: readonly string[] = Object.freeze([
  ...INTERNAL_TOKEN_ENV_NAMES,
  'SIGNING_API_TOKEN',
  'ATPROTO_SYNC_SECRET_KEY',
  'SEMAPPS_COOKIE_SECRET',
  'OAUTH_REFRESH_TOKEN_ENC_KEY_HEX',
  'ATPROTO_MIGRATION_SECRET_ENC_KEY_HEX',
  'SEMAPPS_LOG_HMAC_KEY',
  'POD_MEDIA_BINDING_SECRET'
]);

let processSecret: string | null = null;
function ephemeralProcessSecret(): string {
  if (!processSecret) processSecret = crypto.randomBytes(32).toString('hex');
  return processSecret;
}

/**
 * Resolves the session-signing secret.
 * `secret` defaults to env.OAUTH_SESSION_SECRET; services pass their settings
 * value so a mixin or test can still inject one.
 * Throws with a message naming the variable when the value can't be used.
 * Never returns the value in a message or warning.
 */
export function resolveOauthSessionSecret({
  secret,
  env = process.env,
  production
}: ResolveOauthSessionSecretOptions = {}): OauthSessionSecret {
  const isProduction = production ?? env.NODE_ENV === 'production';
  const raw = secret === undefined ? env.OAUTH_SESSION_SECRET : secret;
  const value = typeof raw === 'string' ? raw.trim() : '';
  const warnings: string[] = [];

  if (!value) {
    if (isProduction) {
      throw new Error(
        `Set OAUTH_SESSION_SECRET to its own private random value of at least ${MIN_PRODUCTION_SECRET_BYTES} bytes ` +
          '(openssl rand -hex 32). It no longer falls back to ACTIVITYPODS_TOKEN.'
      );
    }
    warnings.push(
      'OAUTH_SESSION_SECRET is not set: using a random key for this process, so OAuth browser sessions end on restart ' +
        'and other backend nodes cannot verify them.'
    );
    return { secret: ephemeralProcessSecret(), ephemeral: true, warnings };
  }

  if (isRetiredInternalToken(value)) {
    throw new Error(
      'OAUTH_SESSION_SECRET is set to a value that was published in this repository. Set a new one (openssl rand -hex 32).'
    );
  }
  const borrowed = MUST_DIFFER_FROM.filter(
    name => typeof env[name] === 'string' && env[name].trim() && env[name].trim() === value
  );
  if (borrowed.length > 0) {
    const message = `OAUTH_SESSION_SECRET must have its own value; it equals ${borrowed.join(', ')}.`;
    if (isProduction) throw new Error(message);
    warnings.push(message);
  }
  if (isProduction && Buffer.byteLength(value, 'utf8') < MIN_PRODUCTION_SECRET_BYTES) {
    throw new Error(`OAUTH_SESSION_SECRET must be at least ${MIN_PRODUCTION_SECRET_BYTES} bytes in production.`);
  }
  return { secret: value, ephemeral: false, warnings };
}
