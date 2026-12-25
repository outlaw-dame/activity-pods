/**
 * Per-user rate limit for owner-triggered endpoints, through the shared
 * Redis sliding-window limiter (services/core/rate-limiter.service.mts).
 *
 * The identifier is a hash of the WebID, as the limiter expects. Like the
 * limiter itself, this fails open (with a warning) when the limiter cannot be
 * reached, so an outage does not lock owners out of their settings.
 */

import crypto from 'crypto';
import moleculer from 'moleculer';

const { MoleculerError } = moleculer.Errors;

export interface RateLimitContext {
  call(action: string, params: Record<string, unknown>): Promise<unknown>;
}

export interface RateLimitLogger {
  warn?: (message: string, meta?: Record<string, unknown>) => void;
}

interface RateLimitResult {
  allowed?: unknown;
  resetAt?: unknown;
}

export const hashIdentifier = (value: unknown): string =>
  crypto.createHash('sha256').update(String(value)).digest('hex');

export async function enforceUserRateLimit(
  ctx: RateLimitContext,
  bucket: string,
  webId: unknown,
  logger?: RateLimitLogger | null
): Promise<void> {
  let result: RateLimitResult | null | undefined;
  try {
    result = (await ctx.call('rate-limiter.check', { bucket, identifier: hashIdentifier(webId) })) as
      | RateLimitResult
      | null
      | undefined;
  } catch (error) {
    logger?.warn?.('[rate-limit] limiter unavailable, failing open', {
      bucket,
      error: (error as Error | null | undefined)?.message
    });
    return;
  }
  if (result && result.allowed === false) {
    const retryAt = Number.isFinite(result.resetAt) ? new Date(result.resetAt as number).toISOString() : null;
    throw new MoleculerError('Too many requests, please try again later', 429, 'RATE_LIMITED', { retryAt });
  }
}
