'use strict';

/**
 * Per-user rate limit for owner-triggered endpoints, through the shared
 * Redis sliding-window limiter (services/core/rate-limiter.service.js).
 *
 * The identifier is a hash of the WebID, as the limiter expects. Like the
 * limiter itself, this fails open (with a warning) when the limiter cannot be
 * reached, so an outage does not lock owners out of their settings.
 */

const crypto = require('crypto');
const { MoleculerError } = require('moleculer').Errors;

const hashIdentifier = value => crypto.createHash('sha256').update(String(value)).digest('hex');

async function enforceUserRateLimit(ctx, bucket, webId, logger) {
  let result;
  try {
    result = await ctx.call('rate-limiter.check', { bucket, identifier: hashIdentifier(webId) });
  } catch (error) {
    logger?.warn?.('[rate-limit] limiter unavailable, failing open', { bucket, error: error?.message });
    return;
  }
  if (result && result.allowed === false) {
    const retryAt = Number.isFinite(result.resetAt) ? new Date(result.resetAt).toISOString() : null;
    throw new MoleculerError('Too many requests, please try again later', 429, 'RATE_LIMITED', { retryAt });
  }
}

module.exports = { enforceUserRateLimit, hashIdentifier };
