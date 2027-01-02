'use strict';

/**
 * Proof and smoke scripts call the backend's internal APIs with the same
 * token the backend runs with. There is deliberately no default: a shared
 * literal would be a working credential on any backend that forgot to set
 * its own.
 */
function requireInternalToken(name = 'ACTIVITYPODS_TOKEN'): string {
  const value = String(process.env[name] || '').trim();
  if (!value) {
    console.error(
      `${name} is not set. Export the value the backend runs with ` +
        '(scripts/start-local-services.sh writes one to fedify-sidecar/.env.local).'
    );
    process.exit(2);
  }
  return value;
}

module.exports = { requireInternalToken };
