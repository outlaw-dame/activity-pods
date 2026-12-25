/**
 * The base URL for the backend's calls to the fedify sidecar's internal API (block enforcement, the MRF admin
 * routes, link safety).
 *
 * An explicit base (the first of `explicitNames` that is set) is used as given, so it may carry a path prefix.
 * SIDECAR_WEBHOOK_URL is the legacy sidecar-origin setting, and deployments copy the delivery handoff endpoint
 * (`.../webhook/outbox`) into it, which turned every internal call into `.../webhook/outbox/api/...` and a 404.
 * Only its origin is used.
 */
export const DEFAULT_SIDECAR_BASE_URL = 'http://fedify-sidecar:8080';

const trimSlash = (value: string): string => value.replace(/\/+$/u, '');

export function sidecarBaseUrl(env: NodeJS.ProcessEnv, explicitNames: readonly string[]): string {
  for (const name of explicitNames) {
    const value = env[name]?.trim();
    if (value) return trimSlash(value);
  }
  const legacy = env.SIDECAR_WEBHOOK_URL?.trim();
  if (legacy) {
    try {
      const { origin } = new URL(legacy);
      if (origin && origin !== 'null') return origin;
    } catch {
      // An unparseable legacy value falls through to the default, as an unset one does.
    }
  }
  return DEFAULT_SIDECAR_BASE_URL;
}
