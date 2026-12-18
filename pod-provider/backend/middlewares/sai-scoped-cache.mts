import { nativeScopedEndpointEnabled, disposableApp } from '../services/utils/sai-scoped-release.mts';

interface CacheContext {
  params?: { webId?: unknown };
  meta: { webId?: unknown };
}
interface CacheOptions {
  enabled?: boolean | ((this: unknown, ctx: CacheContext) => boolean);
  [key: string]: unknown;
}
interface CachedAction {
  cache?: boolean | CacheOptions;
  [key: string]: unknown;
}
interface ServiceSchema {
  name?: string;
  actions?: Record<string, unknown>;
}
const sensitive = new Set(['webacl.resource.hasRights', 'webacl.resource.getRights',
  'ldp.resource.get', 'ldp.container.get', 'ldp.container.getUris', 'ldp.container.includes']);

/**
 * A post-commit clean can race an older in-flight cache fill on a second
 * broker. For the exact disposable scoped client, never consume OR publish
 * these cache entries. Preserve unrelated caching and existing predicates.
 * Moleculer serviceCreating runs after mixin merging and BEFORE action
 * middleware construction, so both native and SemApps cachers consume the
 * same admission predicate regardless of their wrapper order.
 */
export function ScopedAuthorizationCacheMiddleware({ enabled = nativeScopedEndpointEnabled(), grantee = disposableApp } = {}) {
  return {
    name: 'ScopedAuthorizationCacheMiddleware',
    serviceCreating(_service: unknown, schema: ServiceSchema) {
      if (!enabled || !schema.actions) return;
      for (const [key, value] of Object.entries(schema.actions)) {
        if (!sensitive.has(schema.name + '.' + key) || !value || typeof value !== 'object') continue;
        const action = value as CachedAction;
        if (!action.cache) continue;
        const prior: CacheOptions = typeof action.cache === 'object' ? action.cache : { enabled: true };
        schema.actions = { ...schema.actions, [key]: { ...action, cache: {
          ...prior,
          enabled(this: unknown, ctx: CacheContext) {
            if (ctx.params?.webId === grantee || ctx.meta.webId === grantee) return false;
            return typeof prior.enabled === 'function' ? prior.enabled.call(this, ctx) : prior.enabled !== false;
          }
        } } };
      }
    }
  };
}
