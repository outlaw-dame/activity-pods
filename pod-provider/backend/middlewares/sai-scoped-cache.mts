import { nativeScopedEndpointEnabled, disposableApp } from '../services/utils/sai-scoped-release.mts';

interface CacheContext {
  params?: { webId?: unknown };
  meta: { webId?: unknown; $cache?: boolean };
}
type Handler = (ctx: CacheContext) => unknown;
const sensitive = new Set(['webacl.resource.hasRights', 'webacl.resource.getRights',
  'ldp.resource.get', 'ldp.container.get', 'ldp.container.getUris', 'ldp.container.includes']);

/**
 * A post-commit clean can race an older in-flight cache fill on a second
 * broker. For the exact disposable scoped client, never consume OR publish
 * these cache entries. Do not affect the normal provider or other agents.
 * Install outside CacherMiddleware (Moleculer wraps later middlewares
 * outermost). $cache=false is the pinned Moleculer cache bypass contract.
 * This is not yet the general production revision-keyed cache design.
 */
export function ScopedAuthorizationCacheMiddleware({ enabled = nativeScopedEndpointEnabled(), grantee = disposableApp } = {}) {
  return {
    name: 'ScopedAuthorizationCacheMiddleware',
    localAction(next: Handler, action: { name: string }) {
      if (!enabled || !sensitive.has(action.name)) return next;
      return (ctx: CacheContext) => {
        if (ctx.params?.webId === grantee || ctx.meta.webId === grantee) ctx.meta.$cache = false;
        return next(ctx);
      };
    }
  };
}
