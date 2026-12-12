// moleculer-web v0.10.x matches route prefixes in array order and stops at
// the FIRST match. In particular, the default root ('/') route matches every
// URL, including /.oidc/auth/*, even when it has only a GET '/' alias.
// Keep the root fallback last; ordinary path routes must precede it.
// Preserve registration order within each priority group for predictable
// behavior when unrelated services add aliases at runtime.

interface RouteOptions {
  catchAll?: boolean;
}

export interface GatewayRoute {
  path?: string;
  opts?: RouteOptions;
}

export interface GatewayAlias {
  route: GatewayRoute;
}

export interface ApiGateway {
  routes: GatewayRoute[];
  aliases: GatewayAlias[];
}

const routePriority = (route: GatewayRoute): number => {
  if (route.path === '/') return 2;
  if (route.opts?.catchAll) return 1;
  return 0;
};

// Aliases have their own exact-match resolver, so a GET '/' redirect must
// not lose its original precedence merely because its parent route is '/'.
// moleculer-web compares alias paths relative to their routes, so an alias
// under a fixed prefix ('/xrpc' + '/:nsid') ties with one under a parameter
// ('/:username' + '/:collection') and the tie went to the alphabet. A fixed
// prefix is the more specific match, so its aliases come first; catch-alls
// stay last.
const aliasPriority = (alias: GatewayAlias): number => {
  if (alias.route.opts?.catchAll) return 2;
  return String(alias.route.path ?? '').includes(':') ? 1 : 0;
};

export function prioritizeExplicitAliases(gateway: Pick<ApiGateway, 'aliases'>): void {
  gateway.aliases.sort((a, b) => aliasPriority(a) - aliasPriority(b));
}

export function optimizeApiRouteOrder(gateway: ApiGateway): void {
  gateway.routes.sort((a, b) => routePriority(a) - routePriority(b));
  prioritizeExplicitAliases(gateway);
}
