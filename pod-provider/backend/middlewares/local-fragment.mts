type ActionHandler = (ctx: unknown) => unknown;

/** The URI without its fragment: `<doc>#part` lives in `<doc>`. */
export const withoutFragment = (uri: string): string => {
  const hash = uri.indexOf('#');
  return hash === -1 ? uri : uri.slice(0, hash);
};

/**
 * SemApps' ldp.remote.isRemote appends a slash to the URI and checks it starts with `<baseUrl>/<dataset>/`.
 * For a fragment of the Pod's own document, such as `<actor>#main-key`, that gives `<actor>#main-key/`, so the
 * Pod's own fragment is taken for another server's resource: it is looked up as a cached remote copy, then
 * fetched over HTTP signed as the Pod's actor, whose key read asks for the same fragment again. That loop held
 * a Pod's actor reads for about 30 seconds and logged thousands of 404s. A fragment is part of its document, so
 * the check is made on the document's URI.
 */
export const LocalFragmentMiddleware = () => ({
  name: 'LocalFragmentMiddleware',
  localAction(next: ActionHandler, action: { name: string }) {
    if (action.name !== 'ldp.remote.isRemote') return next;
    return (rawCtx: unknown) => {
      const ctx = rawCtx as { params?: { resourceUri?: unknown } | null };
      const resourceUri = ctx.params?.resourceUri;
      if (typeof resourceUri === 'string' && resourceUri.includes('#')) {
        ctx.params = { ...ctx.params, resourceUri: withoutFragment(resourceUri) };
      }
      return next(rawCtx);
    };
  }
});

export default LocalFragmentMiddleware;
