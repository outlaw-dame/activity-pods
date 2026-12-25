/** The parts of the service started() uses. */
interface ProviderCapabilitiesApiServiceThis {
  settings: { routePath: string };
  broker: { call: (action: string, params: Record<string, unknown>) => Promise<unknown> };
  logger: { info: (message: string) => void };
}
/** The parts of a Moleculer Context the action uses. */
interface ProviderCapabilitiesApiContext {
  meta: { $responseHeaders?: Record<string, string> };
  call: (action: string) => Promise<unknown>;
}

export const ProviderCapabilitiesApiService = {
  name: 'provider-capabilities-api',
  dependencies: ['api', 'provider-capabilities'],

  settings: {
    routePath: '/.well-known/provider-capabilities'
  },

  async started(this: ProviderCapabilitiesApiServiceThis) {
    await this.broker.call('api.addRoute', {
      route: {
        name: 'provider-capabilities',
        path: this.settings.routePath,
        authorization: false,
        authentication: false,
        aliases: {
          'GET /': 'provider-capabilities-api.get'
        }
      },
      toBottom: false
    });

    this.logger.info(`[ProviderCapabilities] Route GET ${this.settings.routePath} registered`);
  },

  actions: {
    async get(ctx: ProviderCapabilitiesApiContext) {
      ctx.meta.$responseHeaders = {
        ...(ctx.meta.$responseHeaders || {}),
        'Content-Type': 'application/vnd.activitypods.provider-capabilities+json;version=1',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff'
      };

      return ctx.call('provider-capabilities.getDocument');
    }
  }
};

// Moleculer's service loader reads the default export.
export default ProviderCapabilitiesApiService;
