import { createRequire } from 'node:module';
import { WebfingerService } from '@semapps/webfinger';

// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../../config/config.js') as { BASE_URL: string };

/** A WebFinger resource (JRD), as the upstream get action answers. */
interface WebfingerResponse {
  links?: unknown;
}
/** The parts of a Moleculer Context the hook uses. */
interface WebfingerContext {
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}
/** The parts of the service the hook uses. */
interface WebfingerServiceThis {
  logger: { debug: (message: string) => void };
}

export const ProviderWebfingerService = {
  mixins: [WebfingerService],
  settings: {
    baseUrl: CONFIG.BASE_URL
  },
  // FEP-3B86 §3 — append Activity Intent link templates to every WebFinger
  // response without forking the upstream @semapps/webfinger action.
  hooks: {
    after: {
      async get(this: WebfingerServiceThis, ctx: WebfingerContext, res: WebfingerResponse | null | undefined) {
        if (!res || !Array.isArray(res.links)) return res;
        try {
          const intentLinks = await ctx.call('fep-3b86-activity-intents.getLinks', {});
          if (Array.isArray(intentLinks) && intentLinks.length > 0) {
            res.links.push(...intentLinks);
          }
        } catch (e) {
          // Activity Intents are advisory; WebFinger remains available if the
          // companion intent service is unavailable.
          this.logger.debug(`FEP-3B86 intent links unavailable: ${(e as Error).message}`);
        }
        return res;
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default ProviderWebfingerService;
