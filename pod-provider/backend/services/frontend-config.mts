import { createRequire } from 'node:module';

// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../config/config.js') as {
  INSTANCE_NAME: string;
  INSTANCE_DESCRIPTION: Record<string, string | undefined>;
  INSTANCE_OWNER: string;
  INSTANCE_AREA: string;
  AVAILABLE_LOCALES: string[];
  DEFAULT_LOCALE: string;
  ENABLE_GROUPS: boolean;
  BASE_URL: string;
  MAPBOX_ACCESS_TOKEN: string;
  COLOR_PRIMARY: string;
  COLOR_SECONDARY: string;
};

/** The parts of the service started() uses. */
interface FrontendConfigServiceThis {
  broker: { call: (action: string, params: Record<string, unknown>) => Promise<unknown> };
}
/** The parts of a Moleculer Context the action uses. */
interface FrontendConfigContext {
  meta: { $responseType?: string };
}

export const FrontendConfigService = {
  name: 'frontend-config',
  dependencies: ['api'],
  async started(this: FrontendConfigServiceThis) {
    await this.broker.call('api.addRoute', {
      route: {
        path: '/.well-known/config.js',
        name: 'config',
        aliases: {
          'GET /': 'frontend-config.get'
        }
      }
    });
  },
  actions: {
    async get(ctx: FrontendConfigContext) {
      ctx.meta.$responseType = 'text/javascript';
      return `
        window.CONFIG = {
          INSTANCE_NAME: "${CONFIG.INSTANCE_NAME}",
          INSTANCE_DESCRIPTION: {${Object.entries(CONFIG.INSTANCE_DESCRIPTION)
            .map(([key, value]) => `${key}: "${value}"`)
            .join(', ')}},
          INSTANCE_OWNER: "${CONFIG.INSTANCE_OWNER}",
          INSTANCE_AREA: "${CONFIG.INSTANCE_AREA}",
          AVAILABLE_LOCALES: [${CONFIG.AVAILABLE_LOCALES.map(l => `"${l}"`).join(', ')}],
          DEFAULT_LOCALE: "${CONFIG.DEFAULT_LOCALE}",
          ENABLE_GROUPS: ${CONFIG.ENABLE_GROUPS},
          BACKEND_URL: "${CONFIG.BASE_URL}",
          MAPBOX_ACCESS_TOKEN: "${CONFIG.MAPBOX_ACCESS_TOKEN}",
          COLOR_PRIMARY: "${CONFIG.COLOR_PRIMARY}",
          COLOR_SECONDARY: "${CONFIG.COLOR_SECONDARY}",
        };
      `;
    }
  }
};

// Moleculer's service loader reads the default export.
export default FrontendConfigService;
