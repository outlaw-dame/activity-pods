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
  FRONTEND_URL?: string;
  PROVIDER_APPS?: string;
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

// Colours the frontend theme falls back to when none is configured (the documented example values).
export const DEFAULT_COLOR_PRIMARY = '#8563f6';
export const DEFAULT_COLOR_SECONDARY = '#373737';

const COLOR = /^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/;

/** A configured value, or null when it is unset or blank (never the string "undefined"). */
function setting(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed ? trimmed : null;
}

/** A hex colour MUI can parse, or the fallback: an invalid colour makes MUI's createTheme throw and the app render blank. */
function color(value: unknown, fallback: string): string {
  const configured = setting(value);
  return configured && COLOR.test(configured) ? configured : fallback;
}

/** The application URIs in a comma-separated setting. Anything but https (or http on localhost) is left out. */
function appUris(value: unknown): string[] {
  const uris = (setting(value) ?? '').split(',').map(entry => entry.trim());
  return [...new Set(uris)].filter(uri => {
    try {
      const { protocol, hostname, username, password } = new URL(uri);
      if (username || password) return false;
      return protocol === 'https:' || (protocol === 'http:' && ['localhost', '127.0.0.1'].includes(hostname));
    } catch {
      return false;
    }
  });
}

/**
 * The frontend's runtime configuration as a script. Every value goes through JSON.stringify, so a quote or a
 * backslash in an instance name cannot break the script or inject code, and unset settings are null.
 */
export function frontendConfigScript(config: typeof CONFIG): string {
  const description: Record<string, string | null> = {};
  for (const [locale, value] of Object.entries(config.INSTANCE_DESCRIPTION || {})) description[locale] = setting(value);
  const value = {
    INSTANCE_NAME: setting(config.INSTANCE_NAME),
    INSTANCE_DESCRIPTION: description,
    INSTANCE_OWNER: setting(config.INSTANCE_OWNER),
    INSTANCE_AREA: setting(config.INSTANCE_AREA),
    AVAILABLE_LOCALES: Array.isArray(config.AVAILABLE_LOCALES) ? config.AVAILABLE_LOCALES : [],
    DEFAULT_LOCALE: setting(config.DEFAULT_LOCALE),
    ENABLE_GROUPS: config.ENABLE_GROUPS === true,
    BACKEND_URL: setting(config.BASE_URL),
    // The address the app lives at. An app opened anywhere else moves there (frontend/src/canonicalAddress.js).
    APP_URL: setting(config.FRONTEND_URL),
    PROVIDER_APPS: appUris(config.PROVIDER_APPS),
    MAPBOX_ACCESS_TOKEN: setting(config.MAPBOX_ACCESS_TOKEN),
    COLOR_PRIMARY: color(config.COLOR_PRIMARY, DEFAULT_COLOR_PRIMARY),
    COLOR_SECONDARY: color(config.COLOR_SECONDARY, DEFAULT_COLOR_SECONDARY)
  };
  return `window.CONFIG = ${JSON.stringify(value)};\n`;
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
      return frontendConfigScript(CONFIG);
    }
  }
};

// Moleculer's service loader reads the default export.
export default FrontendConfigService;
