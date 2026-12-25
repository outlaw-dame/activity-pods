import { createRequire } from 'node:module';
import moleculer from 'moleculer';
import { getDatasetFromUri } from '@semapps/ldp';
import { appModifiedSince } from '../utils/app-modified-at.mts';

// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../config/config.js') as { BASE_URL: string };

const { MoleculerError } = moleculer.Errors;

/** The parts of the service started() uses. */
interface AppStatusServiceThis {
  broker: { call: (action: string, params: Record<string, unknown>) => Promise<unknown> };
}
/** The parts of a Moleculer Context the action uses. */
interface AppStatusContext {
  params: { appUri?: string };
  meta: { impersonatedUser?: string; webId: string; dataset?: string };
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}
/** The application resource fields the action compares. */
type AppData = Record<string, unknown>;

export const AppStatusService = {
  name: 'app-status',
  dependencies: ['api'],
  started(this: AppStatusServiceThis) {
    this.broker.call('api.addRoute', {
      route: {
        name: 'app-status',
        path: '/.well-known/app-status',
        authentication: true,
        aliases: {
          'GET /': 'app-status.get'
        }
      }
    });
  },
  actions: {
    async get(ctx: AppStatusContext) {
      let onlineBackend = true,
        remoteAppData: AppData | undefined;

      // Ensure appUri is not an internal URL
      if (ctx.params.appUri && ctx.params.appUri.startsWith(CONFIG.BASE_URL)) {
        throw new MoleculerError(`Invalid application URL`, 400, 'BAD_REQUEST');
      }

      const appUri = ctx.meta.impersonatedUser ? ctx.meta.webId : ctx.params.appUri;
      const webId = ctx.meta.impersonatedUser || ctx.meta.webId;

      ctx.meta.dataset = getDatasetFromUri(webId);

      const installed = await ctx.call('app-registrations.isRegistered', { appUri, podOwner: webId });

      const localAppData =
        installed && ((await ctx.call('ldp.remote.getStored', { resourceUri: appUri, webId })) as AppData);

      try {
        remoteAppData = (await ctx.call('ldp.remote.getNetwork', { resourceUri: appUri, webId })) as AppData;
      } catch (e) {
        onlineBackend = false;
      }

      const webhookChannels = installed
        ? await ctx.call('solid-notifications.provider.webhook.getAppChannels', { appUri, webId })
        : undefined;

      return {
        onlineBackend,
        installed,
        upgradeNeeded:
          onlineBackend && installed
            ? appModifiedSince((localAppData as AppData)['dc:modified'], (remoteAppData as AppData)['dc:modified'])
            : undefined,
        webhookChannels
      };
    }
  }
};

// Moleculer's service loader reads the default export.
export default AppStatusService;
