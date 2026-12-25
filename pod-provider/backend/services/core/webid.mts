import { createRequire } from 'node:module';
import { WebIdService } from '@semapps/webid';
import { FULL_ACTOR_TYPES } from '@semapps/activitypub';

// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../../config/config.js') as { BASE_URL: string };

/** The parts of a Moleculer Context the hook uses. */
interface CreateWebIdContext {
  params: { nick: string; [key: string]: unknown };
  meta: { isSignup?: boolean };
  caller?: string | null;
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}

export const ProviderWebIdService = {
  mixins: [WebIdService],
  settings: {
    path: '/',
    baseUrl: CONFIG.BASE_URL,
    acceptedTypes: Object.values(FULL_ACTOR_TYPES),
    podProvider: true,
    podsContainer: true, // Will register the container but not create LDP containers on a dataset
    newResourcesPermissions: {
      anon: {
        read: true
      }
    }
  },
  hooks: {
    before: {
      async createWebId(ctx: CreateWebIdContext) {
        const { nick } = ctx.params;
        if (process.env.APODS_ATPROTO_DATASET_ADMIN_DELEGATION_DISPOSABLE === 'confirmed') {
          if (process.env.NODE_ENV !== 'test' || ctx.caller !== 'auth' || ctx.meta.isSignup !== true) {
            throw new Error('Delegated WebID creation requires provider signup');
          }
          await ctx.call('solid-storage.createPendingSignupRoot', { username: nick });
        } else {
          await ctx.call('solid-storage.create', { username: nick });
        }
        ctx.params['solid:oidcIssuer'] = CONFIG.BASE_URL.replace(/\/$/, ''); // Remove trailing slash if it exists
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default ProviderWebIdService;
