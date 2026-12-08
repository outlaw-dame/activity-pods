import { createRequire } from 'node:module';
import { NodeinfoService } from '@semapps/nodeinfo';

// config/config.js is still CommonJS, and package.json is read as require() reads it.
const require = createRequire(import.meta.url);
const CONFIG = require('../config/config.js') as { BASE_URL: string; FRONTEND_URL: string };
const packageDesc = require('../package.json') as {
  version: string;
  repository?: { url?: string };
  homepage?: string;
};

/** The parts of a Moleculer Context the action reads. */
interface NodeinfoContext {
  call: (action: string) => Promise<unknown[]>;
}

export const ProviderNodeinfoService = {
  mixins: [NodeinfoService],
  settings: {
    baseUrl: CONFIG.BASE_URL,
    software: {
      name: 'activitypods',
      version: packageDesc.version,
      repository: packageDesc.repository?.url,
      homepage: packageDesc.homepage
    },
    protocols: ['activitypub'],
    // The legacy auth.signup action refuses every production request. Do
    // not inherit SemApps' optimistic openRegistrations default.
    openRegistrations: process.env.NODE_ENV !== 'production',
    metadata: {
      frontend_url: CONFIG.FRONTEND_URL
    }
  },
  actions: {
    async getUsersCount(ctx: NodeinfoContext) {
      const accounts = await ctx.call('auth.account.find');
      const totalPods = accounts.length;
      return {
        total: totalPods,
        activeHalfYear: totalPods,
        activeMonth: totalPods
      };
    }
  }
};

// Moleculer's service loader reads the default export.
export default ProviderNodeinfoService;
