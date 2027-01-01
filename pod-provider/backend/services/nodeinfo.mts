import { createRequire } from 'node:module';
import { NodeinfoService } from '@semapps/nodeinfo';
import paperReleaseMode from '../utils/paper-release-mode.mts';
import { invitationRequired, signupInvitationRequired } from '../utils/provider-invitations.mts';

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
    // auth.signup refuses production requests except on a verified
    // hosted-staging provider. Do not inherit SemApps' optimistic
    // openRegistrations default; the hook below re-checks every request.
    openRegistrations: process.env.NODE_ENV !== 'production',
    metadata: {
      frontend_url: CONFIG.FRONTEND_URL
    }
  },
  hooks: {
    after: {
      // Advertise exactly what auth.signup will do now: the staging
      // authorization can expire or be withdrawn while the process runs.
      // metadata.invitationRequired tells the signup form to ask for an
      // invitation code (invitation-only signup on hosted staging), and
      // metadata.birthDateRequired to ask for a birth date.
      getSchema(_ctx: unknown, schema: Record<string, unknown>) {
        const openRegistrations = paperReleaseMode.providerSignupReleased();
        return {
          ...schema,
          openRegistrations,
          metadata: {
            ...((schema.metadata as Record<string, unknown> | undefined) || {}),
            invitationRequired: openRegistrations && invitationRequired(),
            birthDateRequired: openRegistrations && signupInvitationRequired()
          }
        };
      }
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
