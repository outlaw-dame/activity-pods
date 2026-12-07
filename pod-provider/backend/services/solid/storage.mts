import { createRequire } from 'node:module';
import { StorageService } from '@semapps/solid';
import urlJoin from 'url-join';
import moleculer from 'moleculer';
import { podDatasetNameProblem } from '../../utils/pod-dataset-name.mts';

// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../../config/config.js') as { BASE_URL: string };

const { MoleculerError } = moleculer.Errors;

interface StorageSettings {
  baseUrl: string;
  secureDataset: boolean;
  /** Set by StorageService. */
  pathName: string;
}
/** The parts of a Moleculer Context the actions and createStorageRoot use. */
interface StorageContext {
  params: { username: string };
  meta: { dataset?: string };
  caller?: string | null;
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
  broker: {
    call: (
      action: string,
      params: Record<string, unknown>,
      opts: { meta: Record<string, unknown>; timeout: number; retries: number }
    ) => Promise<unknown>;
  };
}
/** The account fields createPendingSignupRoot checks, as auth.account.findByUsername answers. */
interface PendingSignupAccount {
  username?: string;
  webId?: string;
  deletedAt?: string;
  signupReservationId?: unknown;
}
/** The parts of the service the actions use. */
interface StorageServiceThis {
  settings: StorageSettings;
  createStorageRoot: (ctx: StorageContext, username: string) => Promise<string>;
}

export const SolidStorageService = {
  mixins: [StorageService],
  dependencies: ['dataset-provisioning'],
  settings: {
    baseUrl: CONFIG.BASE_URL,
    secureDataset: process.env.SEMAPPS_SECURE_DATASET !== 'false'
  },
  actions: {
    async create(this: StorageServiceThis, ctx: StorageContext) {
      const { username } = ctx.params;
      if (!username) throw new Error('Cannot create Solid storage without a username');

      const shouldUseSecureDataset = this.settings.secureDataset !== false;

      if (shouldUseSecureDataset) {
        await ctx.call('dataset-provisioning.ensureSecureDataset', { dataset: username });
      } else {
        const problem = podDatasetNameProblem(username);
        if (problem) {
          throw new MoleculerError(`Dataset name "${username}" is invalid: it ${problem}`, 400, 'INVALID_DATASET_NAME', {
            dataset: username,
            problem
          });
        }
        await ctx.call('triplestore.dataset.create', {
          dataset: username,
          secure: false
        });
      }

      return this.createStorageRoot(ctx, username);
    },

    // The auth service already consumed the signed claim and initialized the
    // dataset before inserting this private account. Never reissue the ticket.
    createPendingSignupRoot: {
      visibility: 'protected',
      params: { $$strict: true, username: { type: 'string', pattern: /^claimtest-[a-z0-9]{8,24}$/u } },
      async handler(this: StorageServiceThis, ctx: StorageContext) {
        if (process.env.NODE_ENV !== 'test' ||
            process.env.APODS_ATPROTO_DATASET_ADMIN_DELEGATION_DISPOSABLE !== 'confirmed' ||
            process.env.APODS_ACCOUNT_COORDINATOR_DISPOSABLE !== 'confirmed' ||
            process.env.APODS_ACCOUNT_RESERVATION_DISPOSABLE !== 'confirmed' ||
            ctx.caller !== 'webid' || this.settings.secureDataset === false) {
          throw new Error('Pending storage creation unavailable');
        }
        const { username } = ctx.params;
        const account = (await ctx.broker.call('auth.account.findByUsername', { username },
          { meta: {}, timeout: 5000, retries: 0 })) as PendingSignupAccount | null | undefined;
        if (!account || account.username !== username || account.webId || account.deletedAt ||
            typeof account.signupReservationId !== 'string' ||
            !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(account.signupReservationId)) {
          throw new Error('Pending storage owner mismatch');
        }
        return this.createStorageRoot(ctx, username);
      }
    }
  },
  methods: {
    async createStorageRoot(this: StorageServiceThis, ctx: StorageContext, username: string) {
      ctx.meta.dataset = username;

      const storageRootUri = urlJoin(this.settings.baseUrl, username, this.settings.pathName);
      await ctx.call('ldp.container.create', { containerUri: storageRootUri, webId: 'system' });

      return storageRootUri;
    }
  }
};

// Moleculer's service loader reads the default export.
export default SolidStorageService;
