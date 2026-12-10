import { createRequire } from 'node:module';
import urlJoin from 'url-join';
import { MigrationService } from '@semapps/migration';

/** An account, as auth.account.find returns it. */
interface Account {
  '@id'?: string;
  webId: string;
  username: string;
  version?: string;
  [key: string]: unknown;
}
/** The parts of a Moleculer Context the actions use. */
interface MigrationContext {
  params: { username: string; webId: string };
  meta: { dataset?: string; webId?: string; skipObjectsWatcher?: boolean };
  call: <T = unknown>(action: string, params?: Record<string, unknown>) => Promise<T>;
}
/** The parts of the service the actions use. */
interface MigrationServiceThis {
  logger: {
    info: (message: string) => void;
    warn: (message: string) => void;
    error: (message: string) => void;
  };
  actions: {
    generateTypeIndexes: (params: Record<string, unknown>, opts: { parentCtx: MigrationContext }) => Promise<unknown>;
    generateDataRegistry: (params: Record<string, unknown>, opts: { parentCtx: MigrationContext }) => Promise<unknown>;
    attachDataRegistrationToContainers: (
      params: Record<string, unknown>,
      opts: { parentCtx: MigrationContext }
    ) => Promise<unknown>;
  };
}

// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../../config/config.js') as { BASE_URL: string };

const MIGRATION_VERSION = '2.1.0';

export const Migration2_1_0Service = {
  name: 'migration-2-1-0',
  mixins: [MigrationService],
  settings: {
    baseUrl: CONFIG.BASE_URL
  },
  actions: {
    async migrate(this: MigrationServiceThis, ctx: MigrationContext) {
      const { username } = ctx.params;
      const accounts = await ctx.call<Account[]>('auth.account.find', {
        query: username === '*' ? undefined : { username }
      });

      for (const { webId, username, version, ...rest } of accounts) {
        if (version === MIGRATION_VERSION) {
          this.logger.info(`Pod of ${webId} is already on v${MIGRATION_VERSION}, skipping...`);
        } else {
          this.logger.info(`Migrating Pod of ${webId} to v${MIGRATION_VERSION}...`);

          ctx.meta.dataset = username;
          ctx.meta.webId = webId;
          ctx.meta.skipObjectsWatcher = true; // We don't want to trigger an Update

          try {
            await ctx.call('repair.createMissingContainers', { username });
            await this.actions.generateTypeIndexes({ webId }, { parentCtx: ctx });
            await ctx.call('type-registrations.resetFromRegistry', { webId });
            await ctx.call('webacl.resource.refreshContainersRights', { webId });
            await this.actions.generateDataRegistry({ webId }, { parentCtx: ctx });
            await this.actions.attachDataRegistrationToContainers({ webId }, { parentCtx: ctx });
            await ctx.call('repair.upgradeAllApps', { username });

            await ctx.call('auth.account.update', {
              id: rest['@id'],
              webId,
              username,
              version: MIGRATION_VERSION,
              ...rest
            });
          } catch (e) {
            this.logger.error(
              `Unable to migrate Pod of ${webId} to ${MIGRATION_VERSION}. Error: ${(e as Error).message}`
            );
            console.error(e);
          }
        }
      }
    },
    async generateTypeIndexes(this: MigrationServiceThis, ctx: MigrationContext) {
      const { webId } = ctx.params;

      const publicIndex = await ctx.call('type-indexes.getPublicIndex', { webId });
      if (publicIndex) {
        this.logger.warn(`The public TypeIndex already exist for ${webId}, skipping...`);
      } else {
        this.logger.info(`Creating public TypeIndex for ${webId}`);
        await ctx.call('type-indexes.createPublicIndex', { webId });
      }

      const preferencesFileExist = await ctx.call('solid-preferences-file.exist', { webId });
      if (preferencesFileExist) {
        this.logger.warn(`PreferencesFile already exist for ${webId}, skipping...`);
      } else {
        this.logger.info(`Creating PreferencesFile for ${webId}`);
        await ctx.call('solid-preferences-file.initializeResource', { webId });
      }

      const privateIndex = await ctx.call('type-indexes.getPrivateIndex', { webId });
      if (privateIndex) {
        this.logger.warn(`The private TypeIndex already exist for ${webId}, skipping...`);
      } else {
        this.logger.info(`Creating private TypeIndex for ${webId}`);
        await ctx.call('type-indexes.createPrivateIndex', { webId });
      }
    },
    async generateDataRegistry(this: MigrationServiceThis, ctx: MigrationContext) {
      const { webId } = ctx.params;

      const dataRegistryExist = await ctx.call('data-registry.exist', { webId });
      if (dataRegistryExist) {
        this.logger.warn(`DataRegistry already exist for ${webId}, skipping...`);
      } else {
        this.logger.info(`Creating DataRegistry for ${webId}`);
        await ctx.call('data-registry.initializeResource', { webId });
      }
    },
    async attachDataRegistrationToContainers(this: MigrationServiceThis, ctx: MigrationContext) {
      const { webId } = ctx.params;

      const registeredContainers =
        await ctx.call<Record<string, { shapeTreeUri?: string; path: string }>>('ldp.registry.list');
      const podUrl = await ctx.call<string>('solid-storage.getUrl', { webId });

      for (const options of Object.values(registeredContainers)) {
        if (options.shapeTreeUri) {
          const containerUri = urlJoin(podUrl, options.path);

          this.logger.info(`Attaching a DataRegistration to ${containerUri}`);

          await ctx.call('data-registrations.attachToContainer', {
            shapeTreeUri: options.shapeTreeUri,
            containerUri,
            podOwner: webId
          });
        }
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default Migration2_1_0Service;
