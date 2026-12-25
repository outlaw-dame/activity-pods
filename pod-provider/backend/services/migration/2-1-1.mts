import { createRequire } from 'node:module';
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
    deleteContactsCollectionsPermissions: (
      params: Record<string, unknown>,
      opts: { parentCtx: MigrationContext }
    ) => Promise<unknown>;
  };
}

// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../../config/config.js') as { BASE_URL: string };

const MIGRATION_VERSION = '2.1.1';

export const Migration2_1_1Service = {
  name: 'migration-2-1-1',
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
            await this.actions.deleteContactsCollectionsPermissions({ webId }, { parentCtx: ctx });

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
    async deleteContactsCollectionsPermissions(this: MigrationServiceThis, ctx: MigrationContext) {
      const { webId } = ctx.params;

      const webIdData = await ctx.call<Record<string, unknown>>('webid.get', { resourceUri: webId });

      const contactsCollections = [
        webIdData['apods:contacts'],
        webIdData['apods:contactRequests'],
        webIdData['apods:ignoredContacts'],
        webIdData['apods:rejectedContacts']
      ];

      for (const contactsCollection of contactsCollections) {
        if (contactsCollection) {
          this.logger.info(`Removing permissions from ${contactsCollection}...`);
          await ctx.call('webacl.resource.deleteAllRights', { resourceUri: contactsCollection });
        }
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default Migration2_1_1Service;
