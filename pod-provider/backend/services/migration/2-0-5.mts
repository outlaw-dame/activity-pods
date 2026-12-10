import { createRequire } from 'node:module';
import { MigrationService } from '@semapps/migration';
import { arrayOf } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';

/** The parts of the @rdfjs/data-model factory the actions use. */
interface RdfDataModel {
  namedNode: (value: string) => unknown;
  triple?: (subject: unknown, predicate: unknown, object: unknown) => unknown;
  quad: (subject: unknown, predicate: unknown, object: unknown) => unknown;
}
/** An account, as auth.account.find returns it. */
interface Account {
  '@id'?: string;
  webId: string;
  username: string;
  version?: string;
  [key: string]: unknown;
}
/** A JSON-LD resource, as the LDP actions return it. */
type JsonLdResource = Record<string, unknown> & { id: string };
/** The parts of a Moleculer Context the actions use. */
interface MigrationContext {
  params: { username: string; version: string };
  meta: { dataset?: string; webId?: string; skipObjectsWatcher?: boolean };
  call: <T = unknown>(action: string, params?: Record<string, unknown>, opts?: Record<string, unknown>) => Promise<T>;
}
/** The parts of the service the actions use. */
interface MigrationServiceThis {
  logger: {
    info: (message: string) => void;
    warn: (message: string) => void;
  };
  actions: {
    addAuthorizationAgent: (params: Record<string, unknown>, opts: { parentCtx: MigrationContext }) => Promise<unknown>;
    generateRegistries: (params: Record<string, unknown>, opts: { parentCtx: MigrationContext }) => Promise<unknown>;
    generateAuthorizations: (
      params: Record<string, unknown>,
      opts: { parentCtx: MigrationContext }
    ) => Promise<unknown>;
  };
}

// @rdfjs/data-model is read with require(), as before: under Jest, an .mts file's default import of an ES module
// package gets the whole module instead of its default export. config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const dataModel = (require('@rdfjs/data-model').default || require('@rdfjs/data-model')) as RdfDataModel;
const namedNode = (value: string) => dataModel.namedNode(value);
const triple = (subject: unknown, predicate: unknown, object: unknown) =>
  dataModel.triple ? dataModel.triple(subject, predicate, object) : dataModel.quad(subject, predicate, object);
const CONFIG = require('../../config/config.js') as { BASE_URL: string };

export const Migration2_0_5Service = {
  name: 'migration-2-0-5',
  mixins: [MigrationService],
  settings: {
    baseUrl: CONFIG.BASE_URL
  },
  actions: {
    async migrate(this: MigrationServiceThis, ctx: MigrationContext) {
      const { username, version } = ctx.params;
      const accounts = await ctx.call<Account[]>('auth.account.find', {
        query: username === '*' ? undefined : { username }
      });

      for (const account of accounts) {
        if (account.version === version) {
          this.logger.info(`Pod of ${account.webId} is already on v${version}, skipping...`);
        } else {
          this.logger.info(`Migrating Pod of ${account.webId} to v${version}...`);

          ctx.meta.dataset = account.username;
          ctx.meta.webId = account.webId;
          ctx.meta.skipObjectsWatcher = true; // We don't want to trigger an Update

          if (version === '2.0.5') {
            await ctx.call('repair.createMissingContainers', { username: account.username });
            await this.actions.addAuthorizationAgent({ username: account.username }, { parentCtx: ctx });
            await this.actions.generateRegistries({ username: account.username }, { parentCtx: ctx });
            await this.actions.generateAuthorizations({ username: account.username }, { parentCtx: ctx });
          } else {
            throw new Error(`No migration exist for version ${version}`);
          }

          await ctx.call('auth.account.update', {
            id: account['@id'],
            ...account,
            version
          });
        }
      }
    },
    async addAuthorizationAgent(this: MigrationServiceThis, ctx: MigrationContext) {
      const { username } = ctx.params;
      const accounts = await ctx.call<Account[]>('auth.account.find', {
        query: username === '*' ? undefined : { username }
      });

      for (const { webId } of accounts) {
        const authAgentExist = await ctx.call('auth-agent.exist', { webId });
        if (authAgentExist) {
          this.logger.warn(`AuthorizationAgent already exist for ${webId}, skipping...`);
        } else {
          this.logger.info(`Creating AuthorizationAgent for ${webId}`);
          await ctx.call('auth-agent.initializeResource', { webId });
        }

        const authAgent = await ctx.call<JsonLdResource>('auth-agent.get', { webId });

        const appRegistrationsContainer = await ctx.call<Record<string, unknown>>('app-registrations.list', { webId });
        const appRegistrations = arrayOf(appRegistrationsContainer['ldp:contains']) as JsonLdResource[];

        for (const appRegistration of appRegistrations) {
          this.logger.info(
            `Adding interop:registeredWith to app registration of ${appRegistration['interop:registeredAgent']} (webId ${webId})`
          );

          await ctx.call('app-registrations.patch', {
            resourceUri: appRegistration.id,
            triplesToAdd: [
              triple(
                namedNode(appRegistration.id),
                namedNode('http://www.w3.org/ns/solid/interop#registeredWith'),
                namedNode(authAgent.id)
              )
            ],
            webId: 'system'
          });
        }
      }
    },
    async generateRegistries(this: MigrationServiceThis, ctx: MigrationContext) {
      const { username } = ctx.params;
      const accounts = await ctx.call<Account[]>('auth.account.find', {
        query: username === '*' ? undefined : { username }
      });

      for (const { webId } of accounts) {
        const registrySetExist = await ctx.call('registry-set.exist', { webId });
        if (registrySetExist) {
          this.logger.warn(`RegistrySet already exist for ${webId}, skipping...`);
        } else {
          this.logger.info(`Creating RegistrySet for ${webId}`);
          await ctx.call('registry-set.initializeResource', { webId });
        }

        const authRegistryExist = await ctx.call('auth-registry.exist', { webId });
        if (authRegistryExist) {
          this.logger.warn(`AuthorizationRegistry already exist for ${webId}, skipping...`);
        } else {
          this.logger.info(`Creating AuthorizationRegistry for ${webId}`);
          await ctx.call('auth-registry.initializeResource', { webId });
        }

        const agentRegistryExist = await ctx.call('agent-registry.exist', { webId });
        if (agentRegistryExist) {
          this.logger.warn(`AgentRegistry already exist for ${webId}, skipping...`);
        } else {
          this.logger.info(`Creating AgentRegistry for ${webId}`);
          await ctx.call('agent-registry.initializeResource', { webId });

          const appRegistrationsContainer = await ctx.call<Record<string, unknown>>('app-registrations.list', {
            webId
          });
          const appRegistrations = arrayOf(appRegistrationsContainer['ldp:contains']) as JsonLdResource[];

          for (const appRegistration of appRegistrations) {
            this.logger.info(
              `Adding ApplicationRegistration of ${appRegistration['interop:registeredAgent']} to AgentRegistry`
            );
            await ctx.call('agent-registry.add', {
              podOwner: webId,
              appRegistrationUri: appRegistration.id
            });
          }
        }
      }
    },
    async generateAuthorizations(this: MigrationServiceThis, ctx: MigrationContext) {
      const { username } = ctx.params;
      const accounts = await ctx.call<Account[]>('auth.account.find', {
        query: username === '*' ? undefined : { username }
      });

      for (const { webId } of accounts) {
        this.logger.info(`Generating authorizations for ${webId}...`);

        const authAgentUri = await ctx.call('auth-agent.getResourceUri', { webId });

        const accessGrantsContainer = await ctx.call<Record<string, unknown>>('access-grants.list', { webId });
        const accessGrants = arrayOf(accessGrantsContainer['ldp:contains']) as JsonLdResource[];

        for (const accessGrant of accessGrants) {
          const dataAuthorizationsUris: unknown[] = [];

          for (const dataGrantUri of arrayOf(accessGrant['interop:hasDataGrant'])) {
            const dataGrant = await ctx.call<JsonLdResource>('data-grants.get', { resourceUri: dataGrantUri, webId });

            const dataAuthorization = await ctx.call<JsonLdResource | null>('data-authorizations.getByAccessNeed', {
              accessNeedUri: dataGrant['interop:satisfiesAccessNeed'],
              appUri: dataGrant['interop:grantee'],
              podOwner: webId
            });

            if (dataAuthorization) {
              this.logger.warn(`DataAuthorization for DataGrant ${dataGrant.id} already exist, skipping...`);
              dataAuthorizationsUris.push(dataAuthorization.id);
            } else {
              this.logger.info(`Generating DataAuthorization from DataGrant ${dataGrant.id}`);
              dataAuthorizationsUris.push(
                await ctx.call(
                  'data-authorizations.post',
                  {
                    resource: {
                      ...dataGrant,
                      type: 'interop:DataAuthorization',
                      id: undefined,
                      'interop:scopeOfAuthorization': dataGrant['interop:scopeOfGrant'],
                      'interop:scopeOfGrant': undefined
                    },
                    contentType: MIME_TYPES.JSON,
                    webId
                  },
                  { meta: { isMigration: true } }
                )
              );
            }
          }

          const accessAuthorization = await ctx.call('access-authorizations.getByAccessNeedGroup', {
            accessNeedGroupUri: accessGrant['interop:hasAccessNeedGroup'],
            appUri: accessGrant['interop:grantee'],
            podOwner: webId
          });

          if (accessAuthorization) {
            this.logger.warn(`AccessAuthorization for AccessGrant ${accessGrant.id} already exist, skipping...`);
          } else {
            this.logger.info(`Generating AccessAuthorization from AccessGrant ${accessGrant.id}`);

            await ctx.call(
              'access-authorizations.post',
              {
                resource: {
                  ...accessGrant,
                  type: 'interop:AccessAuthorization',
                  id: undefined,
                  'interop:grantedWith': authAgentUri,
                  'interop:hasDataGrant': undefined,
                  'interop:hasDataAuthorization': dataAuthorizationsUris
                },
                contentType: MIME_TYPES.JSON,
                webId
              },
              { meta: { isMigration: true } }
            );
          }
        }
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default Migration2_0_5Service;
