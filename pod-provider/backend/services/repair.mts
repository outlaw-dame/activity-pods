import { createRequire } from 'node:module';
import urlJoin from 'url-join';
import { arrayOf, getParentContainerUri } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';

/** The parts of the @rdfjs/data-model factory the actions use. */
interface RdfDataModel {
  namedNode: (value: string) => unknown;
  triple?: (subject: unknown, predicate: unknown, object: unknown) => unknown;
  quad: (subject: unknown, predicate: unknown, object: unknown) => unknown;
}
/** A Pod account, as auth.account.find returns it. */
interface Account {
  username: string;
  webId: string;
  deletedAt?: unknown;
}
/** An LDP container, as the list actions return it. */
interface Container {
  'ldp:contains'?: unknown;
}
/** A registered container, as ldp.registry.list returns it. */
interface RegisteredContainer {
  path: string;
  permissions?: unknown;
}
/** A profile, as profiles.profile.list returns it. */
interface Profile {
  id: string;
  'vcard:given-name'?: unknown;
}
/** A row of a SPARQL SELECT answer read as JSON. */
interface CollectionRow {
  objectUri: { value: string };
  collectionUri: { value: string };
}
/** The parts of a Moleculer Context the actions use. */
interface RepairContext {
  params: { username: string; appUri?: string; oldBaseUrl?: string; newBaseUrl?: string };
  meta: { dataset?: string; webId?: string };
  call: <T = unknown>(action: string, params?: Record<string, unknown>, opts?: Record<string, unknown>) => Promise<T>;
}
/** The parts of the service the actions use. */
interface RepairServiceThis {
  logger: { info: (message: string) => void; warn: (message: string) => void; error: (message: string) => void };
}

// @rdfjs/data-model is read with require(), as before: under Jest, an .mts file's default import of an ES module
// package gets the whole module instead of its default export.
const require = createRequire(import.meta.url);
const dataModel = (require('@rdfjs/data-model').default || require('@rdfjs/data-model')) as RdfDataModel;
const namedNode = (value: string) => dataModel.namedNode(value);
const triple = (subject: unknown, predicate: unknown, object: unknown) =>
  dataModel.triple ? dataModel.triple(subject, predicate, object) : dataModel.quad(subject, predicate, object);

const AS = 'https://www.w3.org/ns/activitystreams#';
/**
 * The collections that are created readable by anyone: what links each to its actor or post, and where it is made
 * under that actor's or post's own address.
 */
const PUBLIC_COLLECTIONS = [
  ['http://www.w3.org/ns/ldp#inbox', '/inbox'],
  [`${AS}outbox`, '/outbox'],
  [`${AS}followers`, '/followers'],
  [`${AS}following`, '/following'],
  [`${AS}liked`, '/liked'],
  [`${AS}likes`, '/likes'],
  [`${AS}shares`, '/shares'],
  [`${AS}replies`, '/replies'],
  [`${AS}context`, '/context'],
  ['https://w3id.org/fep/f228#contextHistory', '/context/history'],
  ['http://joinmastodon.org/ns#featured', '/featured'],
  ['https://purl.archive.org/socialweb/mls#keyPackages', '/keyPackages']
];

/**
 * Service to repair Pods data
 */
export const RepairService = {
  name: 'repair',
  actions: {
    /**
     * Install application with required access needs for the given users
     */
    async installApp(this: RepairServiceThis, ctx: RepairContext) {
      const { username, appUri } = ctx.params;
      const accounts = await ctx.call<Account[]>('auth.account.find', {
        query: username === '*' ? undefined : { username }
      });

      for (const { username: dataset, webId } of accounts) {
        ctx.meta.dataset = dataset;
        ctx.meta.webId = webId;

        const isRegistered = await ctx.call('app-registrations.isRegistered', { appUri, podOwner: webId });
        if (isRegistered) {
          this.logger.info(`App ${appUri} is already installed for ${webId}, skipping...`);
        } else {
          this.logger.info(`Installing app ${appUri} on ${webId}...`);

          await ctx.call(
            'auth-agent.registerApp',
            {
              appUri,
              acceptAllRequirements: true
            },
            { meta: { webId } }
          );
        }
      }
    },
    /**
     * Delete all app registrations for the given user
     */
    async deleteAppRegistrations(this: RepairServiceThis, ctx: RepairContext) {
      const { username } = ctx.params;
      const accounts = await ctx.call<Account[]>('auth.account.find', {
        query: username === '*' ? undefined : { username }
      });

      for (const { webId, username: dataset } of accounts) {
        ctx.meta.dataset = dataset;
        ctx.meta.webId = webId;

        this.logger.info(`Deleting app registrations of ${webId}...`);

        const container = await ctx.call<Container>('app-registrations.list', { webId });

        for (const appRegistration of arrayOf(container['ldp:contains'])) {
          this.logger.info(`Deleting app ${appRegistration['interop:registeredAgent']}...`);
          await ctx.call('app-registrations.delete', { resourceUri: appRegistration.id, webId });
        }
      }
    },
    /**
     * Upgrade all existing applications, accepting all required access needs
     * TODO: find existing optional access needs, and grant them also
     */
    async upgradeAllApps(this: RepairServiceThis, ctx: RepairContext) {
      const { username } = ctx.params;
      const accounts = await ctx.call<Account[]>('auth.account.find', {
        query: username === '*' ? undefined : { username }
      });

      for (const { webId } of accounts) {
        const container = await ctx.call<Container>('applications.list', { webId });

        for (const application of arrayOf(container['ldp:contains'])) {
          this.logger.info(`Upgrading app ${application.id} for ${webId}...`);

          await ctx.call(
            'auth-agent.upgradeApp',
            {
              appUri: application.id,
              acceptAllRequirements: true
            },
            { meta: { webId } }
          );
        }
      }
    },
    /**
     * Create missing containers for the given user
     */
    async createMissingContainers(this: RepairServiceThis, ctx: RepairContext) {
      const { username } = ctx.params;
      const accounts = await ctx.call<Account[]>('auth.account.find', {
        query: username === '*' ? undefined : { username }
      });

      for (const { webId, username: dataset } of accounts) {
        ctx.meta.dataset = dataset;
        const storageUrl = await ctx.call<string>('solid-storage.getUrl', { webId });

        const registeredContainers = await ctx.call<Record<string, RegisteredContainer>>('ldp.registry.list');
        for (const container of Object.values(registeredContainers)) {
          const containerUri = urlJoin(storageUrl, container.path);
          const containerExist = await ctx.call('ldp.container.exist', { containerUri, webId });
          if (!containerExist) {
            this.logger.info(`Container ${containerUri} doesn't exist yet. Creating it...`);
            await ctx.call('ldp.container.createAndAttach', {
              containerUri,
              permissions: container.permissions,
              webId
            });
          }
        }
      }
    },
    /**
     * Ensure there is no orphan container
     */
    async attachAllContainersToParent(this: RepairServiceThis, ctx: RepairContext) {
      const { username } = ctx.params;
      const accounts = await ctx.call<Account[]>('auth.account.find', {
        query: username === '*' ? undefined : { username }
      });

      for (const { webId, username: dataset } of accounts) {
        ctx.meta.dataset = dataset;
        ctx.meta.webId = webId;

        this.logger.info(`Attaching all containers of ${webId}...`);

        const containersUris = await ctx.call<string[]>('ldp.container.getAll', { dataset });

        for (const containerUri of containersUris) {
          // Ignore root container
          if (containerUri !== urlJoin(webId, 'data')) {
            const parentContainerUri = getParentContainerUri(containerUri);

            this.logger.info(`Attaching ${containerUri} to ${parentContainerUri}...`);

            await ctx.call('ldp.container.attach', {
              containerUri: parentContainerUri,
              resourceUri: containerUri,
              webId: 'system'
            });
          }
        }
      }
    },
    async deleteEmptyCollections(this: RepairServiceThis, ctx: RepairContext) {
      const { username } = ctx.params;
      const accounts = await ctx.call<Account[]>('auth.account.find', {
        query: username === '*' ? undefined : { username }
      });

      for (const { webId, username: dataset } of accounts) {
        ctx.meta.dataset = dataset;
        ctx.meta.webId = webId;

        // Collections which are now created on the fly
        const attachPredicates = ['likes', 'replies'];

        for (let attachPredicate of attachPredicates) {
          attachPredicate = await ctx.call<string>('jsonld.parser.expandPredicate', { predicate: attachPredicate });

          this.logger.info(
            `Getting all collections in dataset ${dataset} attached with predicate ${attachPredicate}...`
          );

          const results = await ctx.call<CollectionRow[]>('triplestore.query', {
            query: `
            SELECT ?objectUri ?collectionUri
            WHERE {
              ?objectUri <${attachPredicate}> ?collectionUri .
              FILTER (isuri(?objectUri))
              FILTER (strstarts(str(?collectionUri), "${webId}"))
            }
          `,
            accept: MIME_TYPES.JSON,
            webId: 'system',
            dataset
          });

          for (const [objectUri, collectionUri] of results.map((r): [string, string] => [
            r.objectUri.value,
            r.collectionUri.value
          ])) {
            const isEmpty = await ctx.call('activitypub.collection.isEmpty', { collectionUri });
            if (isEmpty) {
              const exist = await ctx.call('ldp.resource.exist', { resourceUri: collectionUri, webId: 'system' });
              if (exist) {
                this.logger.info(`Collection ${collectionUri} is empty, deleting it...`);
                await ctx.call('ldp.resource.delete', { resourceUri: collectionUri, webId: 'system' });
              }
              await ctx.call('ldp.resource.patch', {
                resourceUri: objectUri,
                triplesToRemove: [triple(namedNode(objectUri), namedNode(attachPredicate), namedNode(collectionUri))],
                webId: 'system'
              });
            }
          }
        }
      }
    },
    /**
     * Give anonymous read to the public collections (followers, outbox, a post's replies...) that have no
     * authorization at all: those whose creation was cut short, and the replies collections reply-policies used to
     * create without any. Collections are refused to whoever has no read right, so these can't be read otherwise.
     * A collection with any authorization of its own is left alone: its owner may have closed it.
     * A Pod that fails is logged and counted, and the others are still repaired. Running it again is safe.
     */
    async addMissingCollectionRights(this: RepairServiceThis, ctx: RepairContext) {
      const { username } = ctx.params;
      const accounts = await ctx.call<Account[]>('auth.account.find', {
        query: username === '*' ? undefined : { username }
      });

      // A deleted account is listed for a year, but its dataset is gone.
      const pods = accounts.filter(account => !account.deletedAt);
      let opened = 0;
      const failed: string[] = [];

      for (const { webId, username: dataset } of pods) {
        try {
          ctx.meta.dataset = dataset;
          ctx.meta.webId = webId;

          // A link alone proves nothing: the Pod also stores other people's posts, whose links can name any address.
          // So the collection must be where this Pod's own actor or post has its collection of that kind.
          // The followers of a mute or block list hang from a collection, not an actor, and are private.
          const results = await ctx.call<Pick<CollectionRow, 'collectionUri'>[]>('triplestore.query', {
            query: `
              PREFIX as: <${AS}>
              PREFIX acl: <http://www.w3.org/ns/auth/acl#>
              SELECT DISTINCT ?collectionUri
              WHERE {
                VALUES (?predicate ?path) { ${PUBLIC_COLLECTIONS.map(([predicate, path]) => `(<${predicate}> "${path}")`).join(' ')} }
                ?objectUri ?predicate ?collectionUri .
                ?collectionUri a as:Collection .
                FILTER (str(?objectUri) = "${webId}" || strstarts(str(?objectUri), "${webId}/"))
                FILTER (str(?collectionUri) = concat(str(?objectUri), ?path))
                FILTER NOT EXISTS { ?objectUri a as:Collection }
                FILTER NOT EXISTS { GRAPH <http://semapps.org/webacl> { ?authorization acl:accessTo ?collectionUri } }
              }
            `,
            accept: MIME_TYPES.JSON,
            webId: 'system',
            dataset
          });

          for (const { collectionUri } of results) {
            this.logger.info(`Collection ${collectionUri.value} has no rights, making it public...`);
            await ctx.call('webacl.resource.addRights', {
              resourceUri: collectionUri.value,
              additionalRights: { anon: { read: true } },
              webId: 'system'
            });
            opened += 1;
          }
        } catch (error) {
          failed.push(dataset);
          this.logger.error(`Could not repair the collections of ${webId}: ${(error as Error).message}`);
        }
      }

      const summary = `Made ${opened} collections public in ${pods.length - failed.length} of ${pods.length} Pods.`;
      if (failed.length > 0) {
        this.logger.error(`${summary} ${failed.length} failed, run this again for: ${failed.join(', ')}`);
      } else {
        this.logger.info(summary);
      }
      return { pods: pods.length, opened, failed };
    },
    /**
     * Applies the current app rights on files and collections (services/sai/access-authorizations.mts) to every app
     * already installed on the given Pods ('*' for all): each app loses the old grants on the whole files and
     * collections containers, and the read on the whole activities container that apods:ReadInbox and
     * apods:ReadOutbox gave, and joins its groups for what it adds. An app registered or upgraded after this change
     * gets them anyway; this is for those that were not.
     */
    async reconcileAppRights(this: RepairServiceThis, ctx: RepairContext) {
      const { username } = ctx.params;
      const accounts = await ctx.call<Account[]>('auth.account.find', {
        query: username === '*' ? undefined : { username }
      });
      const failed: string[] = [];
      let apps = 0;

      for (const { webId, username: dataset, deletedAt } of accounts) {
        if (deletedAt) continue;
        try {
          ctx.meta.dataset = dataset;
          ctx.meta.webId = webId;
          const container = await ctx.call<Container>('app-registrations.list', { webId });
          for (const appRegistration of arrayOf(container['ldp:contains'])) {
            const appUri = appRegistration['interop:registeredAgent'];
            if (typeof appUri !== 'string') continue;
            await ctx.call('access-authorizations.reconcileAppRights', { podOwner: webId, appUri });
            apps += 1;
          }
        } catch (e) {
          failed.push(webId);
          this.logger.warn(`Could not reconcile the app rights of ${webId}: ${(e as Error).message}`);
        }
      }
      this.logger.info(`Reconciled the rights of ${apps} installed apps, ${failed.length} Pods failed`);
      return { apps, failed };
    },
    async deleteDoubleNameFromProfiles(this: RepairServiceThis, ctx: RepairContext) {
      const { username } = ctx.params;
      const accounts = await ctx.call<Account[]>('auth.account.find', {
        query: username === '*' ? undefined : { username }
      });

      for (const { webId, username: dataset } of accounts) {
        this.logger.info(`Inspecting Pod of ${webId}...`);
        ctx.meta.dataset = dataset;
        ctx.meta.webId = webId;

        const container = await ctx.call<{ 'ldp:contains': Profile[] }>('profiles.profile.list');

        for (const profile of container['ldp:contains']) {
          if (profile['vcard:given-name'] && Array.isArray(profile['vcard:given-name'])) {
            this.logger.info(
              `Found an array in profile name (${profile['vcard:given-name'].join(', ')}) ! Deleting it from ${profile.id}`
            );
            const firstName = profile['vcard:given-name'][0];
            await ctx.call('triplestore.update', {
              query: `
                DELETE {
                  <${profile.id}> <http://www.w3.org/2006/vcard/ns#given-name> ?s
                }
                INSERT {
                  <${profile.id}> <http://www.w3.org/2006/vcard/ns#given-name> "${firstName}"
                }
                WHERE {
                  <${profile.id}> <http://www.w3.org/2006/vcard/ns#given-name> ?s
                }
              `,
              webId: 'system',
              dataset
            });
          }
        }
      }
    },
    async changeBaseUrl(this: RepairServiceThis, ctx: RepairContext) {
      const { username, oldBaseUrl, newBaseUrl } = ctx.params;
      const accounts = await ctx.call<Account[]>('auth.account.find', {
        query: username === '*' ? undefined : { username }
      });

      for (const { username: dataset } of accounts) {
        this.logger.info(`Changing base URL for dataset ${dataset}...`);

        await ctx.call('triplestore.update', {
          query: `
            DELETE {
              ?s ?p ?oldO .
            }
            INSERT {
              ?s ?p ?newO .
            }
            WHERE 
            { 
              ?s ?p ?oldO .
              FILTER(REGEX(STR(?oldO), "${oldBaseUrl}", "i"))
              BIND(URI(REPLACE(STR(?oldO), "${oldBaseUrl}", "${newBaseUrl}", "i")) AS ?newO)
            }
          `,
          dataset,
          webId: 'system'
        });

        await ctx.call('triplestore.update', {
          query: `
            DELETE {
              ?oldS ?p ?o .
            }
            INSERT {
              ?newS ?p ?o .
            }
            WHERE 
            { 
              ?oldS ?p ?o .
              FILTER(REGEX(STR(?oldS), "${oldBaseUrl}", "i"))
              BIND(URI(REPLACE(STR(?oldS), "${oldBaseUrl}", "${newBaseUrl}", "i")) AS ?newS)
            }
          `,
          dataset,
          webId: 'system'
        });

        await ctx.call('triplestore.update', {
          query: `
            DELETE {
              GRAPH <http://semapps.org/webacl> { 
                ?s ?p ?oldO . 
              }
            }
            INSERT {
              GRAPH <http://semapps.org/webacl> { 
                ?s ?p ?newO .
              }
            }
            WHERE 
            { 
              GRAPH <http://semapps.org/webacl> { 
                ?s ?p ?oldO .
                FILTER(REGEX(STR(?oldO), "${oldBaseUrl}", "i"))
                BIND(URI(REPLACE(STR(?oldO), "${oldBaseUrl}", "${newBaseUrl}", "i")) AS ?newO)
              }
            }
          `,
          dataset,
          webId: 'system'
        });

        await ctx.call('triplestore.update', {
          query: `
            DELETE {
              GRAPH <http://semapps.org/webacl> { 
                ?oldS ?p ?o .
              }
            }
            INSERT {
              GRAPH <http://semapps.org/webacl> { 
                ?newS ?p ?o .
              }
            }
            WHERE 
            { 
              GRAPH <http://semapps.org/webacl> { 
                ?oldS ?p ?o .
                FILTER(REGEX(STR(?oldS), "${oldBaseUrl}", "i"))
                BIND(URI(REPLACE(STR(?oldS), "${oldBaseUrl}", "${newBaseUrl}", "i")) AS ?newS)
              }
            }
          `,
          dataset,
          webId: 'system'
        });
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default RepairService;
