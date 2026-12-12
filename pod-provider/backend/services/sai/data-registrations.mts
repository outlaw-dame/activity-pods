import urlJoin from 'url-join';
import { MIME_TYPES } from '@semapps/mime-types';
import { getDatasetFromUri, hasType, isURL } from '@semapps/ldp';
import { resolveNativeRegistrationOwner, normalizeResourceAuthorizationBatch } from '../utils/sai-v23-policy.mts';

/** The parameters the actions and the event handler read. */
interface DataRegistrationsParams {
  shapeTreeUri: string;
  podOwner: string;
  containerUri: string;
  registeredClass: string;
  resourceUri: string;
  authorizations?: unknown;
  options?: { shapeTreeUri?: string };
  webId: string;
}
/** The parts of a Moleculer Context the actions and the event handler use. */
interface DataRegistrationsContext {
  params: DataRegistrationsParams;
  meta: { webId?: unknown; impersonatedUser?: unknown; dataset?: unknown };
  call: <T = unknown>(action: string, params: Record<string, unknown>) => Promise<T>;
}
/** A SPARQL SELECT result row, as triplestore.query answers. */
type SparqlRow = Record<string, { value: string; type?: string } | undefined>;
/** An ontology, as ontologies.get answers or as registerOntologyFromClass builds it. */
type Ontology = Record<string, unknown>;
/** The parts of the service the actions and the event handler use. */
interface DataRegistrationsServiceThis {
  broker: { cacher?: unknown };
  actions: Record<
    'getByShapeTree' | 'registerOntologyFromClass' | 'attachToContainer' | 'resolveResourceMembership',
    (params: Record<string, unknown>, opts?: { parentCtx: DataRegistrationsContext }) => Promise<unknown>
  >;
}

function refuse(): never {
  throw Object.assign(new Error('Native data registration scope refused'), { code: 'SAI_DATA_REGISTRATION_SCOPE_REFUSED', statusCode: 403 });
}
function checkedIri(value: unknown, fragment = false): string {
  if (typeof value !== 'string' || !value.length || value.length > 2048 || /[\s<>"{}|^`\\]/u.test(value)) refuse();
  for (const ch of value) if (ch.codePointAt(0)! < 32 || ch.codePointAt(0) === 127) refuse();
  let uri: URL;
  try { uri = new URL(value); } catch { refuse(); }
  if (!['http:', 'https:'].includes(uri.protocol) || uri.href !== value || uri.username ||
      uri.password || uri.search || (!fragment && uri.hash) || /%(?:2e|2f|5c|25)/iu.test(uri.pathname)) refuse();
  return value;
}
function within(root: string, value: unknown): string {
  const uri = checkedIri(value);
  if (!uri.startsWith(root.replace(/\/$/u, '') + '/')) refuse();
  return uri;
}
async function storageRoot(ctx: DataRegistrationsContext, owner: string): Promise<string> {
  const principal = new URL(checkedIri(owner, true));
  principal.hash = '';
  return within(principal.href, await ctx.call('solid-storage.getUrl', { webId: owner }));
}
function registryIds(value: unknown): string[] {
  if (value === undefined) return [];
  const rows = Array.isArray(value) ? value : [value];
  return rows.map(row => {
    if (typeof row === 'string') return checkedIri(row);
    if (!row || typeof row !== 'object' || (row.id !== undefined && row['@id'] !== undefined && row.id !== row['@id'])) refuse();
    return checkedIri(row.id ?? row['@id']);
  });
}

export const DataRegistrationsService = {
  name: 'data-registrations',
  actions: {
    /**
     * Create a DataRegistration AND a LDP container in a given storage
     */
    async generateFromShapeTree(this: DataRegistrationsServiceThis, ctx: DataRegistrationsContext) {
      const { shapeTreeUri, podOwner } = ctx.params;

      const existingDataRegistration = await this.actions.getByShapeTree({ shapeTreeUri, podOwner }, { parentCtx: ctx });
      if (existingDataRegistration) return existingDataRegistration;

      // Get registered class from shapeTree
      const shapeUri = await ctx.call<string | undefined>('shape-trees.getShapeUri', { resourceUri: shapeTreeUri });
      if (!shapeUri) throw new Error(`Could not find shape from shape tree ${shapeTreeUri}`);
      const [registeredClass] = await ctx.call<string[]>('shacl.getTypes', { resourceUri: shapeUri });
      if (!registeredClass) throw new Error(`Could not find class required by shape ${shapeUri}`);

      // Register ontology, otherwise the ldp.container.getPath action will fail
      await this.actions.registerOntologyFromClass({ registeredClass }, { parentCtx: ctx });

      // Generate a path for the new container
      const containerPath = await ctx.call<string>('ldp.container.getPath', { resourceType: registeredClass });

      // Create the container and attach it to its parent(s)
      const podUrl = await ctx.call<string>('solid-storage.getUrl', { webId: podOwner });
      const containerUri = urlJoin(podUrl, containerPath);
      await ctx.call('ldp.container.createAndAttach', { containerUri, webId: podOwner });

      // Register the class on the type index
      await ctx.call('type-registrations.register', {
        types: [registeredClass],
        containerUri,
        webId: podOwner,
        private: false
      });

      await this.actions.attachToContainer({ shapeTreeUri, containerUri, podOwner }, { parentCtx: ctx });

      return containerUri;
    },
    /**
     * Attach the DataRegistration predicates to an existing LDP container
     */
    async attachToContainer(this: DataRegistrationsServiceThis, ctx: DataRegistrationsContext) {
      const { shapeTreeUri, containerUri, podOwner } = ctx.params;

      const container = await ctx.call<Record<string, unknown>>('ldp.container.get', {
        containerUri,
        accept: MIME_TYPES.JSON,
        webId: 'system',
        doNotIncludeResources: true
      });

      const currentData = new Date().toISOString();

      if (hasType(container, 'interop:DataRegistration')) {
        // Only update the DataRegistration if the shapeTreeUri is different
        if (shapeTreeUri !== container['interop:registeredShapeTree']) {
          await ctx.call('triplestore.update', {
            query: `
              PREFIX interop: <http://www.w3.org/ns/solid/interop#>
              PREFIX xsd: <http://www.w3.org/2001/XMLSchema#>
              DELETE {
                <${containerUri}> interop:updatedAt ?updatedAt .
                <${containerUri}> interop:registeredShapeTree ?shapeTree .
              } 
              INSERT {
                <${containerUri}> interop:updatedAt "${currentData}"^^xsd:dateTime .
                <${containerUri}> interop:registeredShapeTree <${shapeTreeUri}> .
              }
              WHERE {
                <${containerUri}> interop:updatedAt ?updatedAt .
                <${containerUri}> interop:registeredShapeTree ?shapeTree .
              }
            `,
            accept: MIME_TYPES.JSON,
            webId: 'system',
            dataset: getDatasetFromUri(podOwner)
          });
        }
      } else {
        const authAgentUri = await ctx.call('auth-agent.waitForResourceCreation', { webId: podOwner });

        await ctx.call('triplestore.update', {
          query: `
            PREFIX interop: <http://www.w3.org/ns/solid/interop#>
            PREFIX xsd: <http://www.w3.org/2001/XMLSchema#>
            INSERT DATA {
              <${containerUri}> a interop:DataRegistration .
              <${containerUri}> interop:registeredBy <${podOwner}> . 
              <${containerUri}> interop:registeredWith <${authAgentUri}> .
              <${containerUri}> interop:registeredAt "${currentData}"^^xsd:dateTime .
              <${containerUri}> interop:updatedAt "${currentData}"^^xsd:dateTime .
              <${containerUri}> interop:registeredShapeTree <${shapeTreeUri}> .
            }
          `,
          accept: MIME_TYPES.JSON,
          webId: 'system',
          dataset: getDatasetFromUri(podOwner)
        });
      }

      // Attach the DataRegistration to the DataRegistry
      await ctx.call('data-registry.add', {
        podOwner,
        dataRegistrationUri: containerUri
      });

      if (this.broker.cacher) {
        // We don't want to invalidate the cache of all resources within the container, so consider the container like a resource
        await ctx.call('ldp.cache.invalidateResource', { resourceUri: containerUri });
      }
    },
    /**
     * Get the DataRegistration linked with a shape tree
     */
    async getByShapeTree(this: DataRegistrationsServiceThis, ctx: DataRegistrationsContext) {
      const shapeTreeUri = checkedIri(ctx.params.shapeTreeUri, true), podOwner = checkedIri(ctx.params.podOwner, true);
      const dataset = getDatasetFromUri(podOwner);
      if (typeof dataset !== 'string' || !/^[a-z0-9][a-z0-9._-]{0,127}$/u.test(dataset) || ['settings', 'system'].includes(dataset)) refuse();
      if (await ctx.call('ldp.remote.isRemote', { resourceUri: podOwner, dataset }) !== false) refuse();
      const root = await storageRoot(ctx, podOwner);
      const results = await ctx.call<SparqlRow[]>('triplestore.query', {
        query: `
          PREFIX interop: <http://www.w3.org/ns/solid/interop#>
          SELECT DISTINCT ?dataRegistrationUri ?owner ?tree
          WHERE {
            ?dataRegistrationUri interop:registeredShapeTree <${shapeTreeUri}> .
            ?dataRegistrationUri interop:registeredBy <${podOwner}> .
            ?dataRegistrationUri a interop:DataRegistration ;
              interop:registeredBy ?owner ;
              interop:registeredShapeTree ?tree .
          } LIMIT 2
        `,
        accept: MIME_TYPES.JSON,
        webId: 'system',
        dataset
      });
      if (!Array.isArray(results) || results.length > 1) refuse();
      if (results.length === 0) return undefined;
      const row = results[0];
      if (row?.owner?.type !== 'uri' || row.owner.value !== podOwner || row.tree?.type !== 'uri' ||
          row.tree.value !== shapeTreeUri || row.dataRegistrationUri?.type !== 'uri') refuse();
      return within(root, row.dataRegistrationUri.value);
    },
    // Internal owner-only evidence read. No new HTTP alias, no mutation.
    // Direct LDP membership matters because native resources may have flat
    // identifiers rather than paths nested beneath their logical container.
    resolveResourceMembership: {
      visibility: 'protected',
      params: { $$strict: true, shapeTreeUri: { type: 'string', max: 2048 }, resourceUri: { type: 'string', max: 2048 } },
      async handler(this: DataRegistrationsServiceThis, ctx: DataRegistrationsContext) {
        const owner = await resolveNativeRegistrationOwner(ctx);
        if (ctx.meta.dataset !== getDatasetFromUri(owner)) refuse();
        const shapeTreeUri = checkedIri(ctx.params.shapeTreeUri, true);
        const root = await storageRoot(ctx, owner), resourceUri = within(root, ctx.params.resourceUri);
        const registration = within(root, await this.actions.getByShapeTree({ shapeTreeUri, podOwner: owner }, { parentCtx: ctx }));
        if (registration === resourceUri) refuse();
        const registry = await ctx.call<Record<string, unknown>>('data-registry.get', { webId: owner });
        if (!registry || !hasType(registry, 'interop:DataRegistry')) refuse();
        const registryUri = within(root, registry.id ?? registry['@id']);
        if (registry.id !== undefined && registry['@id'] !== undefined && registry.id !== registry['@id']) refuse();
        const registrations = registryIds(registry['interop:hasDataRegistration']).map(uri => within(root, uri));
        if (new Set(registrations).size !== registrations.length || !registrations.includes(registration)) refuse();
        if (await ctx.call('ldp.container.includes', { containerUri: registration, resourceUri, webId: owner }) !== true) refuse();
        // This is read evidence only. A future writer must re-admit it under
        // durable mutation authority; this function grants no rights.
        return Object.freeze({ owner, registryUri, dataRegistrationUri: registration, shapeTreeUri, resourceUri });
      }
    },
    // Compose the existing bounded batch policy with fresh native
    // membership. This is not a grant, a capability, or a write receipt;
    // future mutation admission must independently re-resolve this evidence.
    prepareResourceAuthorizationBatch: {
      visibility: 'protected',
      params: { $$strict: true, shapeTreeUri: { type: 'string', max: 2048 },
        resourceUri: { type: 'string', max: 2048 }, authorizations: { type: 'array', max: 64 } },
      async handler(this: DataRegistrationsServiceThis, ctx: DataRegistrationsContext) {
        const owner = await resolveNativeRegistrationOwner(ctx);
        const shapeTreeUri = checkedIri(ctx.params.shapeTreeUri, true);
        const batch = normalizeResourceAuthorizationBatch(owner, ctx.params.resourceUri, ctx.params.authorizations);
        const root = await storageRoot(ctx, owner);
        within(root, batch.resourceUri);
        const membership = await this.actions.resolveResourceMembership({ shapeTreeUri, resourceUri: batch.resourceUri },
          { parentCtx: ctx }) as Record<string, unknown> | undefined;
        if (!membership || membership.owner !== owner || membership.shapeTreeUri !== shapeTreeUri ||
            membership.resourceUri !== batch.resourceUri) refuse();
        return Object.freeze({ owner, registryUri: within(root, membership.registryUri),
          dataRegistrationUri: within(root, membership.dataRegistrationUri), shapeTreeUri,
          resourceUri: batch.resourceUri, authorizations: batch.authorizations,
          evidenceOnly: true, permissionsChanged: false });
      }
    },
    async registerOntologyFromClass(this: DataRegistrationsServiceThis, ctx: DataRegistrationsContext) {
      const { registeredClass } = ctx.params;

      // Match a string of type ldp:Container
      const regex = /^([^:]+):([^:]+)$/gm;

      // Find if the ontology is already registered
      let ontology: Ontology | undefined;
      if (isURL(registeredClass)) {
        ontology = await ctx.call<Ontology | undefined>('ontologies.get', { uri: registeredClass });
      } else if (registeredClass.match(regex)) {
        const matchResults = regex.exec(registeredClass) as RegExpExecArray;
        ontology = await ctx.call<Ontology | undefined>('ontologies.get', { prefix: matchResults[1] });
      } else {
        throw new Error(`Registered class must be an URI or prefixed. Received ${registeredClass}`);
      }

      if (!ontology) {
        const prefix = await ctx.call<string | undefined>('ontologies.findPrefix', { uri: registeredClass });

        if (prefix) {
          const namespace = await ctx.call('ontologies.findNamespace', { prefix });

          // We only want to persist custom ontologies (not used by core services)
          await ctx.call('ontologies.register', { prefix, namespace, persist: true });

          ontology = { prefix, namespace };
        }
      }

      if (!ontology) throw new Error(`Could not register ontology for resource type ${registeredClass}`);

      return ontology;
    }
  },
  events: {
    async 'ldp.container.created'(this: DataRegistrationsServiceThis, ctx: DataRegistrationsContext) {
      const { containerUri, options, webId } = ctx.params;

      // If a shape tree is in the container option of the newly-created container, attach
      if (options?.shapeTreeUri) {
        await this.actions.attachToContainer(
          {
            shapeTreeUri: options.shapeTreeUri,
            containerUri,
            podOwner: webId
          },
          { parentCtx: ctx }
        );
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default DataRegistrationsService;
