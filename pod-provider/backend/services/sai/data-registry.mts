import { createRequire } from 'node:module';
import { SingleResourceContainerMixin, arrayOf, delay } from '@semapps/ldp';

/** The parts of the @rdfjs/data-model factory the actions and the hook use. */
interface RdfDataModel {
  namedNode: (value: string) => unknown;
  triple?: (subject: unknown, predicate: unknown, object: unknown) => unknown;
  quad: (subject: unknown, predicate: unknown, object: unknown) => unknown;
}
/** The parts of a Moleculer Context the actions and the hook use. */
interface DataRegistryContext {
  params: { podOwner: string; dataRegistrationUri: string; webId: string };
  call: (action: string, params?: Record<string, unknown>) => Promise<unknown>;
}
/** The parts of the service the actions use. */
interface DataRegistryServiceThis {
  actions: {
    waitForResourceCreation: (params: { webId: string }, opts: { parentCtx: DataRegistryContext }) => Promise<string>;
    patch: (params: Record<string, unknown>, opts: { parentCtx: DataRegistryContext }) => Promise<unknown>;
    get: (params: { webId: string }, opts: { parentCtx: DataRegistryContext }) => Promise<Record<string, unknown>>;
  };
}

// @rdfjs/data-model is read with require(), as before: under Jest, an .mts file's default import of an ES module
// package gets the whole module instead of its default export.
const require = createRequire(import.meta.url);
const dataModel = (require('@rdfjs/data-model').default || require('@rdfjs/data-model')) as RdfDataModel;
const namedNode = (value: string) => dataModel.namedNode(value);
const triple = (subject: unknown, predicate: unknown, object: unknown) =>
  dataModel.triple ? dataModel.triple(subject, predicate, object) : dataModel.quad(subject, predicate, object);

export const DataRegistryService = {
  name: 'data-registry',
  mixins: [SingleResourceContainerMixin],
  settings: {
    acceptedTypes: ['interop:DataRegistry'],
    podProvider: true
  },
  dependencies: ['registry-set'],
  actions: {
    async add(this: DataRegistryServiceThis, ctx: DataRegistryContext) {
      const { podOwner, dataRegistrationUri } = ctx.params;

      const dataRegistryUri = await this.actions.waitForResourceCreation({ webId: podOwner }, { parentCtx: ctx });

      await this.actions.patch(
        {
          resourceUri: dataRegistryUri,
          triplesToAdd: [
            triple(
              namedNode(dataRegistryUri),
              namedNode('http://www.w3.org/ns/solid/interop#hasDataRegistration'),
              namedNode(dataRegistrationUri)
            )
          ],
          webId: podOwner
        },
        { parentCtx: ctx }
      );
    },
    async remove(this: DataRegistryServiceThis, ctx: DataRegistryContext) {
      const { podOwner, dataRegistrationUri } = ctx.params;

      const dataRegistryUri = await this.actions.waitForResourceCreation({ webId: podOwner }, { parentCtx: ctx });

      await this.actions.patch(
        {
          resourceUri: dataRegistryUri,
          triplesToRemove: [
            triple(
              namedNode(dataRegistryUri),
              namedNode('http://www.w3.org/ns/solid/interop#hasDataRegistration'),
              namedNode(dataRegistrationUri)
            )
          ],
          webId: podOwner
        },
        { parentCtx: ctx }
      );
    },
    /**
     * Wait until all data registrations have been created for the newly-created user
     */
    async awaitCreateComplete(this: DataRegistryServiceThis, ctx: DataRegistryContext) {
      const { webId } = ctx.params;

      const containers = (await ctx.call('ldp.registry.list')) as Record<string, { shapeTreeUri?: string }>;
      const numContainersWithShapeTree = Object.values(containers).filter(container => container.shapeTreeUri).length;

      let numDataRegistrations;
      let attempts = 0;
      do {
        attempts += 1;
        if (attempts > 1) await delay(1000);
        const dataRegistry = await this.actions.get({ webId }, { parentCtx: ctx });
        numDataRegistrations = arrayOf(dataRegistry['interop:hasDataRegistration']).length;
        if (attempts > 30)
          throw new Error(
            `After 30s, user ${webId} has only ${numDataRegistrations} data registrations. Expecting ${numContainersWithShapeTree}`
          );
      } while (numDataRegistrations < numContainersWithShapeTree);
    }
  },
  hooks: {
    after: {
      async post(ctx: DataRegistryContext, res: string) {
        // Attach the registry to the registry set
        const registrySetUri = (await ctx.call('registry-set.getResourceUri', { webId: ctx.params.webId })) as string;
        await ctx.call('registry-set.patch', {
          resourceUri: registrySetUri,
          triplesToAdd: [
            triple(
              namedNode(registrySetUri),
              namedNode('http://www.w3.org/ns/solid/interop#hasDataRegistry'),
              namedNode(res)
            )
          ],
          webId: 'system'
        });
        return res;
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default DataRegistryService;
