import { createRequire } from 'node:module';
import { SingleResourceContainerMixin } from '@semapps/ldp';

/** The parts of the @rdfjs/data-model factory the actions and the hook use. */
interface RdfDataModel {
  namedNode: (value: string) => unknown;
  triple?: (subject: unknown, predicate: unknown, object: unknown) => unknown;
  quad: (subject: unknown, predicate: unknown, object: unknown) => unknown;
}
/** The parts of a Moleculer Context the actions and the hook use. */
interface AgentRegistryContext {
  params: { podOwner: string; appRegistrationUri?: string; socialAgentRegistrationUri?: string; webId: string };
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}
/** The parts of the service the actions use. */
interface AgentRegistryServiceThis {
  actions: {
    getResourceUri: (params: { webId: string }, opts: { parentCtx: AgentRegistryContext }) => Promise<string>;
    patch: (params: Record<string, unknown>, opts: { parentCtx: AgentRegistryContext }) => Promise<unknown>;
  };
}

// @rdfjs/data-model is read with require(), as before: under Jest, an .mts file's default import of an ES module
// package gets the whole module instead of its default export.
const require = createRequire(import.meta.url);
const dataModel = (require('@rdfjs/data-model').default || require('@rdfjs/data-model')) as RdfDataModel;
const namedNode = (value: string) => dataModel.namedNode(value);
const triple = (subject: unknown, predicate: unknown, object: unknown) =>
  dataModel.triple ? dataModel.triple(subject, predicate, object) : dataModel.quad(subject, predicate, object);

export const AgentRegistryService = {
  name: 'agent-registry',
  mixins: [SingleResourceContainerMixin],
  settings: {
    acceptedTypes: ['interop:AgentRegistry'],
    podProvider: true
  },
  dependencies: ['registry-set'],
  actions: {
    async add(this: AgentRegistryServiceThis, ctx: AgentRegistryContext) {
      const { podOwner, appRegistrationUri, socialAgentRegistrationUri } = ctx.params;

      if (!appRegistrationUri && !socialAgentRegistrationUri)
        throw new Error(`The params appRegistrationUri or socialAgentRegistrationUri are required`);

      const agentRegistryUri = await this.actions.getResourceUri({ webId: podOwner }, { parentCtx: ctx });

      await this.actions.patch(
        {
          resourceUri: agentRegistryUri,
          triplesToAdd: [
            triple(
              namedNode(agentRegistryUri),
              namedNode(
                appRegistrationUri
                  ? 'http://www.w3.org/ns/solid/interop#hasApplicationRegistration'
                  : 'http://www.w3.org/ns/solid/interop#hasSocialAgentRegistration'
              ),
              namedNode((appRegistrationUri || socialAgentRegistrationUri) as string)
            )
          ],
          webId: 'system'
        },
        { parentCtx: ctx }
      );
    },
    async remove(this: AgentRegistryServiceThis, ctx: AgentRegistryContext) {
      const { podOwner, appRegistrationUri, socialAgentRegistrationUri } = ctx.params;

      if (!appRegistrationUri && !socialAgentRegistrationUri)
        throw new Error(`The params appRegistrationUri or socialAgentRegistrationUri are required`);

      const agentRegistryUri = await this.actions.getResourceUri({ webId: podOwner }, { parentCtx: ctx });

      await this.actions.patch(
        {
          resourceUri: agentRegistryUri,
          triplesToRemove: [
            triple(
              namedNode(agentRegistryUri),
              namedNode(
                appRegistrationUri
                  ? 'http://www.w3.org/ns/solid/interop#hasApplicationRegistration'
                  : 'http://www.w3.org/ns/solid/interop#hasSocialAgentRegistration'
              ),
              namedNode((appRegistrationUri || socialAgentRegistrationUri) as string)
            )
          ],
          webId: 'system'
        },
        { parentCtx: ctx }
      );
    }
  },
  hooks: {
    after: {
      async post(ctx: AgentRegistryContext, res: string) {
        // Attach the registry to the registry set
        const registrySetUri = (await ctx.call('registry-set.getResourceUri', { webId: ctx.params.webId })) as string;
        await ctx.call('registry-set.patch', {
          resourceUri: registrySetUri,
          triplesToAdd: [
            triple(
              namedNode(registrySetUri),
              namedNode('http://www.w3.org/ns/solid/interop#hasAgentRegistry'),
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
export default AgentRegistryService;
