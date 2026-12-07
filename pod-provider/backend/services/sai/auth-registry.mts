import { createRequire } from 'node:module';
import { SingleResourceContainerMixin } from '@semapps/ldp';

/** The parts of the @rdfjs/data-model factory the actions and the hook use. */
interface RdfDataModel {
  namedNode: (value: string) => unknown;
  triple?: (subject: unknown, predicate: unknown, object: unknown) => unknown;
  quad: (subject: unknown, predicate: unknown, object: unknown) => unknown;
}
/** The parts of a Moleculer Context the actions and the hook use. */
interface AuthRegistryContext {
  params: { podOwner: string; accessAuthorizationUri: string; webId: string };
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}
/** The parts of the service the actions use. */
interface AuthRegistryServiceThis {
  actions: {
    getResourceUri: (params: { webId: string }, opts: { parentCtx: AuthRegistryContext }) => Promise<string>;
    patch: (params: Record<string, unknown>, opts: { parentCtx: AuthRegistryContext }) => Promise<unknown>;
  };
}

// @rdfjs/data-model is read with require(), as before: under Jest, an .mts file's default import of an ES module
// package gets the whole module instead of its default export.
const require = createRequire(import.meta.url);
const dataModel = (require('@rdfjs/data-model').default || require('@rdfjs/data-model')) as RdfDataModel;
const namedNode = (value: string) => dataModel.namedNode(value);
const triple = (subject: unknown, predicate: unknown, object: unknown) =>
  dataModel.triple ? dataModel.triple(subject, predicate, object) : dataModel.quad(subject, predicate, object);

export const AuthRegistryService = {
  name: 'auth-registry',
  mixins: [SingleResourceContainerMixin],
  settings: {
    acceptedTypes: ['interop:AuthorizationRegistry'],
    podProvider: true
  },
  dependencies: ['registry-set'],
  actions: {
    async add(this: AuthRegistryServiceThis, ctx: AuthRegistryContext) {
      const { podOwner, accessAuthorizationUri } = ctx.params;

      const authRegistryUri = await this.actions.getResourceUri({ webId: podOwner }, { parentCtx: ctx });

      await this.actions.patch(
        {
          resourceUri: authRegistryUri,
          triplesToAdd: [
            triple(
              namedNode(authRegistryUri),
              namedNode('http://www.w3.org/ns/solid/interop#hasAccessAuthorization'),
              namedNode(accessAuthorizationUri)
            )
          ],
          webId: 'system'
        },
        { parentCtx: ctx }
      );
    },
    async remove(this: AuthRegistryServiceThis, ctx: AuthRegistryContext) {
      const { podOwner, accessAuthorizationUri } = ctx.params;

      const authRegistryUri = await this.actions.getResourceUri({ webId: podOwner }, { parentCtx: ctx });

      await this.actions.patch(
        {
          resourceUri: authRegistryUri,
          triplesToRemove: [
            triple(
              namedNode(authRegistryUri),
              namedNode('http://www.w3.org/ns/solid/interop#hasAccessAuthorization'),
              namedNode(accessAuthorizationUri)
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
      async post(ctx: AuthRegistryContext, res: string) {
        // Attach the registry to the registry set
        const registrySetUri = (await ctx.call('registry-set.getResourceUri', { webId: ctx.params.webId })) as string;
        await ctx.call('registry-set.patch', {
          resourceUri: registrySetUri,
          triplesToAdd: [
            triple(
              namedNode(registrySetUri),
              namedNode('http://www.w3.org/ns/solid/interop#hasAuthorizationRegistry'),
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
export default AuthRegistryService;
