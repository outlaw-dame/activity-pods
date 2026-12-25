import { createRequire } from 'node:module';
import { SingleResourceContainerMixin } from '@semapps/ldp';

/** The parts of the @rdfjs/data-model factory the hook uses. */
interface RdfDataModel {
  namedNode: (value: string) => unknown;
  triple?: (subject: unknown, predicate: unknown, object: unknown) => unknown;
  quad: (subject: unknown, predicate: unknown, object: unknown) => unknown;
}
/** The parts of a Moleculer Context the hook uses. */
interface RegistrySetContext {
  params: { webId: string };
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}

// @rdfjs/data-model is read with require(), as before: under Jest, an .mts file's default import of an ES module
// package gets the whole module instead of its default export.
const require = createRequire(import.meta.url);
const dataModel = (require('@rdfjs/data-model').default || require('@rdfjs/data-model')) as RdfDataModel;
const namedNode = (value: string) => dataModel.namedNode(value);
const triple = (subject: unknown, predicate: unknown, object: unknown) =>
  dataModel.triple ? dataModel.triple(subject, predicate, object) : dataModel.quad(subject, predicate, object);

export const RegistrySetService = {
  name: 'registry-set',
  mixins: [SingleResourceContainerMixin],
  settings: {
    acceptedTypes: ['interop:RegistrySet'],
    podProvider: true
  },
  hooks: {
    after: {
      async post(ctx: RegistrySetContext, res: string) {
        await ctx.call('ldp.resource.patch', {
          resourceUri: ctx.params.webId,
          triplesToAdd: [
            triple(
              namedNode(ctx.params.webId),
              namedNode('http://www.w3.org/ns/solid/interop#hasRegistrySet'),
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
export default RegistrySetService;
