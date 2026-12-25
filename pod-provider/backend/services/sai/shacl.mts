import { MIME_TYPES } from '@semapps/mime-types';

/** The parts of a Moleculer Context the actions read. */
interface ShaclContext {
  params: { resourceUri: string };
  call: (action: string, params: { resourceUri: string; accept: string }) => Promise<unknown>;
}
/** A SHACL shape in expanded JSON-LD, as ldp.remote.get answers with accept: MIME_TYPES.JSON; the action reads its first node. */
type ExpandedShape = [Record<string, { '@id': string }[] | undefined>];
/** The parts of the service the actions use. */
interface ShaclServiceThis {
  actions: {
    get: (params: { resourceUri: string }, opts: { parentCtx: ShaclContext }) => Promise<ExpandedShape>;
  };
}

export const ShaclService = {
  name: 'shacl',
  actions: {
    async get(ctx: ShaclContext) {
      const { resourceUri } = ctx.params;
      return await ctx.call('ldp.remote.get', { resourceUri, accept: MIME_TYPES.JSON });
    },
    // Extract the required types from the SHACL shape
    async getTypes(this: ShaclServiceThis, ctx: ShaclContext) {
      const { resourceUri } = ctx.params;
      const shape = await this.actions.get({ resourceUri }, { parentCtx: ctx });
      return shape[0]['http://www.w3.org/ns/shacl#targetClass']?.map(node => node['@id']) || [];
    }
  }
};

// Moleculer's service loader reads the default export.
export default ShaclService;
