import { MIME_TYPES } from '@semapps/mime-types';

interface ShapeTreeParams {
  resourceUri: string;
}
/** The parts of a Moleculer Context the actions read. */
interface ShapeTreesContext {
  params: ShapeTreeParams;
  call: (action: string, params: { resourceUri: string; accept: string }) => Promise<unknown>;
}
/** A shape tree in expanded JSON-LD, as ldp.remote.get answers with accept: MIME_TYPES.JSON; the action reads its first node. */
type ExpandedShapeTree = [Record<string, { '@id': string }[] | undefined>];
/** The parts of the service the actions use. */
interface ShapeTreesServiceThis {
  actions: {
    get: (params: ShapeTreeParams, opts: { parentCtx: ShapeTreesContext }) => Promise<ExpandedShapeTree>;
    getShapeUri: (params: ShapeTreeParams, opts: { parentCtx: ShapeTreesContext }) => Promise<string | undefined>;
  };
}

export const ShapeTreesService = {
  name: 'shape-trees',
  actions: {
    async get(ctx: ShapeTreesContext) {
      const { resourceUri } = ctx.params;
      return await ctx.call('ldp.remote.get', { resourceUri, accept: MIME_TYPES.JSON });
    },
    // Extract the shape from the shape tree
    async getShapeUri(this: ShapeTreesServiceThis, ctx: ShapeTreesContext) {
      const { resourceUri } = ctx.params;
      const shapeTree = await this.actions.get({ resourceUri }, { parentCtx: ctx });
      return shapeTree[0]['http://www.w3.org/ns/shapetrees#shape']?.[0]?.['@id'];
    },
    // TODO Remove when the following commit has been released
    // https://github.com/assemblee-virtuelle/semapps/commit/7854a20c71239f7b305b99257103b03c3c0465e8
    async getShape(this: ShapeTreesServiceThis, ctx: ShapeTreesContext) {
      return this.actions.getShapeUri(ctx.params, { parentCtx: ctx });
    }
  }
};

// Moleculer's service loader reads the default export.
export default ShapeTreesService;
