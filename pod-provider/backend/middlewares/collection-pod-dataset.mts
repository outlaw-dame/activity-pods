import { createRequire } from 'node:module';

interface RdfDataModel {
  namedNode(value: string): unknown;
  variable(value: string): unknown;
  quad(subject: unknown, predicate: unknown, object: unknown): unknown;
}
// @rdfjs/data-model is read with require(): under Jest, an .mts file's default import of an ES module package
// gets the whole module instead of its default export.
const require = createRequire(import.meta.url);
const dataModel = (require('@rdfjs/data-model').default || require('@rdfjs/data-model')) as RdfDataModel;

const TARGET_ACTION = 'activitypub.collection.exist';

/** The parts of a Moleculer Context the middleware reads. */
interface ExistContext {
  params?: { resourceUri?: unknown; webId?: unknown; acceptTombstones?: unknown } | null;
  meta?: { dataset?: unknown; webId?: unknown } | null;
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}
type ActionHandler = (ctx: ExistContext) => unknown;

/**
 * The Pod (dataset) a local URI lives in, or null for a URI that is not on this provider.
 * Pod URIs are `${baseUrl}/${dataset}/...`, the same layout SemApps' getDatasetFromUri reads.
 */
export function podDatasetOf(uri: unknown, baseUrl: unknown): string | null {
  if (typeof uri !== 'string' || typeof baseUrl !== 'string' || !baseUrl) return null;
  let target: URL;
  let base: URL;
  try {
    target = new URL(uri);
    base = new URL(baseUrl);
  } catch {
    return null;
  }
  if (target.origin !== base.origin) return null;
  const basePath = base.pathname.endsWith('/') ? base.pathname : `${base.pathname}/`;
  if (!target.pathname.startsWith(basePath)) return null;
  const [dataset] = target.pathname.slice(basePath.length).split('/');
  if (!dataset) return null;
  try {
    return decodeURIComponent(dataset);
  } catch {
    return null;
  }
}

/**
 * SemApps' activitypub.collection.add and .remove write to the collection's own Pod
 * (getCollectionDataset), but check that the collection exists in the CALLER's Pod first
 * (activitypub.collection.exist -> ldp.resource.exist -> triplestore.tripleExist with
 * ctx.meta.dataset). When two Pods on this provider interact (a follow, an unfollow), the
 * caller is the other Pod, the check looks in the wrong dataset, and the write is refused with
 * "Cannot attach to / detach from a non-existing collection".
 *
 * This answers the existence check for a local collection from the collection's own Pod. It
 * passes the dataset as a parameter, never through ctx.meta, because Moleculer merges a child
 * call's meta back into the caller's and would switch the caller to the other Pod.
 *
 * Same-Pod calls, remote collections, tombstone-filtered checks and non-local URIs go through
 * SemApps unchanged. The caller's webId is kept, so permissions are evaluated as before.
 */
export const CollectionPodDatasetMiddleware = ({
  baseUrl,
  enabled = true
}: { baseUrl?: unknown; enabled?: unknown } = {}) => ({
  name: 'CollectionPodDatasetMiddleware',
  localAction(next: ActionHandler, action: { name: string }) {
    if (!enabled || action.name !== TARGET_ACTION) return next;

    return async (ctx: ExistContext) => {
      const params = ctx.params || {};
      const resourceUri = params.resourceUri;
      const collectionDataset = podDatasetOf(resourceUri, baseUrl);
      if (
        !collectionDataset ||
        typeof resourceUri !== 'string' ||
        collectionDataset === ctx.meta?.dataset ||
        params.acceptTombstones === false
      ) {
        return next(ctx);
      }

      const webId =
        (typeof params.webId === 'string' && params.webId) ||
        (typeof ctx.meta?.webId === 'string' && ctx.meta.webId) ||
        'anon';

      // A URI under a path that is not a Pod has no collection in it. tripleExist would throw for a
      // missing dataset, where SemApps' own check answers false.
      if (!(await ctx.call('triplestore.dataset.exist', { dataset: collectionDataset }))) return false;

      return ctx.call('triplestore.tripleExist', {
        triple: dataModel.quad(dataModel.namedNode(resourceUri), dataModel.variable('p'), dataModel.variable('s')),
        webId,
        dataset: collectionDataset
      });
    };
  }
});
