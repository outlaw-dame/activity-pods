import { numberPostFiles, presentPostFiles, sortPostFiles } from '../utils/post-attachment-order.mts';

/**
 * Keeps the files of a post in the order the poster put them (see utils/post-attachment-order.mts).
 *
 *  - Writing: a post made or edited here (ldp.resource.create and put), its Create or Update, and what is received from
 *    elsewhere (ldp.remote.store and apdm.local-write.storeAndLink(Many)) gets a number on each of its files.
 *  - Reading, for the Pod's own code: sorted, and still numbered. A put compares the stored post with the new one to
 *    find the triples to remove, so a number left out of that read would stay behind in the store.
 *  - Reading, for others: an HTTP read and an activity that is sent out are sorted, without the numbers.
 *
 * It runs inside everything that changes a post before it is stored, and outside the shared store of received posts,
 * whose body then has the numbers too.
 */
interface OrderContext {
  params?: Record<string, unknown> | null;
}
type ActionHandler = (ctx: OrderContext) => unknown;

const WRITES_ONE = new Set([
  'ldp.resource.create',
  'ldp.resource.put',
  'ldp.remote.store',
  'apdm.local-write.storeAndLink'
]);
const WRITES_MANY = 'apdm.local-write.storeAndLinkMany';
const READS_INSIDE = new Set(['ldp.resource.get', 'ldp.remote.get', 'ldp.remote.getStored']);
const READS_FOR_OTHERS = new Set(['ldp.api.get', 'activitypub.activity.get']);

function numberedBody(body: string): string {
  if (!body.trimStart().startsWith('{')) return body;
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    return body;
  }
  const numbered = numberPostFiles(parsed);
  return numbered === parsed ? body : JSON.stringify(numbered);
}

const numberedItem = (item: unknown): unknown => {
  const resource = (item as { resource?: unknown } | null)?.resource;
  const numbered = numberPostFiles(resource);
  return numbered === resource ? item : { ...(item as object), resource: numbered };
};

export const PostAttachmentOrderMiddleware = () => ({
  name: 'PostAttachmentOrderMiddleware',
  localAction(next: ActionHandler, action: { name?: string }): ActionHandler {
    const name = action.name ?? '';
    if (WRITES_ONE.has(name)) {
      return ctx => {
        const params = ctx.params;
        if (params?.resource && typeof params.resource === 'object') {
          const resource = numberPostFiles(params.resource);
          if (resource !== params.resource) ctx.params = { ...params, resource };
        }
        if (typeof params?.body === 'string') {
          const body = numberedBody(params.body);
          if (body !== params.body) ctx.params = { ...ctx.params, body };
        }
        return next(ctx);
      };
    }
    if (name === WRITES_MANY) {
      return ctx => {
        const items = ctx.params?.items;
        if (Array.isArray(items)) ctx.params = { ...ctx.params, items: items.map(numberedItem) };
        return next(ctx);
      };
    }
    if (READS_INSIDE.has(name)) return async ctx => sortPostFiles(await next(ctx));
    if (READS_FOR_OTHERS.has(name)) return async ctx => presentPostFiles(await next(ctx));
    return next;
  }
});

export default PostAttachmentOrderMiddleware;
