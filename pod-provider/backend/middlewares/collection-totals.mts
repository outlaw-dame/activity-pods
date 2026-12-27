/**
 * Says how much is in a collection: `totalItems`, which SemApps never gives.
 *
 * 1. Any collection served whole (followers, following, likes, shares, replies...) says how many items it lists. It
 *    counts what the reader was given, so it tells nothing the list doesn't. Mastodon shows an account's followers and
 *    follows from there, so a Pod account had 0 of each.
 * 2. An outbox is served in pages, and says how many posts the account has.
 *
 * Mastodon and other servers read an account's post count from there, and
 * so do Memory and Paper, so a Pod account showed no posts, or 0, everywhere but on the Pod's own pages.
 *
 * What is counted is posts, as the servers that read it mean it, not every activity in the outbox (likes, follows
 * and reposts are there too): the notes, articles, pages and polls the account created, replies included. Deleted
 * posts are not counted. Direct messages and poll votes, addressed to named people only, never are.
 *
 * Who asks decides which: the Pod owner, and an application allowed to read the outbox (AppControlMiddleware reads it
 * as `system` for them), get public and followers-only posts. Everyone else gets the public ones, so the total never
 * tells that there are posts the reader can't see.
 *
 * Only a collection itself carries a total, not its pages. A failed count leaves the outbox as it was. Keep it before
 * AppControlMiddleware, so run inside it. Off switch: SEMAPPS_COLLECTION_TOTALS=false.
 */
import { podDatasetOf } from './collection-pod-dataset.mts';
import { isLocalUri, isSafeIri, POST_TYPES } from './lazy-post-collections.mts';

const AS = 'https://www.w3.org/ns/activitystreams#';
const PUBLIC = `${AS}Public`;
const TARGET_ACTION = 'activitypub.collection.get';

type JsonRecord = Record<string, unknown>;
interface OutboxContext {
  params?: { resourceUri?: unknown; webId?: unknown; beforeEq?: unknown; afterEq?: unknown } | null;
  meta?: { webId?: unknown; queryString?: { beforeEq?: unknown; afterEq?: unknown } } | null;
  call: (action: string, params: JsonRecord) => Promise<unknown>;
}
type ActionHandler = (ctx: OutboxContext) => unknown;
interface CollectionTotalsOptions {
  baseUrl?: string;
  enabled?: boolean;
  logger?: { warn(message: string): void };
}

/** The account an outbox belongs to (`${account}/outbox`), or null for any other URI. */
export function outboxOwner(uri: unknown, baseUrl: string | undefined): string | null {
  if (!isSafeIri(uri) || !isLocalUri(uri, baseUrl) || !uri.endsWith('/outbox')) return null;
  const owner = uri.slice(0, -'/outbox'.length);
  const base = String(baseUrl).replace(/\/+$/, '');
  return owner.startsWith(`${base}/`) && /^[^/?#]+$/.test(owner.slice(base.length + 1)) ? owner : null;
}

/**
 * Counts the posts of an outbox addressed to one of the audiences.
 *
 * A Create holds a copy of the post as it was sent, which stays when the post is deleted. The post itself is what the
 * copy's `current` names, so its type is read there: a Tombstone once it's gone. Outboxes from before posts were
 * wrapped in a Create can hold the post itself.
 */
export function countPostsQuery(outboxUri: string, audiences: string[]) {
  const types = [...POST_TYPES].map(type => `<${AS}${type}>`).join(', ');
  const addressed = audiences
    .flatMap(audience => ['to', 'cc'].map(field => `EXISTS { ?item <${AS}${field}> <${audience}> }`))
    .join(' || ');
  return (
    `SELECT (COUNT(DISTINCT ?post) AS ?total) WHERE { { ` +
    `<${outboxUri}> <${AS}items> ?item . ` +
    `?item a <${AS}Create> ; <${AS}object> ?object . ` +
    `OPTIONAL { ?object <${AS}current> ?current . } ` +
    `BIND(COALESCE(?current, ?object) AS ?post) ` +
    `FILTER(${addressed}) ` +
    `?post a ?type . FILTER(?type IN (${types})) ` +
    `} UNION { ` +
    `<${outboxUri}> <${AS}items> ?item . ` +
    `?item a ?type . FILTER(?type IN (${types})) ` +
    `FILTER(${addressed}) ` +
    `BIND(?item AS ?post) ` +
    `} }`
  );
}

const arrayOf = (value: unknown): unknown[] =>
  value === undefined || value === null ? [] : Array.isArray(value) ? value : [value];

/** The number of items of a collection served whole, or null for one served in pages (or for a page). */
export function listedItems(collection: JsonRecord): number | null {
  const type = arrayOf(collection.type);
  if (!type.includes('Collection') && !type.includes('OrderedCollection')) return null;
  if (collection['semapps:itemsPerPage'] !== undefined || collection.first !== undefined) return null;
  return arrayOf(collection.orderedItems).length + arrayOf(collection.items).length;
}

export const CollectionTotalsMiddleware = ({
  baseUrl,
  enabled = true,
  logger = console
}: CollectionTotalsOptions = {}) => ({
  name: 'CollectionTotalsMiddleware',
  localAction(next: ActionHandler, action: { name: string }) {
    if (!enabled || action.name !== TARGET_ACTION) return next;

    return async (ctx: OutboxContext) => {
      const { params, meta } = ctx;
      const collectionUri = params?.resourceUri;
      const owner = outboxOwner(collectionUri, baseUrl);
      const isPage = params?.beforeEq || params?.afterEq || meta?.queryString?.beforeEq || meta?.queryString?.afterEq;
      // Read before the call: a nested call's meta is merged back into this one.
      const reader = params?.webId || meta?.webId || 'anon';

      const result = await next(ctx);
      if (isPage || !result || typeof result !== 'object' || Array.isArray(result)) return result;
      const collection = result as JsonRecord;
      if (collection.id !== collectionUri || collection.totalItems !== undefined) return result;

      const listed = listedItems(collection);
      if (listed !== null) return { ...collection, totalItems: listed };
      if (!owner) return result;

      try {
        const audiences = reader === 'system' || reader === owner ? [PUBLIC, `${owner}/followers`] : [PUBLIC];
        const rows = (await ctx.call('triplestore.query', {
          query: countPostsQuery(collectionUri as string, audiences),
          accept: 'application/ld+json',
          dataset: podDatasetOf(collectionUri, baseUrl),
          webId: 'system'
        })) as { total?: { value?: unknown } }[] | null;
        const total = Number(rows?.[0]?.total?.value);
        if (Number.isInteger(total) && total >= 0) return { ...collection, totalItems: total };
      } catch (error) {
        logger.warn(`[CollectionTotals] Could not count the posts of ${owner}: ${(error as Error).message}`);
      }
      return result;
    };
  }
});
