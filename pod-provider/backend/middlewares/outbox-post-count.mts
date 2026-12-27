/**
 * Says how many posts an account has: `totalItems` on its outbox.
 *
 * SemApps serves an outbox without a total. Mastodon and other servers read an account's post count from there, and
 * so do Memory and Paper, so a Pod account showed no posts, or 0, everywhere but on the Pod's own pages.
 *
 * What is counted is posts, as the servers that read it mean it, not every activity in the outbox (likes, follows
 * and reposts are there too): the notes, articles, pages and polls the account created, replies included. A deleted
 * post is a Tombstone, so it is not counted. Direct messages and poll votes, addressed to named people only, never are.
 *
 * Who asks decides which: the Pod owner, and an application allowed to read the outbox (AppControlMiddleware reads it
 * as `system` for them), get public and followers-only posts. Everyone else gets the public ones, so the total never
 * tells that there are posts the reader can't see.
 *
 * Only the outbox itself carries it, not its pages. A failed count leaves the outbox as it was. Keep it before
 * AppControlMiddleware, so run inside it. Off switch: SEMAPPS_OUTBOX_POST_COUNT=false.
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
interface OutboxPostCountOptions {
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

/** Counts the posts created through an outbox whose Create is addressed to one of the audiences. */
export function countPostsQuery(outboxUri: string, audiences: string[]) {
  const types = [...POST_TYPES].map(type => `<${AS}${type}>`).join(', ');
  const addressed = audiences
    .flatMap(audience => ['to', 'cc'].map(field => `EXISTS { ?activity <${AS}${field}> <${audience}> }`))
    .join(' || ');
  return (
    `SELECT (COUNT(DISTINCT ?post) AS ?total) WHERE { ` +
    `<${outboxUri}> <${AS}items> ?activity . ` +
    `?activity a <${AS}Create> ; <${AS}object> ?post . ` +
    `?post a ?type . FILTER(?type IN (${types})) ` +
    `FILTER(${addressed}) }`
  );
}

export const OutboxPostCountMiddleware = ({
  baseUrl,
  enabled = true,
  logger = console
}: OutboxPostCountOptions = {}) => ({
  name: 'OutboxPostCountMiddleware',
  localAction(next: ActionHandler, action: { name: string }) {
    if (!enabled || action.name !== TARGET_ACTION) return next;

    return async (ctx: OutboxContext) => {
      const { params, meta } = ctx;
      const outboxUri = params?.resourceUri;
      const owner = outboxOwner(outboxUri, baseUrl);
      const isPage = params?.beforeEq || params?.afterEq || meta?.queryString?.beforeEq || meta?.queryString?.afterEq;
      // Read before the call: a nested call's meta is merged back into this one.
      const reader = params?.webId || meta?.webId || 'anon';

      const result = await next(ctx);
      if (!owner || isPage || !result || typeof result !== 'object' || Array.isArray(result)) return result;
      const outbox = result as JsonRecord;
      if (outbox.id !== outboxUri || outbox.totalItems !== undefined) return result;

      try {
        const audiences = reader === 'system' || reader === owner ? [PUBLIC, `${owner}/followers`] : [PUBLIC];
        const rows = (await ctx.call('triplestore.query', {
          query: countPostsQuery(outboxUri as string, audiences),
          accept: 'application/ld+json',
          dataset: podDatasetOf(outboxUri, baseUrl),
          webId: 'system'
        })) as { total?: { value?: unknown } }[] | null;
        const total = Number(rows?.[0]?.total?.value);
        if (Number.isInteger(total) && total >= 0) return { ...outbox, totalItems: total };
      } catch (error) {
        logger.warn(`[OutboxPostCount] Could not count the posts of ${owner}: ${(error as Error).message}`);
      }
      return result;
    };
  }
});
