import { podDatasetOf } from './collection-pod-dataset.mts';
import { foldedObjectId } from './inbox-object-link.mts';

/**
 * What others read of the copy of a post that a Create or Update keeps.
 *
 * SemApps stores an activity with the post it carried folded in: a copy without an id, whose `current` is the post.
 * Read over HTTP, that copy had two faults:
 *  - it stayed after the post was deleted, so a deleted post could still be read there in full. Now it reads as the
 *    Tombstone the post is, in an outbox page and in the activity itself (where SemApps turns `current` into `id`);
 *  - it had no id in an outbox page, so a server could not tell which posts the outbox lists. Now it has the post's.
 *
 * Only reads through the LDP API change, for posts of Pods on this provider; what is stored, and what the Pod's own
 * services read, does not. When the Pod can't say whether a post still exists, only its address is given. Copies are
 * replaced in JSON, so another format that would show a deleted post is answered in JSON-LD instead.
 *
 * Off switch: POD_STORED_POST_COPY_READ=false (read on every call).
 */

const TARGET_ACTION = 'ldp.api.get';
const JSON_TYPE = 'application/ld+json';
const TOMBSTONE = 'https://www.w3.org/ns/activitystreams#Tombstone';
// No character that could end an IRI in SPARQL.
const SAFE_IRI = /^https?:\/\/[^\s<>"{}|\\^`]+$/u;
// Turtle and N-Triples, whatever the prefix; the address is missing when it is not written out in full.
const CURRENT_IN_TEXT = /[:#]current>?\s+(?:<([^>\s]+)>)?/gu;
const MAX_DEPTH = 8;

type JsonRecord = Record<string, unknown>;
interface ReadContext {
  meta: JsonRecord & { headers?: JsonRecord };
  call: (action: string, params: object) => Promise<unknown>;
}
type ActionHandler = (ctx: ReadContext) => Promise<unknown>;

const isRecord = (value: unknown): value is JsonRecord =>
  Boolean(value) && typeof value === 'object' && !Array.isArray(value) && !Buffer.isBuffer(value);

export function isEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.POD_STORED_POST_COPY_READ !== 'false';
}

/** The post a record's embedded object is a copy of: named by `current`, or by `id` in a Create or Update read alone. */
function copiedPost(record: JsonRecord): string | null {
  const { object } = record;
  const folded = foldedObjectId(object);
  if (folded) return folded;
  const types = Array.isArray(record.type) ? record.type : [record.type];
  if (!types.some(type => type === 'Create' || type === 'Update')) return null;
  if (!isRecord(object) || typeof object.id !== 'string') return null;
  // Just a link: it shows nothing of the post.
  return Object.keys(object).length > 1 ? object.id : null;
}

/** The posts whose copies a document holds. */
export function copiedPosts(value: unknown, found = new Set<string>(), depth = 0): Set<string> {
  if (depth > MAX_DEPTH || !value || typeof value !== 'object' || Buffer.isBuffer(value)) return found;
  if (Array.isArray(value)) {
    for (const item of value) copiedPosts(item, found, depth + 1);
    return found;
  }
  const record = value as JsonRecord;
  const post = copiedPost(record);
  if (post) found.add(post);
  for (const child of Object.values(record)) copiedPosts(child, found, depth + 1);
  return found;
}

/** The document with each copy given its post's id, or replaced by what is left of the post. Never edits its input. */
export function presentCopies<T>(value: T, posts: Map<string, 'live' | 'gone' | 'unknown'>, depth = 0): T {
  if (depth > MAX_DEPTH || !value || typeof value !== 'object' || Buffer.isBuffer(value)) return value;
  if (Array.isArray(value)) return value.map(item => presentCopies(item, posts, depth + 1)) as T;
  const output: JsonRecord = {};
  for (const [key, child] of Object.entries(value as JsonRecord)) {
    const post = key === 'object' ? copiedPost(value as JsonRecord) : null;
    const state = post ? posts.get(post) : undefined;
    if (!post || !state) output[key] = presentCopies(child, posts, depth + 1);
    else if (state === 'unknown') output[key] = post;
    else if (state === 'live') output[key] = { id: post, ...(child as JsonRecord) };
    else {
      const formerType = (child as JsonRecord).type;
      output[key] = { id: post, type: 'Tombstone', ...(formerType === undefined ? {} : { formerType }) };
    }
  }
  return output as T;
}

/** Whether each post still exists, asked once per Pod. Posts of other servers are left out. */
async function statesOf(
  ctx: ReadContext,
  posts: Iterable<string>,
  baseUrl?: string,
  logger: Pick<Console, 'warn'> = console
) {
  const byDataset = new Map<string, string[]>();
  for (const post of posts) {
    const dataset = SAFE_IRI.test(post) ? podDatasetOf(post, baseUrl) : null;
    if (dataset) byDataset.set(dataset, [...(byDataset.get(dataset) ?? []), post]);
  }
  const states = new Map<string, 'live' | 'gone' | 'unknown'>();
  await Promise.all(
    [...byDataset].map(async ([dataset, uris]) => {
      try {
        const rows = await ctx.call('triplestore.query', {
          query: `SELECT DISTINCT ?post WHERE { VALUES ?post { ${uris.map(uri => `<${uri}>`).join(' ')} } ?post a ?type . FILTER(?type != <${TOMBSTONE}>) }`,
          accept: JSON_TYPE,
          dataset,
          webId: 'system'
        });
        if (!Array.isArray(rows)) throw new Error('no answer');
        const live = new Set((rows as { post?: { value?: unknown } }[]).map(row => row.post?.value));
        for (const uri of uris) states.set(uri, live.has(uri) ? 'live' : 'gone');
      } catch (error) {
        logger.warn(`[StoredPostCopyRead] Could not tell which posts of ${dataset} exist: ${(error as Error).message}`);
        for (const uri of uris) states.set(uri, 'unknown');
      }
    })
  );
  return states;
}

export const StoredPostCopyReadMiddleware = ({
  baseUrl,
  logger = console
}: { baseUrl?: string; logger?: Pick<Console, 'warn'> } = {}) => {
  const present = async (ctx: ReadContext, result: unknown): Promise<unknown> => {
    if (isRecord(result)) {
      const states = await statesOf(ctx, copiedPosts(result), baseUrl, logger);
      return states.size ? presentCopies(result, states) : result;
    }
    if (typeof result !== 'string' || !result.trimStart().startsWith('{') || !result.includes('object"')) return result;
    let parsed: unknown;
    try {
      parsed = JSON.parse(result);
    } catch {
      return result;
    }
    const presented = await present(ctx, parsed);
    return presented === parsed ? result : JSON.stringify(presented);
  };

  return {
    name: 'StoredPostCopyReadMiddleware',
    localAction(next: ActionHandler, action: { name: string }) {
      if (action.name !== TARGET_ACTION) return next;
      return async (ctx: ReadContext) => {
        const result = await next(ctx);
        if (!isEnabled()) return result;
        // Turtle or N-Triples: read again as JSON-LD only when it holds the copy of a post that is gone.
        if (typeof result === 'string' && !result.trimStart().startsWith('{')) {
          const posts = [...result.matchAll(CURRENT_IN_TEXT)].map(match => match[1] ?? '');
          if (!posts.length) return result;
          const states = await statesOf(ctx, new Set(posts), baseUrl, logger);
          if (!posts.includes('') && ![...states.values()].some(state => state !== 'live')) return result;
          const { headers } = ctx.meta;
          ctx.meta.headers = { ...headers, accept: JSON_TYPE };
          delete ctx.meta.$responseType;
          try {
            return await present(ctx, await next(ctx));
          } finally {
            ctx.meta.headers = headers;
          }
        }
        return present(ctx, result);
      };
    }
  };
};

export default StoredPostCopyReadMiddleware;
