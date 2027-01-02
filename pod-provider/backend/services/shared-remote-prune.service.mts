/**
 * Step 3 of "One shared copy of remote posts per provider": the shared store drops whole threads nobody opened in a
 * while, and keeps every thread one of our users took part in.
 *
 * Once a day, a thread (posts sharing an as:context or as:conversation, or a post on its own) is removed from the
 * shared dataset when every post in it was last opened more than POD_SHARED_REMOTE_PRUNE_DAYS ago (90 by default) and
 * none of them was liked, boosted, reacted to, pinned, bookmarked, replied to or quoted by a local user (the marks the
 * shared-remote-store middleware writes), or answers a post of a local user. That is GoToSocial's and Akkoma's rule with
 * the 90 days Akkoma and Mastodon use. Nothing in a Pod changes: each Pod keeps its stub, so a pruned post is fetched again from its origin when
 * someone opens it, and a post that has gone from its origin stays a link.
 *
 * Off switches: POD_SHARED_REMOTE_PRUNE=false, or POD_SHARED_REMOTE_STORE=false (no shared store, nothing to prune).
 * The prune action runs one pass on demand: { days?, limit? }.
 */
import { cleanCacheByUri } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import {
  SHARED_DATASET,
  META_GRAPH,
  BODY_OF,
  LAST_OPENED,
  KEPT,
  defaultState,
  forgetPruned,
  isEnabled as isSharedStoreEnabled
} from '../middlewares/shared-remote-store.mts';

// config/config.js is still CommonJS.
const CONFIG = require('../config/config.js') as { BASE_URL?: string };

const AS = 'https://www.w3.org/ns/activitystreams#';
const POST_TYPES = ['Note', 'Article', 'Page', 'Question', 'Image', 'Video', 'Audio', 'Event'].map(t => `<${AS}${t}>`);
const XSD_DATETIME = 'http://www.w3.org/2001/XMLSchema#dateTime';
const DAY_MS = 24 * 60 * 60 * 1000;
const FIRST_RUN_MS = 15 * 60 * 1000;
const IRI_BODY = /^https?:\/\/[^\s<>"{}|\\^`]+$/u;
/** Posts removed per pass. A day's run makes passes until nothing is left to remove, up to the most below. */
const DEFAULT_LIMIT = 2000;
const MAX_PASSES = 25;

type JsonRecord = Record<string, unknown>;
const isRecord = (value: unknown): value is JsonRecord =>
  typeof value === 'object' && value !== null && !Array.isArray(value);
type Row = Record<string, { value?: string } | undefined>;
interface Ctx {
  params: { days?: number; limit?: number };
}
interface PruneServiceThis {
  settings: { enabled: boolean; days: number; baseUrl?: string };
  timers: ReturnType<typeof setTimeout>[];
  logger: { info: (...a: unknown[]) => void; warn: (...a: unknown[]) => void };
  broker: {
    call: (action: string, params?: JsonRecord) => Promise<unknown>;
    cacher?: unknown;
  };
  runPrune: (days: number, limit: number) => Promise<{ posts: number }>;
}

export const isEnabled = (env: NodeJS.ProcessEnv = process.env): boolean =>
  env.POD_SHARED_REMOTE_PRUNE !== 'false' && isSharedStoreEnabled(env);

export const pruneDays = (env: NodeJS.ProcessEnv = process.env): number => {
  const days = Number(env.POD_SHARED_REMOTE_PRUNE_DAYS);
  return Number.isFinite(days) && days >= 1 ? Math.floor(days) : 90;
};

/** Every shared post without a last-opened date gets one now, so it is counted from today rather than never pruned. */
export const backfillQuery = (now: Date): string => `
  INSERT { GRAPH <${META_GRAPH}> { ?post <${LAST_OPENED}> "${now.toISOString()}"^^<${XSD_DATETIME}> } }
  WHERE {
    VALUES ?type { ${POST_TYPES.join(' ')} }
    GRAPH <${META_GRAPH}> { ?g <${BODY_OF}> ?post }
    GRAPH ?g { ?post a ?type }
    FILTER NOT EXISTS { GRAPH <${META_GRAPH}> { ?post <${LAST_OPENED}> ?any } }
  }`;

/**
 * What a post's thread is called: its context or conversation where that is a web address, else the post itself. Some
 * servers give a tag: or a plain text, which can't be looked up the same way; taken as a thread's name, such posts
 * would be picked every day and never removed, and with enough of them nothing else would be picked.
 */
const threadOf = (post: string, context: string, conversation: string): string => {
  const isAddress = (v: string) => `(BOUND(${v}) && isIRI(${v}) && REGEX(STR(${v}), "^https?://"))`;
  return `IF(${isAddress(context)}, ${context}, IF(${isAddress(conversation)}, ${conversation}, ${post}))`;
};

/** The posts of every thread whose posts were all last opened before the cutoff and none of which a local user touched. */
export const candidatesQuery = (cutoff: Date, limit: number, baseUrl?: string): string => `
  SELECT DISTINCT ?post ?thread WHERE {
    {
      SELECT ?thread WHERE {
        VALUES ?type { ${POST_TYPES.join(' ')} }
        GRAPH <${META_GRAPH}> { ?g <${BODY_OF}> ?p }
        GRAPH ?g { ?p a ?type . OPTIONAL { ?p <${AS}context> ?c } OPTIONAL { ?p <${AS}conversation> ?cv } }
        BIND(${threadOf('?p', '?c', '?cv')} AS ?thread)
        ${baseUrl ? `OPTIONAL { GRAPH ?g { ?p <${AS}inReplyTo> ?answered } FILTER(STRSTARTS(STR(?answered), ${JSON.stringify(`${baseUrl.replace(/\/+$/, '')}/`)})) }` : ''}
        OPTIONAL { GRAPH <${META_GRAPH}> { ?p <${LAST_OPENED}> ?opened } }
        OPTIONAL { GRAPH <${META_GRAPH}> { ?p <${KEPT}> ?kept } }
      }
      GROUP BY ?thread
      HAVING (COUNT(?kept) = 0 && ${baseUrl ? 'COUNT(?answered) = 0 && ' : ''} SUM(IF(BOUND(?opened), 0, 1)) = 0 && MAX(?opened) < "${cutoff.toISOString()}"^^<${XSD_DATETIME}>)
    }
    VALUES ?type2 { ${POST_TYPES.join(' ')} }
    GRAPH <${META_GRAPH}> { ?g2 <${BODY_OF}> ?post }
    GRAPH ?g2 { ?post a ?type2 . OPTIONAL { ?post <${AS}context> ?c2 } OPTIONAL { ?post <${AS}conversation> ?cv2 } }
    FILTER(${threadOf('?post', '?c2', '?cv2')} = ?thread)
  }
  LIMIT ${limit}`;

/**
 * The thread is still prunable: none of its posts (those sharing its context or conversation, or the thread's own post)
 * was kept or opened since the cutoff. Checked inside each delete, in the same request, so a read or a bookmark that
 * lands after the candidates were picked keeps the post.
 */
const stillPrunable = (post: string, thread: string, cutoff: Date): string => {
  const at = `"${cutoff.toISOString()}"^^<${XSD_DATETIME}>`;
  const member = (v: string) =>
    `{ GRAPH <${META_GRAPH}> { ?gm_${v} <${BODY_OF}> ?${v} } GRAPH ?gm_${v} { ?${v} ?tp_${v} <${thread}> } FILTER(?tp_${v} IN (<${AS}context>, <${AS}conversation>)) }
      UNION { VALUES ?${v} { <${thread}> <${post}> } }`;
  return `
    FILTER NOT EXISTS { ${member('keptMember')} GRAPH <${META_GRAPH}> { ?keptMember <${KEPT}> ?kept } }
    FILTER NOT EXISTS { ${member('openedMember')} GRAPH <${META_GRAPH}> { ?openedMember <${LAST_OPENED}> ?opened } FILTER(?opened >= ${at}) }`;
};

/** Removes a post's bodies, their records and its dates and marks, only if its thread is still prunable. */
export const pruneUpdate = (post: string, thread: string, cutoff: Date): string => {
  const guard = stillPrunable(post, thread, cutoff);
  return [
    `DELETE { GRAPH ?g { ?s ?p ?o } } WHERE { GRAPH <${META_GRAPH}> { ?g <${BODY_OF}> <${post}> } GRAPH ?g { ?s ?p ?o } ${guard} }`,
    `DELETE { GRAPH <${META_GRAPH}> { ?g <${BODY_OF}> <${post}> } } WHERE { GRAPH <${META_GRAPH}> { ?g <${BODY_OF}> <${post}> } ${guard} }`,
    `DELETE { GRAPH <${META_GRAPH}> { <${post}> ?p ?o } } WHERE { GRAPH <${META_GRAPH}> { <${post}> ?p ?o } ${guard} }`
  ].join(' ;\n');
};

const SharedRemotePruneService = {
  name: 'shared-remote-prune',
  settings: {
    enabled: isEnabled(),
    days: pruneDays(),
    baseUrl: CONFIG.BASE_URL
  },

  created(this: PruneServiceThis) {
    this.timers = [];
  },

  started(this: PruneServiceThis) {
    if (!this.settings.enabled) {
      this.logger.info('[shared-remote-prune] Off');
      return;
    }
    const run = async () => {
      try {
        for (let pass = 0; pass < MAX_PASSES; pass += 1) {
          // eslint-disable-next-line no-await-in-loop -- one pass after another
          const { posts } = await this.runPrune(this.settings.days, DEFAULT_LIMIT);
          // Less than a full pass: nothing is left, or what is left was opened meanwhile.
          if (posts < DEFAULT_LIMIT) break;
        }
      } catch (error) {
        this.logger.warn('[shared-remote-prune] Pass failed', (error as Error).message);
      }
    };
    const first = setTimeout(run, FIRST_RUN_MS);
    const daily = setInterval(run, DAY_MS);
    first.unref?.();
    daily.unref?.();
    this.timers.push(first, daily);
  },

  stopped(this: PruneServiceThis) {
    for (const timer of this.timers) clearTimeout(timer);
    this.timers = [];
  },

  actions: {
    prune: {
      visibility: 'protected',
      params: {
        days: { type: 'number', integer: true, min: 1, optional: true, convert: true },
        limit: { type: 'number', integer: true, min: 1, max: 10000, optional: true, convert: true }
      },
      async handler(this: PruneServiceThis, ctx: Ctx) {
        return this.runPrune(ctx.params.days ?? this.settings.days, ctx.params.limit ?? DEFAULT_LIMIT);
      }
    }
  },

  methods: {
    async runPrune(this: PruneServiceThis, days: number, limit: number) {
      const call = (query: string, accept?: string) =>
        this.broker.call(accept ? 'triplestore.query' : 'triplestore.update', {
          query,
          webId: 'system',
          dataset: SHARED_DATASET,
          ...(accept ? { accept } : {})
        });
      const exists = await this.broker
        .call('triplestore.dataset.exist', { dataset: SHARED_DATASET })
        .catch(() => false);
      if (!exists) return { posts: 0 };
      const now = new Date();
      await call(backfillQuery(now));
      const cutoff = new Date(now.getTime() - days * DAY_MS);
      const rows = await call(candidatesQuery(cutoff, limit, this.settings?.baseUrl), MIME_TYPES.JSON);
      const posts: string[] = [];
      for (const row of Array.isArray(rows) ? (rows as Row[]) : []) {
        const post = row.post?.value;
        const thread = row.thread?.value;
        if (!post || !thread || !IRI_BODY.test(post) || !IRI_BODY.test(thread)) continue;
        // Every version of the post (its whole bodies, as a Delete removes them), and its dates and marks, unless the
        // thread was opened or kept since it was picked.
        // eslint-disable-next-line no-await-in-loop -- one post at a time keeps each update small
        await call(pruneUpdate(post, thread, cutoff));
        // eslint-disable-next-line no-await-in-loop
        const left = await call(`ASK { GRAPH <${META_GRAPH}> { ?g <${BODY_OF}> <${post}> } }`, MIME_TYPES.JSON);
        if (left === true || (isRecord(left) && left.boolean === true)) continue; // opened or kept meanwhile
        posts.push(post);
        if (this.broker.cacher) {
          // eslint-disable-next-line no-await-in-loop
          await cleanCacheByUri(this.broker.cacher, 'ldp.remote.getStored', post);
          // eslint-disable-next-line no-await-in-loop
          await cleanCacheByUri(this.broker.cacher, 'ldp.resource.get', post);
        }
      }
      forgetPruned(defaultState, posts);
      if (posts.length > 0)
        this.logger.info(`[shared-remote-prune] Removed ${posts.length} posts untouched for ${days} days`);
      return { posts: posts.length };
    }
  }
};

export default SharedRemotePruneService;
export { SharedRemotePruneService };
