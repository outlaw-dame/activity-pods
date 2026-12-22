/**
 * Bookmarks: the posts an account saved for later, private to the account, on both networks.
 *
 *  - Kept in the Pod (so they move with it) in a `/bookmarks` collection that only the owner can read. ActivityPub
 *    has no shared notion of bookmarks: Mastodon keeps them on the server and never federates them, so nothing here
 *    is sent anywhere.
 *  - Bluesky keeps bookmarks private too (app.bsky.bookmark.*, never a repo record): the federation sidecar answers
 *    those calls from this collection, so a bookmark made in a Bluesky app and one made in ours are the same list.
 *  - A bookmark is a post URI (https:// for ActivityPub, at:// for a Bluesky post) and, for at:// posts, the CID
 *    Bluesky gives back in getBookmarks. Each one also keeps when it was made, for the newest-first list.
 *  - Adding is one store write (the item and its entry together, skipped when it is already there); removing is
 *    one store write; listing is one read.
 */
import crypto from 'crypto';
import urlJoin from 'url-join';
import moleculer from 'moleculer';
import { getDatasetFromUri } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import { sanitizeSparqlQuery } from '@semapps/triplestore';

const { MoleculerError } = moleculer.Errors;

interface CallOpts {
  meta?: Record<string, unknown>;
}
interface Caller {
  call: <T = unknown>(action: string, params?: object, opts?: CallOpts) => Promise<T>;
}
interface BookmarksContext extends Caller {
  params: Record<string, unknown>;
  meta: Record<string, unknown>;
}
export interface Bookmark {
  uri: string;
  cid: string | null;
  createdAt: string;
}
interface BookmarksServiceThis {
  settings: { collectionOptions: Record<string, unknown> & { path: string }; maxPageSize: number };
  knownCollections: Set<string>;
  collectionUri: (actorUri: string) => string;
  ensureCollection: (ctx: Caller, actorUri: string) => Promise<string>;
  collectionExists: (ctx: Caller, actorUri: string) => Promise<boolean>;
}

const AS = 'https://www.w3.org/ns/activitystreams#';
const APODS = 'http://activitypods.org/ns/core#';
export const BOOKMARKS_PREDICATE = `${APODS}bookmarks`;
const XSD_DATETIME = 'http://www.w3.org/2001/XMLSchema#dateTime';
// No character that could end an IRI in SPARQL, or that the stores would refuse.
const IRI_BODY = /^[^\s<>"{}|\\^`]+$/;
const AT_POST_URI = /^at:\/\/did:[a-z]+:[a-zA-Z0-9._:%-]+\/app\.bsky\.feed\.post\/[a-zA-Z0-9._~:-]{1,512}$/;
// A CID in its usual text form: base32 multibase, lower case.
const CID = /^b[a-z2-7]{20,200}$/;
const ISO_DATE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/;

/** The post URIs a bookmark can point to: an http(s) ActivityPub object or a Bluesky post (at://…/app.bsky.feed.post/…). */
export function isBookmarkableUri(value: unknown): value is string {
  if (typeof value !== 'string' || value.length > 2048 || !IRI_BODY.test(value)) return false;
  if (value.startsWith('at://')) return AT_POST_URI.test(value);
  try {
    const url = new URL(value);
    return (url.protocol === 'https:' || url.protocol === 'http:') && Boolean(url.hostname);
  } catch {
    return false;
  }
}

export function isCid(value: unknown): value is string {
  return typeof value === 'string' && CID.test(value);
}

/** The entry that holds a bookmark's details, one per bookmarked post, named from the post URI. */
export function entryUri(collectionUri: string, itemUri: string): string {
  return `${collectionUri}#b-${crypto.createHash('sha256').update(itemUri).digest('hex').slice(0, 32)}`;
}

interface Cursor {
  createdAt: string;
  uri: string;
}
export function encodeCursor(bookmark: Bookmark): string {
  return Buffer.from(JSON.stringify({ c: bookmark.createdAt, u: bookmark.uri })).toString('base64url');
}
export function decodeCursor(cursor: unknown): Cursor | null {
  if (typeof cursor !== 'string' || !cursor || cursor.length > 4096) return null;
  try {
    const parsed = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8'));
    if (!parsed || !isBookmarkableUri(parsed.u) || typeof parsed.c !== 'string' || !ISO_DATE.test(parsed.c)) {
      return null;
    }
    return { createdAt: parsed.c, uri: parsed.u };
  } catch {
    return null;
  }
}

/** A page of bookmarks, newest first, after the cursor when given; `limit + 1` rows tell whether there is more. */
export function listQuery(collectionUri: string, limit: number, cursor: Cursor | null): string {
  const after = cursor
    ? `FILTER(?createdAt < "${cursor.createdAt}"^^<${XSD_DATETIME}>
        || (?createdAt = "${cursor.createdAt}"^^<${XSD_DATETIME}> && STR(?item) < "${cursor.uri}"))`
    : '';
  return `
    SELECT ?item ?cid ?createdAt
    WHERE {
      <${collectionUri}> <${AS}items> ?item .
      ?entry <${APODS}bookmarkOf> ?item ;
        <${APODS}bookmarkIn> <${collectionUri}> ;
        <${AS}published> ?createdAt .
      OPTIONAL { ?entry <${APODS}cid> ?cid . }
      ${after}
    }
    ORDER BY DESC(?createdAt) DESC(STR(?item))
    LIMIT ${Math.floor(limit) + 1}
  `;
}

/** One write: the item and its entry, only when the post is not bookmarked yet. */
export function addUpdate(collectionUri: string, itemUri: string, cid: string | null, createdAt: string): string {
  const entry = entryUri(collectionUri, itemUri);
  return sanitizeSparqlQuery`
    INSERT {
      <${collectionUri}> <https://www.w3.org/ns/activitystreams#items> <${itemUri}> .
      <${entry}> a <http://activitypods.org/ns/core#Bookmark> ;
        <http://activitypods.org/ns/core#bookmarkOf> <${itemUri}> ;
        <http://activitypods.org/ns/core#bookmarkIn> <${collectionUri}> ;
        <https://www.w3.org/ns/activitystreams#published> "${createdAt}"^^<http://www.w3.org/2001/XMLSchema#dateTime> .
      ${cid ? `<${entry}> <http://activitypods.org/ns/core#cid> "${cid}" .` : ''}
    }
    WHERE {
      FILTER NOT EXISTS { <${entry}> <http://activitypods.org/ns/core#bookmarkOf> ?bookmarked . }
    }
  `;
}

/** One write: the item and everything on its entry (the item goes even when its entry is missing). */
export function removeUpdate(collectionUri: string, itemUri: string): string {
  const entry = entryUri(collectionUri, itemUri);
  return sanitizeSparqlQuery`
    DELETE {
      <${collectionUri}> <https://www.w3.org/ns/activitystreams#items> <${itemUri}> .
      <${entry}> ?p ?o .
    }
    WHERE {
      OPTIONAL { <${entry}> ?p ?o . }
    }
  `;
}

function requireBookmarkUri(value: unknown): string {
  if (!isBookmarkableUri(value)) throw new MoleculerError('Not a post that can be bookmarked', 400, 'INVALID_URI');
  return value;
}

const ActivityPubBookmarksService = {
  name: 'activitypub.bookmarks',
  settings: {
    collectionOptions: {
      path: '/bookmarks',
      attachPredicate: BOOKMARKS_PREDICATE,
      ordered: false,
      dereferenceItems: false,
      // Owner only: nobody else, and no anonymous reader, sees what an account saved.
      permissions: {}
    },
    maxPageSize: 100
  },
  dependencies: ['activitypub.collection', 'activitypub.collections-registry', 'triplestore'],
  created(this: BookmarksServiceThis) {
    this.knownCollections = new Set();
  },
  actions: {
    list: {
      visibility: 'public',
      params: {
        actorUri: { type: 'string', min: 1 },
        limit: { type: 'number', integer: true, positive: true, optional: true, convert: true },
        cursor: { type: 'string', optional: true }
      },
      async handler(this: BookmarksServiceThis, ctx: BookmarksContext) {
        const actorUri = ctx.params.actorUri as string;
        const limit = Math.min(this.settings.maxPageSize, Math.max(1, Number(ctx.params.limit) || 50));
        const rawCursor = ctx.params.cursor;
        const cursor = rawCursor ? decodeCursor(rawCursor) : null;
        if (rawCursor && !cursor) throw new MoleculerError('Invalid cursor', 400, 'INVALID_CURSOR');
        if (!(await this.collectionExists(ctx, actorUri))) return { bookmarks: [], cursor: null };
        const rows = await ctx.call<Record<string, { value: string }>[]>('triplestore.query', {
          query: listQuery(this.collectionUri(actorUri), limit, cursor),
          accept: MIME_TYPES.JSON,
          dataset: getDatasetFromUri(actorUri),
          webId: 'system'
        });
        const bookmarks: Bookmark[] = (Array.isArray(rows) ? rows : [])
          .filter(row => typeof row?.item?.value === 'string' && typeof row?.createdAt?.value === 'string')
          .map(row => ({
            uri: (row.item as { value: string }).value,
            cid: row.cid?.value ?? null,
            createdAt: (row.createdAt as { value: string }).value
          }));
        const hasMore = bookmarks.length > limit;
        const page = bookmarks.slice(0, limit);
        const last = page[page.length - 1];
        return { bookmarks: page, cursor: hasMore && last ? encodeCursor(last) : null };
      }
    },
    add: {
      visibility: 'public',
      params: {
        actorUri: { type: 'string', min: 1 },
        uri: { type: 'string', min: 1 },
        cid: { type: 'string', optional: true }
      },
      async handler(this: BookmarksServiceThis, ctx: BookmarksContext) {
        const actorUri = ctx.params.actorUri as string;
        const uri = requireBookmarkUri(ctx.params.uri);
        const rawCid = ctx.params.cid;
        if (rawCid !== undefined && rawCid !== null && rawCid !== '' && !isCid(rawCid)) {
          throw new MoleculerError('Invalid cid', 400, 'INVALID_CID');
        }
        const cid = isCid(rawCid) ? rawCid : null;
        const collectionUri = await this.ensureCollection(ctx, actorUri);
        await ctx.call('triplestore.update', {
          query: addUpdate(collectionUri, uri, cid, new Date().toISOString()),
          dataset: getDatasetFromUri(actorUri),
          webId: 'system'
        });
        return { uri, cid };
      }
    },
    remove: {
      visibility: 'public',
      params: { actorUri: { type: 'string', min: 1 }, uri: { type: 'string', min: 1 } },
      async handler(this: BookmarksServiceThis, ctx: BookmarksContext) {
        const actorUri = ctx.params.actorUri as string;
        const uri = requireBookmarkUri(ctx.params.uri);
        // Nothing was ever bookmarked: nothing to remove, and no write.
        if (!(await this.collectionExists(ctx, actorUri))) return { uri };
        await ctx.call('triplestore.update', {
          query: removeUpdate(this.collectionUri(actorUri), uri),
          dataset: getDatasetFromUri(actorUri),
          webId: 'system'
        });
        return { uri };
      }
    }
  },
  methods: {
    collectionUri(this: BookmarksServiceThis, actorUri: string) {
      return urlJoin(actorUri, this.settings.collectionOptions.path);
    },
    async collectionExists(this: BookmarksServiceThis, ctx: Caller, actorUri: string) {
      const uri = this.collectionUri(actorUri);
      if (this.knownCollections.has(uri)) return true;
      const exists = await ctx.call<boolean>(
        'activitypub.collection.exist',
        { resourceUri: uri },
        { meta: { webId: 'system', dataset: getDatasetFromUri(actorUri) } }
      );
      if (exists) this.knownCollections.add(uri);
      return Boolean(exists);
    },
    async ensureCollection(this: BookmarksServiceThis, ctx: Caller, actorUri: string) {
      const uri = this.collectionUri(actorUri);
      if (await this.collectionExists(ctx, actorUri)) return uri;
      // Made on the first bookmark, so accounts that never bookmark cost nothing.
      await ctx.call(
        'activitypub.collections-registry.createAndAttachCollection',
        { objectUri: actorUri, collection: this.settings.collectionOptions },
        { meta: { webId: actorUri, dataset: getDatasetFromUri(actorUri) } }
      );
      this.knownCollections.add(uri);
      return uri;
    }
  }
};

export default ActivityPubBookmarksService;
export { ActivityPubBookmarksService };
