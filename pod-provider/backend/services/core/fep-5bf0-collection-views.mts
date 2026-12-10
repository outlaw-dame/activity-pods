import { MIME_TYPES } from '@semapps/mime-types';
import moleculer from 'moleculer';
import { isSparqlSafeIri } from '../../lib/actor-binding.mts';

type JsonRecord = Record<string, unknown>;
/** A SPARQL JSON result binding. */
type SparqlRow = Record<string, { value: string } | undefined>;
/** A collection item, as loadItem returns it and the views keep it. */
type ViewItem = JsonRecord & { __itemUri?: string; __viewId?: string };
/** A path of a shape: one property, or several followed one after the other. */
type ShapePath = unknown;
/** A filter shape (sh:PropertyShape or fep:InCollectionShape). */
interface FilterShape {
  type?: string;
  path?: ShapePath;
  hasValue?: unknown;
  minCount?: unknown;
  inCollection?: unknown;
}
/** A sort shape (fep:SortShape). */
interface SortShape {
  type?: string;
  path?: ShapePath;
  order?: string;
}
/** A view that getStaticViewDefinitions defines on a collection. */
interface ViewDefinition {
  slug: string;
  name: string;
  filter: FilterShape | FilterShape[];
  sort: SortShape;
}
/** A view with its items, as assembleCollectionViews returns it. */
interface CollectionView {
  id: string;
  slug: string;
  name: string;
  filter: FilterShape | FilterShape[];
  sort: SortShape;
  viewOf: string;
  totalItems: number;
  first: string | undefined;
  last: string | undefined;
  itemsPerPage: number;
  orderedItems: ViewItem[];
  orderedItemUris: string[];
}
/** The options of a collection that the queries use. */
interface CollectionOptions {
  ordered: boolean;
  itemsPerPage?: number;
  sortPredicate?: string;
  sortOrder?: string;
}
/** The parameters of the actions. */
interface CollectionViewsParams {
  resourceUri: string;
  collectionUri: string;
  webId?: string;
  beforeEq?: string;
  afterEq?: string;
}
/** The parts of a Moleculer Context the actions and the methods use. */
interface CollectionViewsContext {
  params: CollectionViewsParams;
  meta: { webId?: string; queryString?: { beforeEq?: string; afterEq?: string } };
  call: <T = unknown>(action: string, params?: JsonRecord) => Promise<T>;
}
/** The parts of the service the actions and the methods use. */
interface CollectionViewsServiceThis {
  parseViewResourceUri: (resourceUri: unknown) => { collectionUri: string; slug: string } | null;
  compactJsonLd: (ctx: CollectionViewsContext, input: unknown) => Promise<unknown>;
  ensureFepContext: (existingContext: unknown) => unknown;
  assembleCollectionViews: (
    ctx: CollectionViewsContext,
    args: { collectionUri: string; webId: string }
  ) => Promise<{ collectionUri: string; views: CollectionView[] }>;
  resolveCollectionOwner: (ctx: CollectionViewsContext, collectionUri: string) => Promise<unknown>;
  getStaticViewDefinitions: (args: { collectionUri: string; owner: unknown }) => ViewDefinition[];
  materializeCollectionItems: (
    ctx: CollectionViewsContext,
    args: { collectionUri: string; webId: string }
  ) => Promise<{ options: CollectionOptions; items: ViewItem[] }>;
  getCollectionMetadata: (
    ctx: CollectionViewsContext,
    collectionUri: string,
    webId: string
  ) => Promise<CollectionOptions>;
  fetchCollectionItemUris: (
    ctx: CollectionViewsContext,
    collectionUri: string,
    options: CollectionOptions
  ) => Promise<string[]>;
  loadItem: (ctx: CollectionViewsContext, itemUri: string, webId: string) => Promise<ViewItem | null>;
  applyViewDefinition: (
    ctx: CollectionViewsContext,
    args: { definition: ViewDefinition; sourceItems: ViewItem[]; webId: string }
  ) => Promise<ViewItem[]>;
  matchesPropertyShape: (item: ViewItem, shape: FilterShape) => boolean;
  getPathValues: (item: unknown, pathSpec: ShapePath) => unknown[];
  sortItems: (items: ViewItem[], sortShape: unknown) => ViewItem[];
  buildCollectionViewPage: (args: { view: CollectionView; beforeEq?: string; afterEq?: string }) => JsonRecord;
  selectPageWindow: (args: {
    orderedItems: ViewItem[];
    itemUris: string[];
    itemsPerPage: number;
    beforeEq?: string;
    afterEq?: string;
  }) => { items: ViewItem[]; prev: string | undefined; next: string | undefined };
  parseViewIdFromItems: (orderedItems: ViewItem[]) => string | null;
  sanitizeViewItems: (items: ViewItem[]) => unknown[];
}

const { MoleculerError } = moleculer.Errors;

const DESC_ORDER = 'http://semapps.org/ns/core#DescOrder';
const ASC_ORDER = 'http://semapps.org/ns/core#AscOrder';
const FALLBACK_ITEMS_PER_PAGE = 20;

const FEP_CONTEXT = {
  fep: 'https://w3id.org/fep#',
  CollectionView: 'fep:CollectionView',
  CollectionViewPage: 'fep:CollectionViewPage',
  viewOf: 'fep:viewOf',
  filter: 'fep:filter',
  sort: 'fep:sort',
  inCollection: 'fep:inCollection',
  SortShape: 'fep:SortShape',
  InCollectionShape: 'fep:InCollectionShape',
  order: 'fep:order',
  Ascending: 'fep:Ascending',
  Descending: 'fep:Descending',
  sh: 'http://www.w3.org/ns/shacl#',
  PropertyShape: 'sh:PropertyShape',
  path: 'sh:path',
  hasValue: 'sh:hasValue',
  minCount: 'sh:minCount'
};

const isObject = (value: unknown): value is JsonRecord =>
  Boolean(value) && typeof value === 'object' && !Array.isArray(value);
const toArray = (value: unknown): unknown[] => (Array.isArray(value) ? value : value != null ? [value] : []);

const normalizeString = (value: unknown) => {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
};

const parseDateValue = (value: unknown) => {
  if (typeof value !== 'string') return null;
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? ms : null;
};

const sameValue = (left: unknown, right: unknown) => {
  if (left === right) return true;
  if (typeof left === 'string' && typeof right === 'string') return left === right;
  return String(left) === String(right);
};

/** `<iri>` for a SPARQL query, once `iri` is an absolute http(s) IRI that cannot break out of the <>. */
const sparqlIri = (iri: unknown, what: string) => {
  if (typeof iri !== 'string' || !isSparqlSafeIri(iri)) {
    throw new MoleculerError(`Invalid ${what}`, 400, 'BAD_REQUEST');
  }
  return `<${iri}>`;
};

const extractDatasetFromUri = (uri: unknown) => {
  if (typeof uri !== 'string' || !uri.startsWith('http')) return undefined;
  try {
    const pathname = new URL(uri).pathname;
    const parts = pathname.split('/').filter(Boolean);
    return parts[0] || undefined;
  } catch {
    return undefined;
  }
};

export const Fep5bf0CollectionViewsService = {
  name: 'fep-5bf0-collection-views',
  dependencies: ['activitypub.collection', 'activitypub.actor', 'triplestore', 'ldp.resource'],

  actions: {
    isViewUri: {
      params: {
        resourceUri: { type: 'string' }
      },
      handler(this: CollectionViewsServiceThis, ctx: CollectionViewsContext) {
        return Boolean(this.parseViewResourceUri(ctx.params.resourceUri));
      }
    },

    getStreamsForCollection: {
      params: {
        collectionUri: { type: 'string' },
        webId: { type: 'string', optional: true }
      },
      async handler(this: CollectionViewsServiceThis, ctx: CollectionViewsContext) {
        const webId = ctx.params.webId || ctx.meta.webId || 'anon';
        const assembled = await this.assembleCollectionViews(ctx, {
          collectionUri: ctx.params.collectionUri,
          webId
        });

        return assembled.views.map(view => ({
          id: view.id,
          type: 'CollectionView',
          name: view.name,
          filter: view.filter,
          sort: view.sort,
          totalItems: view.totalItems,
          first: view.first,
          last: view.last,
          viewOf: view.viewOf
        }));
      }
    },

    getView: {
      params: {
        resourceUri: { type: 'string' },
        beforeEq: { type: 'string', optional: true },
        afterEq: { type: 'string', optional: true },
        webId: { type: 'string', optional: true }
      },
      async handler(this: CollectionViewsServiceThis, ctx: CollectionViewsContext) {
        const parsed = this.parseViewResourceUri(ctx.params.resourceUri);
        if (!parsed) {
          throw new MoleculerError('Not found', 404, 'NOT_FOUND');
        }

        const webId = ctx.params.webId || ctx.meta.webId || 'anon';
        const assembled = await this.assembleCollectionViews(ctx, {
          collectionUri: parsed.collectionUri,
          webId
        });

        const targetView = assembled.views.find(view => view.slug === parsed.slug);
        if (!targetView) {
          throw new MoleculerError('Not found', 404, 'NOT_FOUND');
        }

        const beforeEq = ctx.params.beforeEq || ctx.meta.queryString?.beforeEq;
        const afterEq = ctx.params.afterEq || ctx.meta.queryString?.afterEq;

        if (beforeEq && afterEq) {
          throw new MoleculerError('Cannot get a collection with both beforeEq and afterEq', 400, 'BAD_REQUEST');
        }

        const page = this.buildCollectionViewPage({
          view: targetView,
          beforeEq,
          afterEq
        });

        return await this.compactJsonLd(ctx, page);
      }
    }
  },

  methods: {
    parseViewResourceUri(resourceUri: unknown) {
      if (typeof resourceUri !== 'string') return null;
      const marker = '/streams/';
      const markerIndex = resourceUri.indexOf(marker);
      if (markerIndex === -1) return null;

      const collectionUri = resourceUri.slice(0, markerIndex);
      const slug = normalizeString(resourceUri.slice(markerIndex + marker.length));
      if (!collectionUri || !slug) return null;

      return { collectionUri, slug };
    },

    async compactJsonLd(this: CollectionViewsServiceThis, ctx: CollectionViewsContext, input: unknown) {
      const localContext = await ctx.call('jsonld.context.get');
      const mergedContext = this.ensureFepContext(localContext);

      return ctx.call('jsonld.parser.compact', {
        input,
        context: mergedContext
      });
    },

    ensureFepContext(existingContext: unknown) {
      const values = toArray(existingContext);
      if (values.some(v => isObject(v) && v.CollectionView === 'fep:CollectionView')) {
        return existingContext;
      }
      return [...values, FEP_CONTEXT];
    },

    async assembleCollectionViews(
      this: CollectionViewsServiceThis,
      ctx: CollectionViewsContext,
      { collectionUri, webId }: { collectionUri: string; webId: string }
    ) {
      const owner = await this.resolveCollectionOwner(ctx, collectionUri);
      const definitions = this.getStaticViewDefinitions({ collectionUri, owner });
      if (definitions.length === 0) {
        return { collectionUri, views: [] };
      }

      const materialized = await this.materializeCollectionItems(ctx, { collectionUri, webId });

      const views: CollectionView[] = [];
      for (const definition of definitions) {
        const filtered = await this.applyViewDefinition(ctx, {
          definition,
          sourceItems: materialized.items,
          webId
        });

        const viewUri = `${collectionUri}/streams/${definition.slug}`;
        const orderedItems = this.sortItems(filtered, definition.sort).map(item => ({
          ...item,
          __viewId: viewUri
        }));
        const itemUris = orderedItems.map(item => item.__itemUri).filter(Boolean) as string[];
        const itemsPerPage = materialized.options.itemsPerPage || FALLBACK_ITEMS_PER_PAGE;
        const firstCursor = itemUris[0];
        const lastCursor = itemUris[itemUris.length - 1];

        views.push({
          id: viewUri,
          slug: definition.slug,
          name: definition.name,
          filter: definition.filter,
          sort: definition.sort,
          viewOf: collectionUri,
          totalItems: orderedItems.length,
          first: firstCursor ? `${viewUri}?afterEq=${encodeURIComponent(firstCursor)}` : undefined,
          last: lastCursor ? `${viewUri}?beforeEq=${encodeURIComponent(lastCursor)}` : undefined,
          itemsPerPage,
          orderedItems,
          orderedItemUris: itemUris
        });
      }

      return { collectionUri, views };
    },

    async resolveCollectionOwner(ctx: CollectionViewsContext, collectionUri: string) {
      const maybeInbox = /\/inbox\/?$/.test(collectionUri);
      const maybeOutbox = /\/outbox\/?$/.test(collectionUri);
      if (!maybeInbox && !maybeOutbox) return null;
      // getOwner writes the IRI into SPARQL as it is.
      if (!isSparqlSafeIri(collectionUri)) return null;

      try {
        return await ctx.call('activitypub.collection.getOwner', {
          collectionUri,
          collectionKey: maybeInbox ? 'inbox' : 'outbox'
        });
      } catch {
        return null;
      }
    },

    getStaticViewDefinitions({ collectionUri, owner }: { collectionUri: string; owner: unknown }) {
      const isInbox = /\/inbox\/?$/.test(collectionUri);
      if (!isInbox) return [];

      const ownerUri = normalizeString(owner);
      const coworkersCollection = ownerUri ? `${ownerUri}/friends/coworkers` : null;

      const definitions: ViewDefinition[] = [
        {
          slug: 'likes',
          name: 'Likes',
          filter: {
            type: 'PropertyShape',
            path: 'type',
            hasValue: 'Like'
          },
          sort: {
            type: 'SortShape',
            path: 'published',
            order: 'Descending'
          }
        },
        {
          slug: 'posts-with-replies',
          name: 'Posts with Replies',
          filter: [
            {
              type: 'PropertyShape',
              path: 'type',
              hasValue: 'Create'
            },
            {
              type: 'PropertyShape',
              path: ['object', 'inReplyTo'],
              minCount: 1
            }
          ],
          sort: {
            type: 'SortShape',
            path: 'published',
            order: 'Descending'
          }
        }
      ];

      if (coworkersCollection) {
        definitions.push({
          slug: 'notes-by-coworkers',
          name: 'Posts by Co-Workers',
          filter: {
            type: 'InCollectionShape',
            path: 'actor',
            inCollection: coworkersCollection
          },
          sort: {
            type: 'SortShape',
            path: 'published',
            order: 'Descending'
          }
        });
      }

      return definitions;
    },

    async materializeCollectionItems(
      this: CollectionViewsServiceThis,
      ctx: CollectionViewsContext,
      { collectionUri, webId }: { collectionUri: string; webId: string }
    ) {
      const options = await this.getCollectionMetadata(ctx, collectionUri, webId);
      const itemUris = await this.fetchCollectionItemUris(ctx, collectionUri, options);

      const items: ViewItem[] = [];
      for (const itemUri of itemUris) {
        const loaded = await this.loadItem(ctx, itemUri, webId);
        if (loaded) items.push(loaded);
      }

      return { options, items };
    },

    async getCollectionMetadata(ctx: CollectionViewsContext, collectionUri: string, webId: string) {
      const collection = sparqlIri(collectionUri, 'collection IRI');
      const dataset = extractDatasetFromUri(collectionUri);
      const results = await ctx.call<SparqlRow[]>('triplestore.query', {
        query: `
          PREFIX as: <https://www.w3.org/ns/activitystreams#>
          PREFIX semapps: <http://semapps.org/ns/core#>
          SELECT ?ordered ?itemsPerPage ?sortPredicate ?sortOrder
          WHERE {
            ${collection} a as:Collection .
            BIND (EXISTS{${collection} a as:OrderedCollection} AS ?ordered)
            OPTIONAL { ${collection} semapps:itemsPerPage ?itemsPerPage . }
            OPTIONAL { ${collection} semapps:sortPredicate ?sortPredicate . }
            OPTIONAL { ${collection} semapps:sortOrder ?sortOrder . }
          }
        `,
        accept: MIME_TYPES.JSON,
        webId,
        dataset
      });

      if (!Array.isArray(results) || results.length === 0) {
        throw new MoleculerError('Not found', 404, 'NOT_FOUND');
      }

      const row = results[0] as SparqlRow;
      return {
        ordered: row.ordered?.value === 'true',
        itemsPerPage: row.itemsPerPage ? Number.parseInt(row.itemsPerPage.value, 10) : undefined,
        sortPredicate: row.sortPredicate?.value,
        sortOrder: row.sortOrder?.value || ASC_ORDER
      };
    },

    async fetchCollectionItemUris(ctx: CollectionViewsContext, collectionUri: string, options: CollectionOptions) {
      const collection = sparqlIri(collectionUri, 'collection IRI');
      const sortPredicate =
        options.ordered && options.sortPredicate ? sparqlIri(options.sortPredicate, 'sort predicate') : null;
      const dataset = extractDatasetFromUri(collectionUri);
      const orderBy = sortPredicate ? `ORDER BY ${options.sortOrder === DESC_ORDER ? 'DESC' : 'ASC'}(?order)` : '';

      const result = await ctx.call<SparqlRow[]>('triplestore.query', {
        query: `
          PREFIX as: <https://www.w3.org/ns/activitystreams#>
          SELECT DISTINCT ?itemUri
          WHERE {
            ${collection} a as:Collection .
            OPTIONAL {
              ${collection} as:items ?itemUri .
              ${sortPredicate ? `OPTIONAL { ?itemUri ${sortPredicate} ?order . }` : ''}
            }
          }
          ${orderBy}
        `,
        accept: MIME_TYPES.JSON,
        webId: 'system',
        dataset
      });

      return result.filter(node => node.itemUri).map(node => (node.itemUri as { value: string }).value);
    },

    async loadItem(ctx: CollectionViewsContext, itemUri: string, webId: string) {
      const dataset = extractDatasetFromUri(itemUri);

      try {
        const item = await ctx.call('ldp.resource.get', {
          resourceUri: itemUri,
          accept: MIME_TYPES.JSON,
          webId,
          dataset
        });

        if (!isObject(item)) return null;
        const normalized: ViewItem = { ...item, __itemUri: itemUri };
        delete normalized['@context'];
        return normalized;
      } catch (e) {
        if ((e as { code?: unknown }).code === 403 || (e as { code?: unknown }).code === 404) return null;
        throw e;
      }
    },

    async applyViewDefinition(
      this: CollectionViewsServiceThis,
      ctx: CollectionViewsContext,
      { definition, sourceItems }: { definition: ViewDefinition; sourceItems: ViewItem[]; webId: string }
    ) {
      const filters = toArray(definition.filter);
      let filtered = sourceItems;

      for (const filterShape of filters) {
        if (!isObject(filterShape)) continue;

        if (filterShape.type === 'InCollectionShape') {
          const targetCollection = normalizeString(filterShape.inCollection);
          if (!targetCollection) {
            filtered = [];
            break;
          }

          let targetUris: string[] = [];
          try {
            targetUris = await this.fetchCollectionItemUris(ctx, targetCollection, {
              ordered: true,
              sortPredicate: 'https://www.w3.org/ns/activitystreams#published',
              sortOrder: DESC_ORDER
            });
          } catch {
            targetUris = [];
          }
          const targetSet = new Set<unknown>(targetUris);

          filtered = filtered.filter(item => {
            const values = this.getPathValues(item, filterShape.path);
            return values.some(value => targetSet.has(value));
          });

          continue;
        }

        filtered = filtered.filter(item => this.matchesPropertyShape(item, filterShape));
      }

      return filtered;
    },

    matchesPropertyShape(this: CollectionViewsServiceThis, item: ViewItem, shape: FilterShape) {
      const values = this.getPathValues(item, shape.path);

      if (Object.prototype.hasOwnProperty.call(shape, 'hasValue')) {
        if (!values.some(value => sameValue(value, shape.hasValue))) return false;
      }

      if (Object.prototype.hasOwnProperty.call(shape, 'minCount')) {
        const minCount = Number.parseInt(shape.minCount as string, 10);
        if (Number.isFinite(minCount) && values.length < minCount) return false;
      }

      return true;
    },

    getPathValues(item: unknown, pathSpec: ShapePath) {
      const path = Array.isArray(pathSpec) ? pathSpec : [pathSpec];
      if (!path.every(segment => typeof segment === 'string' && segment.length > 0)) return [];

      let values: unknown[] = [item];
      for (const segment of path as string[]) {
        const next: unknown[] = [];
        for (const value of values) {
          if (!isObject(value)) continue;
          const branch = value[segment];
          for (const expanded of toArray(branch)) {
            if (isObject(expanded)) {
              next.push(expanded.id || expanded['@id'] || expanded.href || expanded.url || expanded);
            } else {
              next.push(expanded);
            }
          }
        }
        values = next;
      }

      return values
        .map(v => (typeof v === 'string' ? v.trim() : v))
        .filter(v => v !== null && v !== undefined && v !== '');
    },

    sortItems(this: CollectionViewsServiceThis, items: ViewItem[], sortShape: unknown) {
      if (!isObject(sortShape) || !sortShape.path) return [...items];

      const direction = sortShape.order === 'Ascending' ? 1 : -1;
      const path = sortShape.path;

      return [...items].sort((a, b) => {
        const left = this.getPathValues(a, path)[0];
        const right = this.getPathValues(b, path)[0];

        if (left == null && right == null) return 0;
        if (left == null) return 1;
        if (right == null) return -1;

        const leftDate = parseDateValue(left);
        const rightDate = parseDateValue(right);

        if (leftDate !== null && rightDate !== null) {
          return direction * (leftDate - rightDate);
        }

        return direction * String(left).localeCompare(String(right));
      });
    },

    buildCollectionViewPage(
      this: CollectionViewsServiceThis,
      { view, beforeEq, afterEq }: { view: CollectionView; beforeEq?: string; afterEq?: string }
    ) {
      const orderedItems = view.orderedItems;
      const cursors = view.orderedItemUris;

      if (beforeEq && !cursors.includes(beforeEq)) {
        throw new MoleculerError(`Cursor not found: ${beforeEq}`, 404, 'NOT_FOUND');
      }
      if (afterEq && !cursors.includes(afterEq)) {
        throw new MoleculerError(`Cursor not found: ${afterEq}`, 404, 'NOT_FOUND');
      }

      if (!beforeEq && !afterEq) {
        return {
          '@context': this.ensureFepContext('https://www.w3.org/ns/activitystreams'),
          id: view.id,
          type: 'CollectionView',
          name: view.name,
          viewOf: view.viewOf,
          filter: view.filter,
          sort: view.sort,
          totalItems: view.totalItems,
          first: view.first,
          last: view.last
        };
      }

      const pageWindow = this.selectPageWindow({
        orderedItems,
        itemUris: cursors,
        itemsPerPage: view.itemsPerPage,
        beforeEq,
        afterEq
      });

      return {
        '@context': this.ensureFepContext('https://www.w3.org/ns/activitystreams'),
        id: `${view.id}?${beforeEq ? 'beforeEq' : 'afterEq'}=${encodeURIComponent((beforeEq || afterEq) as string)}`,
        type: 'CollectionViewPage',
        partOf: view.id,
        orderedItems: this.sanitizeViewItems(pageWindow.items),
        prev: pageWindow.prev,
        next: pageWindow.next
      };
    },

    selectPageWindow(
      this: CollectionViewsServiceThis,
      {
        orderedItems,
        itemUris,
        itemsPerPage,
        beforeEq,
        afterEq
      }: { orderedItems: ViewItem[]; itemUris: string[]; itemsPerPage: number; beforeEq?: string; afterEq?: string }
    ) {
      const viewId = this.parseViewIdFromItems(orderedItems);
      const pageSize = Number.isFinite(itemsPerPage) && itemsPerPage > 0 ? itemsPerPage : FALLBACK_ITEMS_PER_PAGE;
      if (!orderedItems.length) {
        return {
          items: [],
          prev: undefined,
          next: undefined
        };
      }

      if (beforeEq) {
        const endIndex = itemUris.findIndex(uri => uri === beforeEq);
        const startIndex = Math.max(0, endIndex - pageSize + 1);
        const items = orderedItems.slice(startIndex, endIndex + 1);
        const prevCursor = startIndex > 0 ? itemUris[startIndex - 1] : undefined;
        const nextCursor = endIndex < itemUris.length - 1 ? itemUris[endIndex + 1] : undefined;

        return {
          items,
          prev: prevCursor && viewId ? `${viewId}?beforeEq=${encodeURIComponent(prevCursor)}` : undefined,
          next: nextCursor && viewId ? `${viewId}?afterEq=${encodeURIComponent(nextCursor)}` : undefined
        };
      }

      const startIndex = itemUris.findIndex(uri => uri === afterEq);
      const endIndex = Math.min(itemUris.length, startIndex + pageSize);
      const items = orderedItems.slice(startIndex, endIndex);
      const prevCursor = startIndex > 0 ? itemUris[startIndex - 1] : undefined;
      const nextCursor = endIndex < itemUris.length ? itemUris[endIndex] : undefined;

      return {
        items,
        prev: prevCursor && viewId ? `${viewId}?beforeEq=${encodeURIComponent(prevCursor)}` : undefined,
        next: nextCursor && viewId ? `${viewId}?afterEq=${encodeURIComponent(nextCursor)}` : undefined
      };
    },

    parseViewIdFromItems(orderedItems: ViewItem[]) {
      return orderedItems[0]?.__viewId || null;
    },

    sanitizeViewItems(items: ViewItem[]) {
      return items.map(item => {
        if (!isObject(item)) return item;
        const sanitized = { ...item };
        delete sanitized.__itemUri;
        delete sanitized.__viewId;
        return sanitized;
      });
    }
  }
};

// Moleculer's service loader reads the default export.
export default Fep5bf0CollectionViewsService;
