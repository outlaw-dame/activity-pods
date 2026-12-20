// APDM combined local write.
//
// When a post reaches a local follower, SemApps stores the same remote resource (the activity, then
// its object) in the follower's Pod through a chain of separate calls, each its own Fuseki round trip:
//   activitypub.collection.add   ASK the inbox exists, INSERT the inbox item
//   ldp.remote.store             ASK the resource exists, INSERT its triples,
//                                then (WebACL middleware) INSERT the follower's read authorization
//   ldp.container.attach         ASK the resource exists, ASK the container exists, INSERT ldp:contains
//
// storeAndLink does the same writes with one SELECT (do the resource, the collections and the
// containers exist?) and one SPARQL update (the resource, its read authorization, the collection
// items and the container links, applied atomically), and emits the same events with the same
// payloads in the same order. It only handles the common case: the resource is remote, not yet stored
// in this Pod, stored in the default graph, and every collection and container already exists.
// Anything else returns { handled: false } BEFORE writing, and the caller runs the upstream calls,
// which keep their exact behaviour and errors.
//
// Kill switch: APDM_COMBINED_LOCAL_WRITE=false.
import { MIME_TYPES } from '@semapps/mime-types';
import { getDatasetFromUri } from '@semapps/ldp';
import { linkObjectsStoredTogether, isEnabled as isInboxObjectLinkEnabled } from '../middlewares/inbox-object-link.mts';
import {
  getAclUriFromResourceUri,
  processRights,
  FULL_TYPE_URI,
  FULL_MODE_URI,
  FULL_ACCESSTO_URI,
  ACL_NS
} from '@semapps/webacl';

/** A JSON-LD resource, as the actions receive it. */
type Resource = Record<string, unknown> & { id?: string; '@id'?: string; type?: unknown; '@type'?: unknown };
/** A resource to store, as the actions receive it. */
interface Item {
  resource: Resource;
  collectionUris?: string[];
  containerUris?: string[];
  publicRead?: boolean;
}
/** A resource to store, with its URI and defaults filled in. */
interface PreparedItem {
  resource: Resource;
  resourceUri: string;
  collectionUris: string[];
  containerUris: string[];
  publicRead: boolean;
}
/** The parameters storeItems reads. */
interface StoreItemsParams {
  webId: string;
  dataset: string;
  items: Item[];
}
/** The parameters of storeAndLink. */
interface StoreAndLinkParams {
  resource: Resource;
  webId: string;
  dataset: string;
  collectionUris: string[];
  containerUris: string[];
  publicRead?: boolean;
}
/** What storeItems answers. */
type StoreOutcome = { handled: false; reason: string } | { handled: true; resources: Resource[] };
/** A row of a SPARQL SELECT answer read as JSON. */
type SparqlRow = Record<string, { value?: unknown } | undefined>;
/** An authorization statement, as processRights returns it. */
interface Right {
  auth: string;
  p: string;
  o: string;
}
/** The parts of a service that the WebACL and account lookups read. */
interface LocalService {
  settings?: { graphName?: string; baseUrl?: string };
  adapter?: { dataset?: string; ontology?: string; type?: string };
}
/** The parts of a Moleculer Context the actions and methods use. */
interface LocalWriteContext<P = unknown> {
  params: P;
  meta: { skipEmitEvent?: boolean; dataset?: string };
  call: <T = unknown>(action: string, params?: Record<string, unknown>) => Promise<T>;
  emit: (event: string, payload: Record<string, unknown>, opts?: Record<string, unknown>) => unknown;
}
/** The parts of the service the actions and methods use. */
interface ApdmLocalWriteServiceThis {
  settings: { baseUrl: string | null; podProvider: boolean };
  broker: { getLocalService: (name: string) => LocalService | undefined; cacher?: unknown };
  rdfCache: Map<string, string>;
  inFlight: Map<string, Promise<unknown>>;
  storeItems: (ctx: LocalWriteContext, params: StoreItemsParams) => Promise<StoreOutcome>;
  storeItemsUnlocked: (ctx: LocalWriteContext, params: StoreItemsParams) => Promise<StoreOutcome>;
  aclGraphName: () => string | undefined;
  aclBaseUrl: () => string | null | undefined;
  toNQuads: (ctx: LocalWriteContext, resource: Resource) => Promise<string>;
}

const ENV = 'APDM_COMBINED_LOCAL_WRITE';
const AS_ITEMS = 'https://www.w3.org/ns/activitystreams#items';
const LDP_CONTAINS = 'http://www.w3.org/ns/ldp#contains';
const LDP_CONTAINER = 'http://www.w3.org/ns/ldp#Container';
const AS_TOMBSTONE = 'https://www.w3.org/ns/activitystreams#Tombstone';
const RDF_CACHE_SIZE = 64;
const ACCOUNT_BATCH_SIZE = 500;

function isEnabled(env: NodeJS.ProcessEnv = process.env) {
  return env[ENV] !== 'false';
}

// Only IRIs that are safe to splice into a SPARQL query between angle brackets.
function isSafeIri(value: unknown): value is string {
  return typeof value === 'string' && /^https?:\/\/[^\s<>"{}|\\^`]+$/u.test(value);
}

function resourceTypes(resource: Resource): unknown[] {
  const types = resource.type || resource['@type'];
  return Array.isArray(types) ? types : types ? [types] : [];
}

function isTombstone(resource: Resource) {
  return resourceTypes(resource).some(type => type === 'Tombstone' || type === 'as:Tombstone' || type === AS_TOMBSTONE);
}

// Same statements as webacl.resource.addRights with newRights { user: { uri, read: true } }
// (processRights followed by generateNewAuthNode for each new authorization node). With publicRead,
// also the statement that the synchronizer's replicatePublicVisibility adds afterwards with
// webacl.resource.addRights { additionalRights: { anon: { read: true } } }: it shares the #Read node.
function readAuthorizationTriples(baseUrl: string, resourceUri: string, webId: string, publicRead = false) {
  const aclUri = `${getAclUriFromResourceUri(baseUrl, resourceUri)}#`;
  const rights = processRights(
    publicRead ? { user: { uri: webId, read: true }, anon: { read: true } } : { user: { uri: webId, read: true } },
    aclUri
  ) as Right[];
  const seen = new Set<string>();
  let triples = '';
  for (const right of rights) {
    if (!seen.has(right.auth)) {
      const [authResource, mode] = right.auth.split('#') as [string, string];
      const resUrl = authResource.replace('/_acl', '');
      triples += `<${right.auth}> <${FULL_TYPE_URI}> <${ACL_NS}Authorization>.\n`;
      triples += `<${right.auth}> <${FULL_MODE_URI}> <${ACL_NS}${mode}>.\n`;
      triples += `<${right.auth}> <${FULL_ACCESSTO_URI}> <${resUrl}>.\n`;
      seen.add(right.auth);
    }
    triples += `<${right.auth}> <${right.p}> <${right.o}>.\n`;
  }
  return triples;
}

function probeBinds(resourceUri: string, collectionUris: string[], containerUris: string[], prefix = '') {
  const v = (name: string) => `?${prefix}${name}`;
  const binds = [`BIND(EXISTS { <${resourceUri}> ${v('rp')} ${v('ro')} } AS ${v('resource')})`];
  collectionUris.forEach((uri, index) =>
    binds.push(`BIND(EXISTS { <${uri}> ${v(`c${index}p`)} ${v(`c${index}o`)} } AS ${v(`collection${index}`)})`)
  );
  containerUris.forEach((uri, index) => {
    const bare = uri.replace(/\/+$/u, '');
    const k = v(`k${index}`);
    binds.push(
      `BIND(EXISTS { ${k} a <${LDP_CONTAINER}> . FILTER(${k} IN (<${bare}>, <${bare}/>)) } AS ${v(`container${index}`)})`
    );
  });
  return binds;
}

function buildProbeQuery(resourceUri: string, collectionUris: string[], containerUris: string[]) {
  return `SELECT * WHERE {\n  ${probeBinds(resourceUri, collectionUris, containerUris).join('\n  ')}\n}`;
}

// Item n > 0 gets its variables prefixed with i<n>_.
function buildProbeQueryMany(items: { resourceUri: string; collectionUris: string[]; containerUris: string[] }[]) {
  const binds = items.flatMap((item, n) =>
    probeBinds(item.resourceUri, item.collectionUris, item.containerUris, n === 0 ? '' : `i${n}_`)
  );
  return `SELECT * WHERE {\n  ${binds.join('\n  ')}\n}`;
}

function bindingTrue(row: SparqlRow | null | undefined, name: string) {
  const term = row && row[name];
  return Boolean(term) && (term!.value === true || term!.value === 'true');
}

// Blank node labels are scoped to one toRDF call, so two items' N-Quads both start at _:b0. Jena
// rejects one update request that reuses a blank node label across INSERT DATA operations
// ("Blank node label reuse not allowed"), so each item after the first gets its own label prefix.
// Rewrites only blank node terms: IRIs and literals (which may contain the text "_:b0") are copied as-is.
function relabelBlankNodes(nquads: string, tag: string) {
  if (!tag) return nquads;
  let output = '';
  let index = 0;
  while (index < nquads.length) {
    const char = nquads[index];
    if (char === '<') {
      const end = nquads.indexOf('>', index);
      if (end === -1) return output + nquads.slice(index);
      output += nquads.slice(index, end + 1);
      index = end + 1;
    } else if (char === '"') {
      let end = index + 1;
      while (end < nquads.length && nquads[end] !== '"') end += nquads[end] === '\\' ? 2 : 1;
      output += nquads.slice(index, end + 1);
      index = end + 1;
    } else if (char === '_' && nquads[index + 1] === ':') {
      output += `_:${tag}`;
      index += 2;
    } else {
      output += char;
      index += 1;
    }
  }
  return output;
}

function buildUpdate({
  rdf,
  aclTriples,
  aclGraph,
  resourceUri,
  collectionUris,
  containerUris
}: {
  rdf: string;
  aclTriples: string;
  aclGraph: string;
  resourceUri: string;
  collectionUris: string[];
  containerUris: string[];
}) {
  const operations = [`INSERT DATA { ${rdf} }`];
  for (const collectionUri of collectionUris)
    operations.push(`INSERT DATA { <${collectionUri}> <${AS_ITEMS}> <${resourceUri}> }`);
  for (const containerUri of containerUris)
    operations.push(`INSERT DATA { <${containerUri}> <${LDP_CONTAINS}> <${resourceUri}> }`);
  operations.push(`INSERT DATA { GRAPH <${aclGraph}> { ${aclTriples} } }`);
  return operations.join(' ;\n');
}

export const ApdmLocalWriteService = {
  name: 'apdm.local-write',
  settings: {
    baseUrl: null,
    podProvider: true
  },
  created(this: ApdmLocalWriteServiceThis) {
    this.rdfCache = new Map();
    // In-flight writes per (dataset, resource): the probe and the update are two requests, so two
    // deliveries of the same activity to the same Pod (a remote retry while the first is still running)
    // would both see "not stored" and both insert. Writes for the same key run one after another.
    this.inFlight = new Map();
  },
  actions: {
    storeAndLink: {
      visibility: 'public',
      params: {
        resource: { type: 'object' },
        webId: { type: 'string' },
        dataset: { type: 'string' },
        collectionUris: { type: 'array', items: 'string', default: [] },
        containerUris: { type: 'array', items: 'string', default: [] },
        // Also give anonymous read access in the same update (public post copied into this Pod).
        publicRead: { type: 'boolean', optional: true }
      },
      async handler(this: ApdmLocalWriteServiceThis, ctx: LocalWriteContext<StoreAndLinkParams>) {
        const { resource, webId, dataset, collectionUris, containerUris, publicRead } = ctx.params;
        const outcome = await this.storeItems(ctx, {
          webId,
          dataset,
          items: [{ resource, collectionUris, containerUris, publicRead: publicRead === true }]
        });
        return outcome.handled ? { handled: true, resource: outcome.resources[0] } : outcome;
      }
    },
    // Several resources for the same Pod (for example a post's object and its activity) in one probe
    // and one update. All or nothing: if any item is declined, nothing is written.
    storeAndLinkMany: {
      visibility: 'public',
      params: {
        webId: { type: 'string' },
        dataset: { type: 'string' },
        items: {
          type: 'array',
          min: 1,
          items: {
            type: 'object',
            props: {
              resource: { type: 'object' },
              collectionUris: { type: 'array', items: 'string', default: [] },
              containerUris: { type: 'array', items: 'string', default: [] },
              publicRead: { type: 'boolean', optional: true }
            }
          }
        }
      },
      async handler(this: ApdmLocalWriteServiceThis, ctx: LocalWriteContext<StoreItemsParams>) {
        // A Create stored with its post keeps a link to it, not a second copy (POD_INBOX_OBJECT_LINK=false: off).
        const items = isInboxObjectLinkEnabled()
          ? linkObjectsStoredTogether(ctx.params.items, this.aclBaseUrl() || undefined)
          : ctx.params.items;
        return this.storeItems(ctx, { ...ctx.params, items });
      }
    },
    // One query for the accounts of all local recipients of a post, instead of one
    // auth.account.findByWebId per recipient. Same match as TripleStoreAdapter.find({ query: { webId } })
    // (no tombstone filter, like findByWebId). A webId with no account or several accounts is left
    // out, so the caller falls back to findByWebId for it.
    findAccountsByWebIds: {
      visibility: 'public',
      params: { webIds: { type: 'array', items: 'string' } },
      async handler(this: ApdmLocalWriteServiceThis, ctx: LocalWriteContext<{ webIds: string[] }>) {
        const result: Record<string, { webId: string; username: string; deletedAt?: unknown }> = {};
        const accountService = this.broker.getLocalService('auth.account');
        const adapter = accountService && accountService.adapter;
        if (!isEnabled() || !adapter || !adapter.dataset || !adapter.ontology || !adapter.type) return result;
        const webIds = [...new Set(ctx.params.webIds)].filter(isSafeIri);
        for (let start = 0; start < webIds.length; start += ACCOUNT_BATCH_SIZE) {
          const chunk = webIds.slice(start, start + ACCOUNT_BATCH_SIZE);
          const rows = await ctx.call<SparqlRow[] | undefined>('triplestore.query', {
            query: `SELECT ?webId ?username ?deletedAt WHERE {
              ?s a <${adapter.ontology}${adapter.type}> .
              ?s <${adapter.ontology}webId> ?webId .
              ?s <${adapter.ontology}username> ?username .
              OPTIONAL { ?s <${adapter.ontology}deletedAt> ?deletedAt }
              VALUES ?webId { ${chunk.map(webId => JSON.stringify(webId)).join(' ')} }
            }`,
            accept: MIME_TYPES.JSON,
            dataset: adapter.dataset,
            webId: 'system'
          });
          const found = new Map<string, string | null>();
          const deleted = new Map<string, unknown>();
          for (const row of rows || []) {
            const webId = row.webId && (row.webId.value as string);
            const username = row.username && (row.username.value as string);
            if (!webId || !username) continue;
            found.set(webId, found.has(webId) && found.get(webId) !== username ? null : username);
            if (row.deletedAt && row.deletedAt.value) deleted.set(webId, row.deletedAt.value);
          }
          for (const [webId, username] of found) {
            if (!username) continue;
            result[webId] = deleted.has(webId)
              ? { webId, username, deletedAt: deleted.get(webId) }
              : { webId, username };
          }
        }
        return result;
      }
    }
  },
  methods: {
    async storeItems(this: ApdmLocalWriteServiceThis, ctx: LocalWriteContext, params: StoreItemsParams) {
      const { dataset, items } = params;
      if (!isEnabled() || !this.settings.podProvider || !dataset) return { handled: false, reason: 'disabled' };
      const keys = [
        ...new Set(items.map(item => `${dataset}\n${item.resource && (item.resource.id || item.resource['@id'])}`))
      ].sort();
      const previous = keys.map(key => this.inFlight.get(key)).filter(Boolean) as Promise<unknown>[];
      let release: (value?: unknown) => void;
      const mine = new Promise(resolve => {
        release = resolve;
      });
      for (const key of keys) this.inFlight.set(key, mine);
      try {
        // Wait for every earlier write that shares a key; the probe then sees what they stored.
        await Promise.all(previous.map(promise => promise.catch(() => undefined)));
        return await this.storeItemsUnlocked(ctx, params);
      } finally {
        release!();
        for (const key of keys) if (this.inFlight.get(key) === mine) this.inFlight.delete(key);
      }
    },
    async storeItemsUnlocked(
      this: ApdmLocalWriteServiceThis,
      ctx: LocalWriteContext,
      { webId, dataset, items }: StoreItemsParams
    ): Promise<StoreOutcome> {
      const prepared = items.map(
        (item): PreparedItem => ({
          resource: item.resource,
          resourceUri: (item.resource.id || item.resource['@id']) as string,
          collectionUris: item.collectionUris || [],
          containerUris: item.containerUris || [],
          publicRead: item.publicRead === true
        })
      );
      const uris = new Set(prepared.map(item => item.resourceUri));
      if (uris.size !== prepared.length) return { handled: false, reason: 'duplicate-resource' };
      for (const item of prepared) {
        if (![item.resourceUri, webId, ...item.collectionUris, ...item.containerUris].every(isSafeIri)) {
          return { handled: false, reason: 'unsafe-iri' };
        }
        if (isTombstone(item.resource)) return { handled: false, reason: 'tombstone' };
        if (item.collectionUris.some(uri => getDatasetFromUri(uri) !== dataset)) {
          return { handled: false, reason: 'foreign-collection' };
        }
        if (!(await ctx.call('ldp.remote.isRemote', { resourceUri: item.resourceUri, dataset }))) {
          return { handled: false, reason: 'local-resource' };
        }
        for (const containerUri of item.containerUris) {
          if (await ctx.call('ldp.remote.isRemote', { resourceUri: containerUri })) {
            return { handled: false, reason: 'remote-container' };
          }
        }
      }
      const aclGraph = this.aclGraphName();
      const baseUrl = this.aclBaseUrl();
      if (!aclGraph || !baseUrl) return { handled: false, reason: 'no-webacl' };

      const rows = await ctx.call<SparqlRow[] | undefined>('triplestore.query', {
        query: buildProbeQueryMany(prepared),
        accept: MIME_TYPES.JSON,
        webId: 'system',
        dataset
      });
      const row = Array.isArray(rows) ? rows[0] : undefined;
      if (!row) return { handled: false, reason: 'probe-empty' };
      for (const [n, item] of prepared.entries()) {
        const prefix = n === 0 ? '' : `i${n}_`;
        if (bindingTrue(row, `${prefix}resource`)) return { handled: false, reason: 'already-stored' };
        if (item.collectionUris.some((_uri, index) => !bindingTrue(row, `${prefix}collection${index}`))) {
          return { handled: false, reason: 'missing-collection' };
        }
        if (item.containerUris.some((_uri, index) => !bindingTrue(row, `${prefix}container${index}`))) {
          return { handled: false, reason: 'missing-container' };
        }
      }

      const operations: string[] = [];
      for (const [n, item] of prepared.entries()) {
        // Same default context as ldp.remote.store adds when it is missing.
        if (!item.resource['@context']) {
          item.resource = { '@context': await ctx.call('jsonld.context.get'), ...item.resource };
        }
        operations.push(
          buildUpdate({
            rdf: relabelBlankNodes(await this.toNQuads(ctx, item.resource), n === 0 ? '' : `i${n}_`),
            aclTriples: readAuthorizationTriples(baseUrl as string, item.resourceUri, webId, item.publicRead),
            aclGraph,
            resourceUri: item.resourceUri,
            collectionUris: item.collectionUris,
            containerUris: item.containerUris
          })
        );
      }
      await ctx.call('triplestore.update', { query: operations.join(' ;\n'), webId: 'system', dataset });

      // Same events, payloads and order as collection.add, ldp.remote.store (+ WebACL middleware)
      // and ldp.container.attach, item by item.
      for (const { resource, resourceUri, collectionUris, containerUris, publicRead } of prepared) {
        for (const collectionUri of collectionUris) {
          await ctx.emit('activitypub.collection.added', { collectionUri, itemUri: resourceUri });
        }
        if (!ctx.meta.skipEmitEvent) {
          ctx.emit(
            'ldp.remote.stored',
            // apdmContainerUris lets the LDP cache skip its ldp:contains lookup for this new resource. It is
            // empty on purpose: the resource is new, so its only containers are containerUris, and the
            // ldp.container.attached events below invalidate each of them. Listing them here too made the
            // cache clean every container twice (two Redis round trips per item, about 6 ms per follower).
            {
              resourceUri,
              resource,
              dataset,
              mirrorGraph: false,
              keepInSync: false,
              webId,
              apdmContainerUris: []
            },
            { meta: { webId: null, dataset } }
          );
        }
        ctx.emit(
          'webacl.resource.created',
          { uri: resourceUri, created: true, isContainer: undefined },
          { meta: { webId: null, dataset: null } }
        );
        if (publicRead) {
          // What the webacl.resource.updated event of addRights does for the rights cache. The LDP cache
          // half of that event (invalidateResource, one ldp:contains query) is not needed: the resource
          // is new in this Pod, written in this update, so no read of it can be cached yet.
          if (this.broker.cacher) {
            try {
              await ctx.call('webacl.cache.invalidateResourceRights', { uri: resourceUri, specificUriOnly: true });
            } catch (error) {
              if (!error || (error as Error).name !== 'ServiceNotFoundError') throw error;
            }
          }
        }
        if (!ctx.meta.skipEmitEvent) {
          for (const containerUri of containerUris) {
            ctx.emit(
              'ldp.container.attached',
              { containerUri, resourceUri, webId, dataset: ctx.meta.dataset },
              { meta: { webId: null, dataset: null } }
            );
          }
        }
      }
      return { handled: true, resources: prepared.map(item => item.resource) };
    },
    aclGraphName(this: ApdmLocalWriteServiceThis) {
      const service = this.broker.getLocalService('webacl.resource') || this.broker.getLocalService('webacl');
      return service && service.settings && service.settings.graphName;
    },
    aclBaseUrl(this: ApdmLocalWriteServiceThis) {
      const service = this.broker.getLocalService('webacl.resource') || this.broker.getLocalService('webacl');
      return (service && service.settings && service.settings.baseUrl) || this.settings.baseUrl;
    },
    // The same resource goes to every follower of a post: convert it to N-Quads once.
    async toNQuads(this: ApdmLocalWriteServiceThis, ctx: LocalWriteContext, resource: Resource) {
      const key = JSON.stringify(resource);
      const cached = this.rdfCache.get(key);
      if (cached) return cached;
      const rdf = await ctx.call<string>('jsonld.parser.toRDF', {
        input: resource,
        options: { format: 'application/n-quads' }
      });
      this.rdfCache.set(key, rdf);
      if (this.rdfCache.size > RDF_CACHE_SIZE) this.rdfCache.delete(this.rdfCache.keys().next().value as string);
      return rdf;
    }
  }
};

// The schema also carries these, as the CommonJS module.exports did.
Object.assign(ApdmLocalWriteService, {
  ENV,
  isEnabled,
  readAuthorizationTriples,
  buildProbeQuery,
  buildUpdate,
  buildProbeQueryMany,
  relabelBlankNodes
});

export {
  ENV,
  isEnabled,
  readAuthorizationTriples,
  buildProbeQuery,
  buildUpdate,
  buildProbeQueryMany,
  relabelBlankNodes
};

// Moleculer's service loader reads the default export.
export default ApdmLocalWriteService;
