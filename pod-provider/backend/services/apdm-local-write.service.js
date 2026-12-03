'use strict';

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
const { MIME_TYPES } = require('@semapps/mime-types');
const { getDatasetFromUri } = require('@semapps/ldp');
const {
  getAclUriFromResourceUri,
  processRights,
  FULL_TYPE_URI,
  FULL_MODE_URI,
  FULL_ACCESSTO_URI,
  ACL_NS
} = require('@semapps/webacl/utils');

const ENV = 'APDM_COMBINED_LOCAL_WRITE';
const AS_ITEMS = 'https://www.w3.org/ns/activitystreams#items';
const LDP_CONTAINS = 'http://www.w3.org/ns/ldp#contains';
const LDP_CONTAINER = 'http://www.w3.org/ns/ldp#Container';
const AS_TOMBSTONE = 'https://www.w3.org/ns/activitystreams#Tombstone';
const RDF_CACHE_SIZE = 64;
const ACCOUNT_BATCH_SIZE = 500;

function isEnabled(env = process.env) {
  return env[ENV] !== 'false';
}

// Only IRIs that are safe to splice into a SPARQL query between angle brackets.
function isSafeIri(value) {
  return typeof value === 'string' && /^https?:\/\/[^\s<>"{}|\\^`]+$/u.test(value);
}

function resourceTypes(resource) {
  const types = resource.type || resource['@type'];
  return Array.isArray(types) ? types : types ? [types] : [];
}

function isTombstone(resource) {
  return resourceTypes(resource).some(type => type === 'Tombstone' || type === 'as:Tombstone' || type === AS_TOMBSTONE);
}

// Same statements as webacl.resource.addRights with newRights { user: { uri, read: true } }
// (processRights followed by generateNewAuthNode for each new authorization node).
function readAuthorizationTriples(baseUrl, resourceUri, webId) {
  const aclUri = `${getAclUriFromResourceUri(baseUrl, resourceUri)}#`;
  const rights = processRights({ user: { uri: webId, read: true } }, aclUri);
  const seen = new Set();
  let triples = '';
  for (const right of rights) {
    if (!seen.has(right.auth)) {
      const [authResource, mode] = right.auth.split('#');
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

function buildProbeQuery(resourceUri, collectionUris, containerUris) {
  const binds = [`BIND(EXISTS { <${resourceUri}> ?rp ?ro } AS ?resource)`];
  collectionUris.forEach((uri, index) =>
    binds.push(`BIND(EXISTS { <${uri}> ?c${index}p ?c${index}o } AS ?collection${index})`)
  );
  containerUris.forEach((uri, index) => {
    const bare = uri.replace(/\/+$/u, '');
    binds.push(
      `BIND(EXISTS { ?k${index} a <${LDP_CONTAINER}> . FILTER(?k${index} IN (<${bare}>, <${bare}/>)) } AS ?container${index})`
    );
  });
  return `SELECT * WHERE {\n  ${binds.join('\n  ')}\n}`;
}

function bindingTrue(row, name) {
  const term = row && row[name];
  return Boolean(term) && (term.value === true || term.value === 'true');
}

function buildUpdate({ rdf, aclTriples, aclGraph, resourceUri, collectionUris, containerUris }) {
  const operations = [`INSERT DATA { ${rdf} }`];
  for (const collectionUri of collectionUris)
    operations.push(`INSERT DATA { <${collectionUri}> <${AS_ITEMS}> <${resourceUri}> }`);
  for (const containerUri of containerUris)
    operations.push(`INSERT DATA { <${containerUri}> <${LDP_CONTAINS}> <${resourceUri}> }`);
  operations.push(`INSERT DATA { GRAPH <${aclGraph}> { ${aclTriples} } }`);
  return operations.join(' ;\n');
}

module.exports = {
  name: 'apdm.local-write',
  settings: {
    baseUrl: null,
    podProvider: true
  },
  created() {
    this.rdfCache = new Map();
  },
  actions: {
    storeAndLink: {
      visibility: 'public',
      params: {
        resource: { type: 'object' },
        webId: { type: 'string' },
        dataset: { type: 'string' },
        collectionUris: { type: 'array', items: 'string', default: [] },
        containerUris: { type: 'array', items: 'string', default: [] }
      },
      async handler(ctx) {
        let { resource } = ctx.params;
        const { webId, dataset, collectionUris, containerUris } = ctx.params;
        const resourceUri = resource.id || resource['@id'];

        if (!isEnabled() || !this.settings.podProvider || !dataset) return { handled: false, reason: 'disabled' };
        if (![resourceUri, webId, ...collectionUris, ...containerUris].every(isSafeIri)) {
          return { handled: false, reason: 'unsafe-iri' };
        }
        if (isTombstone(resource)) return { handled: false, reason: 'tombstone' };
        if (collectionUris.some(uri => getDatasetFromUri(uri) !== dataset)) {
          return { handled: false, reason: 'foreign-collection' };
        }
        if (!(await ctx.call('ldp.remote.isRemote', { resourceUri, dataset })))
          return { handled: false, reason: 'local-resource' };
        for (const containerUri of containerUris) {
          if (await ctx.call('ldp.remote.isRemote', { resourceUri: containerUri })) {
            return { handled: false, reason: 'remote-container' };
          }
        }
        const aclGraph = this.aclGraphName();
        const baseUrl = this.aclBaseUrl();
        if (!aclGraph || !baseUrl) return { handled: false, reason: 'no-webacl' };

        const rows = await ctx.call('triplestore.query', {
          query: buildProbeQuery(resourceUri, collectionUris, containerUris),
          accept: MIME_TYPES.JSON,
          webId: 'system',
          dataset
        });
        const row = Array.isArray(rows) ? rows[0] : undefined;
        if (!row) return { handled: false, reason: 'probe-empty' };
        if (bindingTrue(row, 'resource')) return { handled: false, reason: 'already-stored' };
        if (collectionUris.some((_uri, index) => !bindingTrue(row, `collection${index}`))) {
          return { handled: false, reason: 'missing-collection' };
        }
        if (containerUris.some((_uri, index) => !bindingTrue(row, `container${index}`))) {
          return { handled: false, reason: 'missing-container' };
        }

        // Same default context as ldp.remote.store adds when it is missing.
        if (!resource['@context']) resource = { '@context': await ctx.call('jsonld.context.get'), ...resource };
        const rdf = await this.toNQuads(ctx, resource);

        await ctx.call('triplestore.update', {
          query: buildUpdate({
            rdf,
            aclTriples: readAuthorizationTriples(baseUrl, resourceUri, webId),
            aclGraph,
            resourceUri,
            collectionUris,
            containerUris
          }),
          webId: 'system',
          dataset
        });

        // Same events, payloads and order as collection.add, ldp.remote.store (+ WebACL middleware)
        // and ldp.container.attach.
        for (const collectionUri of collectionUris) {
          await ctx.emit('activitypub.collection.added', { collectionUri, itemUri: resourceUri });
        }
        if (!ctx.meta.skipEmitEvent) {
          ctx.emit(
            'ldp.remote.stored',
            // apdmContainerUris lets the LDP cache skip its ldp:contains lookup for this new resource:
            // these are exactly the containers it was just attached to.
            {
              resourceUri,
              resource,
              dataset,
              mirrorGraph: false,
              keepInSync: false,
              webId,
              apdmContainerUris: containerUris
            },
            { meta: { webId: null, dataset } }
          );
        }
        ctx.emit(
          'webacl.resource.created',
          { uri: resourceUri, created: true, isContainer: undefined },
          { meta: { webId: null, dataset: null } }
        );
        if (!ctx.meta.skipEmitEvent) {
          for (const containerUri of containerUris) {
            ctx.emit(
              'ldp.container.attached',
              { containerUri, resourceUri, webId, dataset: ctx.meta.dataset },
              { meta: { webId: null, dataset: null } }
            );
          }
        }

        return { handled: true, resource };
      }
    },
    // One query for the accounts of all local recipients of a post, instead of one
    // auth.account.findByWebId per recipient. Same match as TripleStoreAdapter.find({ query: { webId } })
    // (no tombstone filter, like findByWebId). A webId with no account or several accounts is left
    // out, so the caller falls back to findByWebId for it.
    findAccountsByWebIds: {
      visibility: 'public',
      params: { webIds: { type: 'array', items: 'string' } },
      async handler(ctx) {
        const result = {};
        const accountService = this.broker.getLocalService('auth.account');
        const adapter = accountService && accountService.adapter;
        if (!isEnabled() || !adapter || !adapter.dataset || !adapter.ontology || !adapter.type) return result;
        const webIds = [...new Set(ctx.params.webIds)].filter(isSafeIri);
        for (let start = 0; start < webIds.length; start += ACCOUNT_BATCH_SIZE) {
          const chunk = webIds.slice(start, start + ACCOUNT_BATCH_SIZE);
          const rows = await ctx.call('triplestore.query', {
            query: `SELECT ?webId ?username WHERE {
              ?s a <${adapter.ontology}${adapter.type}> .
              ?s <${adapter.ontology}webId> ?webId .
              ?s <${adapter.ontology}username> ?username .
              VALUES ?webId { ${chunk.map(webId => JSON.stringify(webId)).join(' ')} }
            }`,
            accept: MIME_TYPES.JSON,
            dataset: adapter.dataset,
            webId: 'system'
          });
          const found = new Map();
          for (const row of rows || []) {
            const webId = row.webId && row.webId.value;
            const username = row.username && row.username.value;
            if (!webId || !username) continue;
            found.set(webId, found.has(webId) && found.get(webId) !== username ? null : username);
          }
          for (const [webId, username] of found) if (username) result[webId] = { webId, username };
        }
        return result;
      }
    }
  },
  methods: {
    aclGraphName() {
      const service = this.broker.getLocalService('webacl.resource') || this.broker.getLocalService('webacl');
      return service && service.settings && service.settings.graphName;
    },
    aclBaseUrl() {
      const service = this.broker.getLocalService('webacl.resource') || this.broker.getLocalService('webacl');
      return (service && service.settings && service.settings.baseUrl) || this.settings.baseUrl;
    },
    // The same resource goes to every follower of a post: convert it to N-Quads once.
    async toNQuads(ctx, resource) {
      const key = JSON.stringify(resource);
      const cached = this.rdfCache.get(key);
      if (cached) return cached;
      const rdf = await ctx.call('jsonld.parser.toRDF', {
        input: resource,
        options: { format: 'application/n-quads' }
      });
      this.rdfCache.set(key, rdf);
      if (this.rdfCache.size > RDF_CACHE_SIZE) this.rdfCache.delete(this.rdfCache.keys().next().value);
      return rdf;
    }
  }
};

module.exports.ENV = ENV;
module.exports.isEnabled = isEnabled;
module.exports.readAuthorizationTriples = readAuthorizationTriples;
module.exports.buildProbeQuery = buildProbeQuery;
module.exports.buildUpdate = buildUpdate;
