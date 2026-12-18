'use strict';

// One write per new item (write cut 2).
//
// SemApps 1.3.6 stores a new resource posted to a container (a post, its activity, a like, a follow)
// with four separate SPARQL writes, in this order:
//   1. ldp.container.post   INSERT DATA <container> ldp:contains <resource>
//   2. WebACL middleware    webacl.resource.addRights { newRights } (INSERT DATA in the ACL graph)
//   3. ldp.resource.create  INSERT { the resource's triples } WHERE { blank node binds }
//   4. ldp.resource.create  ldp.tagCreatedResource (dc:created, dc:modified, dc:creator), awaited since
//                           APDM_TAG_BEFORE_CREATED_EVENT_V1
//
// With this patch (default ON, kill switch APDM_ONE_WRITE_PER_ITEM=false), when the write runs with
// system rights anyway (the Pod's owner or 'system' writing in a Pod provider, where the WebACL
// triplestore middleware already turns the owner into 'system'), the four go to the store as ONE SPARQL
// update request, applied atomically, with the same statements:
//   - addRights builds its statements as before but hands them back instead of writing them
//     (apdmDeferWrite), and the middleware keeps them on the create call's own context (ctx.locals);
//   - ldp.container.post passes the container to ldp.resource.create (apdmContainerUri) instead of
//     linking first, when the resource is created by ldp.resource.create itself;
//   - ldp.resource.create sends rights, container link, tags and resource as one update, then emits
//     webacl.resource.created (which upstream emits right after the rights write). The tags being in
//     place before the resource is read back, the awaited ldp.tagCreatedResource finds nothing to add.
// In every other case (another writer, no Pod provider, a file, a container, a controlled create action,
// the kill switch) the upstream writes run unchanged; ldp.resource.create then links the container
// itself before inserting the resource, so the link still lands before the resource, as upstream.
// Side effect worth having: a resource is never linked from its container before it exists (the race
// upstream's own comment in container post describes).
const fs = require('fs');
const {
  SEMAPPS_VERSION,
  assertModuleSyntax,
  countOccurrences,
  locatePinnedFile,
  writeIfChanged
} = require('./lib/semapps-dist-patch');

const LABEL = '[APDM]';
const VERSION = SEMAPPS_VERSION;
const MARKER = 'APDM_ONE_WRITE_PER_ITEM_V1';
const ENV = 'APDM_ONE_WRITE_PER_ITEM';
const LDP = '@semapps/ldp';
const WEBACL = '@semapps/webacl';
const CREATE_PATH = 'services/resource/actions/create.js';
const POST_PATH = 'services/container/actions/post.js';
const MIDDLEWARE_PATH = 'middlewares/webacl.js';
const ADD_RIGHTS_PATH = 'services/resource/actions/addRights.js';

// ---- addRights: hand the newRights statements back instead of writing them ----
const ADD_RIGHTS_BEFORE = `        await ctx.call('triplestore.insert', {
            resource: addRequest,
            webId: 'system',
            graphName: this.settings.graphName
        });
        if (newRights) {`;
const ADD_RIGHTS_AFTER = `        // ${MARKER}: ldp.resource.create writes these statements in its own update
        if (newRights && ctx.params.apdmDeferWrite === true) {
            return {
                uri: resourceUri,
                created: true,
                isContainer,
                apdmDeferred: { graphName: this.settings.graphName, insert: addRequest }
            };
        }
        await ctx.call('triplestore.insert', {
            resource: addRequest,
            webId: 'system',
            graphName: this.settings.graphName
        });
        if (newRights) {`;

// ---- WebACL middleware: defer the new resource's rights when the write runs as system anyway ----
const MIDDLEWARE_BEFORE = `                        // We must add the permissions before inserting the resource
                        await addRightsToNewResource(ctx, resourceUri, webId);
                        break;`;
const MIDDLEWARE_AFTER = `                        // ${MARKER}: when the resource's own write runs with system rights anyway (the Pod's
                        // owner or 'system', see the triplestore actions below), ldp.resource.create writes
                        // these rights in the same update as the resource.
                        if (process.env.${ENV} !== 'false' &&
                            podProvider &&
                            ctx.locals &&
                            typeof ctx.meta.dataset === 'string' &&
                            ctx.meta.dataset &&
                            (webId === 'system' || urlJoin(baseUrl, ctx.meta.dataset) === webId)) {
                            const { newResourcesPermissions } = await ctx.call('ldp.registry.getByUri', { resourceUri });
                            const newRights = typeof newResourcesPermissions === 'function'
                                ? newResourcesPermissions(webId, ctx)
                                : newResourcesPermissions;
                            const apdmResult = await ctx.call('webacl.resource.addRights', {
                                webId: 'system',
                                resourceUri,
                                newRights,
                                apdmDeferWrite: true
                            }, {
                                meta: {
                                    skipObjectsWatcher: true
                                }
                            });
                            if (apdmResult && apdmResult.apdmDeferred) {
                                const { apdmDeferred, ...created } = apdmResult;
                                ctx.locals.apdmOneWrite = { ...apdmDeferred, created };
                            }
                            break;
                        }
                        // We must add the permissions before inserting the resource
                        await addRightsToNewResource(ctx, resourceUri, webId);
                        break;`;

// ---- ldp.container.post: let ldp.resource.create link the container ----
const POST_INSERT_BEFORE = `        await ctx.call('triplestore.insert', {
            resource: \`<\${containerUri}> <http://www.w3.org/ns/ldp#contains> <\${resourceUri}>\`,
            webId
        });`;
const POST_INSERT_AFTER = `        // ${MARKER}: for a resource that ldp.resource.create itself creates, it links the container
        // (in the same update as the resource when it can, otherwise just before inserting it).
        const apdmLinkInCreate = !file &&
            !isContainer &&
            process.env.${ENV} !== 'false' &&
            !((await ctx.call('ldp.registry.getByUri', { containerUri })).controlledActions || {}).create;
        if (!apdmLinkInCreate) {
            await ctx.call('triplestore.insert', {
                resource: \`<\${containerUri}> <http://www.w3.org/ns/ldp#contains> <\${resourceUri}>\`,
                webId
            });
        }`;
const POST_CREATE_BEFORE = `                await ctx.call(controlledActions.create || 'ldp.resource.create', {
                    resource: {
                        '@id': resourceUri,
                        ...resource
                    },
                    contentType,
                    webId
                });`;
const POST_CREATE_AFTER = `                await ctx.call(controlledActions.create || 'ldp.resource.create', {
                    resource: {
                        '@id': resourceUri,
                        ...resource
                    },
                    contentType,
                    webId,
                    ...(apdmLinkInCreate && !controlledActions.create ? { apdmContainerUri: containerUri } : {})
                });`;

// ---- ldp.resource.create: one update for rights, container link, tags and resource ----
const CREATE_UPDATE_BEFORE = `        await ctx.call('triplestore.update', {
            query,
            webId
        });`;
const CREATE_UPDATE_AFTER = `        // ${MARKER}: rights (deferred by the WebACL middleware), container link, tags and resource in one update
        const apdmOneWrite = ctx.locals && ctx.locals.apdmOneWrite;
        const apdmContainerUri = typeof ctx.params.apdmContainerUri === 'string' && /^https?:\\/\\/[^\\s<>"{}|\\\\^\`]+$/u.test(ctx.params.apdmContainerUri)
            ? ctx.params.apdmContainerUri
            : null;
        let apdmTagValues = null;
        if (apdmOneWrite) {
            ctx.locals.apdmOneWrite = null;
            const operations = [];
            if (apdmOneWrite.insert)
                operations.push(\`INSERT DATA { GRAPH <\${apdmOneWrite.graphName}> { \${apdmOneWrite.insert} } }\`);
            if (apdmContainerUri)
                operations.push(\`INSERT DATA { <\${apdmContainerUri}> <http://www.w3.org/ns/ldp#contains> <\${resourceUri}> }\`);
            const apdmLdp = typeof this.broker.getLocalService === 'function' ? this.broker.getLocalService('ldp') : null;
            const apdmPredicates = apdmLdp && apdmLdp.settings && apdmLdp.settings.documentPredicates;
            if (!ctx.meta.skipEmitEvent &&
                process.env.APDM_TAG_BEFORE_CREATED_EVENT !== 'false' &&
                apdmPredicates &&
                apdmLdp.actions &&
                typeof apdmLdp.actions.tagCreatedResource === 'function') {
                const apdmHas = predicate => newTriples.some(triple => triple.subject.termType === 'NamedNode' &&
                    triple.subject.value === resourceUri &&
                    triple.predicate.value === predicate);
                const apdmNow = new Date().toISOString();
                const apdmTagWebId = ctx.meta.impersonatedUser || webId;
                const apdmTags = [];
                apdmTagValues = {};
                if (!apdmHas(apdmPredicates.created)) {
                    apdmTags.push(\`<\${resourceUri}> <\${apdmPredicates.created}> "\${apdmNow}"^^<http://www.w3.org/2001/XMLSchema#dateTime> .\`);
                    apdmTagValues['dc:created'] = apdmNow;
                }
                if (!apdmHas(apdmPredicates.updated)) {
                    apdmTags.push(\`<\${resourceUri}> <\${apdmPredicates.updated}> "\${apdmNow}"^^<http://www.w3.org/2001/XMLSchema#dateTime> .\`);
                    apdmTagValues['dc:modified'] = apdmNow;
                }
                if (!apdmHas(apdmPredicates.creator) && apdmTagWebId && apdmTagWebId.startsWith('http')) {
                    apdmTags.push(\`<\${resourceUri}> <\${apdmPredicates.creator}> <\${apdmTagWebId}> .\`);
                    apdmTagValues['dc:creator'] = apdmTagWebId;
                }
                if (apdmTags.length > 0)
                    operations.push(\`INSERT DATA { \${apdmTags.join('\\n')} }\`);
            }
            operations.push(query);
            await ctx.call('triplestore.update', {
                query: operations.join(' ;\\n'),
                webId
            });
            ctx.emit('webacl.resource.created', apdmOneWrite.created, { meta: { webId: null, dataset: null } });
        }
        else {
            if (apdmContainerUri) {
                await ctx.call('triplestore.insert', {
                    resource: \`<\${apdmContainerUri}> <http://www.w3.org/ns/ldp#contains> <\${resourceUri}>\`,
                    webId
                });
            }
            await ctx.call('triplestore.update', {
                query,
                webId
            });
        }`;
const CREATE_RETURN_BEFORE = `        const returnValues = {
            resourceUri,
            newData,`;
const CREATE_RETURN_AFTER = `        // ${MARKER}: the tags went in with the one update, before the read above, so newData already has
        // them and the awaited ldp.tagCreatedResource (tag-before-created patch) writes nothing more.
        // Should the read have returned them under other keys, fill the keys the tagger checks.
        if (apdmTagValues && newData && typeof newData === 'object') {
            for (const [apdmKey, apdmValue] of Object.entries(apdmTagValues))
                if (!newData[apdmKey])
                    newData[apdmKey] = apdmValue;
        }
        const returnValues = {
            resourceUri,
            newData,`;

function patchSource(source, replacements, label) {
  if (source.includes(MARKER)) {
    // An AFTER text may contain its BEFORE text (the patch wraps it), so compare counts, not presence.
    const drifted =
      replacements.some(
        ([before, after]) =>
          countOccurrences(source, after) !== 1 || countOccurrences(source, before) !== countOccurrences(after, before)
      ) ||
      countOccurrences(source, MARKER) !==
        replacements.reduce((total, [, after]) => total + countOccurrences(after, MARKER), 0);
    if (drifted) throw new Error(`Pinned ${label} patch drifted`);
    assertModuleSyntax(source, `${LABEL} ${label}`);
    return { source, changed: false };
  }
  let result = source;
  for (const [before, after] of replacements) {
    if (countOccurrences(result, before) !== 1) throw new Error(`Pinned ${label} changed; refusing patch`);
    result = result.replace(before, () => after);
  }
  assertModuleSyntax(result, `${LABEL} ${label}`);
  return { source: result, changed: true };
}

const patchAddRights = source => patchSource(source, [[ADD_RIGHTS_BEFORE, ADD_RIGHTS_AFTER]], 'webacl addRights');
const patchMiddleware = source => patchSource(source, [[MIDDLEWARE_BEFORE, MIDDLEWARE_AFTER]], 'WebACL middleware');
const patchPost = source =>
  patchSource(
    source,
    [
      [POST_INSERT_BEFORE, POST_INSERT_AFTER],
      [POST_CREATE_BEFORE, POST_CREATE_AFTER]
    ],
    'ldp.container.post'
  );
const patchCreate = source =>
  patchSource(
    source,
    [
      [CREATE_UPDATE_BEFORE, CREATE_UPDATE_AFTER],
      [CREATE_RETURN_BEFORE, CREATE_RETURN_AFTER]
    ],
    'ldp.resource.create'
  );

function applyPatch() {
  const targets = [
    [locatePinnedFile(WEBACL, ADD_RIGHTS_PATH, { label: LABEL }).file, patchAddRights],
    [locatePinnedFile(WEBACL, MIDDLEWARE_PATH, { label: LABEL }).file, patchMiddleware],
    [locatePinnedFile(LDP, POST_PATH, { label: LABEL }).file, patchPost],
    [locatePinnedFile(LDP, CREATE_PATH, { label: LABEL }).file, patchCreate]
  ];
  const results = targets.map(([file, patch]) => {
    const original = fs.readFileSync(file, 'utf8');
    return { file, original, ...patch(original) };
  });
  // Write only after every file validated, so a refusal never leaves the patch half applied.
  for (const result of results) writeIfChanged(result.file, result.original, result.source);
  process.stdout.write(
    `${LABEL} ${results.some(r => r.changed) ? 'patched' : 'verified'} one write per new item (default ON, ${ENV}=false opts out)\n`
  );
  return results.map(({ original, ...rest }) => rest);
}

if (require.main === module) applyPatch();
module.exports = {
  VERSION,
  MARKER,
  ENV,
  LDP,
  WEBACL,
  CREATE_PATH,
  POST_PATH,
  MIDDLEWARE_PATH,
  ADD_RIGHTS_PATH,
  ADD_RIGHTS_BEFORE,
  ADD_RIGHTS_AFTER,
  MIDDLEWARE_BEFORE,
  MIDDLEWARE_AFTER,
  POST_INSERT_BEFORE,
  POST_INSERT_AFTER,
  POST_CREATE_BEFORE,
  POST_CREATE_AFTER,
  CREATE_UPDATE_BEFORE,
  CREATE_UPDATE_AFTER,
  CREATE_RETURN_BEFORE,
  CREATE_RETURN_AFTER,
  patchAddRights,
  patchMiddleware,
  patchPost,
  patchCreate,
  applyPatch
};
