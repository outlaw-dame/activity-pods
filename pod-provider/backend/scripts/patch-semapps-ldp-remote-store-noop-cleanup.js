'use strict';

// SemApps LDP 1.1.4 ldp.remote.store always runs
//   DELETE WHERE { <resource> ?p ?o }            (one update)
//   triplestore.deleteOrphanBlankNodes          (dataset.exist + three whole-dataset DELETE scans)
// before inserting the resource, even when the resource has no triples in the target
// dataset/graph. Local ActivityPub delivery stores every new Activity once per recipient
// Pod, so a 1,000-follower post runs 3,000 whole-dataset orphan scans that cannot delete
// anything this call created.
//
// By default (opt out with APDM_REMOTE_STORE_SKIP_NOOP_CLEANUP=false), the patched action first asks
// whether the resource has any triple in the target dataset/graph. Only when it does are the
// DELETE and the orphan cleanup run, exactly as upstream. When it has none, the DELETE would
// remove nothing, so no blank node can become orphaned by this call; the upstream cleanup would
// only garbage-collect unrelated pre-existing orphans. Errors from the existence check fail open
// to the upstream path. Insert, ACL, events and return value are unchanged.
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const PACKAGE = '@semapps/ldp';
const VERSION = '1.1.4';
const MARKER = 'APDM_REMOTE_STORE_SKIP_NOOP_CLEANUP_V2';
const ENV = 'APDM_REMOTE_STORE_SKIP_NOOP_CLEANUP';

const BEFORE = `    // Delete the existing cached resource (if it exists)
    await ctx.call('triplestore.update', {
      query: \`
        DELETE
        WHERE { 
          \${graphName ? \`GRAPH <\${graphName}> {\` : ''}
            <\${resourceUri}> ?p1 ?o1 .
          \${graphName ? '}' : ''}
        }
      \`,
      webId: 'system',
      dataset
    });

    ctx.call('triplestore.deleteOrphanBlankNodes', {
      dataset,
      graphName
    });
`;

const AFTER = `    // ${MARKER}: skip the no-op DELETE and orphan scan when the resource has no triples here.
    let apdmResourceMayExist = true;
    if (process.env.${ENV} !== 'false') {
      try {
        apdmResourceMayExist =
          (await ctx.call('triplestore.query', {
            query: \`
              ASK
              WHERE {
                \${graphName ? \`GRAPH <\${graphName}> {\` : ''}
                  <\${resourceUri}> ?p1 ?o1 .
                \${graphName ? '}' : ''}
              }
            \`,
            accept: MIME_TYPES.JSON,
            webId: 'system',
            dataset
          })) !== false;
      } catch (e) {
        apdmResourceMayExist = true;
      }
    }

    if (apdmResourceMayExist) {
      // Delete the existing cached resource (if it exists)
      await ctx.call('triplestore.update', {
        query: \`
          DELETE
          WHERE { 
            \${graphName ? \`GRAPH <\${graphName}> {\` : ''}
              <\${resourceUri}> ?p1 ?o1 .
            \${graphName ? '}' : ''}
          }
        \`,
        webId: 'system',
        dataset
      });

      ctx.call('triplestore.deleteOrphanBlankNodes', {
        dataset,
        graphName
      });
    }
`;

function patchRemoteStore(source) {
  if (source.includes(MARKER)) {
    if (source.includes(BEFORE) || !source.includes(AFTER) || source.split(MARKER).length !== 2) {
      throw new Error('Pinned ldp.remote.store no-op cleanup patch drifted');
    }
    new vm.Script(source);
    return { source, changed: false };
  }
  if (
    source.split(BEFORE).length !== 2 ||
    !source.includes("const { MIME_TYPES } = require('@semapps/mime-types');") ||
    !source.includes("await ctx.call('triplestore.insert', {") ||
    !source.includes("'ldp.remote.stored'")
  ) {
    throw new Error('Pinned ldp.remote.store implementation changed; refusing patch');
  }
  const result = source.replace(BEFORE, AFTER);
  new vm.Script(result);
  return { source: result, changed: true };
}

function applyPatch() {
  let root = path.dirname(require.resolve(PACKAGE));
  while (root !== path.dirname(root)) {
    const manifest = path.join(root, 'package.json');
    if (fs.existsSync(manifest)) {
      const pkg = JSON.parse(fs.readFileSync(manifest, 'utf8'));
      if (pkg.name === PACKAGE) {
        if (pkg.version !== VERSION) throw new Error('Unexpected SemApps LDP version');
        const file = path.join(root, 'services', 'remote', 'actions', 'store.js');
        const original = fs.readFileSync(file, 'utf8');
        const result = patchRemoteStore(original);
        if (result.changed) fs.writeFileSync(file, result.source, 'utf8');
        process.stdout.write(
          `[APDM] ${result.changed ? 'patched' : 'verified'} ldp.remote.store no-op cleanup skip (default ON, ${ENV}=false opts out)\n`
        );
        return result;
      }
    }
    root = path.dirname(root);
  }
  throw new Error('Cannot locate pinned SemApps LDP');
}

if (require.main === module) applyPatch();
module.exports = { MARKER, ENV, BEFORE, AFTER, patchRemoteStore, applyPatch };
