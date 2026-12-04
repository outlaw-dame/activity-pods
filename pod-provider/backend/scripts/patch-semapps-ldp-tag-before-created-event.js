'use strict';

// SemApps LDP 1.1.4 adds dc:created, dc:modified and dc:creator to a new resource in
// DocumentTaggerMixin's 'ldp.resource.created' event handler, which nothing awaits. A post's activity
// and object are read for local delivery right after they are created, so whether followers' copies
// (and, when the read wins, other readers) see that metadata is a race; the fan-out profile's data
// check observed runs where one post's copies lacked it.
//
// With this patch (default ON, kill switch APDM_TAG_BEFORE_CREATED_EVENT=false) ldp.resource.create
// awaits ldp.tagCreatedResource with the same parameters before it emits 'ldp.resource.created', and
// flags the event so the mixin's handler does not tag the resource a second time. The triples written
// are the same; they are only in place before anyone is told the resource exists. If the tagging call
// fails, the error is logged and the event goes out unflagged, so the handler tags as before.
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const PACKAGE = '@semapps/ldp';
const VERSION = '1.1.4';
const MARKER = 'APDM_TAG_BEFORE_CREATED_EVENT_V1';
const ENV = 'APDM_TAG_BEFORE_CREATED_EVENT';

const CREATE_BEFORE = `    if (!ctx.meta.skipEmitEvent) {
      ctx.emit('ldp.resource.created', returnValues, { meta: { webId: null, dataset: null } });
    }

    return returnValues;
`;

const CREATE_AFTER = `    if (!ctx.meta.skipEmitEvent) {
      // ${MARKER}: tag the resource before announcing it, so readers never see it untagged.
      let apdmEventValues = returnValues;
      if (
        process.env.${ENV} !== 'false' &&
        typeof this.broker.getLocalService === 'function' &&
        this.broker.getLocalService('ldp') &&
        this.broker.getLocalService('ldp').actions &&
        typeof this.broker.getLocalService('ldp').actions.tagCreatedResource === 'function'
      ) {
        try {
          await ctx.call('ldp.tagCreatedResource', {
            resourceUri,
            newData,
            webId: ctx.meta.impersonatedUser || webId,
            dataset: ctx.meta.dataset
          });
          apdmEventValues = { ...returnValues, apdmTagged: true };
        } catch (e) {
          this.logger.warn(\`Tagging \${resourceUri} before its created event failed, the event handler will tag it: \${e.message}\`);
        }
      }
      ctx.emit('ldp.resource.created', apdmEventValues, { meta: { webId: null, dataset: null } });
    }

    return returnValues;
`;

const HANDLER_BEFORE = `    async 'ldp.resource.created'(ctx) {
      const { resourceUri, newData, webId, dataset } = ctx.params;
      this.actions.tagCreatedResource(`;

const HANDLER_AFTER = `    async 'ldp.resource.created'(ctx) {
      const { resourceUri, newData, webId, dataset } = ctx.params;
      if (ctx.params.apdmTagged === true) return; // ${MARKER}: already tagged by ldp.resource.create
      this.actions.tagCreatedResource(`;

function replaceOnce(source, before, after, label) {
  if (source.split(before).length !== 2) throw new Error(`Pinned ${label} changed; refusing patch`);
  const result = source.replace(before, () => after);
  new vm.Script(result);
  return result;
}

function patchFile(source, before, after, label) {
  if (source.includes(MARKER)) {
    if (source.includes(before) || !source.includes(after)) throw new Error(`Pinned ${label} patch drifted`);
    new vm.Script(source);
    return { source, changed: false };
  }
  return { source: replaceOnce(source, before, after, label), changed: true };
}

const patchCreate = source => patchFile(source, CREATE_BEFORE, CREATE_AFTER, 'ldp.resource.create');
const patchTagger = source => patchFile(source, HANDLER_BEFORE, HANDLER_AFTER, 'DocumentTaggerMixin created handler');

function applyPatch() {
  let root = path.dirname(require.resolve(PACKAGE));
  while (root !== path.dirname(root)) {
    const manifest = path.join(root, 'package.json');
    if (fs.existsSync(manifest)) {
      const pkg = JSON.parse(fs.readFileSync(manifest, 'utf8'));
      if (pkg.name === PACKAGE) {
        if (pkg.version !== VERSION) throw new Error('Unexpected SemApps LDP version');
        const targets = [
          [path.join(root, 'services', 'resource', 'actions', 'create.js'), patchCreate],
          [path.join(root, 'mixins', 'document-tagger.js'), patchTagger]
        ];
        const results = targets.map(([file, patch]) => ({ file, ...patch(fs.readFileSync(file, 'utf8')) }));
        // Write only after both files validated, so a refusal never leaves one half applied.
        for (const result of results) if (result.changed) fs.writeFileSync(result.file, result.source, 'utf8');
        process.stdout.write(
          `[APDM] ${results.some(r => r.changed) ? 'patched' : 'verified'} resource tagging before ldp.resource.created (default ON, ${ENV}=false opts out)\n`
        );
        return results;
      }
    }
    root = path.dirname(root);
  }
  throw new Error('Cannot locate pinned SemApps LDP');
}

if (require.main === module) applyPatch();
module.exports = {
  MARKER,
  ENV,
  CREATE_BEFORE,
  CREATE_AFTER,
  HANDLER_BEFORE,
  HANDLER_AFTER,
  patchCreate,
  patchTagger,
  applyPatch
};
