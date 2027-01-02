'use strict';

// SemApps LDP 1.1.4 (still so in 1.3.6) adds dc:created, dc:modified and dc:creator to a new resource in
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
// Re-anchored for @semapps/ldp 1.3.6 compiled ESM (dist/services/resource/actions/create.js and
// dist/mixins/document-tagger.js): 1.3.6 still fires tagCreatedResource un-awaited from the
// 'ldp.resource.created' handler, so the race is unchanged.

import type { SemappsDistPatch } from './lib/semapps-dist-patch-types.ts';

const fs: typeof import('fs') = require('fs');
const { SEMAPPS_VERSION, assertModuleSyntax, countOccurrences, locatePinnedFile, writeIfChanged } =
  require('./lib/semapps-dist-patch.ts') as SemappsDistPatch;

const LABEL = '[APDM]';
const PACKAGE = '@semapps/ldp';
const VERSION = SEMAPPS_VERSION;
const MARKER = 'APDM_TAG_BEFORE_CREATED_EVENT_V1';
const ENV = 'APDM_TAG_BEFORE_CREATED_EVENT';
const CREATE_PATH = 'services/resource/actions/create.js';
const TAGGER_PATH = 'mixins/document-tagger.js';

const CREATE_BEFORE = `        if (!ctx.meta.skipEmitEvent) {
            ctx.emit('ldp.resource.created', returnValues, { meta: { webId: null, dataset: null } });
        }
        return returnValues;
`;

const CREATE_AFTER = `        if (!ctx.meta.skipEmitEvent) {
            // ${MARKER}: tag the resource before announcing it, so readers never see it untagged.
            let apdmEventValues = returnValues;
            if (process.env.${ENV} !== 'false' &&
                typeof this.broker.getLocalService === 'function' &&
                this.broker.getLocalService('ldp') &&
                this.broker.getLocalService('ldp').actions &&
                typeof this.broker.getLocalService('ldp').actions.tagCreatedResource === 'function') {
                try {
                    await ctx.call('ldp.tagCreatedResource', {
                        resourceUri,
                        newData,
                        webId: ctx.meta.impersonatedUser || webId,
                        dataset: ctx.meta.dataset
                    });
                    apdmEventValues = { ...returnValues, apdmTagged: true };
                }
                catch (e) {
                    this.logger.warn(\`Tagging \${resourceUri} before its created event failed, the event handler will tag it: \${e.message}\`);
                }
            }
            ctx.emit('ldp.resource.created', apdmEventValues, { meta: { webId: null, dataset: null } });
        }
        return returnValues;
`;

const HANDLER_BEFORE = `        'ldp.resource.created': {
            async handler(ctx) {
                const { resourceUri, newData, webId, dataset } = ctx.params;
                this.actions.tagCreatedResource(`;

const HANDLER_AFTER = `        'ldp.resource.created': {
            async handler(ctx) {
                const { resourceUri, newData, webId, dataset } = ctx.params;
                if (ctx.params.apdmTagged === true)
                    return; // ${MARKER}: already tagged by ldp.resource.create
                this.actions.tagCreatedResource(`;

function patchFile(source: string, before: string, after: string, label: string) {
  if (source.includes(MARKER)) {
    if (source.includes(before) || countOccurrences(source, after) !== 1 || countOccurrences(source, MARKER) !== 1) {
      throw new Error(`Pinned ${label} patch drifted`);
    }
    assertModuleSyntax(source, `${LABEL} ${label}`);
    return { source, changed: false };
  }
  if (countOccurrences(source, before) !== 1) throw new Error(`Pinned ${label} changed; refusing patch`);
  const result = source.replace(before, () => after);
  assertModuleSyntax(result, `${LABEL} ${label}`);
  return { source: result, changed: true };
}

const patchCreate = (source: string) => patchFile(source, CREATE_BEFORE, CREATE_AFTER, 'ldp.resource.create');
const patchTagger = (source: string) =>
  patchFile(source, HANDLER_BEFORE, HANDLER_AFTER, 'DocumentTaggerMixin created handler');

function applyPatch() {
  const targets: [string, (source: string) => { source: string; changed: boolean }][] = [
    [locatePinnedFile(PACKAGE, CREATE_PATH, { label: LABEL }).file, patchCreate],
    [locatePinnedFile(PACKAGE, TAGGER_PATH, { label: LABEL }).file, patchTagger]
  ];
  const results = targets.map(([file, patch]) => {
    const original = fs.readFileSync(file, 'utf8');
    return { file, original, ...patch(original) };
  });
  // Write only after both files validated, so a refusal never leaves one half applied.
  for (const result of results) writeIfChanged(result.file, result.original, result.source);
  process.stdout.write(
    `${LABEL} ${results.some(r => r.changed) ? 'patched' : 'verified'} resource tagging before ldp.resource.created (default ON, ${ENV}=false opts out)\n`
  );
  // eslint-disable-next-line @typescript-eslint/no-unused-vars -- the original text is not returned
  return results.map(({ original, ...rest }) => rest);
}

if (require.main === module) applyPatch();
module.exports = {
  PACKAGE,
  VERSION,
  MARKER,
  ENV,
  CREATE_PATH,
  TAGGER_PATH,
  CREATE_BEFORE,
  CREATE_AFTER,
  HANDLER_BEFORE,
  HANDLER_AFTER,
  patchCreate,
  patchTagger,
  applyPatch
};
