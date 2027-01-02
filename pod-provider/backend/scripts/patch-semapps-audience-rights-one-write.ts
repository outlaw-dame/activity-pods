'use strict';

// Audience rights in the activity's own write (write cut 3).
//
// After write cut 2 (patch-semapps-one-write-per-item.ts) a new activity in a Pod takes two writes: its
// container link, then one update with its rights, tags and triples. Its outbox side effects then give
// its audience read access with webacl.resource.addRights, once for the activity and, for a Create or
// Update, once more for its object: an ASK, a SELECT and an INSERT each.
//
// With this patch (default ON, kill switch APDM_AUDIENCE_RIGHTS_ONE_WRITE=false):
//   - the WebACL middleware asks apdm.audience-rights.forNewActivity for those statements while the
//     activity is being created, and adds them to the update ldp.resource.create sends anyway; once
//     the create succeeded it emits webacl.resource.updated for each resource, as addRights does;
//   - setRightsHandler asks apdm.audience-rights.apply, which checks with one ASK that the statements
//     are in place and otherwise writes the missing ones in ONE insert for both resources.
// When the service is missing or the switch is off, both run the upstream code unchanged. See
// services/apdm-audience-rights.service.mts for the statements, and the one upstream bug it fixes (a
// non-public object never got read access for its audience).
//
// Must run after patch-semapps-one-write-per-item.ts: the middleware anchor is that patch's output.

import type { SemappsDistPatch } from './lib/semapps-dist-patch-types.ts';

const fs: typeof import('fs') = require('fs');
const { assertModuleSyntax, countOccurrences, locatePinnedFile, writeIfChanged } =
  require('./lib/semapps-dist-patch.ts') as SemappsDistPatch;

const LABEL = '[APDM]';
const MARKER = 'APDM_AUDIENCE_RIGHTS_ONE_WRITE_V1';
const ENV = 'APDM_AUDIENCE_RIGHTS_ONE_WRITE';
const ACTIVITYPUB = '@semapps/activitypub';
const WEBACL = '@semapps/webacl';
const SET_RIGHTS_PATH = 'services/activitypub/subservices/activity-handlers/setRightsHandler.js';
const MIDDLEWARE_PATH = 'middlewares/webacl.js';

// ---- setRightsHandler: one ASK, and at most one insert for the activity and its object ----
const SET_RIGHTS_BEFORE = `    async onEmit(ctx, activity) {
        const activityUri = getId(activity);`;
const SET_RIGHTS_AFTER = `    async onEmit(ctx, activity) {
        // ${MARKER}: the same rights, checked with one ASK and written (when missing) in one insert
        // @ts-expect-error TS(2339): Property 'settings' does not exist on type '{ matc... Remove this comment to see the full error message
        if (process.env.${ENV} !== 'false' && this.settings.podProvider) {
            try {
                const apdmResult = await ctx.call('apdm.audience-rights.apply', { activity });
                if (apdmResult && apdmResult.handled)
                    return;
            }
            catch (e) {
                // @ts-expect-error TS(18046): 'e' is of type 'unknown'.
                if (!e || e.name !== 'ServiceNotFoundError')
                    throw e;
            }
        }
        const activityUri = getId(activity);`;

// ---- WebACL middleware: the audience's rights go in the new activity's own update ----
// Write cut 2 (APDM_ONE_WRITE_PER_ITEM_V1) left the new resource's own rights on ctx.locals.apdmOneWrite
// for ldp.resource.create to write in its one update; just before the create runs, an activity of the
// Pod's owner adds its audience's read rights (and its object's) to them.
const MIDDLEWARE_DEFER_BEFORE = `                /*
                 * ACTION CALL
                 */
                try {
                    actionReturnValue = await next(ctx);`;
const MIDDLEWARE_DEFER_AFTER = `                // ${MARKER}: the audience's read rights go in the new activity's own update, not in its
                // outbox side effects (setRightsHandler then finds them in place).
                if (action.name === 'ldp.resource.create' &&
                    process.env.${ENV} !== 'false' &&
                    ctx.locals &&
                    ctx.locals.apdmOneWrite &&
                    typeof ctx.meta.dataset === 'string' &&
                    ctx.meta.dataset) {
                    try {
                        const apdmAudience = await ctx.call('apdm.audience-rights.forNewActivity', {
                            resource: ctx.params.resource,
                            ownerWebId: urlJoin(baseUrl, ctx.meta.dataset)
                        });
                        if (apdmAudience &&
                            apdmAudience.insert &&
                            apdmAudience.graphName === ctx.locals.apdmOneWrite.graphName) {
                            ctx.locals.apdmOneWrite.insert = (ctx.locals.apdmOneWrite.insert || '') + apdmAudience.insert;
                            ctx.locals.apdmAudienceUpdated = apdmAudience.targets;
                        }
                    }
                    catch (e) {
                        // The outbox side effects write them instead (setRightsHandler).
                        if (!e || e.name !== 'ServiceNotFoundError')
                            ctx.broker.logger.warn(\`[APDM] audience rights not written with the new resource: \${e && e.message}\`);
                    }
                }
                /*
                 * ACTION CALL
                 */
                try {
                    actionReturnValue = await next(ctx);`;
const MIDDLEWARE_AFTER_HOOKS_BEFORE = `                /*
                 * AFTER HOOKS
                 */
                switch (action.name) {
                    case 'ldp.resource.delete':`;
const MIDDLEWARE_AFTER_HOOKS_AFTER = `                /*
                 * AFTER HOOKS
                 */
                // ${MARKER}: what addRights emits for each resource whose rights went in the create's update
                if (action.name === 'ldp.resource.create' && ctx.locals && Array.isArray(ctx.locals.apdmAudienceUpdated)) {
                    const apdmTargets = ctx.locals.apdmAudienceUpdated;
                    ctx.locals.apdmAudienceUpdated = null;
                    for (const apdmTarget of apdmTargets) {
                        ctx.emit('webacl.resource.updated', {
                            uri: apdmTarget.uri,
                            dataset: ctx.meta.dataset,
                            webId: 'system',
                            created: false,
                            isContainer: false,
                            defaultRightsUpdated: false,
                            addPublicRead: apdmTarget.addPublicRead,
                            addDefaultPublicRead: false
                        }, { meta: { webId: null, dataset: null } });
                    }
                }
                switch (action.name) {
                    case 'ldp.resource.delete':`;

function patchSource(source: string, replacements: [before: string, after: string][], label: string) {
  if (source.includes(MARKER)) {
    const drifted =
      replacements.some(([, after]) => countOccurrences(source, after) !== 1) ||
      countOccurrences(source, MARKER) !==
        replacements.reduce((total: number, [, after]) => total + countOccurrences(after, MARKER), 0);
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

const patchSetRights = (source: string) =>
  patchSource(source, [[SET_RIGHTS_BEFORE, SET_RIGHTS_AFTER]], 'setRightsHandler');
const patchMiddleware = (source: string) =>
  patchSource(
    source,
    [
      [MIDDLEWARE_DEFER_BEFORE, MIDDLEWARE_DEFER_AFTER],
      [MIDDLEWARE_AFTER_HOOKS_BEFORE, MIDDLEWARE_AFTER_HOOKS_AFTER]
    ],
    'WebACL middleware (audience rights)'
  );

function applyPatch() {
  const targets: [string, (source: string) => { source: string; changed: boolean }][] = [
    [locatePinnedFile(ACTIVITYPUB, SET_RIGHTS_PATH, { label: LABEL }).file, patchSetRights],
    [locatePinnedFile(WEBACL, MIDDLEWARE_PATH, { label: LABEL }).file, patchMiddleware]
  ];
  const results = targets.map(([file, patch]) => {
    const original = fs.readFileSync(file, 'utf8');
    return { file, original, ...patch(original) };
  });
  // Write only after every file validated, so a refusal never leaves the patch half applied.
  for (const result of results) writeIfChanged(result.file, result.original, result.source);
  process.stdout.write(
    `${LABEL} ${results.some(r => r.changed) ? 'patched' : 'verified'} audience rights in one write (default ON, ${ENV}=false opts out)\n`
  );
  // eslint-disable-next-line @typescript-eslint/no-unused-vars -- the original text is not returned
  return results.map(({ original, ...rest }) => rest);
}

if (require.main === module) applyPatch();
module.exports = {
  MARKER,
  ENV,
  ACTIVITYPUB,
  WEBACL,
  SET_RIGHTS_PATH,
  MIDDLEWARE_PATH,
  SET_RIGHTS_BEFORE,
  SET_RIGHTS_AFTER,
  MIDDLEWARE_DEFER_BEFORE,
  MIDDLEWARE_DEFER_AFTER,
  MIDDLEWARE_AFTER_HOOKS_BEFORE,
  MIDDLEWARE_AFTER_HOOKS_AFTER,
  patchSetRights,
  patchMiddleware,
  applyPatch
};
