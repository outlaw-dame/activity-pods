'use strict';

// eslint-disable-next-line @typescript-eslint/no-unused-vars -- unused in the original test, kept as it was
const fs = require('fs');
// eslint-disable-next-line @typescript-eslint/no-unused-vars -- unused in the original test, kept as it was
const path = require('path');
const {
  MARKER, WAIT_NEW, WAIT_OLD, LOOKUP_MARKER, LOOKUP_OLD, LOOKUP_NEW, patchTypeIndexes, applyPatch
} = require('../scripts/patch-semapps-solid-bootstrap-ordering.ts');

describe('distributed Solid type-index bootstrap ordering', () => {
  // Same shape as @semapps/solid 1.3.6 dist/services/type-index/type-indexes.js (ESM).
  const fixture = [
    'const TypeIndexesSchema = {',
    '    actions: {',
    '        createPublicIndex: { async handler() {} },',
    '        createPrivateIndex: { async handler() {} },',
    '        waitForIndexCreation: {',
    '            async handler(ctx) {',
    '                const { type, webId } = ctx.params;',
    '                let attempts = 0;',
    '                let indexUri;',
    '                do {',
    '                    attempts += 1;',
    '                } while (!indexUri || attempts > 30);',
    '            }',
    '        },',
    '        awaitCreateComplete: { async handler() {} }',
    '    },',
    '    events: {',
    "        'auth.registered': {",
    '            async handler(ctx) {',
    '                const { webId } = ctx.params;',
    '                await this.actions.createPublicIndex({ webId }, { parentCtx: ctx });',
    '                await this.actions.createPrivateIndex({ webId }, { parentCtx: ctx });',
    '            }',
    '        }',
    '    }',
    '};',
    'export default TypeIndexesSchema;'
  ].join('\n');

  test('requires persisted preferences before private index, retains event handler and public index order', () => {
    const patched = patchTypeIndexes(fixture);
    expect(patched.changed).toBe(true);
    expect(patched.source).toContain(MARKER);
    expect(patched.source).toContain("await ctx.call('solid-preferences-file.waitForResourceCreation', { webId });");
    const source = patched.source;
    const event = source.slice(source.indexOf("'auth.registered':"));
    expect(event.indexOf('createPublicIndex({ webId }')).toBeLessThan(event.indexOf('solid-preferences-file.waitForResourceCreation'));
    expect(event.indexOf('solid-preferences-file.waitForResourceCreation')).toBeLessThan(event.indexOf('createPrivateIndex({ webId }'));
    expect(source).toContain(LOOKUP_NEW);
    expect(source.indexOf(LOOKUP_MARKER)).toBeLessThan(source.indexOf('let attempts = 0;'));
    expect(source).toContain(WAIT_NEW);
    expect(source).not.toContain(WAIT_OLD);
  });

  test('same patch does not emit a duplicate event or add a second writer', () => {
    const first = patchTypeIndexes(fixture);
    const second = patchTypeIndexes(first.source);
    expect(second.changed).toBe(false);
    expect(second.source).toEqual(first.source);
    expect(second.source.match(/'auth\.registered'\s*:/g)).toHaveLength(1);
    expect(second.source).not.toContain('ctx.emit(');
    expect(second.source).not.toContain('ldp.resource.create');
  });

  test('upgrades V1 patch and rejects altered lookup guard', () => {
    const v2 = patchTypeIndexes(fixture).source;
    const v1 = v2.replace(LOOKUP_NEW, LOOKUP_OLD);
    expect(patchTypeIndexes(v1)).toEqual({ source: v2, changed: true });
    expect(() => patchTypeIndexes(v2.replace(LOOKUP_NEW, LOOKUP_OLD + ' // ' + LOOKUP_MARKER))).toThrow('drifted');
  });

  test('rejects upstream drift and incomplete prior patch', () => {
    expect(() => patchTypeIndexes('export default {}')).toThrow('refusing patch');
    expect(() => patchTypeIndexes(fixture.replace(WAIT_OLD, WAIT_NEW))).toThrow('refusing patch');
    const damaged = patchTypeIndexes(fixture).source.replace(WAIT_NEW, WAIT_OLD);
    expect(() => patchTypeIndexes(damaged)).toThrow('drifted');
  });

  test('installed SemApps 1.3.6 artifact is patched by postinstall and validated', () => {
    const result = applyPatch();
    expect(result.source).toContain(MARKER);
    expect(result.source).toContain(LOOKUP_NEW);
    expect(result.source).toContain(WAIT_NEW);
    expect(result.source).not.toContain(WAIT_OLD);
    expect(result.changed).toBe(false);
  });
});
