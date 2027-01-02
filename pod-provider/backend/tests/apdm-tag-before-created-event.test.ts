'use strict';

const fs = require('fs');
const path = require('path');
const { ServiceBroker } = require('moleculer');
const patch = require('../scripts/patch-semapps-ldp-tag-before-created-event.ts');

import type { Context } from 'moleculer';

// The stub services read free-form params and meta.
type Ctx = Context<any, any>;

interface RunOptions {
  env?: string;
  tagFails?: boolean;
}

// @semapps/ldp 1.3.6 ships compiled ESM under dist/; jest's CommonJS loader cannot require it, so
// the runtime test evaluates the (patched in memory) installed source of the mixin itself.
const ROOT = path.dirname(require.resolve('@semapps/ldp/package.json'));
const CREATE = path.join(ROOT, 'dist', patch.CREATE_PATH);
const TAGGER = path.join(ROOT, 'dist', patch.TAGGER_PATH);

// Installed sources with our patch reverted (a no-op before postinstall), i.e. pristine upstream.
const upstream = (file: string, before: string, after: string) =>
  fs.readFileSync(file, 'utf8').replace(after, () => before);

// Turns the patched ESM DocumentTaggerMixin into a plain object; its two imports are stubbed.
function loadPatchedTagger() {
  const source = patch.patchTagger(upstream(TAGGER, patch.HANDLER_BEFORE, patch.HANDLER_AFTER)).source;
  const imports = ["import { dc } from '@semapps/ontologies';\n", 'import { getDatasetFromUri } from "../utils.js";\n'];
  let body = source;
  for (const line of imports) {
    expect(body.split(line)).toHaveLength(2);
    body = body.replace(line, '');
  }
  expect(body.split('export default Schema;')).toHaveLength(2);
  body = body.replace('export default Schema;', 'return Schema;');
  // eslint-disable-next-line no-new-func
  return new Function('dc', 'getDatasetFromUri', body)({ prefix: 'dc' }, (uri: string) => uri);
}

describe('tag resources before ldp.resource.created', () => {
  afterEach(() => {
    delete process.env[patch.ENV];
  });

  test('patches are exact, idempotent and refuse drift', () => {
    for (const [file, before, after, fn] of [
      [CREATE, patch.CREATE_BEFORE, patch.CREATE_AFTER, patch.patchCreate],
      [TAGGER, patch.HANDLER_BEFORE, patch.HANDLER_AFTER, patch.patchTagger]
    ]) {
      const source = upstream(file, before, after);
      expect(source).not.toContain(patch.MARKER);
      const once = fn(source);
      expect(once.changed).toBe(true);
      expect(once.source).toContain(after);
      expect(fn(once.source).changed).toBe(false);
      expect(() => fn(source.replace(before, ''))).toThrow(/refusing patch/u);
      expect(() => fn(`${once.source}\n// ${patch.MARKER}\n`)).toThrow(/drifted/u);
      expect(() => fn(once.source.replace(after, `${after}\n${before}`))).toThrow(/drifted/u);
    }
  });

  // Runs the patched create action's tail and the patched mixin handler against a real broker.
  async function run({ env, tagFails = false }: RunOptions = {}) {
    if (env !== undefined) process.env[patch.ENV] = env;
    const order: string[] = [];
    const tagged: unknown[] = [];
    const broker = new ServiceBroker({ logger: false });
    const tagger = loadPatchedTagger();
    broker.createService({ name: 'ontologies', actions: { register() {} } });
    broker.createService({
      name: 'ldp',
      mixins: [tagger],
      dependencies: ['ontologies'],
      actions: {
        tagCreatedResource(ctx: Ctx) {
          order.push('tag');
          tagged.push(ctx.params);
          if (tagFails && tagged.length === 1) throw new Error('triplestore down');
        }
      }
    });
    broker.createService({
      name: 'listener',
      events: { 'ldp.resource.created': (ctx: Ctx) => order.push(`event:${ctx.params.apdmTagged === true}`) }
    });
    const patchedCreate = patch.patchCreate(upstream(CREATE, patch.CREATE_BEFORE, patch.CREATE_AFTER)).source;
    broker.createService({
      name: 'ldp.resource',
      actions: {
        create: {
          async handler(ctx: Ctx) {
            // Only the tail of the real handler matters here: feed it the values it emits.
            const resourceUri = 'https://pod.example/alice/data/notes/1';
            const newData = { type: 'Note' };
            const webId = 'https://pod.example/alice';
            const returnValues = { resourceUri, newData, webId, dataset: ctx.meta.dataset };
            expect(patchedCreate).toContain(patch.CREATE_AFTER);
            // eslint-disable-next-line no-new-func
            const runTail = new Function(
              'ctx',
              'resourceUri',
              'newData',
              'webId',
              'returnValues',
              'process',
              `return (async () => {\n${patch.CREATE_AFTER}\n})();`
            );
            return runTail.call(this, ctx, resourceUri, newData, webId, returnValues, process);
          }
        }
      }
    });
    await broker.start();
    try {
      await broker.call('ldp.resource.create', {}, { meta: { dataset: 'alice' } });
      await new Promise(resolve => setTimeout(resolve, 20));
      return { order, tagged };
    } finally {
      await broker.stop();
    }
  }

  test('tags before the event and the handler does not tag again', async () => {
    const { order, tagged } = await run();
    expect(order).toEqual(['tag', 'event:true']);
    expect(tagged[0]).toMatchObject({
      resourceUri: 'https://pod.example/alice/data/notes/1',
      webId: 'https://pod.example/alice',
      dataset: 'alice'
    });
  });

  test('kill switch keeps the upstream order: event first, handler tags', async () => {
    const { order } = await run({ env: 'false' });
    expect(order[0]).toBe('event:false');
    expect(order).toContain('tag');
  });

  test('a failed pre-tag leaves the event unflagged so the handler tags', async () => {
    const { order } = await run({ tagFails: true });
    expect(order[0]).toBe('tag');
    expect(order).toContain('event:false');
    expect(order.filter(step => step === 'tag')).toHaveLength(2);
  });

  test('postinstall applied patch to installed version-locked SemApps LDP', () => {
    const results = patch.applyPatch();
    expect(results.map((result: { changed: boolean }) => result.changed)).toEqual([false, false]);
    expect(fs.readFileSync(CREATE, 'utf8')).toContain(patch.CREATE_AFTER);
    expect(fs.readFileSync(TAGGER, 'utf8')).toContain(patch.HANDLER_AFTER);
  });
});
