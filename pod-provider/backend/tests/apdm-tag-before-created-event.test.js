'use strict';

const fs = require('fs');
const path = require('path');
const { ServiceBroker } = require('moleculer');
const patch = require('../scripts/patch-semapps-ldp-tag-before-created-event');

const ROOT = path.dirname(require.resolve('@semapps/ldp/package.json'));
const CREATE = path.join(ROOT, 'services', 'resource', 'actions', 'create.js');
const TAGGER = path.join(ROOT, 'mixins', 'document-tagger.js');

const upstream = (file, before, after) => fs.readFileSync(file, 'utf8').replace(after, () => before);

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
      expect(fn(once.source).changed).toBe(false);
      expect(() => fn(source.replace(before, ''))).toThrow(/refusing patch/u);
    }
  });

  // Runs the patched create action's tail and the patched mixin handler against a real broker.
  async function run({ env, tagFails = false } = {}) {
    if (env !== undefined) process.env[patch.ENV] = env;
    const order = [];
    const tagged = [];
    const broker = new ServiceBroker({ logger: false });
    const tagger = require(TAGGER); // eslint-disable-line global-require
    broker.createService({ name: 'ontologies', actions: { register() {} } });
    broker.createService({
      name: 'ldp',
      mixins: [tagger],
      dependencies: ['ontologies'],
      actions: {
        tagCreatedResource(ctx) {
          order.push('tag');
          tagged.push(ctx.params);
          if (tagFails && tagged.length === 1) throw new Error('triplestore down');
        }
      }
    });
    broker.createService({
      name: 'listener',
      events: { 'ldp.resource.created': ctx => order.push(`event:${ctx.params.apdmTagged === true}`) }
    });
    const create = require(CREATE); // eslint-disable-line global-require
    broker.createService({
      name: 'ldp.resource',
      actions: {
        create: {
          async handler(ctx) {
            // Only the tail of the real handler matters here: feed it the values it emits.
            const resourceUri = 'https://pod.example/alice/data/notes/1';
            const newData = { type: 'Note' };
            const webId = 'https://pod.example/alice';
            const returnValues = { resourceUri, newData, webId, dataset: ctx.meta.dataset };
            const tail = create.handler.toString();
            expect(tail).toContain(patch.MARKER);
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
});
