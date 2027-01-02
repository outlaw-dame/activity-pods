'use strict';

import type { Context, ServiceBroker as Broker } from 'moleculer';

const fs = require('fs');
const path = require('path');
const { ServiceBroker } = require('moleculer');
const patch = require('../scripts/patch-semapps-one-write-per-item.ts');

// @semapps/ldp and @semapps/webacl 1.3.6 ship compiled ESM under dist/; jest's CommonJS loader cannot
// require it, so the runtime test evaluates the patched (in memory) installed sources with their imports
// stubbed, wired to a real moleculer broker with the real WebACL middleware.
const LDP_ROOT = path.dirname(require.resolve('@semapps/ldp/package.json'));
const WEBACL_ROOT = path.dirname(require.resolve('@semapps/webacl/package.json'));
/** A patch function of the script: the patched source, and whether it changed. */
type PatchFn = (source: string) => { changed: boolean; source: string };
/** The installed file, its patch function, and the [before, after] pairs the patch swaps. */
type PatchedFile = [file: string, patch: PatchFn, pairs: [before: string, after: string][]];
type FileName = 'addRights' | 'middleware' | 'create';

const FILES: Record<FileName, PatchedFile> = {
  addRights: [
    path.join(WEBACL_ROOT, 'dist', patch.ADD_RIGHTS_PATH),
    patch.patchAddRights,
    [[patch.ADD_RIGHTS_BEFORE, patch.ADD_RIGHTS_AFTER]]
  ],
  middleware: [
    path.join(WEBACL_ROOT, 'dist', patch.MIDDLEWARE_PATH),
    patch.patchMiddleware,
    [[patch.MIDDLEWARE_BEFORE, patch.MIDDLEWARE_AFTER]]
  ],
  create: [
    path.join(LDP_ROOT, 'dist', patch.CREATE_PATH),
    patch.patchCreate,
    [
      [patch.CREATE_UPDATE_BEFORE, patch.CREATE_UPDATE_AFTER],
      [patch.CREATE_RETURN_BEFORE, patch.CREATE_RETURN_AFTER]
    ]
  ]
};

// ldp.container.post as installed: it is not patched by this script, so it is loaded as is.
const POST_FILE = path.join(LDP_ROOT, 'dist', 'services/container/actions/post.js');

// Installed source with our patch reverted (a no-op before postinstall), i.e. the pinned upstream.
function upstream(name: FileName) {
  const [file, , pairs] = FILES[name];
  let source = fs.readFileSync(file, 'utf8');
  for (const [before, after] of pairs) source = source.replace(after, () => before);
  return source;
}

const patched = (name: FileName) => FILES[name][1](upstream(name)).source;

const BASE = 'https://pod.example';
const ALICE = `${BASE}/alice`;
const BOB = `${BASE}/bob`;
const CONTAINER = `${ALICE}/data/as/note`;
const ACL_GRAPH = 'http://semapps.org/webacl';
const ACL = 'http://www.w3.org/ns/auth/acl#';

class MoleculerError extends Error {
  declare code: number;
  declare type: string;

  constructor(message: string, code: number, type: string) {
    super(message);
    this.code = code;
    this.type = type;
  }
}

const urlJoin = (...parts: string[]) =>
  parts.map((part, i) => (i === 0 ? part.replace(/\/+$/u, '') : part.replace(/^\/+|\/+$/gu, ''))).join('/');
const getAclUriFromResourceUri = (baseUrl: string, uri: string) => uri.replace(baseUrl, urlJoin(baseUrl, '_acl'));
// Enough of webacl's processRights for user / anyUser / anon read, write and control
function processRights(rights: Record<string, Record<string, unknown> | undefined>, aclUri: string) {
  const out: { auth: string; p: string; o: unknown }[] = [];
  const modes = { read: 'Read', append: 'Append', write: 'Write', control: 'Control' };
  for (const [kind, value] of Object.entries(rights)) {
    if (kind === 'default' || !value) continue;
    for (const [mode, name] of Object.entries(modes)) {
      if (!value[mode]) continue;
      if (kind === 'user') out.push({ auth: `${aclUri}${name}`, p: `${ACL}agent`, o: value.uri });
      if (kind === 'anon')
        out.push({ auth: `${aclUri}${name}`, p: `${ACL}agentClass`, o: 'http://xmlns.com/foaf/0.1/Agent' });
      if (kind === 'anyUser')
        out.push({ auth: `${aclUri}${name}`, p: `${ACL}agentClass`, o: `${ACL}AuthenticatedAgent` });
    }
  }
  return out;
}

// Evaluates a compiled ESM module: imports become stub arguments, exports are returned.
// The module's exports are whatever the evaluated source assigns, so they stay untyped.
function evalModule(source: string, stubs: Record<string, unknown>): Record<string, any> {
  let body = source.replace(/^import [^;]+;\n/gmu, '');
  body = body.replace(/^export default (\w+);/mu, '__exports.default = $1;');
  body = body.replace(/^export const (\w+) =/gmu, 'const $1 = __exports.$1 =');
  expect(body).not.toMatch(/^(import|export) /mu);
  const names = Object.keys(stubs);
  // eslint-disable-next-line no-new-func
  const factory = new Function(...names, '__exports', `${body}\nreturn __exports;`);
  return factory(...names.map(name => stubs[name]), {});
}

const STUBS = {
  MIME_TYPES: { JSON: 'application/ld+json' },
  moleculer: { Errors: { MoleculerError } },
  urlJoin,
  getAclUriFromResourceUri,
  processRights,
  convertBodyToTriples: () => [],
  filterTriplesForResource: () => true,
  FULL_FOAF_AGENT: 'http://xmlns.com/foaf/0.1/Agent',
  FULL_AGENTCLASS_URI: `${ACL}agentClass`,
  throw403: () => {
    throw new MoleculerError('Forbidden', 403, 'FORBIDDEN');
  },
  arrayOf: (value: unknown) => (Array.isArray(value) ? value : value ? [value] : []),
  defaultContainerOptions: { permissions: {} },
  getSlugFromUri: (uri: string) => uri.split('/').pop(),
  cleanUndefined: (value: unknown) => JSON.parse(JSON.stringify(value))
};

const quad = (s: string, p: string, o: string) => ({
  subject: { termType: 'NamedNode', value: s },
  predicate: { termType: 'NamedNode', value: p },
  object: o.startsWith('http') ? { termType: 'NamedNode', value: o } : { termType: 'Literal', value: o }
});

// A broker with the patched actions, the real (patched) WebACL middleware and a recording triplestore.
interface RunOptions {
  env?: string;
  webId?: string;
  failUpdate?: boolean;
  controlledCreate?: boolean;
  withCreated?: boolean;
}

/** A write the recording triplestore (or a stubbed action) saw. */
interface Write {
  kind: string;
  text?: string;
  webId?: string;
  uri?: string;
}

async function run({
  env,
  webId = ALICE,
  failUpdate = false,
  controlledCreate = false,
  withCreated = false
}: RunOptions = {}) {
  if (env !== undefined) process.env[patch.ENV] = env;
  const writes: Write[] = [];
  const events: string[] = [];
  // The params tagCreatedResource was called with.
  const tagCalls: any[] = [];
  const { default: WebAclMiddleware } = evalModule(patched('middleware'), STUBS);
  const { action: addRightsAction } = evalModule(patched('addRights'), STUBS);
  const { default: createSchema } = evalModule(patched('create'), STUBS);
  const { default: postSchema } = evalModule(fs.readFileSync(POST_FILE, 'utf8'), STUBS);
  let counter = 0;
  const broker: Broker = new ServiceBroker({
    logger: false,
    middlewares: [WebAclMiddleware({ baseUrl: BASE, podProvider: true })]
  });
  broker.createService({
    name: 'triplestore',
    actions: {
      insert: {
        params: { resource: 'string' },
        handler(ctx) {
          writes.push({
            kind: 'insert',
            text: ctx.params.graphName ? `GRAPH <${ctx.params.graphName}> ${ctx.params.resource}` : ctx.params.resource,
            webId: ctx.params.webId
          });
        }
      },
      update(ctx) {
        if (failUpdate && !/^DELETE/u.test(ctx.params.query)) throw new Error('store down');
        writes.push({ kind: 'update', text: ctx.params.query, webId: ctx.params.webId });
      }
    }
  });
  broker.createService({
    name: 'ldp.registry',
    actions: {
      // As SemApps: a resource's options come from its container, found through the ldp:contains link
      // already written; without it, the default options, whose 'system' rights let anyUser write.
      getByUri(ctx) {
        const { resourceUri } = ctx.params;
        const linked = writes.some(
          w => w.kind === 'insert' && w.text === `<${CONTAINER}> <http://www.w3.org/ns/ldp#contains> <${resourceUri}>`
        );
        if (resourceUri && !linked) {
          return {
            newResourcesPermissions: (who: string) =>
              who === 'system'
                ? { anon: { read: true }, anyUser: { write: true } }
                : { user: { uri: who, write: true } },
            controlledActions: {}
          };
        }
        return {
          newResourcesPermissions: (owner: string) => ({
            user: { uri: owner, read: true, write: true, control: true }
          }),
          controlledActions: controlledCreate ? { create: 'notes.create' } : {}
        };
      }
    }
  });
  broker.createService({ name: 'notes', actions: { create: () => null } });
  broker.createService({
    name: 'ldp.remote',
    actions: { isRemote: () => false, getGraph: () => null }
  });
  broker.createService({
    name: 'ldp',
    settings: {
      documentPredicates: {
        created: 'http://purl.org/dc/terms/created',
        updated: 'http://purl.org/dc/terms/modified',
        creator: 'http://purl.org/dc/terms/creator'
      }
    },
    actions: {
      // Writes only the tags newData lacks, as DocumentTaggerMixin does
      tagCreatedResource(ctx) {
        tagCalls.push(ctx.params);
        const { newData } = ctx.params;
        if (!newData['dc:created'] || !newData['dc:modified'] || !newData['dc:creator']) writes.push({ kind: 'tag' });
      }
    }
  });
  broker.createService({
    name: 'jsonld',
    actions: {
      'context.get': () => 'https://www.w3.org/ns/activitystreams',
      'parser.expand': ctx => [{ '@type': ['https://www.w3.org/ns/activitystreams#Note'], ...ctx.params.input }]
    }
  });
  broker.createService({
    name: 'webacl.resource',
    settings: { baseUrl: BASE, graphName: ACL_GRAPH },
    actions: {
      addRights: addRightsAction,
      deleteAllRights(ctx) {
        writes.push({ kind: 'deleteAllRights', uri: ctx.params.resourceUri });
      },
      hasRights: () => ({ read: true })
    },
    methods: {
      generateNewAuthNode(auth) {
        const [resource, mode] = auth.split('#');
        return `<${auth}> a <${ACL}Authorization>.\n<${auth}> <${ACL}mode> <${ACL}${mode}>.\n<${auth}> <${ACL}accessTo> <${resource.replace('/_acl', '')}>.\n`;
      }
    }
  });
  broker.createService({
    name: 'ldp.resource',
    actions: {
      create: createSchema,
      exist: () => false,
      get: ctx => ({ id: ctx.params.resourceUri, type: 'Note' }),
      generateId: () => `${CONTAINER}/n${++counter}`
    },
    methods: {
      bodyToTriples(resource) {
        const id = resource['@id'];
        const triples = [
          quad(id, 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type', 'https://www.w3.org/ns/activitystreams#Note')
        ];
        if (withCreated) triples.push(quad(id, 'http://purl.org/dc/terms/created', '2026-01-01T00:00:00Z'));
        return triples;
      },
      filterOtherNamedNodes: triples => triples,
      convertBlankNodesToVars: triples => triples,
      removeDuplicatedVariables: triples => triples,
      triplesToString: (triples: ReturnType<typeof quad>[]) =>
        triples
          .map(
            t =>
              `<${t.subject.value}> <${t.predicate.value}> ${t.object.termType === 'NamedNode' ? `<${t.object.value}>` : `"${t.object.value}"`} .`
          )
          .join('\n'),
      bindNewBlankNodes: () => ''
    }
  });
  broker.createService({
    name: 'ldp.container',
    actions: { post: postSchema, exist: () => true }
  });
  broker.createService({
    name: 'listener',
    events: {
      'webacl.resource.created': (ctx: Context<{ uri: string }>) =>
        void events.push(`webacl.created:${ctx.params.uri}`),
      'ldp.resource.created': (ctx: Context<{ apdmTagged?: unknown }>) =>
        void events.push(`ldp.created:${ctx.params.apdmTagged === true}`),
      'ldp.container.attached': () => void events.push('attached')
    }
  });
  await broker.start();
  try {
    let error = null;
    try {
      await broker.call(
        'ldp.container.post',
        {
          containerUri: CONTAINER,
          resource: { type: 'Note', content: 'hi' },
          contentType: 'application/ld+json',
          webId
        },
        { meta: { dataset: 'alice' } }
      );
    } catch (e) {
      error = e;
    }
    await new Promise(resolve => setTimeout(resolve, 20));
    return { writes, events, tagCalls, error };
  } finally {
    await broker.stop();
  }
}

describe('one write per new item', () => {
  afterEach(() => {
    delete process.env[patch.ENV];
    delete process.env.APDM_TAG_BEFORE_CREATED_EVENT;
  });

  test('patches are exact, idempotent and refuse drift', () => {
    for (const name of Object.keys(FILES) as FileName[]) {
      const [, fn, pairs] = FILES[name];
      const source = upstream(name);
      expect(source).not.toContain(patch.MARKER);
      const once = fn(source);
      expect(once.changed).toBe(true);
      for (const [, after] of pairs) expect(once.source).toContain(after);
      expect(fn(once.source).changed).toBe(false);
      expect(() => fn(source.replace(pairs[0]![0], ''))).toThrow(/refusing patch/u);
      expect(() => fn(`${once.source}\n// ${patch.MARKER}\n`)).toThrow(/drifted/u);
      expect(() => fn(once.source.replace(pairs[0]![1], `${pairs[0]![1]}\n${pairs[0]![0]}`))).toThrow(/drifted/u);
    }
  });

  test("the Pod owner's new item: the container link, then one update with rights, tags and resource", async () => {
    const { writes, events, tagCalls, error } = await run();
    expect(error).toBeNull();
    expect(writes.map(w => w.kind)).toEqual(['insert', 'update']);
    expect(writes[0]!.text).toBe(`<${CONTAINER}> <http://www.w3.org/ns/ldp#contains> <${CONTAINER}/n1>`);
    const write = writes[1]!;
    // The owner's writes run as system (WebACL triplestore middleware), so one request carries them all.
    expect(write.webId).toBe('system');
    const operations = write.text!.split(' ;\n');
    expect(operations).toHaveLength(3);
    expect(operations[0]).toMatch(new RegExp(`^INSERT DATA \\{ GRAPH <${ACL_GRAPH}> \\{ `, 'u'));
    expect(operations[0]).toContain(`<${BASE}/_acl/alice/data/as/note/n1#Control> <${ACL}agent> <${ALICE}>`);
    expect(operations[1]).toContain('<http://purl.org/dc/terms/created>');
    expect(operations[1]).toContain(`<${CONTAINER}/n1> <http://purl.org/dc/terms/creator> <${ALICE}> .`);
    expect(operations[2]).toMatch(/^INSERT \{ /u);
    // The awaited tagger still runs and finds nothing to add
    expect(tagCalls).toHaveLength(1);
    expect(tagCalls[0].newData).toMatchObject({ 'dc:creator': ALICE });
    expect(events).toEqual([`webacl.created:${CONTAINER}/n1`, 'ldp.created:true', 'attached']);
  });

  test("the new item's rights come from its container, never the defaults that let any signed-in user write", async () => {
    for (const webId of [ALICE, 'system']) {
      const { writes } = await run({ webId });
      const acl = writes.find(w => w.kind === 'update')!.text!.split(' ;\n')[0];
      expect(acl).toContain(`<${ACL}agent>`);
      expect(acl).not.toContain('AuthenticatedAgent');
    }
  });

  test('a dc:created the resource already has is kept, as the tagger does', async () => {
    const { writes } = await run({ withCreated: true });
    const tags = writes[1]!.text!.split(' ;\n')[1];
    expect(tags).not.toContain('/created>');
    expect(tags).toContain('/modified>');
  });

  test('kill switch keeps the four upstream writes in their order', async () => {
    const { writes, events, tagCalls } = await run({ env: 'false' });
    expect(writes.map(w => w.kind)).toEqual(['insert', 'insert', 'update', 'tag']);
    expect(writes[0]!.text).toBe(`<${CONTAINER}> <http://www.w3.org/ns/ldp#contains> <${CONTAINER}/n1>`);
    expect(writes[1]!.text).toMatch(new RegExp(`^GRAPH <${ACL_GRAPH}> `, 'u'));
    expect(writes[1]!.text).not.toContain('AuthenticatedAgent');
    expect(tagCalls).toHaveLength(1);
    expect(events[0]).toBe(`webacl.created:${CONTAINER}/n1`);
    expect(events).toContain('ldp.created:true');
  });

  test('another writer keeps the upstream writes', async () => {
    const { writes } = await run({ webId: BOB });
    expect(writes.map(w => w.kind)).toEqual(['insert', 'insert', 'update', 'tag']);
    expect(writes[0]!.text).toBe(`<${CONTAINER}> <http://www.w3.org/ns/ldp#contains> <${CONTAINER}/n1>`);
    expect(writes[0]!.webId).toBe(BOB);
    expect(writes[1]!.text).toMatch(new RegExp(`^GRAPH <${ACL_GRAPH}> `, 'u'));
  });

  test('with tagging before the event switched off, tags stay with the event handler', async () => {
    process.env.APDM_TAG_BEFORE_CREATED_EVENT = 'false';
    const { writes, events } = await run();
    expect(writes.map(w => w.kind)).toEqual(['insert', 'update']);
    expect(writes[1]!.text!.split(' ;\n')).toHaveLength(2);
    expect(writes[1]!.text).not.toContain('dc/terms/created');
    expect(events).toContain('ldp.created:false');
  });

  test('a controlled create action keeps the upstream path', async () => {
    const { writes } = await run({ controlledCreate: true });
    expect(writes.map(w => w.kind)).toEqual(['insert']);
    expect(writes[0]!.text).toContain('ldp#contains');
  });

  test('a failed update writes nothing and runs the upstream clean-up', async () => {
    const { writes, events, error } = await run({ failUpdate: true });
    expect(error).toBeTruthy();
    expect(writes.map(w => w.kind)).toEqual(['insert', 'deleteAllRights', 'update']);
    expect(writes[2]!.text).toMatch(/^DELETE WHERE/u);
    expect(events).toEqual([]);
  });

  test('postinstall applied patch to installed version-locked SemApps', () => {
    const results: { changed: boolean }[] = patch.applyPatch();
    expect(results.map(result => result.changed)).toEqual([false, false, false]);
    for (const name of Object.keys(FILES) as FileName[]) {
      const [file, , pairs] = FILES[name];
      for (const [, after] of pairs) expect(fs.readFileSync(file, 'utf8')).toContain(after);
    }
  });
});
