'use strict';

import type { Context, Endpoint, ServiceBroker as Broker } from 'moleculer';

const fs = require('fs');
const path = require('path');
const { ServiceBroker } = require('moleculer');
const patch = require('../scripts/patch-semapps-audience-rights-one-write.ts');
const cut2 = require('../scripts/patch-semapps-one-write-per-item.ts');
const { ApdmAudienceRightsService, authorizationStatements } = require('../services/apdm-audience-rights.service.mts');

// @semapps 1.3.6 ships compiled ESM under dist/; the runtime tests evaluate the installed sources with
// their imports stubbed, as the write cut 2 test does.
const ACTIVITYPUB_ROOT = path.dirname(require.resolve('@semapps/activitypub/package.json'));
const LDP_ROOT = path.dirname(require.resolve('@semapps/ldp/package.json'));
const WEBACL_ROOT = path.dirname(require.resolve('@semapps/webacl/package.json'));
const SET_RIGHTS_FILE = path.join(ACTIVITYPUB_ROOT, 'dist', patch.SET_RIGHTS_PATH);
const MIDDLEWARE_FILE = path.join(WEBACL_ROOT, 'dist', patch.MIDDLEWARE_PATH);
const CREATE_FILE = path.join(LDP_ROOT, 'dist', cut2.CREATE_PATH);
const ADD_RIGHTS_FILE = path.join(WEBACL_ROOT, 'dist', cut2.ADD_RIGHTS_PATH);
const POST_FILE = path.join(LDP_ROOT, 'dist', 'services/container/actions/post.js');

/** A [before, after] pair a patch swaps. */
type Pair = [before: string, after: string];
/** A patch function of the scripts: the patched source, and whether it changed. */
type PatchFn = (source: string) => { changed: boolean; source: string };

const revert = (source: string, pairs: Pair[]) =>
  pairs.reduce((s, [before, after]) => s.replace(after, () => before), source);
const SET_RIGHTS_PAIRS: Pair[] = [[patch.SET_RIGHTS_BEFORE, patch.SET_RIGHTS_AFTER]];
const MIDDLEWARE_PAIRS: Pair[] = [
  [patch.MIDDLEWARE_DEFER_BEFORE, patch.MIDDLEWARE_DEFER_AFTER],
  [patch.MIDDLEWARE_AFTER_HOOKS_BEFORE, patch.MIDDLEWARE_AFTER_HOOKS_AFTER]
];
// Installed sources without this patch: pinned upstream for setRightsHandler, write cut 2 for the middleware.
const setRightsUpstream = () => revert(fs.readFileSync(SET_RIGHTS_FILE, 'utf8'), SET_RIGHTS_PAIRS);
const middlewareCut2 = () => {
  const source = revert(fs.readFileSync(MIDDLEWARE_FILE, 'utf8'), MIDDLEWARE_PAIRS);
  return cut2.patchMiddleware(revert(source, [[cut2.MIDDLEWARE_BEFORE, cut2.MIDDLEWARE_AFTER]])).source;
};
const cut2Patched = (file: string, fn: PatchFn, pairs: Pair[]) =>
  fn(revert(fs.readFileSync(file, 'utf8'), pairs)).source;

const BASE = 'https://pod.example';
const ALICE = `${BASE}/alice`;
const BOB = `${BASE}/bob`;
const CAROL = 'https://remote.example/users/carol';
const FOLLOWERS = `${ALICE}/followers`;
const PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';
const ACTIVITIES = `${ALICE}/data/as/activity`;
const NOTE = `${ALICE}/data/as/note/n1`;
const ACL_GRAPH = 'http://semapps.org/webacl';
const ACL = 'http://www.w3.org/ns/auth/acl#';
const FOAF_AGENT = 'http://xmlns.com/foaf/0.1/Agent';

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
/** Rights as processRights gets them: anonymous read, and the modes a user (or several) gets. */
interface Rights {
  anon?: { read?: boolean };
  user?: { uri?: string | string[] } & Record<string, unknown>;
}

function processRights(rights: Rights, aclUri: string) {
  const out: { auth: string; p: string; o: string }[] = [];
  if (rights.anon && rights.anon.read) out.push({ auth: `${aclUri}Read`, p: `${ACL}agentClass`, o: FOAF_AGENT });
  if (rights.user && rights.user.uri) {
    for (const uri of ([] as string[]).concat(rights.user.uri)) {
      for (const [mode, name] of [
        ['read', 'Read'],
        ['write', 'Write'],
        ['control', 'Control']
      ] as const)
        if (rights.user[mode]) out.push({ auth: `${aclUri}${name}`, p: `${ACL}agent`, o: uri });
    }
  }
  return out;
}

// The module's exports are whatever the evaluated source assigns, so they stay untyped.
function evalModule(source: string, stubs: Record<string, unknown>): Record<string, any> {
  let body = source.replace(/^import [^;]+;\n/gmu, '');
  body = body.replace(/^export default (\w+);/mu, '__exports.default = $1;');
  body = body.replace(/^export const (\w+) =/gmu, 'const $1 = __exports.$1 =');
  expect(body).not.toMatch(/^(import|export) /mu);
  const names = Object.keys(stubs);
  // eslint-disable-next-line no-new-func
  return new Function(...names, '__exports', `${body}\nreturn __exports;`)(...names.map(name => stubs[name]), {});
}

const STUBS = {
  MIME_TYPES: { JSON: 'application/ld+json' },
  moleculer: { Errors: { MoleculerError } },
  urlJoin,
  getAclUriFromResourceUri,
  processRights,
  convertBodyToTriples: () => [],
  filterTriplesForResource: () => true,
  FULL_FOAF_AGENT: FOAF_AGENT,
  FULL_AGENTCLASS_URI: `${ACL}agentClass`,
  throw403: () => {
    throw new MoleculerError('Forbidden', 403, 'FORBIDDEN');
  },
  arrayOf: (value: unknown) => (Array.isArray(value) ? value : value ? [value] : []),
  defaultContainerOptions: { permissions: {} },
  getSlugFromUri: (uri: string) => uri.split('/').pop(),
  cleanUndefined: (value: unknown) => JSON.parse(JSON.stringify(value)),
  hasType: (activity: { type: string | string[] }, type: string) =>
    ([] as string[]).concat(activity.type).includes(type),
  getId: (value: string | { id?: string } | null | undefined) =>
    typeof value === 'string' ? value : value && value.id,
  ACTIVITY_TYPES: { CREATE: 'Create', UPDATE: 'Update' }
};

/** An activity (or another resource) as these tests post it. */
interface Activity {
  id?: string;
  type: string;
  actor?: string;
  object?: string;
  attributedTo?: string;
  to?: string[];
  cc?: string[];
  bto?: string[];
  bcc?: string[];
}

// What getRecipients and isPublic answer for an activity (followers expanded, public address dropped).
function audienceOf(activity: Activity) {
  const out: string[] = [];
  for (const key of ['to', 'bto', 'cc', 'bcc'] as const) {
    for (const r of ([] as string[]).concat(activity[key] || [])) {
      if (r === PUBLIC) continue;
      if (r === FOLLOWERS) out.push(BOB, CAROL);
      else out.push(r);
    }
  }
  return [...new Set(out)];
}
const isPublic = (activity: Activity) => ([] as string[]).concat(activity.to || []).includes(PUBLIC);

/** A write the recording triplestore (or a stubbed action) saw. */
interface Write {
  kind: string;
  text?: string;
  webId?: string;
  uri?: string;
  rights?: unknown;
}

interface ServicesOptions {
  writes: Write[];
  events: string[];
  asks: string[];
  askAnswer?: boolean | ((query: string) => unknown);
  objectExists?: boolean;
}

/** The triples the stubbed ldp.resource methods pass around. */
interface Triple {
  subject: { termType: string; value: string };
  predicate: { termType: string; value: string };
  object: { termType: string; value: string };
}

function services(broker: Broker, { writes, events, asks, askAnswer = false, objectExists = true }: ServicesOptions) {
  broker.createService({
    name: 'activitypub.activity',
    actions: {
      getRecipients: ctx => audienceOf(ctx.params.activity),
      isPublic: ctx => isPublic(ctx.params.activity)
    }
  });
  broker.createService({
    name: 'triplestore',
    actions: {
      insert(ctx) {
        writes.push({
          kind: 'insert',
          text: ctx.params.graphName ? `GRAPH <${ctx.params.graphName}> ${ctx.params.resource}` : ctx.params.resource,
          webId: ctx.params.webId
        });
      },
      update(ctx) {
        writes.push({ kind: 'update', text: ctx.params.query, webId: ctx.params.webId });
      },
      query(ctx) {
        asks.push(ctx.params.query);
        return typeof askAnswer === 'function' ? askAnswer(ctx.params.query) : askAnswer;
      }
    }
  });
  broker.createService({
    name: 'listener',
    events: {
      'webacl.resource.updated': (ctx: Context<{ uri: string; addPublicRead?: boolean }>) =>
        void events.push(`updated:${ctx.params.uri}:${ctx.params.addPublicRead}`),
      'webacl.resource.created': (ctx: Context<{ uri: string }>) => void events.push(`created:${ctx.params.uri}`)
    }
  });
  broker.createService({ ...ApdmAudienceRightsService });
  return { objectExists };
}

const createActivity = (to?: string[], cc?: string[], extra: Partial<Activity> = {}): Activity => ({
  id: `${ACTIVITIES}/a1`,
  type: 'Create',
  actor: ALICE,
  object: NOTE,
  ...(to && { to }),
  ...(cc && { cc }),
  ...extra
});

describe('audience rights in one write: setRightsHandler', () => {
  afterEach(() => delete process.env[patch.ENV]);

  interface EmitOptions {
    env?: string;
    askAnswer?: boolean;
    objectExists?: boolean;
    podProvider?: boolean;
    withService?: boolean;
  }

  async function emit(
    activity: Activity,
    { env, askAnswer = false, objectExists = true, podProvider = true, withService = true }: EmitOptions = {}
  ) {
    if (env !== undefined) process.env[patch.ENV] = env;
    const writes: Write[] = [];
    const events: string[] = [];
    const asks: string[] = [];
    const existCalls: string[] = [];
    const { default: handler } = evalModule(patch.patchSetRights(setRightsUpstream()).source, STUBS);
    const broker: Broker = new ServiceBroker({ logger: false });
    services(broker, { writes, events, asks, askAnswer });
    if (!withService) await broker.destroyService(broker.getLocalService('apdm.audience-rights'));
    broker.createService({
      name: 'webacl.resource',
      settings: { baseUrl: BASE, graphName: ACL_GRAPH },
      actions: {
        // Upstream additionalRights path, reduced to its writes: one insert per call
        addRights(ctx) {
          writes.push({ kind: 'addRights', uri: ctx.params.resourceUri, rights: ctx.params.additionalRights });
        }
      }
    });
    broker.createService({
      name: 'ldp.resource',
      actions: {
        exist(ctx) {
          existCalls.push(ctx.params.resourceUri);
          return objectExists;
        }
      }
    });
    await broker.start();
    try {
      // A local context has no endpoint; Moleculer's types do not allow for that.
      const ctx = broker.ContextFactory.create(broker, null as unknown as Endpoint, {}, { meta: { dataset: 'alice' } });
      await handler.onEmit.call({ settings: { podProvider }, logger: { warn() {} } }, ctx, activity);
      await new Promise(resolve => setTimeout(resolve, 10));
      return { writes, events, asks, existCalls };
    } finally {
      await broker.stop();
    }
  }

  test('patch is exact, idempotent and refuses drift', () => {
    const source = setRightsUpstream();
    expect(source).not.toContain(patch.MARKER);
    const once = patch.patchSetRights(source);
    expect(once.changed).toBe(true);
    expect(patch.patchSetRights(once.source).changed).toBe(false);
    expect(() => patch.patchSetRights(source.replace(patch.SET_RIGHTS_BEFORE, ''))).toThrow(/refusing patch/u);
    expect(() => patch.patchSetRights(`${once.source}\n// ${patch.MARKER}\n`)).toThrow(/drifted/u);
  });

  test('a public post: one ASK, then one insert for the activity and its object, not two addRights', async () => {
    const { writes, events, asks } = await emit(createActivity([PUBLIC], [FOLLOWERS]));
    expect(asks).toHaveLength(1);
    expect(asks[0]).toMatch(new RegExp(`^ASK WHERE \\{ GRAPH <${ACL_GRAPH}> \\{ `, 'u'));
    expect(writes.map(w => w.kind)).toEqual(['insert']);
    const text = writes[0]!.text!;
    expect(writes[0]!.webId).toBe('system');
    // Activity: anonymous read and each follower's read, as upstream
    expect(text).toContain(`<${BASE}/_acl/alice/data/as/activity/a1#Read> <${ACL}agentClass> <${FOAF_AGENT}>`);
    expect(text).toContain(`<${BASE}/_acl/alice/data/as/activity/a1#Read> <${ACL}agent> <${BOB}>`);
    expect(text).toContain(`<${BASE}/_acl/alice/data/as/activity/a1#Read> <${ACL}agent> <${CAROL}>`);
    // Object: anonymous read only (as upstream for a public post)
    expect(text).toContain(`<${BASE}/_acl/alice/data/as/note/n1#Read> <${ACL}agentClass> <${FOAF_AGENT}>`);
    expect(text).not.toContain(`<${BASE}/_acl/alice/data/as/note/n1#Read> <${ACL}agent> <${BOB}>`);
    // Each authorization node is described once
    expect(
      text.split(`<${BASE}/_acl/alice/data/as/note/n1#Read> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type>`)
    ).toHaveLength(2);
    expect(events).toEqual([`updated:${ACTIVITIES}/a1:true`, `updated:${NOTE}:true`]);
  });

  test('rights already written with the activity: the ASK finds them and nothing is written', async () => {
    const { writes, events, asks } = await emit(createActivity([PUBLIC], [FOLLOWERS]), { askAnswer: true });
    expect(asks).toHaveLength(1);
    expect(writes).toEqual([]);
    expect(events).toEqual([]);
  });

  test('a direct message: its recipients can read the object too (upstream gave the object no rights)', async () => {
    const { writes, events } = await emit(createActivity([CAROL]));
    expect(writes).toHaveLength(1);
    expect(writes[0]!.text).toContain(`<${BASE}/_acl/alice/data/as/note/n1#Read> <${ACL}agent> <${CAROL}>`);
    expect(writes[0]!.text).toContain(`<${BASE}/_acl/alice/data/as/activity/a1#Read> <${ACL}agent> <${CAROL}>`);
    expect(writes[0]!.text).not.toContain(FOAF_AGENT);
    expect(events).toEqual([`updated:${ACTIVITIES}/a1:false`, `updated:${NOTE}:false`]);
  });

  test('a like: only the activity, and the remote object is never touched', async () => {
    const like = {
      id: `${ACTIVITIES}/l1`,
      type: 'Like',
      actor: ALICE,
      object: 'https://remote.example/notes/9',
      to: [CAROL]
    };
    const { writes, existCalls } = await emit(like);
    expect(writes).toHaveLength(1);
    expect(writes[0]!.text).toContain(`/activity/l1#Read> <${ACL}agent> <${CAROL}>`);
    expect(writes[0]!.text).not.toContain('remote.example/notes/9');
    expect(existCalls).toEqual([]);
  });

  test('an object deleted before its Create was sent gets no rights, as upstream', async () => {
    const { writes, existCalls } = await emit(createActivity([CAROL]), { objectExists: false });
    expect(existCalls).toEqual([NOTE]);
    expect(writes).toHaveLength(1);
    expect(writes[0]!.text).not.toContain('/note/n1');
  });

  test('no audience and not public: nothing to write, as upstream', async () => {
    const { writes, asks } = await emit(createActivity());
    expect(asks).toEqual([]);
    expect(writes).toEqual([]);
  });

  test('a transient activity gets no rights of its own', async () => {
    const { writes } = await emit({ ...createActivity([CAROL]), id: `${ACTIVITIES}/a1#transient` });
    expect(writes).toHaveLength(1);
    expect(writes[0]!.text).not.toContain('/activity/a1');
    expect(writes[0]!.text).toContain('/note/n1#Read>');
  });

  test('a recipient that is not a plain IRI falls back to the upstream calls', async () => {
    const { writes } = await emit(createActivity(['https://evil.example/x> <y']));
    expect(writes.map(w => w.kind)).toEqual(['addRights', 'addRights']);
  });

  test('kill switch, no Pod provider or no service: the upstream addRights calls', async () => {
    for (const options of [{ env: 'false' }, { podProvider: false }, { withService: false }]) {
      const { writes } = await emit(createActivity([PUBLIC], [FOLLOWERS]), options);
      expect(writes.map(w => w.kind)).toEqual(['addRights', 'addRights']);
    }
  });
});

describe('audience rights in one write: with the new activity (WebACL middleware + write cut 2)', () => {
  afterEach(() => {
    delete process.env[patch.ENV];
    delete process.env[cut2.ENV];
  });

  async function post(
    resource: Activity,
    { env, webId = ALICE, failUpdate = false }: { env?: string; webId?: string; failUpdate?: boolean } = {}
  ) {
    if (env !== undefined) process.env[patch.ENV] = env;
    const writes: Write[] = [];
    const events: string[] = [];
    const asks: string[] = [];
    const { default: WebAclMiddleware } = evalModule(patch.patchMiddleware(middlewareCut2()).source, STUBS);
    const { action: addRightsAction } = evalModule(
      cut2Patched(ADD_RIGHTS_FILE, cut2.patchAddRights, [[cut2.ADD_RIGHTS_BEFORE, cut2.ADD_RIGHTS_AFTER]]),
      STUBS
    );
    const { default: createSchema } = evalModule(
      cut2Patched(CREATE_FILE, cut2.patchCreate, [
        [cut2.CREATE_UPDATE_BEFORE, cut2.CREATE_UPDATE_AFTER],
        [cut2.CREATE_RETURN_BEFORE, cut2.CREATE_RETURN_AFTER]
      ]),
      STUBS
    );
    const { default: postSchema } = evalModule(fs.readFileSync(POST_FILE, 'utf8'), STUBS);
    const broker: Broker = new ServiceBroker({
      logger: false,
      middlewares: [WebAclMiddleware({ baseUrl: BASE, podProvider: true })]
    });
    services(broker, { writes, events, asks });
    broker.createService({
      name: 'ldp.registry',
      actions: {
        getByUri: () => ({
          newResourcesPermissions: (owner: string) => ({
            user: { uri: owner, read: true, write: true, control: true }
          }),
          controlledActions: {}
        })
      }
    });
    broker.createService({ name: 'ldp.remote', actions: { isRemote: () => false, getGraph: () => null } });
    broker.createService({
      name: 'jsonld',
      actions: {
        'context.get': () => 'https://www.w3.org/ns/activitystreams',
        'parser.expand': ctx => [
          { '@type': [`https://www.w3.org/ns/activitystreams#${ctx.params.input.type}`], ...ctx.params.input }
        ]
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
          const [res, mode] = auth.split('#');
          return `<${auth}> a <${ACL}Authorization>.\n<${auth}> <${ACL}mode> <${ACL}${mode}>.\n<${auth}> <${ACL}accessTo> <${res.replace('/_acl', '')}>.\n`;
        }
      }
    });
    broker.createService({
      name: 'ldp.resource',
      actions: {
        create: failUpdate
          ? {
              ...createSchema,
              async handler() {
                throw new Error('store down');
              }
            }
          : createSchema,
        exist: () => false,
        get: ctx => ({ id: ctx.params.resourceUri, type: resource.type }),
        generateId: () => `${ACTIVITIES}/a1`
      },
      methods: {
        bodyToTriples(res) {
          return [
            {
              subject: { termType: 'NamedNode', value: res['@id'] },
              predicate: { termType: 'NamedNode', value: 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type' },
              object: { termType: 'NamedNode', value: `https://www.w3.org/ns/activitystreams#${res.type}` }
            }
          ];
        },
        filterOtherNamedNodes: triples => triples,
        convertBlankNodesToVars: triples => triples,
        removeDuplicatedVariables: triples => triples,
        triplesToString: (triples: Triple[]) =>
          triples.map(t => `<${t.subject.value}> <${t.predicate.value}> <${t.object.value}> .`).join('\n'),
        bindNewBlankNodes: () => ''
      }
    });
    broker.createService({ name: 'ldp.container', actions: { post: postSchema, exist: () => true } });
    await broker.start();
    try {
      let error = null;
      try {
        await broker.call(
          'ldp.container.post',
          { containerUri: ACTIVITIES, resource, contentType: 'application/ld+json', webId },
          { meta: { dataset: 'alice' } }
        );
      } catch (e) {
        error = e;
      }
      await new Promise(resolve => setTimeout(resolve, 20));
      return { writes, events, asks, error };
    } finally {
      await broker.stop();
    }
  }

  test('patch is exact over write cut 2, idempotent, refuses drift and leaves cut 2 verifiable', () => {
    const source = middlewareCut2();
    expect(source).toContain(cut2.MIDDLEWARE_AFTER);
    const once = patch.patchMiddleware(source);
    expect(once.changed).toBe(true);
    // Write cut 2's own text is untouched, so its patch still verifies
    expect(once.source).toContain(cut2.MIDDLEWARE_AFTER);
    expect(cut2.patchMiddleware(once.source).changed).toBe(false);
    expect(patch.patchMiddleware(once.source).changed).toBe(false);
    expect(() => patch.patchMiddleware(source.replace(patch.MIDDLEWARE_AFTER_HOOKS_BEFORE, ''))).toThrow(
      /refusing patch/u
    );
    expect(() => patch.patchMiddleware(`${once.source}\n// ${patch.MARKER}\n`)).toThrow(/drifted/u);
  });

  test("the owner's public post: its audience's rights go in the activity's one update, no other write", async () => {
    const activity = { type: 'Create', actor: ALICE, object: NOTE, to: [PUBLIC], cc: [FOLLOWERS] };
    const { writes, events, error } = await post(activity);
    expect(error).toBeNull();
    expect(writes.map(w => w.kind)).toEqual(['insert', 'update']);
    const acl = writes[1]!.text!.split(' ;\n')[0];
    expect(acl).toMatch(new RegExp(`^INSERT DATA \\{ GRAPH <${ACL_GRAPH}> \\{ `, 'u'));
    // The activity's own rights (write cut 2) and its audience's, in the same statement block
    expect(acl).toContain(`/activity/a1#Control> <${ACL}agent> <${ALICE}>`);
    expect(acl).toContain(`/activity/a1#Read> <${ACL}agentClass> <${FOAF_AGENT}>`);
    expect(acl).toContain(`/activity/a1#Read> <${ACL}agent> <${BOB}>`);
    expect(acl).toContain(`/note/n1#Read> <${ACL}agentClass> <${FOAF_AGENT}>`);
    expect(events).toEqual([`created:${ACTIVITIES}/a1`, `updated:${ACTIVITIES}/a1:true`, `updated:${NOTE}:true`]);
  });

  test('the statements written with the activity are the ones setRightsHandler then asks about', async () => {
    const activity = { id: `${ACTIVITIES}/a1`, type: 'Create', actor: ALICE, object: NOTE, to: [CAROL] };
    const audience = audienceOf(activity);
    const expected =
      authorizationStatements(BASE, `${ACTIVITIES}/a1`, { user: { uri: audience, read: true } }) +
      authorizationStatements(BASE, NOTE, { user: { uri: audience, read: true } });
    const { id, ...withoutId } = activity;
    expect(id).toBeDefined();
    const { writes } = await post(withoutId);
    expect(writes[1]!.text!.split(' ;\n')[0]).toContain(expected);
  });

  test("not the owner's activity, or not an activity: write cut 2 only", async () => {
    for (const resource of [
      { type: 'Create', actor: CAROL, object: NOTE, to: [PUBLIC] },
      { type: 'Note', attributedTo: ALICE, to: [PUBLIC] }
    ]) {
      const { writes, events } = await post(resource);
      expect(writes.map(w => w.kind)).toEqual(['insert', 'update']);
      expect(writes[1]!.text).not.toContain(FOAF_AGENT);
      expect(events).toEqual([`created:${ACTIVITIES}/a1`]);
    }
  });

  test('kill switch: write cut 2 only, the side effects write the audience rights', async () => {
    const { writes, events } = await post(
      { type: 'Create', actor: ALICE, object: NOTE, to: [PUBLIC] },
      { env: 'false' }
    );
    expect(writes.map(w => w.kind)).toEqual(['insert', 'update']);
    expect(writes[1]!.text).not.toContain(FOAF_AGENT);
    expect(events).toEqual([`created:${ACTIVITIES}/a1`]);
  });

  test('a failed create emits no rights event and runs the upstream clean-up', async () => {
    const { writes, events, error } = await post(
      { type: 'Create', actor: ALICE, object: NOTE, to: [PUBLIC] },
      { failUpdate: true }
    );
    expect(error).toBeTruthy();
    // The container link, the rights clean-up, then ldp.container.post removing the link again
    expect(writes.map(w => w.kind)).toEqual(['insert', 'deleteAllRights', 'update']);
    expect(writes[2]!.text).toMatch(/^DELETE/u);
    expect(events).toEqual([]);
  });

  test('postinstall applied patch to installed version-locked SemApps', () => {
    const results: { changed: boolean }[] = patch.applyPatch();
    expect(results.map(result => result.changed)).toEqual([false, false]);
    expect(fs.readFileSync(SET_RIGHTS_FILE, 'utf8')).toContain(patch.SET_RIGHTS_AFTER);
    const middleware = fs.readFileSync(MIDDLEWARE_FILE, 'utf8');
    for (const [, after] of MIDDLEWARE_PAIRS) expect(middleware).toContain(after);
    expect(middleware).toContain(cut2.MIDDLEWARE_AFTER);
  });
});
