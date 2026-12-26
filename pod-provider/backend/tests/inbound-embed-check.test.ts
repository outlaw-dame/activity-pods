'use strict';

// A Pod stores the activities it receives (and the objects they create, and resources it fetches) as remote
// copies. Every node such a copy embeds with its own id used to be written in the Pod's default graph under
// that id, so a sender could write triples about resources it does not own, the recipient's own included.
// These tests run the real SemApps 1.3.6 inbox (with our postinstall patches), the real
// apdm.inbound-batch.deliver, the real apdm.local-write.storeAndLink and SemApps' own ldp.remote.store action,
// with the real JSON-LD processor, and record the subjects of every triple written in each Pod.

import type { Context } from 'moleculer';

jest.mock('@semapps/crypto', () => ({ credentialsContext: [] }));

const jsonld = require('jsonld');
const { ServiceBroker } = require('moleculer');
const AS_CONTEXT_DOCUMENT = require('../config/context-as.json');
const InboxService = require('@semapps/activitypub/dist/services/activitypub/subservices/inbox.js').default;
const RemoteStoreAction = require('@semapps/ldp/dist/services/remote/actions/store.js').default;
const { ApdmInboundBatchService: InboundBatchService } = require('../services/apdm-inbound-batch.service.mts');
const { ApdmLocalWriteService: LocalWriteService } = require('../services/apdm-local-write.service.mts');
const { InboundEmbedCheckMiddleware } = require('../middlewares/inbound-embed-check.mts');
const { ActorBindingMiddleware } = require('../middlewares/actor-binding.mts');
const {
  ENV,
  MAX_DEPTH,
  ownerScope,
  isOwned,
  foreignSubjects,
  sanitizeExpanded
} = require('../lib/inbound-embed-check.mts');

const AS_URL = 'https://www.w3.org/ns/activitystreams';
const AS = 'https://www.w3.org/ns/activitystreams#';
const PUBLIC = `${AS}Public`;
const BASE = 'https://pod.example/';
const ALICE = `${BASE}alice`;
const BOB = `${BASE}bob`;
const ALICE_POST = `${ALICE}/data/notes/1`; // a followers-only post of Alice's
const ALICE_FOLLOW = `${ALICE}/data/activities/follow-1`; // the Follow Alice sent to Carol
const BOB_POST = `${BOB}/data/notes/7`;
const CAROL = 'https://remote.example/users/carol'; // the remote sender
const DAVE_POST = 'https://third.example/notes/9'; // a third party's post
const ACL_GRAPH = 'http://semapps.org/webacl';
const REGISTRY = Symbol.for('semapps-atproto.apdm.merged-local-delivery');

/** A JSON-LD document or node, as senders write them. */
type JsonLd = Record<string, any>;
/** The fake services take any Moleculer params and meta. */
type Ctx = Context<any, any>;
/** An RDF/JS term, as foreignSubjects reads it. */
interface Term {
  termType: string;
  value: string;
}

async function documentLoader(url: string) {
  if (url === AS_URL) return { contextUrl: null, documentUrl: url, document: AS_CONTEXT_DOCUMENT };
  throw new Error(`No network in tests: ${url}`);
}

const onPodServer = (iri: string) => {
  try {
    return new URL(iri).origin === new URL(BASE).origin;
  } catch {
    return false;
  }
};
const usernameOf = (uri: string) => uri.slice(BASE.length).split('/')[0];

/** Subjects (and named graphs) of N-Quads text. */
function subjectsOf(nquads: unknown) {
  const subjects: string[] = [];
  for (const line of String(nquads).split('\n')) {
    const match = /^\s*(<[^>]*>|_:\S+)\s/u.exec(line);
    if (match) subjects.push(match[1]!.replace(/^<|>$/gu, ''));
    if (/>\s+<[^>]*>\s*\.\s*$/u.test(line) && line.trim().split(/\s+/u).length > 4) subjects.push('named-graph');
  }
  return subjects;
}

/**
 * A Pod provider for Alice and Bob: real inbox, batch, combined write and ldp.remote.store, real JSON-LD, and an
 * in-memory triple store that keeps the N-Quads written in each dataset.
 */
async function startPod({ check = true, network = {} }: { check?: boolean; network?: Record<string, JsonLd> } = {}) {
  const written = new Map<string, string>(); // dataset -> N-Quads text written
  const write = (dataset: string, nquads: string) => written.set(dataset, `${written.get(dataset) || ''}${nquads}\n`);
  const middlewares = [ActorBindingMiddleware({ logger: null })];
  if (check) middlewares.push(InboundEmbedCheckMiddleware({ baseUrl: BASE, logger: null }));
  const broker = new ServiceBroker({ logger: false, middlewares });

  broker.createService({ ...InboxService, settings: { ...InboxService.settings, podProvider: true } });
  broker.createService(InboundBatchService);
  broker.createService(LocalWriteService);
  broker.createService({
    name: 'ldp.remote',
    settings: { podProvider: true, mirrorGraphName: 'http://semapps.org/mirror' },
    actions: {
      store: RemoteStoreAction,
      isRemote: (ctx: Ctx) => {
        const dataset = ctx.params.dataset || ctx.meta.dataset;
        return !(dataset && ctx.params.resourceUri.startsWith(`${BASE}${dataset}/`));
      },
      getNetwork: (ctx: Ctx) => {
        if (!network[ctx.params.resourceUri]) throw Object.assign(new Error('Not found'), { code: 404 });
        return JSON.parse(JSON.stringify(network[ctx.params.resourceUri]));
      }
    },
    methods: { invalidateStored: () => null }
  });
  broker.createService({
    name: 'jsonld.parser',
    actions: {
      expand: (ctx: Ctx) => jsonld.expand(ctx.params.input, { ...ctx.params.options, documentLoader }),
      compact: (ctx: Ctx) =>
        jsonld.compact(ctx.params.input, ctx.params.context, { ...ctx.params.options, documentLoader }),
      toRDF: (ctx: Ctx) => jsonld.toRDF(ctx.params.input, { ...ctx.params.options, documentLoader })
    }
  });
  broker.createService({ name: 'jsonld.context', actions: { get: () => AS_URL } });
  broker.createService({
    name: 'triplestore',
    actions: {
      // The probe of storeAndLink: nothing stored yet, every collection and container exists.
      query: (ctx: Ctx) => {
        if (!/BIND\(EXISTS/u.test(ctx.params.query)) return []; // actor-binding: nothing stored under the id
        const row: Record<string, Term> = {};
        for (const [, name] of ctx.params.query.matchAll(/AS \?(\w+)\)/gu)) {
          row[name] = { termType: 'Literal', value: String(!/^(i\d+_)?resource$/u.test(name)) };
        }
        return [row];
      },
      update: (ctx: Ctx) => {
        for (const [, body] of ctx.params.query.matchAll(/INSERT DATA \{ ([^]*?) \}(?: ;|$)/gu)) {
          // The resource's triples; not the WebACL graph, the inbox item or the container link.
          if (!body.startsWith('GRAPH') && !/<(\S+\/inbox|\S+\/data\/activities)> </u.test(body)) {
            write(ctx.params.dataset, body);
          }
        }
      },
      insert: async (ctx: Ctx) => {
        write(
          ctx.params.dataset,
          await ctx.call('jsonld.parser.toRDF', {
            input: ctx.params.resource,
            options: { format: 'application/n-quads' }
          })
        );
      }
    }
  });
  broker.createService({ name: 'webacl.resource', settings: { graphName: ACL_GRAPH, baseUrl: BASE } });
  broker.createService({ name: 'activitypub.collections-registry', actions: { register: () => null } });
  broker.createService({
    name: 'activitypub.collection',
    actions: {
      exist: () => true,
      getOwner: (ctx: Ctx) => ctx.params.collectionUri.replace(/\/inbox$/u, ''),
      add: () => null
    }
  });
  broker.createService({ name: 'ldp.resource', actions: { exist: () => true } });
  broker.createService({
    name: 'auth.account',
    actions: { findByWebId: (ctx: Ctx) => ({ username: usernameOf(ctx.params.webId), webId: ctx.params.webId }) }
  });
  broker.createService({
    name: 'activitypub.activity',
    actions: { attach: () => null, getContainerUri: (ctx: Ctx) => `${ctx.params.webId}/data/activities` }
  });
  // The side effects are not what is checked here.
  broker.createService({ name: 'activitypub.side-effects', actions: { processInbox: () => null } });
  await broker.start();

  return {
    broker,
    subjects: (dataset: string) => subjectsOf(written.get(dataset) || ''),
    nquads: (dataset: string) => written.get(dataset) || '',
    post: (inbox: string, activity: JsonLd) =>
      broker.call(
        'activitypub.inbox.post',
        { collectionUri: inbox, ...activity },
        { meta: { webId: activity.actor, skipSignatureValidation: true } }
      ),
    deliver: (inboxes: string[], activity: JsonLd) =>
      broker.call(
        'apdm.inbound-batch.deliver',
        { collectionUris: inboxes, activity },
        { meta: { webId: activity.actor, skipSignatureValidation: true } }
      ),
    storeAndLink: (dataset: string, resource: JsonLd) =>
      broker.call(
        'apdm.local-write.storeAndLink',
        {
          resource,
          webId: `${BASE}${dataset}`,
          dataset,
          collectionUris: [`${BASE}${dataset}/inbox`],
          containerUris: [`${BASE}${dataset}/data/activities`]
        },
        { meta: { dataset } }
      ),
    remoteStore: (dataset: string, params: JsonLd) =>
      broker.call('ldp.remote.store', { webId: `${BASE}${dataset}`, dataset, ...params }, { meta: { dataset } })
  };
}

const createWithReplyTo = (inReplyTo: unknown, extra: JsonLd = {}): JsonLd => ({
  '@context': AS_URL,
  id: 'https://remote.example/activities/1',
  type: 'Create',
  actor: CAROL,
  to: ALICE,
  object: {
    id: 'https://remote.example/notes/1',
    type: 'Note',
    attributedTo: CAROL,
    content: 'hi',
    inReplyTo
  },
  ...extra
});

// Alice's own post, embedded by Carol as public.
const FORGED_ALICE_POST = { id: ALICE_POST, type: 'Note', attributedTo: ALICE, to: PUBLIC, content: 'forged' };

describe('inbound storage only writes triples about what the sender owns', () => {
  const previousEnv = { ...process.env };
  let pod: Awaited<ReturnType<typeof startPod>> | null;
  afterEach(async () => {
    process.env = { ...previousEnv };
    delete (globalThis as Record<symbol, unknown>)[REGISTRY];
    if (pod) await pod.broker.stop();
    pod = null;
  });

  test("without the check (POD_INBOUND_EMBED_CHECK=false), a sender rewrites the recipient's own post", async () => {
    process.env[ENV] = 'false';
    pod = await startPod();
    await pod.post(`${ALICE}/inbox`, createWithReplyTo(FORGED_ALICE_POST));
    expect(pod.subjects('alice')).toContain(ALICE_POST);
    expect(pod.nquads('alice')).toContain(`<${ALICE_POST}> <${AS}to> <${PUBLIC}>`);
  });

  test("inbox.post (combined write): an embedded node on the recipient's Pod is stored as a reference", async () => {
    pod = await startPod();
    await pod.post(`${ALICE}/inbox`, createWithReplyTo(FORGED_ALICE_POST));
    expect(pod.subjects('alice')).toContain('https://remote.example/activities/1');
    expect(pod.subjects('alice')).not.toContain(ALICE_POST);
    // The activity still says what it replies to.
    expect(pod.nquads('alice')).toContain(`<${AS}inReplyTo> <${ALICE_POST}>`);
  });

  test('inbox.post (step by step, ldp.remote.store): the same', async () => {
    process.env.APDM_INBOUND_COMBINED_WRITE = 'false';
    pod = await startPod();
    await pod.post(`${ALICE}/inbox`, createWithReplyTo(FORGED_ALICE_POST));
    expect(pod.subjects('alice')).toContain('https://remote.example/activities/1');
    expect(pod.subjects('alice')).not.toContain(ALICE_POST);
    expect(pod.nquads('alice')).toContain(`<${AS}inReplyTo> <${ALICE_POST}>`);
  });

  test('apdm.inbound-batch.deliver: a target naming a local actor does not give it another inbox', async () => {
    pod = await startPod();
    const activity = {
      '@context': AS_URL,
      id: 'https://remote.example/activities/2',
      type: 'Add',
      actor: CAROL,
      object: 'https://remote.example/notes/1',
      target: { id: BOB, type: 'Person', inbox: 'https://evil.example/inbox' }
    };
    const { results } = await pod.deliver([`${ALICE}/inbox`, `${BOB}/inbox`], activity);
    expect(results.every((result: { status: number }) => result.status === 202)).toBe(true);
    for (const dataset of ['alice', 'bob']) {
      expect(pod.subjects(dataset)).toContain(activity.id);
      expect(pod.subjects(dataset)).not.toContain(BOB);
      expect(pod.nquads(dataset)).not.toContain('evil.example');
      expect(pod.nquads(dataset)).toContain(`<${AS}target> <${BOB}>`);
    }
  });

  test('an Accept embedding the Follow the recipient sent does not overwrite that Follow', async () => {
    pod = await startPod();
    const accept = {
      '@context': AS_URL,
      id: 'https://remote.example/activities/3',
      type: 'Accept',
      actor: CAROL,
      object: { id: ALICE_FOLLOW, type: 'Follow', actor: 'https://remote.example/users/mallory', object: CAROL }
    };
    await pod.post(`${ALICE}/inbox`, accept);
    expect(pod.subjects('alice')).toContain(accept.id);
    expect(pod.subjects('alice')).not.toContain(ALICE_FOLLOW);
    expect(pod.nquads('alice')).toContain(`<${AS}object> <${ALICE_FOLLOW}>`);
  });

  test("an Announce embedding a third party's activity does not plant a cached copy of it", async () => {
    pod = await startPod();
    const announce = {
      '@context': AS_URL,
      id: 'https://remote.example/activities/4',
      type: 'Announce',
      actor: CAROL,
      object: {
        id: 'https://third.example/activities/9',
        type: 'Create',
        actor: 'https://third.example/users/dave',
        object: { id: DAVE_POST, type: 'Note', content: 'not what Dave wrote' }
      }
    };
    await pod.post(`${ALICE}/inbox`, announce);
    expect(pod.subjects('alice')).toContain(announce.id);
    expect(pod.nquads('alice')).not.toContain('third.example/activities/9> <');
    expect(pod.subjects('alice')).not.toContain(DAVE_POST);
    expect(pod.nquads('alice')).toContain(`<${AS}object> <https://third.example/activities/9>`);
  });

  test("what the sender owns is stored as before (an Emoji on the sender's server), unchanged", async () => {
    pod = await startPod();
    const emoji = {
      id: 'https://remote.example/emojis/1',
      type: 'Emoji',
      name: ':blob:',
      icon: { type: 'Image', url: 'https://remote.example/blob.png' }
    };
    const activity = createWithReplyTo(DAVE_POST);
    activity.object.tag = [emoji];
    await pod.post(`${ALICE}/inbox`, activity);
    expect(pod.subjects('alice')).toContain(emoji.id);
    expect(pod.nquads('alice')).toContain(`<${emoji.id}> <${AS}name> ":blob:"`);
  });

  test("boosts, Undo of a Like and the sender's own actor are stored as before", async () => {
    pod = await startPod();
    // An Announce of a third party's post: SemApps stores the announced object without its id (as:current), and the
    // announcer caches it by fetching it from its own server.
    const announce = {
      '@context': AS_URL,
      id: 'https://remote.example/activities/5',
      type: 'Announce',
      actor: CAROL,
      object: { id: DAVE_POST, type: 'Note', attributedTo: 'https://third.example/users/dave', content: 'hello' }
    };
    await pod.post(`${ALICE}/inbox`, announce);
    expect(pod.nquads('alice')).toContain(`<${AS}current> <${DAVE_POST}>`);
    expect(pod.nquads('alice')).toContain('"hello"');
    const undo = {
      '@context': AS_URL,
      id: 'https://remote.example/activities/6',
      type: 'Undo',
      actor: CAROL,
      object: { id: 'https://remote.example/likes/1', type: 'Like', actor: CAROL, object: ALICE_POST }
    };
    await pod.post(`${ALICE}/inbox`, undo);
    expect(pod.nquads('alice')).toContain(`<https://remote.example/likes/1> <${AS}object> <${ALICE_POST}>`);
    // The synchronizer stores the actor of an Update with ldp.remote.store.
    const actor = {
      '@context': [
        AS_URL,
        { publicKeyPem: 'https://w3id.org/security#publicKeyPem', publicKey: 'https://w3id.org/security#publicKey' }
      ],
      id: CAROL,
      type: 'Person',
      inbox: `${CAROL}/inbox`,
      publicKey: { id: `${CAROL}#main-key`, owner: CAROL, publicKeyPem: 'PEM' }
    };
    const stored = await pod.remoteStore('alice', { resource: actor });
    expect(stored).toEqual(actor);
    expect(pod.nquads('alice')).toContain(`<${CAROL}#main-key> <https://w3id.org/security#publicKeyPem> "PEM"`);
  });

  test('a document that needs no change is given to the store as it is', async () => {
    pod = await startPod();
    const resource = createWithReplyTo(DAVE_POST);
    const calls: unknown[] = [];
    const next = (ctx: Ctx) => calls.push(ctx.params.resource);
    const middleware = InboundEmbedCheckMiddleware({ baseUrl: BASE, logger: null });
    const wrapped = middleware.localAction(next, { name: 'apdm.local-write.storeAndLink' });
    const ctx = {
      params: { resource },
      call: (action: string, params: JsonLd) => pod!.broker.call(action, params)
    };
    await wrapped(ctx);
    expect(calls[0]).toBe(resource);
  });

  test("local delivery: an activity from Alice stored in Bob's Pod says nothing about Bob's resources", async () => {
    pod = await startPod();
    const activity = {
      '@context': AS_URL,
      id: `${ALICE}/data/activities/1`,
      type: 'Like',
      actor: ALICE,
      object: BOB_POST,
      instrument: { id: BOB_POST, type: 'Note', to: PUBLIC },
      result: { id: `${ALICE}/data/notes/2`, type: 'Note', content: "Alice's own" }
    };
    await pod.storeAndLink('bob', activity);
    expect(pod.subjects('bob')).toContain(activity.id);
    expect(pod.subjects('bob')).not.toContain(BOB_POST);
    // Alice's own resource, on her Pod, is kept.
    expect(pod.subjects('bob')).toContain(`${ALICE}/data/notes/2`);
  });

  test('ldp.remote.store of a fetched resource: what it embeds about others is not cached', async () => {
    const evil = {
      '@context': AS_URL,
      id: 'https://remote.example/notes/5',
      type: 'Note',
      attributedTo: CAROL,
      content: 'look',
      quote: { id: DAVE_POST, type: 'Note', content: 'not what Dave wrote' }
    };
    pod = await startPod({ network: { [evil.id]: evil } });
    const stored = await pod.remoteStore('alice', { resourceUri: evil.id });
    expect(stored.id).toBe(evil.id);
    expect(pod.subjects('alice')).toContain(evil.id);
    expect(pod.subjects('alice')).not.toContain(DAVE_POST);
  });

  describe('JSON-LD forms', () => {
    const stored = async (resource: JsonLd) => {
      pod = await startPod();
      await pod.storeAndLink('alice', {
        id: 'https://remote.example/activities/9',
        type: 'Create',
        actor: CAROL,
        ...resource
      });
      return pod;
    };

    test.each([
      [
        'an alias of @id from an inline context',
        { '@context': [AS_URL, { ident: '@id' }], target: { ident: ALICE_POST, content: 'x' } }
      ],
      ['prefixed keys', { '@context': AS_URL, 'as:target': { '@id': ALICE_POST, 'as:content': 'x' } }],
      ['expanded keys', { '@context': AS_URL, [`${AS}target`]: { '@id': ALICE_POST, [`${AS}content`]: 'x' } }],
      [
        'a term redefined as @id-typed',
        {
          '@context': [AS_URL, { about: { '@id': 'as:target', '@type': '@id' } }],
          about: { id: ALICE_POST, to: PUBLIC }
        }
      ],
      ['@nest', { '@context': [AS_URL, { wrap: '@nest' }], wrap: { target: { id: ALICE_POST, to: PUBLIC } } }],
      ['@list', { '@context': AS_URL, target: { '@list': [{ id: ALICE_POST, to: PUBLIC }] } }],
      [
        'an array of nodes',
        { '@context': AS_URL, target: ['https://remote.example/x', { id: ALICE_POST, to: PUBLIC }] }
      ],
      ['@included', { '@context': AS_URL, '@included': [{ id: ALICE_POST, to: PUBLIC }] }],
      ['@reverse', { '@context': AS_URL, '@reverse': { [`${AS}to`]: { '@id': ALICE_POST } } }],
      [
        'a reverse term',
        { '@context': [AS_URL, { audienceOf: { '@reverse': 'as:to', '@type': '@id' } }], audienceOf: ALICE_POST }
      ],
      [
        'an upper-case host and a default port',
        { '@context': AS_URL, target: { id: 'HTTPS://POD.EXAMPLE:443/alice/data/notes/1', to: PUBLIC } }
      ]
    ])('%s', async (_label, resource) => {
      await stored(resource);
      const subjects = pod!.subjects('alice');
      expect(subjects).toContain('https://remote.example/activities/9');
      expect(subjects.filter(subject => subject === 'named-graph' || onPodServer(subject))).toEqual([]);
    });

    test('a named graph (@graph on a node) is not written', async () => {
      await stored({
        '@context': AS_URL,
        target: { id: 'https://remote.example/g', '@graph': [{ id: ALICE_POST, to: PUBLIC }] }
      });
      expect(pod!.subjects('alice')).not.toContain(ALICE_POST);
      expect(pod!.subjects('alice')).not.toContain('named-graph');
    });

    test('a document whose real @id is not the id it is stored under is refused, and nothing is written', async () => {
      pod = await startPod();
      // `id` read as a plain property, `ident` as the node's @id: every triple would be about Alice's post.
      const resource = {
        '@context': [AS_URL, { ident: '@id', id: 'as:name' }],
        id: 'https://remote.example/activities/11',
        ident: ALICE_POST,
        to: PUBLIC
      };
      await expect(pod.storeAndLink('alice', resource)).rejects.toMatchObject({
        code: 400,
        type: 'INBOUND_EMBED_REFUSED'
      });
      await expect(pod.remoteStore('alice', { resource })).rejects.toMatchObject({ code: 400 });
      expect(pod.nquads('alice')).toBe('');
    });

    test('a document nested deeper than the limit is refused, and nothing is written', async () => {
      pod = await startPod();
      let node: JsonLd = { id: ALICE_POST, to: PUBLIC };
      for (let i = 0; i < MAX_DEPTH; i += 1) node = { type: 'Note', inReplyTo: node };
      const resource = {
        '@context': AS_URL,
        id: 'https://remote.example/activities/10',
        type: 'Create',
        actor: CAROL,
        target: node
      };
      await expect(pod.storeAndLink('alice', resource)).rejects.toMatchObject({
        code: 400,
        type: 'INBOUND_EMBED_REFUSED'
      });
      expect(pod.nquads('alice')).toBe('');
    });
  });
});

test('is registered on every broker in moleculer.config.js', () => {
  // eslint-disable-next-line global-require
  const source = require('fs').readFileSync(require('path').join(__dirname, '..', 'moleculer.config.js'), 'utf8');
  expect(source).toMatch(/require\('\.\/middlewares\/inbound-embed-check\.mts'\)/);
  const globalSection = source.slice(source.indexOf('const middlewares = fabric.serviceGroup'));
  expect(globalSection).toMatch(
    /middlewares\.unshift\(InboundEmbedCheckMiddleware\(\{ baseUrl: CONFIG\.BASE_URL \}\)\)/
  );
});

describe('lib/inbound-embed-check', () => {
  test('ownerScope: a remote id is scoped to its origin, a local one to its Pod', () => {
    expect(ownerScope('https://Remote.Example:443/users/carol', { baseUrl: BASE })).toEqual({
      self: 'https://remote.example/users/carol',
      origin: 'https://remote.example',
      local: false,
      podPath: null
    });
    expect(ownerScope(`${ALICE}/data/x#frag`, { baseUrl: BASE })).toMatchObject({ local: true, podPath: '/alice' });
    expect(ownerScope('urn:uuid:1', { baseUrl: BASE })).toBeNull();
  });

  test('isOwned compares normalised origins, never prefixes, and keeps a local sender on its Pod', () => {
    const remote = ownerScope('https://remote.example/activities/1', { baseUrl: BASE });
    expect(isOwned('https://remote.example/emojis/1', remote)).toBe(true);
    expect(isOwned('HTTPS://REMOTE.EXAMPLE:443/x', remote)).toBe(true);
    expect(isOwned('https://remote.example:8443/x', remote)).toBe(false);
    expect(isOwned('http://remote.example/x', remote)).toBe(false);
    expect(isOwned('https://remote.example.evil.example/x', remote)).toBe(false);
    expect(isOwned('https://user@remote.example/x', remote)).toBe(false);
    expect(isOwned('https://xn--bcher-kva.example/x', ownerScope('https://bücher.example/a', { baseUrl: BASE }))).toBe(
      true
    );
    const alice = ownerScope(`${ALICE}/data/activities/1`, { baseUrl: BASE });
    expect(isOwned(`${ALICE}/data/notes/2`, alice)).toBe(true);
    expect(isOwned(ALICE, alice)).toBe(true);
    expect(isOwned(`${ALICE}#main-key`, alice)).toBe(true);
    expect(isOwned(`${BASE}alicea/x`, alice)).toBe(false);
    expect(isOwned(`${ALICE}/../bob/data/notes/7`, alice)).toBe(false);
    expect(isOwned(`${ALICE}/%2e%2e/bob/data/notes/7`, alice)).toBe(false);
    expect(isOwned(`${BASE}_acl/alice`, alice)).toBe(false);
    expect(isOwned('https://remote.example/x', null)).toBe(false);
  });

  test('without a known base URL, every id is scoped to its first path segment', () => {
    const scope = ownerScope('https://remote.example/users/carol/statuses/1');
    expect(isOwned('https://remote.example/users/dave', scope)).toBe(true);
    expect(isOwned('https://remote.example/other/x', scope)).toBe(false);
  });

  test('foreignSubjects: named nodes off scope and named graphs; blank nodes are fine', () => {
    const scope = ownerScope('https://remote.example/a', { baseUrl: BASE });
    const quad = (subject: Term, graph: Term = { termType: 'DefaultGraph', value: '' }) => ({ subject, graph });
    expect(
      foreignSubjects(
        [
          quad({ termType: 'NamedNode', value: 'https://remote.example/a' }),
          quad({ termType: 'BlankNode', value: '_:b0' }),
          quad({ termType: 'NamedNode', value: ALICE_POST }),
          quad({ termType: 'BlankNode', value: '_:b1' }, { termType: 'NamedNode', value: 'https://remote.example/g' })
        ],
        scope
      )
    ).toEqual([ALICE_POST, 'graph https://remote.example/g']);
  });

  test('sanitizeExpanded keeps references and leaves its input unchanged', () => {
    const scope = ownerScope('https://remote.example/a', { baseUrl: BASE });
    const expanded = [
      {
        '@id': 'https://remote.example/a',
        [`${AS}target`]: [{ '@id': ALICE_POST, [`${AS}to`]: [{ '@id': PUBLIC }] }],
        [`${AS}tag`]: [{ '@id': 'https://remote.example/e', [`${AS}name`]: [{ '@value': 'e' }] }]
      },
      { '@id': BOB_POST, [`${AS}to`]: [{ '@id': PUBLIC }] }
    ];
    const copy = JSON.parse(JSON.stringify(expanded));
    const { document, changed } = sanitizeExpanded(expanded, scope, 'https://remote.example/a');
    expect(changed).toBe(true);
    expect(document).toEqual([
      {
        '@id': 'https://remote.example/a',
        [`${AS}target`]: [{ '@id': ALICE_POST }],
        [`${AS}tag`]: [{ '@id': 'https://remote.example/e', [`${AS}name`]: [{ '@value': 'e' }] }]
      }
    ]);
    expect(expanded).toEqual(copy);
  });
});

describe('middleware result cache', () => {
  const { hasFixedContexts } = require('../middlewares/inbound-embed-check.mts');

  test('only contexts that cannot change make a resource cacheable', () => {
    const origin = 'https://pod.example';
    expect(hasFixedContexts(AS_URL, origin)).toBe(true);
    expect(hasFixedContexts([AS_URL, 'https://pod.example/.well-known/context.jsonld'], origin)).toBe(true);
    expect(hasFixedContexts([AS_URL, { sensitive: 'as:sensitive' }], origin)).toBe(true);
    expect(hasFixedContexts([AS_URL, 'https://evil.example/ctx'], origin)).toBe(false);
    expect(hasFixedContexts({ '@import': 'https://evil.example/ctx' }, origin)).toBe(false);
    expect(
      hasFixedContexts([AS_URL, { quote: { '@id': 'x:q', '@context': 'https://evil.example/ctx' } }], origin)
    ).toBe(false);
  });

  test('a resource with a remote context is checked again when the context changes', async () => {
    const REMOTE_CTX = 'https://evil.example/ctx';
    let remoteContext = { '@context': { see: { '@id': 'https://evil.example/ns#see', '@type': '@id' } } };
    const calls = { toRDF: 0 };
    const middleware = InboundEmbedCheckMiddleware({ baseUrl: BASE, logger: null });
    const loader = async (url: string) => {
      if (url === AS_URL) return { contextUrl: null, documentUrl: url, document: AS_CONTEXT_DOCUMENT };
      if (url === REMOTE_CTX) return { contextUrl: null, documentUrl: url, document: remoteContext };
      throw new Error(`unexpected ${url}`);
    };
    const ctx = {
      params: {},
      call: async (action: string, params: JsonLd) => {
        if (action === 'jsonld.parser.toRDF') {
          calls.toRDF += 1;
          return jsonld.toRDF(params.input, { documentLoader: loader });
        }
        if (action === 'jsonld.parser.expand') return jsonld.expand(params.input, { documentLoader: loader });
        if (action === 'jsonld.parser.compact') {
          return jsonld.compact(params.input, params.context, { documentLoader: loader });
        }
        throw new Error(`unexpected ${action}`);
      }
    };
    const stored: unknown[] = [];
    const handler = middleware.localAction((c: Ctx) => stored.push(c.params.resource), { name: 'ldp.remote.store' });
    const resource = {
      '@context': [AS_URL, REMOTE_CTX],
      id: 'https://remote.example/activities/9',
      type: 'Like',
      actor: 'https://remote.example/users/carol',
      object: 'https://remote.example/notes/1',
      see: { id: ALICE_POST, to: PUBLIC }
    };
    // First delivery: `see` is a term of its own, so the embedded node about Alice's post is foreign and dropped.
    await handler({ ...ctx, params: { resource: JSON.parse(JSON.stringify(resource)) } });
    expect(JSON.stringify(stored[0])).not.toContain('Public');
    // The context changes (e.g. reloaded after eviction): the same JSON is checked again, not reused.
    remoteContext = { '@context': { see: { '@id': 'https://evil.example/ns#other', '@type': '@id' } } };
    await handler({ ...ctx, params: { resource: JSON.parse(JSON.stringify(resource)) } });
    expect(calls.toRDF).toBeGreaterThanOrEqual(4);
    expect(JSON.stringify(stored[1])).not.toContain('Public');
  });
});
