'use strict';

import type { ServiceBroker as Broker } from 'moleculer';

// The SemApps services import @semapps/crypto, @semapps/ldp and @semapps/triplestore, whose full module graphs
// need native and ES-module-only dependencies Jest cannot load. Only these helpers are used here.
jest.mock('@semapps/crypto', () => ({ credentialsContext: {} }));
jest.mock('@semapps/ldp', () => ({
  arrayOf: (value: unknown) => (value === undefined || value === null ? [] : Array.isArray(value) ? value : [value]),
  getType: (resource: Record<string, unknown> | null | undefined) => resource && (resource.type || resource['@type'])
}));
jest.mock('@semapps/triplestore', () => ({
  sanitizeSparqlQuery: (strings: TemplateStringsArray, ...values: unknown[]) => String.raw({ raw: strings }, ...values)
}));
// SemApps' remotePost sends the signed activity with node-fetch: nothing leaves the test.
jest.mock('node-fetch', () => jest.fn(async () => ({ ok: true, status: 202, statusText: 'Accepted' })));

const crypto = require('crypto');
const jsonld = require('jsonld');
const { ServiceBroker }: typeof import('moleculer') = require('moleculer');
const AS_CONTEXT_DOCUMENT = require('../config/context-as.json');
const SUBSERVICES = '@semapps/activitypub/dist/services/activitypub/subservices';
const OutboxService = require(`${SUBSERVICES}/outbox.js`).default;
const InboxService = require(`${SUBSERVICES}/inbox.js`).default;
const ObjectService = require(`${SUBSERVICES}/object.js`).default;
const FollowService = require(`${SUBSERVICES}/follow.js`).default;
const SideEffectsService = require(`${SUBSERVICES}/side-effects.js`).default;
const FakeQueueMixin = require('@semapps/activitypub/dist/mixins/fake-queue.js').default;
const ActivitiesHandlerMixin = require('@semapps/activitypub/dist/mixins/activities-handler.js').default;
const { ActorBindingMiddleware } = require('../middlewares/actor-binding.mts');
const { ApdmInboundBatchService: InboundBatchService } = require('../services/apdm-inbound-batch.service.mts');
const signingSchema = require('../services/signing.service.mts').SigningService;
const {
  ENV,
  sameIri,
  isOnActorPod,
  outboxRefusalReason,
  expandedOutboxRefusalReason,
  inboundIdRefusalReason,
  storedOwnersQuery,
  storedResourceRefusalReason,
  signedBodyRefusalReason
} = require('../lib/actor-binding.mts');

const BASE = 'http://localhost:3000/';
const ALICE = `${BASE}alice`; // local user, the one posting
const BOB = `${BASE}bob`; // local user, a recipient
const CAROL = `${BASE}carol`; // local user, the one impersonated
// Remote actors on http://localhost so that SemApps' remotePost runs under NODE_ENV=test (it skips other hosts).
const RITA = 'http://localhost:4000/users/rita';
const EVE = 'http://localhost:4000/users/eve'; // on Rita's server
const MALLORY = 'http://localhost:5000/users/mallory';
const PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';
const AS_URL = 'https://www.w3.org/ns/activitystreams';

// ActivityStreams documents as the services pass them around: JSON-LD, so their shape is open.
type AsObject = Record<string, any>;
// An ActivityStreams reference: an IRI, or a node carrying its id.
type AsReference = string | { id?: string; '@id'?: string } | null | undefined;

async function documentLoader(url: string) {
  if (url === AS_URL) return { contextUrl: null, documentUrl: url, document: AS_CONTEXT_DOCUMENT };
  throw new Error(`No network in tests: ${url}`);
}

const listOf = <T>(value: T | T[] | null | undefined): T[] =>
  value === undefined || value === null ? [] : Array.isArray(value) ? value : [value];
const idOf = (value: AsReference) => (typeof value === 'string' ? value : value && (value.id || value['@id']));
type AsId = ReturnType<typeof idOf>;

// SemApps logs the errors of the handlers it runs (here: the follow handler's refused Accept, without the check).
beforeAll(() => {
  jest.spyOn(console, 'error').mockImplementation(() => {});
});
afterAll(() => {
  (console.error as jest.MockedFunction<typeof console.error>).mockRestore();
});

async function withBindingOff<T>(run: () => Promise<T>): Promise<T> {
  const previous = process.env[ENV];
  process.env[ENV] = 'false';
  try {
    return await run();
  } finally {
    if (previous === undefined) delete process.env[ENV];
    else process.env[ENV] = previous;
  }
}

async function settle(predicate: () => boolean = () => true) {
  // SemApps delivers to local inboxes without waiting under NODE_ENV=test.
  for (let i = 0; i < 50; i += 1) {
    await new Promise(resolve => setImmediate(resolve));
    if (predicate()) return;
  }
}

/**
 * A Pod provider with the real SemApps 1.3.6 outbox, inbox, object.wrap, side-effects and follow services, and
 * in-memory stand-ins for storage, accounts and signing. `pod.effects` records every side effect run, as whom.
 */
interface Effect {
  boxType: string;
  key: string;
  actorUri: string;
  webId: string;
  actor: AsId;
}
interface Pod {
  activities: Map<string, AsObject>;
  collections: Map<string, Set<AsId>>;
  datasets: Map<string, Map<AsId, AsObject>>;
  signedAs: string[];
  effects: Effect[];
  delivered: { recipient: string; actor: AsId }[];
  items(uri: string): AsId[];
  stored(username: string, id: string): AsObject | undefined;
  store(username: string, resource: AsObject): void;
  broker: Broker;
  post(outboxOwner: string, activity: AsObject, meta?: Record<string, unknown>): Promise<any>;
  receive(recipient: string, activity: AsObject, sender?: AsId): Promise<unknown>;
  receiveBatch(
    recipients: string[],
    activity: AsObject,
    sender?: AsId
  ): Promise<{ results: { targetInbox: string; status: number }[] }>;
}

async function startPod({
  triplestoreQuery,
  compactStorage = false
}: { triplestoreQuery?: (params: unknown, pod: Pod) => unknown; compactStorage?: boolean } = {}): Promise<Pod> {
  // The methods, the broker included, are added below before the Pod is returned.
  const pod = {
    activities: new Map(), // activities minted by the outboxes
    collections: new Map(), // collectionUri -> Set of item ids
    datasets: new Map(), // username -> Map(id -> resource) (ldp.remote.store)
    signedAs: [], // actorUri of every native signature
    effects: [], // { boxType, key, actorUri, webId, actor } for every handler run
    delivered: [] // { recipient, actor } for every local delivery
  } as unknown as Pod;
  let minted = 0;
  const usernameOf = (webId: string) => webId.slice(BASE.length).split('/')[0]!;
  const items = (uri: string) => {
    if (!pod.collections.has(uri)) pod.collections.set(uri, new Set());
    return pod.collections.get(uri)!;
  };
  const dataset = (name: string) => {
    if (!pod.datasets.has(name)) pod.datasets.set(name, new Map());
    return pod.datasets.get(name)!;
  };
  pod.items = uri => [...items(uri)];
  pod.stored = (username, id) => dataset(username).get(id);
  pod.store = (username, resource) => dataset(username).set(idOf(resource), resource);

  const broker = new ServiceBroker({ logger: false, middlewares: [ActorBindingMiddleware({ logger: null })] });

  broker.createService({ name: 'activitypub.collections-registry', actions: { register: () => null } });
  broker.createService({
    name: 'activitypub.collection',
    actions: {
      exist: () => true,
      getOwner: ctx => ctx.params.collectionUri.replace(/\/(outbox|inbox)$/u, ''),
      add: ctx => {
        items(ctx.params.collectionUri).add(idOf(ctx.params.item));
      },
      remove: ctx => {
        items(ctx.params.collectionUri).delete(idOf(ctx.params.item));
      },
      includes: ctx => items(ctx.params.collectionUri).has(ctx.params.itemUri)
    }
  });
  broker.createService({ name: 'jsonld.context', actions: { get: () => AS_URL } });
  // The real JSON-LD processor, with the ActivityStreams context served from config/ as the Pod does.
  broker.createService({
    name: 'jsonld.parser',
    actions: {
      expand: ctx => jsonld.expand(ctx.params.input, { ...ctx.params.options, documentLoader }),
      compact: ctx => jsonld.compact(ctx.params.input, ctx.params.context, { ...ctx.params.options, documentLoader })
    }
  });
  broker.createService({
    name: 'activitypub.object',
    actions: { wrap: ObjectService.actions.wrap, process: ctx => ctx.params.activity }
  });
  broker.createService({
    name: 'activitypub.activity',
    actions: {
      getContainerUri: ctx => `${ctx.params.webId}/data/activities`,
      post: async ctx => {
        minted += 1;
        const id = `${ctx.params.containerUri}/${minted}`;
        // compactStorage: as the triplestore does, keep the triples the activity's own context gives and read them
        // back with the Pod's context.
        const stored = compactStorage
          ? await jsonld.compact(await jsonld.expand({ ...ctx.params.resource, id }, { documentLoader }), AS_URL, {
              documentLoader
            })
          : { ...ctx.params.resource, id };
        pod.activities.set(id, stored);
        return id;
      },
      get: ctx => pod.activities.get(ctx.params.resourceUri),
      delete: ctx => {
        pod.activities.delete(ctx.params.resourceUri);
      },
      attach: () => null,
      getRecipients: ctx => {
        const { activity } = ctx.params;
        return [...new Set(['to', 'cc', 'bto', 'bcc'].flatMap(field => listOf(activity[field])))].filter(
          uri => typeof uri === 'string' && uri !== PUBLIC
        );
      }
    }
  });
  broker.createService({
    name: 'auth.account',
    actions: {
      findByWebId: ctx =>
        ctx.params.webId && ctx.params.webId.startsWith(BASE)
          ? { username: usernameOf(ctx.params.webId), webId: ctx.params.webId }
          : null,
      findDatasetByWebId: ctx => usernameOf(ctx.params.webId)
    }
  });
  broker.createService({
    name: 'activitypub.actor',
    actions: {
      getCollectionUri: ctx => `${ctx.params.actorUri}/${ctx.params.predicate}`,
      get: ctx => {
        const uri = ctx.params.actorUri;
        return {
          id: uri,
          inbox: `${uri}/inbox`,
          outbox: `${uri}/outbox`,
          followers: `${uri}/followers`,
          following: `${uri}/following`
        };
      }
    }
  });
  broker.createService({
    name: 'signature',
    actions: {
      generateSignatureHeaders: ctx => {
        pod.signedAs.push(ctx.params.actorUri);
        return { Date: new Date().toUTCString(), Signature: `keyId="${ctx.params.actorUri}#main-key"` };
      }
    }
  });
  broker.createService({
    name: 'ldp.remote',
    actions: {
      store: ctx => {
        const username = ctx.params.dataset || ctx.meta.dataset || usernameOf(ctx.params.webId);
        pod.store(username, ctx.params.resource);
        pod.delivered.push({ recipient: ctx.params.webId, actor: idOf(ctx.params.resource.actor) });
      }
    }
  });
  broker.createService({
    name: 'ldp.resource',
    actions: {
      exist: () => true,
      get: ctx => {
        const resource = pod.activities.get(ctx.params.resourceUri);
        if (!resource) throw Object.assign(new Error('Not found'), { code: 404 });
        return resource;
      }
    }
  });
  broker.createService({
    name: 'triplestore',
    actions: {
      query: async ctx => {
        if (triplestoreQuery) return triplestoreQuery(ctx.params, pod);
        // Answers storedOwnersQuery from what ldp.remote.store wrote in the dataset.
        const subject = /<([^>]+)> \?p \?o/u.exec(ctx.params.query);
        if (!subject) throw new Error(`Unexpected query: ${ctx.params.query}`);
        const resource = dataset(ctx.params.dataset).get(subject[1]);
        if (!resource) return [];
        const owners = [...listOf(resource.actor), ...listOf(resource.attributedTo)].map(idOf);
        return owners.length > 0 ? owners.map(value => ({ owner: { value } })) : [{}];
      }
    }
  });
  broker.createService({
    name: 'activitypub.side-effects',
    mixins: [SideEffectsService, FakeQueueMixin],
    settings: { podProvider: true }
  });
  // Records every side effect, as whom it runs.
  interface ProbeContext { meta: { webId: string } }
  broker.createService({
    name: 'probe',
    mixins: [ActivitiesHandlerMixin],
    activities: {
      any: {
        match: async (activity: AsObject) => ({ match: true, dereferencedActivity: activity }),
        async onEmit(ctx: ProbeContext, activity: AsObject, actorUri: string) {
          pod.effects.push({
            boxType: 'outbox',
            key: 'any',
            actorUri,
            webId: ctx.meta.webId,
            actor: idOf(activity.actor)
          });
        },
        async onReceive(ctx: ProbeContext, activity: AsObject, actorUri: string) {
          pod.effects.push({
            boxType: 'inbox',
            key: 'any',
            actorUri,
            webId: ctx.meta.webId,
            actor: idOf(activity.actor)
          });
        }
      }
    }
  });
  broker.createService({
    name: 'activitypub.outbox',
    mixins: [OutboxService, FakeQueueMixin],
    settings: { baseUri: BASE, podProvider: true }
  });
  broker.createService({ name: 'activitypub.inbox', mixins: [InboxService], settings: { podProvider: true } });
  // The sidecar's handover of one activity to several inboxes, which stores it without going through inbox.post.
  broker.createService(InboundBatchService);
  broker.createService({ name: 'activitypub.follow', mixins: [FollowService], settings: { baseUri: BASE } });

  await broker.start();
  pod.broker = broker;
  pod.post = (outboxOwner, activity, meta = { webId: outboxOwner }) =>
    broker.call('activitypub.outbox.post', { collectionUri: `${outboxOwner}/outbox`, ...activity }, { meta });
  pod.receive = (recipient, activity, sender = idOf(activity.actor)) =>
    broker.call(
      'activitypub.inbox.post',
      { collectionUri: `${recipient}/inbox`, ...activity },
      { meta: { webId: sender, skipSignatureValidation: true } }
    );
  pod.receiveBatch = (recipients, activity, sender = idOf(activity.actor)) =>
    broker.call(
      'apdm.inbound-batch.deliver',
      { collectionUris: recipients.map(recipient => `${recipient}/inbox`), activity },
      { meta: { webId: sender, skipSignatureValidation: true } }
    );
  return pod;
}

// ---------------------------------------------------------------------------------------------------------------

describe('lib/actor-binding', () => {
  test('IRIs are compared once normalised, never by prefix', () => {
    expect(sameIri('http://LOCALHOST:3000/alice', 'http://localhost:3000/alice')).toBe(true);
    expect(sameIri('https://pod.example:443/alice', 'https://pod.example/alice')).toBe(true);
    expect(sameIri(`${ALICE}x`, ALICE)).toBe(false);
    expect(sameIri(`${ALICE}/`, ALICE)).toBe(false);
    expect(sameIri(null, ALICE)).toBe(false);
  });

  test("a resource is on an actor's Pod only under the actor's own path", () => {
    expect(isOnActorPod(`${ALICE}/data/activities/1`, ALICE)).toBe(true);
    expect(isOnActorPod(ALICE, ALICE)).toBe(true);
    expect(isOnActorPod(`${ALICE}x/data/1`, ALICE)).toBe(false); // alicex is another Pod
    expect(isOnActorPod(`${ALICE}/../carol/data/1`, ALICE)).toBe(false);
    expect(isOnActorPod(`${ALICE}/%2e%2e/carol/data/1`, ALICE)).toBe(false);
    expect(isOnActorPod(`${CAROL}/data/1`, ALICE)).toBe(false);
    expect(isOnActorPod('http://localhost:3001/alice/data/1', ALICE)).toBe(false);
  });

  test('outbox: actor and attributedTo, when given, are the outbox owner', () => {
    expect(outboxRefusalReason({ type: 'Follow', object: RITA }, ALICE)).toBeNull();
    expect(outboxRefusalReason({ type: 'Follow', actor: ALICE, object: RITA }, ALICE)).toBeNull();
    expect(outboxRefusalReason({ type: 'Follow', actor: { id: ALICE }, object: RITA }, ALICE)).toBeNull();
    expect(outboxRefusalReason({ type: 'Follow', actor: CAROL, object: RITA }, ALICE)).toMatch(/actor/);
    expect(outboxRefusalReason({ type: 'Follow', actor: [ALICE, CAROL], object: RITA }, ALICE)).toMatch(/actor/);
    expect(outboxRefusalReason({ type: 'Follow', actor: `${ALICE}/`, object: RITA }, ALICE)).toMatch(/actor/);
    expect(outboxRefusalReason({ type: 'Follow', 'as:actor': CAROL, object: RITA }, ALICE)).toMatch(/actor/);
    // A bare object becomes a Create whose actor is its attributedTo.
    expect(outboxRefusalReason({ type: 'Note', attributedTo: ALICE }, ALICE)).toBeNull();
    expect(outboxRefusalReason({ type: 'Note', attributedTo: CAROL }, ALICE)).toMatch(/attributedTo/);
    // What a Create or an Update carries.
    const note = (attributedTo: string | string[]) => ({ type: 'Note', attributedTo, content: 'hi' });
    expect(outboxRefusalReason({ type: 'Create', actor: ALICE, object: note(ALICE) }, ALICE)).toBeNull();
    expect(outboxRefusalReason({ type: 'Create', object: note(CAROL) }, ALICE)).toMatch(/attributed/);
    expect(outboxRefusalReason({ type: 'Update', object: note([ALICE, CAROL]) }, ALICE)).toMatch(/attributed/);
    // Other activities carry others' objects legitimately (an Accept of someone's Follow, an Announce).
    expect(
      outboxRefusalReason(
        { type: 'Accept', actor: ALICE, object: { type: 'Follow', actor: RITA, object: ALICE } },
        ALICE
      )
    ).toBeNull();
    expect(outboxRefusalReason({ type: 'Announce', object: note(RITA) }, ALICE)).toBeNull();
  });

  test('outbox, as JSON-LD reads it: every actor and author is the outbox owner, by reference', () => {
    const AS_NS = 'https://www.w3.org/ns/activitystreams#';
    const node = (property: string, value: object) => [{ '@type': [`${AS_NS}Like`], [`${AS_NS}${property}`]: [value] }];
    expect(expandedOutboxRefusalReason(node('actor', { '@id': ALICE }), ALICE)).toBeNull();
    expect(expandedOutboxRefusalReason(node('actor', { '@id': CAROL }), ALICE)).toMatch(/actor/);
    // A literal or a node without an id is no reference to the owner.
    expect(expandedOutboxRefusalReason(node('actor', { '@value': ALICE }), ALICE)).toMatch(/actor/);
    expect(expandedOutboxRefusalReason(node('actor', { [`${AS_NS}name`]: [{ '@value': 'x' }] }), ALICE)).toMatch(
      /actor/
    );
    expect(expandedOutboxRefusalReason(node('attributedTo', { '@id': CAROL }), ALICE)).toMatch(/attributedTo/);
    const create = (attributedTo: string) => [
      {
        '@type': [`${AS_NS}Create`],
        [`${AS_NS}object`]: [{ '@type': [`${AS_NS}Note`], [`${AS_NS}attributedTo`]: [{ '@id': attributedTo }] }]
      }
    ];
    expect(expandedOutboxRefusalReason(create(ALICE), ALICE)).toBeNull();
    expect(expandedOutboxRefusalReason(create(CAROL), ALICE)).toMatch(/attributed/);
  });

  test("inbound: a stored activity's id is on its sender's server, and on its own Pod for a local sender", () => {
    const local = { localOrigin: 'http://localhost:3000' };
    expect(inboundIdRefusalReason(`${RITA}/activities/1`, RITA, local)).toBeNull();
    expect(inboundIdRefusalReason(undefined, RITA, local)).toBeNull();
    expect(inboundIdRefusalReason(`${MALLORY}#follow/1`, MALLORY, local)).toBeNull(); // transient, not stored
    expect(inboundIdRefusalReason('http://localhost:4000/users/rita/activities/1', MALLORY, local)).toMatch(/server/);
    expect(inboundIdRefusalReason(`${CAROL}/data/activities/1`, MALLORY, local)).toMatch(/server/);
    expect(inboundIdRefusalReason('urn:uuid:1', MALLORY, local)).toMatch(/http/);
    expect(inboundIdRefusalReason(`${ALICE}/data/activities/1`, ALICE, local)).toBeNull();
    expect(inboundIdRefusalReason(`${CAROL}/data/activities/1`, ALICE, local)).toMatch(/Pod/);
  });

  test("inbound: what is stored under the id must be the sender's own", () => {
    expect(storedResourceRefusalReason([], RITA)).toBeNull();
    expect(storedResourceRefusalReason([{ owner: { value: RITA } }], RITA)).toBeNull();
    expect(storedResourceRefusalReason([{ owner: { value: RITA } }], EVE)).toMatch(/another actor/);
    expect(storedResourceRefusalReason([{ owner: { value: RITA } }, { owner: { value: EVE } }], EVE)).toMatch(
      /another actor/
    );
    expect(storedResourceRefusalReason([{}], RITA)).toMatch(/no actor/);
    expect(() => storedOwnersQuery('http://x.example/a> ?p ?o } #')).toThrow();
  });

  test('signing: only for the actor the body names, and for an activity minted in that Pod', () => {
    const body = (activity: AsObject) => JSON.stringify(activity);
    expect(signedBodyRefusalReason(undefined, CAROL)).toBeNull();
    expect(signedBodyRefusalReason('not json', CAROL)).toBeNull();
    expect(signedBodyRefusalReason(body({ id: `${CAROL}/data/activities/1`, actor: CAROL }), CAROL)).toBeNull();
    expect(signedBodyRefusalReason(Buffer.from(body({ id: `${CAROL}/data/a/1`, actor: CAROL })), CAROL)).toBeNull();
    expect(signedBodyRefusalReason(body({ id: `${CAROL}/data/activities/1`, actor: ALICE }), CAROL)).toMatch(/actor/);
    // Minted by Alice's outbox, naming Carol: the impersonation pattern.
    expect(signedBodyRefusalReason(body({ id: `${ALICE}/data/activities/1`, actor: CAROL }), CAROL)).toMatch(/outbox/);
    expect(
      signedBodyRefusalReason(
        body({ id: `${CAROL}/data/a/1`, actor: CAROL, type: 'Create', object: { attributedTo: ALICE } }),
        CAROL
      )
    ).toMatch(/attributed/);
  });
});

// ---------------------------------------------------------------------------------------------------------------

describe('outbox impersonation, through the real SemApps outbox', () => {
  let pod: Pod;
  beforeEach(async () => {
    pod = await startPod();
  });
  afterEach(async () => {
    await pod.broker.stop();
  });

  // Alice posts to her own outbox a Follow claiming to be Carol, to a remote actor and to Bob (local).
  const forgedFollow = () => ({ type: 'Follow', actor: CAROL, object: RITA, to: [RITA, BOB] });

  test('is refused with 403 before anything is stored, run, delivered or signed', async () => {
    await expect(pod.post(ALICE, forgedFollow())).rejects.toMatchObject({ code: 403, type: 'ACTOR_NOT_OUTBOX_OWNER' });
    await settle();

    expect(pod.activities.size).toBe(0);
    expect(pod.items(`${ALICE}/outbox`)).toEqual([]);
    expect(pod.effects).toEqual([]);
    expect(pod.delivered).toEqual([]);
    expect(pod.signedAs).toEqual([]);
  });

  test('a bare object attributed to someone else is refused too (SemApps would make them its actor)', async () => {
    await expect(
      pod.post(ALICE, { type: 'Note', attributedTo: CAROL, content: 'not mine', to: [RITA, BOB] })
    ).rejects.toMatchObject({ code: 403 });
    await expect(
      pod.post(ALICE, { type: 'Create', object: { type: 'Note', attributedTo: CAROL }, to: [RITA] })
    ).rejects.toMatchObject({ code: 403 });
    await settle();
    expect(pod.signedAs).toEqual([]);
    expect(pod.effects).toEqual([]);
  });

  test('also when an app or an internal caller posts as the system', async () => {
    await expect(pod.post(ALICE, forgedFollow(), { webId: 'system' })).rejects.toMatchObject({ code: 403 });
    expect(pod.signedAs).toEqual([]);
  });

  test("the owner's own posts are unchanged: actor filled in, run, delivered and signed as the owner", async () => {
    const posted = await pod.post(ALICE, { type: 'Follow', object: RITA, to: [RITA, BOB] });
    await settle(() => pod.delivered.length > 0);

    expect(posted.actor).toBe(ALICE);
    expect(posted.id.startsWith(`${ALICE}/data/activities/`)).toBe(true);
    expect(pod.signedAs).toEqual([ALICE]);
    expect(pod.effects).toEqual(
      expect.arrayContaining([
        { boxType: 'outbox', key: 'any', actorUri: ALICE, webId: ALICE, actor: ALICE },
        { boxType: 'inbox', key: 'any', actorUri: BOB, webId: BOB, actor: ALICE }
      ])
    );
    expect(pod.delivered).toEqual([{ recipient: BOB, actor: ALICE }]);

    // With the actor given, and with a Note attributed to the owner.
    await expect(pod.post(ALICE, { type: 'Follow', actor: ALICE, object: RITA, to: RITA })).resolves.toMatchObject({
      actor: ALICE
    });
    await expect(
      pod.post(ALICE, { type: 'Note', attributedTo: ALICE, content: 'mine', to: RITA })
    ).resolves.toMatchObject({ type: 'Create', actor: ALICE });
    expect(pod.signedAs).toEqual([ALICE, ALICE, ALICE]);
  });

  test('without the check (off switch), SemApps runs, delivers and signs the forged activity as the victim', async () => {
    await withBindingOff(async () => {
      const posted = await pod.post(ALICE, forgedFollow());
      await settle(() => pod.delivered.length > 0);

      // Minted and stored in Alice's Pod, but sent as Carol, everywhere.
      expect(posted.id.startsWith(`${ALICE}/data/activities/`)).toBe(true);
      expect(posted.actor).toBe(CAROL);
      expect(pod.effects).toEqual(
        expect.arrayContaining([
          // The outbox side effects (follow, block, like...) run as Carol, with Carol's rights.
          { boxType: 'outbox', key: 'any', actorUri: CAROL, webId: CAROL, actor: CAROL },
          // Same-server spoofing: Bob receives it from Carol.
          { boxType: 'inbox', key: 'any', actorUri: BOB, webId: BOB, actor: CAROL }
        ])
      );
      expect(pod.delivered).toEqual([{ recipient: BOB, actor: CAROL }]);
      // Signed with Carol's key for the remote recipient.
      expect(pod.signedAs).toEqual([CAROL]);
    });
  });

  test('the native signer refuses an activity minted in another Pod, whatever reaches it', async () => {
    const body = JSON.stringify({ id: `${ALICE}/data/activities/9`, type: 'Follow', actor: CAROL, object: RITA });
    await expect(
      pod.broker.call('signature.generateSignatureHeaders', {
        url: `${RITA}/inbox`,
        method: 'POST',
        body,
        actorUri: CAROL
      })
    ).rejects.toMatchObject({ code: 403, type: 'SIGNING_ACTOR_MISMATCH' });
    // GETs (no body) and the actor's own activities are signed as before.
    await pod.broker.call('signature.generateSignatureHeaders', { url: RITA, method: 'GET', actorUri: CAROL });
    await pod.broker.call('signature.generateSignatureHeaders', {
      url: `${RITA}/inbox`,
      method: 'POST',
      body: JSON.stringify({ id: `${CAROL}/data/activities/1`, type: 'Follow', actor: CAROL, object: RITA }),
      actorUri: CAROL
    });
    expect(pod.signedAs).toEqual([CAROL, CAROL]);
  });
});

// ---------------------------------------------------------------------------------------------------------------

describe('outbox impersonation through JSON-LD, stored and read back as the triplestore does', () => {
  let pod: Pod;
  beforeEach(async () => {
    pod = await startPod({ compactStorage: true });
  });
  afterEach(async () => {
    await pod.broker.stop();
  });

  // A term of the poster's own context that means as:actor (or as:attributedTo). `actor: []` keeps SemApps from
  // filling in the outbox owner: once stored and read back with the Pod's context, Carol is the only actor.
  const aliased = (term: string, iri: string) => ({ [term]: { '@id': iri, '@type': '@id' } });

  test('an actor given under another term of the context is refused', async () => {
    await expect(
      pod.post(ALICE, {
        '@context': [AS_URL, aliased('by', 'as:actor')],
        type: 'Like',
        actor: [],
        by: CAROL,
        object: `${BOB}/data/notes/1`,
        to: [BOB]
      })
    ).rejects.toMatchObject({ code: 403, type: 'ACTOR_NOT_OUTBOX_OWNER' });
    await settle();
    expect(pod.activities.size).toBe(0);
    expect(pod.effects).toEqual([]);
    expect(pod.delivered).toEqual([]);
  });

  test('so is one nested with @nest, and an author given under another term', async () => {
    await expect(
      pod.post(ALICE, {
        '@context': [AS_URL, { meta: '@nest' }],
        type: 'Like',
        actor: [],
        meta: { actor: CAROL },
        object: `${BOB}/data/notes/1`,
        to: [BOB]
      })
    ).rejects.toMatchObject({ code: 403 });
    await expect(
      pod.post(ALICE, {
        '@context': [AS_URL, aliased('author', 'as:attributedTo')],
        type: 'Create',
        object: { type: 'Note', author: CAROL, content: 'not mine' },
        to: [BOB]
      })
    ).rejects.toMatchObject({ code: 403 });
    await settle();
    expect(pod.activities.size).toBe(0);
    expect(pod.effects).toEqual([]);
  });

  test("the owner's posts with a context of their own are unchanged", async () => {
    const posted = await pod.post(ALICE, {
      '@context': [
        AS_URL,
        { toot: 'http://joinmastodon.org/ns#', sensitive: 'as:sensitive' },
        aliased('by', 'as:actor')
      ],
      type: 'Like',
      by: ALICE,
      actor: [],
      sensitive: false,
      // Not stored by SemApps, so not read as JSON-LD here either (its contexts may not be at hand).
      capability: { '@context': 'https://contexts.example/credentials', type: 'VerifiablePresentation' },
      object: `${BOB}/data/notes/1`,
      to: [BOB]
    });
    await settle(() => pod.delivered.length > 0);
    expect(posted.actor).toBe(ALICE);
    expect(pod.delivered).toEqual([{ recipient: BOB, actor: ALICE }]);
  });

  test('an activity whose context cannot be read is refused before anything is stored', async () => {
    await expect(
      pod.post(ALICE, { '@context': 'https://contexts.example/unreachable', type: 'Like', object: RITA, to: [BOB] })
    ).rejects.toMatchObject({ code: 400 });
    expect(pod.activities.size).toBe(0);
    expect(pod.effects).toEqual([]);
  });

  test('without the check (off switch), the aliased actor is run and delivered as Carol', async () => {
    await withBindingOff(async () => {
      await pod.post(ALICE, {
        '@context': [AS_URL, aliased('by', 'as:actor')],
        type: 'Like',
        actor: [],
        by: CAROL,
        object: `${BOB}/data/notes/1`,
        to: [BOB]
      });
      await settle(() => pod.delivered.length > 0);
    });
    expect(pod.effects).toEqual(
      expect.arrayContaining([
        { boxType: 'outbox', key: 'any', actorUri: CAROL, webId: CAROL, actor: CAROL },
        { boxType: 'inbox', key: 'any', actorUri: BOB, webId: BOB, actor: CAROL }
      ])
    );
  });
});

// ---------------------------------------------------------------------------------------------------------------

describe('sidecar signing (signing.signHttpRequestsBatch)', () => {
  const { privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' }
  });

  const service = () => ({
    settings: signingSchema.settings,
    ...signingSchema.methods,
    logger: { warn: () => {}, info: () => {}, debug: () => {} },
    _auth: () => {},
    _validateLocalActor: async (_ctx: unknown, actorUri: string) => ({
      ok: true,
      account: { webId: actorUri },
      actor: { id: actorUri }
    }),
    _resolveActivityPubSigningMaterial: async (_ctx: unknown, actorUri: string) => ({
      ok: true,
      keyId: `${actorUri}#main-key`,
      privateKeyPem: privateKey
    })
  });

  const request = (requestId: string, actorUri: string, activity: AsObject) => ({
    requestId,
    actorUri,
    method: 'POST',
    profile: 'ap_post_v1',
    target: { host: 'localhost:4000', path: '/users/rita/inbox' },
    body: { bytes: JSON.stringify(activity), encoding: 'utf8' },
    digest: { mode: 'server_compute' }
  });

  const sign = (requests: ReturnType<typeof request>[]) =>
    signingSchema.actions.signHttpRequestsBatch.handler.call(service(), { params: { requests }, meta: {} });

  test('refuses to sign for an actor other than the outbox the activity came from', async () => {
    const { results } = await sign([
      request('own', CAROL, { id: `${CAROL}/data/activities/1`, type: 'Follow', actor: CAROL, object: RITA }),
      request('forged', CAROL, { id: `${ALICE}/data/activities/2`, type: 'Follow', actor: CAROL, object: RITA }),
      request('other-actor', CAROL, { id: `${CAROL}/data/activities/3`, type: 'Follow', actor: ALICE, object: RITA })
    ]);
    const byId = Object.fromEntries(results.map((result: { requestId: string }) => [result.requestId, result]));
    expect(byId.own).toMatchObject({ ok: true, actorUri: CAROL });
    expect(byId.forged).toMatchObject({ ok: false, error: { code: 'ACTOR_MISMATCH', retryable: false } });
    expect(byId['other-actor']).toMatchObject({ ok: false, error: { code: 'ACTOR_MISMATCH' } });
  });

  test('off switch: signs as before', async () => {
    await withBindingOff(async () => {
      const { results } = await sign([
        request('forged', CAROL, { id: `${ALICE}/data/activities/2`, type: 'Follow', actor: CAROL, object: RITA })
      ]);
      expect(results[0]).toMatchObject({ ok: true });
    });
  });
});

// ---------------------------------------------------------------------------------------------------------------

describe('inbound ids, through the real SemApps inbox', () => {
  let pod: Pod | null | undefined;
  afterEach(async () => {
    if (pod) await pod.broker.stop();
    pod = null;
  });

  const ritasActivity = { id: `${RITA}/activities/1`, type: 'Like', actor: RITA, object: `${BOB}/data/notes/1` };

  test("a sender cannot overwrite another actor's stored activity, or a local one, by reusing its id", async () => {
    pod = await startPod();
    await pod.receive(BOB, ritasActivity);
    // A copy of a local activity, delivered to Bob by Carol's outbox.
    pod.store('bob', { id: `${CAROL}/data/activities/7`, type: 'Create', actor: CAROL });

    const forged = (id: string, actor: string) => ({ id, type: 'Like', actor, object: `${BOB}/data/notes/2` });
    // Another server.
    await expect(pod.receive(BOB, forged(ritasActivity.id, MALLORY))).rejects.toMatchObject({
      code: 403,
      type: 'ACTIVITY_ID_NOT_SENDERS'
    });
    await expect(pod.receive(BOB, forged(`${CAROL}/data/activities/7`, MALLORY))).rejects.toMatchObject({ code: 403 });
    // The same server as Rita, another actor.
    await expect(pod.receive(BOB, forged(ritasActivity.id, EVE))).rejects.toMatchObject({
      code: 403,
      type: 'ACTIVITY_ID_TAKEN'
    });

    expect(pod.stored('bob', ritasActivity.id)!.actor).toBe(RITA);
    expect(pod.stored('bob', `${CAROL}/data/activities/7`)!.actor).toBe(CAROL);
    // Refused before any side effect ran.
    expect(pod.effects.filter(effect => effect.actor !== RITA)).toEqual([]);
  });

  test('same-server spoofing: a local sender may only use ids of its own Pod', async () => {
    pod = await startPod();
    await expect(
      pod.receive(BOB, { id: `${CAROL}/data/activities/8`, type: 'Like', actor: ALICE, object: `${BOB}/data/notes/1` })
    ).rejects.toMatchObject({ code: 403, type: 'ACTIVITY_ID_NOT_SENDERS' });
    expect(pod.effects).toEqual([]);
    await pod.receive(BOB, {
      id: `${ALICE}/data/activities/8`,
      type: 'Like',
      actor: ALICE,
      object: `${BOB}/data/notes/1`
    });
    expect(pod.stored('bob', `${ALICE}/data/activities/8`)!.actor).toBe(ALICE);
  });

  test('redeliveries, new activities and transient ones are received as before', async () => {
    pod = await startPod();
    await pod.receive(BOB, ritasActivity);
    await pod.receive(BOB, ritasActivity);
    await pod.receive(BOB, { id: `${RITA}/activities/2`, type: 'Like', actor: RITA, object: `${BOB}/data/notes/2` });
    await pod.receive(BOB, { id: `${RITA}#likes/3`, type: 'Like', actor: RITA, object: `${BOB}/data/notes/3` });
    await pod.receive(BOB, { type: 'Like', actor: RITA, object: `${BOB}/data/notes/4` });
    expect(pod.items(`${BOB}/inbox`)).toEqual([`${RITA}/activities/1`, `${RITA}/activities/2`]);
    expect(pod.effects.filter(effect => effect.boxType === 'inbox').length).toBe(5);
  });

  test('the same holds, inbox by inbox, for the batched handover (apdm.inbound-batch.deliver)', async () => {
    pod = await startPod();
    await pod.receiveBatch([BOB], ritasActivity);
    expect(pod.stored('bob', ritasActivity.id)!.actor).toBe(RITA);

    // Another server reusing Rita's id: refused for every inbox.
    const mallorys = { id: ritasActivity.id, type: 'Like', actor: MALLORY, object: `${BOB}/data/notes/2` };
    const refused = await pod.receiveBatch([BOB, ALICE], mallorys);
    expect(refused.results).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ targetInbox: `${BOB}/inbox`, status: 403 }),
        expect.objectContaining({ targetInbox: `${ALICE}/inbox`, status: 403 })
      ])
    );
    // Rita's server, another actor: refused where the id is taken (Bob), delivered where it is not (Alice).
    const eves = { id: ritasActivity.id, type: 'Like', actor: EVE, object: `${BOB}/data/notes/2` };
    const { results } = await pod.receiveBatch([BOB, ALICE], eves);
    expect(results).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ targetInbox: `${BOB}/inbox`, status: 403 }),
        expect.objectContaining({ targetInbox: `${ALICE}/inbox`, status: 202 })
      ])
    );
    expect(pod.stored('bob', ritasActivity.id)!.actor).toBe(RITA);
    expect(pod.stored('alice', ritasActivity.id)!.actor).toBe(EVE);
    expect(pod.effects.filter(effect => effect.actor === MALLORY)).toEqual([]);
    expect(pod.effects.filter(effect => effect.actor === EVE).map(effect => effect.actorUri)).toEqual([ALICE]);

    // A redelivery, and a transient activity, go through as before.
    await expect(pod.receiveBatch([BOB], ritasActivity)).resolves.toMatchObject({
      results: [{ targetInbox: `${BOB}/inbox`, status: 202 }]
    });
    const transient = { id: `${RITA}#likes/9`, type: 'Like', actor: RITA, object: `${BOB}/data/notes/9` };
    const delivered = await pod.receiveBatch([BOB, ALICE], transient);
    expect(delivered.results.map(result => result.status)).toEqual([202, 202]);
  });

  test('a lookup that fails refuses the activity (503), it is not stored', async () => {
    pod = await startPod({
      triplestoreQuery: () => {
        throw new Error('triplestore down');
      }
    });
    await expect(pod.receive(BOB, ritasActivity)).rejects.toMatchObject({
      code: 503,
      type: 'ACTIVITY_ID_LOOKUP_FAILED'
    });
    expect(pod.stored('bob', ritasActivity.id)).toBeUndefined();
    expect(pod.effects).toEqual([]);
  });

  test('without the check (off switch), the stored activity is overwritten', async () => {
    pod = await startPod();
    await pod.receive(BOB, ritasActivity);
    await withBindingOff(() =>
      pod!.receive(BOB, { id: ritasActivity.id, type: 'Like', actor: MALLORY, object: `${BOB}/data/notes/2` })
    );
    expect(pod.stored('bob', ritasActivity.id)!.actor).toBe(MALLORY);
  });
});

// ---------------------------------------------------------------------------------------------------------------

describe('Follow delivered to another inbox, through the real SemApps follow handler', () => {
  let pod: Pod;
  beforeEach(async () => {
    pod = await startPod();
  });
  afterEach(async () => {
    await pod.broker.stop();
  });

  // Mallory, whom Alice blocked (so her own inbox refuses Mallory), sends Bob a Follow of Alice.
  const followOfAlice = { id: `${MALLORY}/follows/1`, type: 'Follow', actor: MALLORY, object: ALICE };

  test("does not make the sender a follower of the Follow's object", async () => {
    await pod.receive(BOB, followOfAlice);
    await settle();
    expect(pod.items(`${ALICE}/followers`)).toEqual([]);
    expect(pod.activities.size).toBe(0); // no Accept posted for Alice
    // Bob's inbox stores it like any other activity.
    expect(pod.items(`${BOB}/inbox`)).toEqual([followOfAlice.id]);
  });

  test('an Undo of such a Follow, delivered to someone else, changes nothing either', async () => {
    pod.collections.set(`${ALICE}/followers`, new Set([RITA]));
    await pod.receive(BOB, {
      id: `${RITA}/undo/1`,
      type: 'Undo',
      actor: RITA,
      object: { id: `${RITA}/follows/1`, type: 'Follow', actor: RITA, object: ALICE }
    });
    expect(pod.items(`${ALICE}/followers`)).toEqual([RITA]);
  });

  test("a Follow delivered to the followed actor's own inbox is accepted as before", async () => {
    await pod.receive(ALICE, followOfAlice);
    await settle(() => pod.activities.size > 0);
    expect(pod.items(`${ALICE}/followers`)).toEqual([MALLORY]);
    const [accept] = [...pod.activities.values()];
    expect(accept).toMatchObject({ type: 'Accept', actor: ALICE });
    expect(pod.signedAs).toEqual([ALICE]);
  });

  test("an Undo posted to one's own outbox cannot undo someone else's Follow (embedded, or by id)", async () => {
    const carolsFollow = { id: `${CAROL}/data/activities/5`, type: 'Follow', actor: CAROL, object: BOB };
    // A copy Alice's Pod may hold (e.g. she was cc'd), which the side effects read when the Undo names it by id.
    pod.activities.set(carolsFollow.id, carolsFollow);

    for (const object of [{ type: 'Follow', actor: CAROL, object: BOB }, carolsFollow.id]) {
      pod.collections.set(`${BOB}/followers`, new Set([CAROL]));
      pod.collections.set(`${CAROL}/following`, new Set([BOB]));
      await pod.post(ALICE, { type: 'Undo', object, to: [RITA] });
      await settle();
      expect(pod.items(`${BOB}/followers`)).toEqual([CAROL]);
      expect(pod.items(`${CAROL}/following`)).toEqual([BOB]);
    }
  });

  test('an Undo of their own Follow still unfollows (embedded with or without its actor)', async () => {
    pod.collections.set(`${RITA}/followers`, new Set([ALICE]));
    pod.collections.set(`${ALICE}/following`, new Set([RITA, MALLORY]));
    await pod.post(ALICE, { type: 'Undo', object: { type: 'Follow', actor: ALICE, object: RITA }, to: [RITA] });
    await pod.post(ALICE, { type: 'Undo', object: { type: 'Follow', object: MALLORY }, to: [MALLORY] });
    await settle();
    expect(pod.items(`${ALICE}/following`)).toEqual([]);
  });

  test('without the check (off switch), the Follow sent to Bob makes Mallory a follower of Alice', async () => {
    await withBindingOff(() => pod.receive(BOB, followOfAlice));
    expect(pod.items(`${ALICE}/followers`)).toEqual([MALLORY]);
  });
});
