'use strict';

const {
  AS_PUBLIC,
  toFederationWireActivity,
  isFederationWireNormalizeEnabled
} = require('../utils/activitypub-federation-wire.mts');
const { createOutboxPostHandler } = require('../lib/activitypub-service-with-delivery-strategy.mts');

// The shape a Pod's outbox hands to delivery after reading the activity back through its own context.
function storedCreate() {
  return {
    '@context': ['https://www.w3.org/ns/activitystreams', 'https://pods.example/.well-known/context.jsonld'],
    id: 'https://pods.example/alice/data/activity-1',
    type: 'Create',
    actor: 'https://pods.example/alice',
    published: '2026-12-12T11:32:20.655Z',
    to: ['https://peertube.example/accounts/bob', 'as:Public'],
    cc: 'https://pods.example/alice/followers',
    object: {
      id: 'https://pods.example/alice/data/note-1',
      type: 'Note',
      'dc:created': '2026-12-12T11:32:20.633Z',
      'dc:modified': '2026-12-12T11:32:20.633Z',
      attributedTo: 'https://pods.example/alice',
      content: 'hello',
      to: ['https://peertube.example/accounts/bob', 'as:Public'],
      cc: 'https://pods.example/alice/followers'
    }
  };
}

describe('outgoing ActivityPub wire shape', () => {
  test('leaves out a Create context that is not its post context, which Akkoma refuses (FEP-f228 histories)', () => {
    const note = 'https://pods.example/alice/data/note-1';
    const create = (context: unknown, object: Record<string, unknown> = {}, extra: Record<string, unknown> = {}) => {
      const stored = storedCreate();
      return { ...stored, ...extra, context, object: { ...stored.object, ...object } };
    };
    const posts = { context: `${note}/context`, contextHistory: `${note}/context/history` };

    const input = create(`${note}/context/history`, posts);
    const wire = toFederationWireActivity(input, {});
    expect(wire).not.toHaveProperty('context');
    expect(wire.object).toMatchObject(posts);
    expect(input.context).toBe(`${note}/context/history`);
    expect(toFederationWireActivity(create({ id: `${note}/context/history` }, posts), {})).not.toHaveProperty(
      'context'
    );

    // The same conversation, a post that names none, another activity or a signed one: sent as they are.
    expect(toFederationWireActivity(create(`${note}/context`, posts), {}).context).toBe(`${note}/context`);
    expect(toFederationWireActivity(create('https://a.example/c'), {}).context).toBe('https://a.example/c');
    expect(toFederationWireActivity(create('https://a.example/c', posts, { type: 'Add' }), {}).context).toBe(
      'https://a.example/c'
    );
    expect(toFederationWireActivity(create('https://a.example/c', posts, { proof: {} }), {}).context).toBe(
      'https://a.example/c'
    );
  });

  test('sends the full public address and a published date on the object, like Mastodon', () => {
    const input = storedCreate();
    const snapshot = JSON.parse(JSON.stringify(input));
    const wire = toFederationWireActivity(input, {});

    expect(wire.to).toEqual(['https://peertube.example/accounts/bob', AS_PUBLIC]);
    expect(wire.object.to).toEqual(['https://peertube.example/accounts/bob', AS_PUBLIC]);
    expect(wire.object.published).toBe('2026-12-12T11:32:20.633Z');
    // Everything else stays as it was, and the stored copy is not edited.
    expect(wire.cc).toBe(input.cc);
    expect(wire.object.content).toBe('hello');
    expect(wire.object['dc:created']).toBe('2026-12-12T11:32:20.633Z');
    expect(wire.published).toBe('2026-12-12T11:32:20.655Z');
    expect(input).toEqual(snapshot);
  });

  test('handles a bare "Public", a single string address, audience, and a duplicate public entry', () => {
    const wire = toFederationWireActivity(
      {
        id: 'https://pods.example/a',
        type: 'Announce',
        to: 'Public',
        audience: ['as:Public', AS_PUBLIC, 'https://pods.example/alice/followers']
      },
      {}
    );
    expect(wire.to).toBe(AS_PUBLIC);
    expect(wire.audience).toEqual([AS_PUBLIC, 'https://pods.example/alice/followers']);
  });

  test('keeps an existing published date, and adds none without a valid creation date', () => {
    const kept = toFederationWireActivity(
      {
        id: 'https://pods.example/a',
        type: 'Create',
        object: {
          id: 'https://pods.example/n',
          type: 'Note',
          published: '2020-01-01T00:00:00Z',
          'dc:created': '2026-01-01T00:00:00Z'
        }
      },
      {}
    );
    expect(kept.object.published).toBe('2020-01-01T00:00:00Z');

    const invalid = toFederationWireActivity(
      {
        id: 'https://pods.example/a',
        type: 'Create',
        object: { id: 'https://pods.example/n', type: 'Note', 'dc:created': 'not a date' }
      },
      {}
    );
    expect(invalid.object).not.toHaveProperty('published');

    const typed = toFederationWireActivity(
      {
        id: 'https://pods.example/a',
        type: 'Create',
        object: { id: 'https://pods.example/n', type: 'Note', 'dc:created': { '@value': '2026-01-01T00:00:00Z' } }
      },
      {}
    );
    expect(typed.object.published).toBe('2026-01-01T00:00:00Z');
  });

  test('reaches the object of an object (an Announce of a Create) but leaves a referenced object alone', () => {
    const nested = toFederationWireActivity(
      {
        id: 'https://pods.example/a',
        type: 'Announce',
        to: ['as:Public'],
        object: {
          id: 'https://pods.example/c',
          type: 'Create',
          object: { id: 'https://pods.example/n', type: 'Note', to: 'as:Public', 'dc:created': '2026-01-01T00:00:00Z' }
        }
      },
      {}
    );
    expect(nested.object.object.to).toBe(AS_PUBLIC);
    expect(nested.object.object.published).toBe('2026-01-01T00:00:00Z');

    const referenced = { id: 'https://pods.example/a', type: 'Like', object: 'https://remote.example/n' };
    expect(toFederationWireActivity(referenced, {})).toBe(referenced);
  });

  test('returns the same object when nothing changes, and passes non-objects through', () => {
    const plain = { id: 'https://pods.example/a', type: 'Follow', to: [AS_PUBLIC] };
    expect(toFederationWireActivity(plain, {})).toBe(plain);
    expect(toFederationWireActivity('https://pods.example/a', {})).toBe('https://pods.example/a');
    expect(toFederationWireActivity(null, {})).toBeNull();
  });

  test('the kill switch sends the stored form unchanged', () => {
    const input = storedCreate();
    for (const value of ['false', '0', 'off', 'NO']) {
      expect(isFederationWireNormalizeEnabled({ APDM_FEDERATION_WIRE_NORMALIZE: value })).toBe(false);
      expect(toFederationWireActivity(input, { APDM_FEDERATION_WIRE_NORMALIZE: value })).toBe(input);
    }
    expect(isFederationWireNormalizeEnabled({})).toBe(true);
    expect(isFederationWireNormalizeEnabled({ APDM_FEDERATION_WIRE_NORMALIZE: 'true' })).toBe(true);
  });

  test('native delivery sends the shaped activity to remote servers and the stored form to local ones', async () => {
    const stored = storedCreate();
    const nativeHandler = async function nativePost(this: {
      createJob(queue: string, recipientUri: string, data: unknown): void;
    }) {
      this.createJob('remotePost', 'https://peertube.example/accounts/bob', {
        recipientUri: 'https://peertube.example/accounts/bob',
        activity: stored
      });
      this.createJob('localPost', 'https://pods.example/carol', {
        recipientUri: 'https://pods.example/carol',
        activity: stored
      });
      return stored;
    };
    const createJob = jest.fn();
    const service = {
      settings: { remoteDeliveryMode: 'native', allowExternalDeliveryPreview: false },
      createJob,
      broker: { emit: jest.fn() }
    };
    const wrapped = createOutboxPostHandler(nativeHandler, { buildDeliveryPlan: jest.fn(), enqueueHandoff: jest.fn() });

    await expect(wrapped.call(service, {})).resolves.toBe(stored);
    const remote = createJob.mock.calls.find(([queue]) => queue === 'remotePost');
    const local = createJob.mock.calls.find(([queue]) => queue === 'localPost');
    expect(remote[2].activity.to).toEqual(['https://peertube.example/accounts/bob', AS_PUBLIC]);
    expect(remote[2].activity.object.published).toBe('2026-12-12T11:32:20.633Z');
    expect(remote[2].recipientUri).toBe('https://peertube.example/accounts/bob');
    expect(local[2].activity).toBe(stored);
  });
});

describe('sidecar delivery plan wire shape', () => {
  const { buildDeliveryPlanV1 } = require('../utils/activitypub-delivery-planner.mts');
  const { validateDeliveryPlanV1 } = require('../utils/activitypub-delivery-plan.mts');

  test('the plan the sidecar sends carries the full public address and the published date, and stays valid', async () => {
    const recipient = 'https://peertube.example/accounts/bob';
    const stored = storedCreate();
    const ctx = {
      async call(action: string, params: { actorUri: string }) {
        if (action === 'activitypub.actor.get') {
          const url = new URL(params.actorUri);
          return { id: params.actorUri, inbox: `${url.origin}${url.pathname}/inbox` };
        }
        throw new Error(`Unexpected call ${action}`);
      }
    };
    const plan = await buildDeliveryPlanV1(ctx, { activity: stored, remoteRecipientUris: [recipient] });

    expect(plan.activity.to).toEqual([recipient, AS_PUBLIC]);
    expect(plan.activity.object.to).toEqual([recipient, AS_PUBLIC]);
    expect(plan.activity.object.published).toBe('2026-12-12T11:32:20.633Z');
    expect(plan.meta.visibility).toBe('public');
    expect(validateDeliveryPlanV1(plan)).toBe(true);
    expect(stored.to).toEqual([recipient, 'as:Public']);
  });
});

describe('documents other servers read from a Pod', () => {
  const { toFederationWireDocument } = require('../utils/activitypub-federation-wire.mts');
  const { FederationWireReadMiddleware } = require('../middlewares/federation-wire-read.mts');

  const storedNote = () => ({ ...storedCreate().object, '@context': 'https://www.w3.org/ns/activitystreams' });

  function readThrough(result: unknown, accept: string) {
    const handler = FederationWireReadMiddleware().localAction(async () => result, { name: 'ldp.api.get' });
    const ctx = { meta: { originalHeaders: { accept }, headers: { accept: 'application/ld+json' } } };
    // The read result is a JSON-LD document or its serialized text.
    return handler(ctx).then((value: any) => ({ value, ctx }));
  }

  test('a Note read by another server has the full public address and a published date', () => {
    const doc = toFederationWireDocument(storedNote(), {});
    expect(doc.to).toEqual(['https://peertube.example/accounts/bob', AS_PUBLIC]);
    expect(doc.published).toBe('2026-12-12T11:32:20.633Z');
  });

  test('collection page items are shaped too', () => {
    const page = toFederationWireDocument(
      { id: 'https://pods.example/alice/outbox?page=1', type: 'OrderedCollectionPage', orderedItems: [storedCreate()] },
      {}
    );
    expect(page.orderedItems[0].to).toEqual(['https://peertube.example/accounts/bob', AS_PUBLIC]);
    expect(page.orderedItems[0].object.published).toBe('2026-12-12T11:32:20.633Z');
  });

  test('an activity+json read, returned as a JSON string, is reshaped and varies on Accept', async () => {
    const { value, ctx } = await readThrough(
      JSON.stringify(storedNote()),
      'application/activity+json, application/ld+json'
    );
    const doc = JSON.parse(value);
    expect(doc.to).toEqual(['https://peertube.example/accounts/bob', AS_PUBLIC]);
    expect(doc.published).toBe('2026-12-12T11:32:20.633Z');
    expect(ctx.meta.$responseHeaders.Vary).toBe('Accept');
  });

  test('an ActivityStreams-profile JSON-LD read, returned as an object, is reshaped', async () => {
    const { value } = await readThrough(
      storedNote(),
      'application/ld+json; profile="https://www.w3.org/ns/activitystreams"'
    );
    expect(value.published).toBe('2026-12-12T11:32:20.633Z');
  });

  test('a Solid client or Turtle read keeps the stored form', async () => {
    const note = storedNote();
    const { value, ctx } = await readThrough(note, 'application/ld+json');
    expect(value).toBe(note);
    expect(ctx.meta.$responseHeaders).toBeUndefined();
    const turtle = '<https://pods.example/n> a <https://www.w3.org/ns/activitystreams#Note> .';
    expect((await readThrough(turtle, 'application/activity+json')).value).toBe(turtle);
  });

  test('other actions are not wrapped', () => {
    const next = jest.fn();
    expect(FederationWireReadMiddleware().localAction(next, { name: 'ldp.resource.get' })).toBe(next);
  });
});

test('a JSON string read with nothing to shape is returned as is, without a parse', async () => {
  const { FederationWireReadMiddleware } = require('../middlewares/federation-wire-read.mts');
  const body = JSON.stringify({
    id: 'https://pods.example/n',
    type: 'Note',
    to: [AS_PUBLIC],
    published: '2026-01-01T00:00:00Z'
  });
  const parse = jest.spyOn(JSON, 'parse');
  const handler = FederationWireReadMiddleware().localAction(async () => body, { name: 'ldp.api.get' });
  const value = await handler({ meta: { originalHeaders: { accept: 'application/activity+json' } } });
  expect(value).toBe(body);
  expect(parse).not.toHaveBeenCalled();
  parse.mockRestore();
});
