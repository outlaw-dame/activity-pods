'use strict';

// outbox-emitter passes on the bridge metadata of an activity internal-atproto-bridge-api posted (the Pod's copy of an
// action its user made on ATProto), top-level and in meta, so the sidecar does not project it back to ATProto. It
// does so only for the activity that metadata came with.

const { OutboxEmitterService: emitterSchema } = require('../services/outbox-emitter.service.mts');
const { bridgeForPostedActivity, sanitizeProtocolBridge } = require('../utils/protocol-bridge-metadata.mts');

const ALICE = 'https://pods.example/alice';

const bridge = {
  canonicalIntentId: 'intent-1',
  sourceProtocol: 'atproto',
  provenance: {
    originProtocol: 'atproto',
    originEventId: 'at://did:plc:alice/app.bsky.feed.post/3kabc',
    projectionMode: 'mirrored'
  }
};

function activity(overrides = {}) {
  return {
    id: `${ALICE}/data/activity-1`,
    type: 'Create',
    actor: ALICE,
    to: ['https://www.w3.org/ns/activitystreams#Public'],
    object: { id: `${ALICE}/data/note-1`, type: 'Note', attributedTo: ALICE, content: 'hello' },
    ...overrides
  };
}

function createService() {
  const service = {
    settings: { ...emitterSchema.settings, remoteDeliveryMode: 'native' },
    logger: { debug: jest.fn(), warn: jest.fn(), error: jest.fn() }
  };
  for (const [name, method] of Object.entries(emitterSchema.methods)) service[name] = method;
  service.buildSearchConsent = jest.fn(async () => ({ raw: [], isPublic: true, explicitlySet: false }));
  service.deliverObservationToSidecar = jest.fn(async () => undefined);
  return service;
}

async function emitPosted(meta, posted = activity()) {
  const service = createService();
  const ctx = { params: { activity: posted }, meta, call: jest.fn(), emit: jest.fn() };
  await emitterSchema.events['activitypub.outbox.posted'].handler.call(service, ctx);
  return { service, committed: ctx.emit.mock.calls[0][1] };
}

describe('outbox-emitter protocol bridge metadata', () => {
  test('adds top-level bridge to the committed event for the activity it was posted with', async () => {
    const { committed } = await emitPosted({
      webId: null,
      protocolBridge: { ...bridge, extra: 'dropped' },
      protocolBridgeActorUri: ALICE,
      protocolBridgeActivityType: 'Create'
    });
    expect(committed.bridge).toEqual(bridge);
  });

  test('no bridge metadata, no bridge', async () => {
    const { committed } = await emitPosted({ webId: null });
    expect(committed).not.toHaveProperty('bridge');
  });

  test('an invalid bridge is not passed on', async () => {
    const { committed } = await emitPosted({
      protocolBridge: { ...bridge, provenance: { originProtocol: 'atproto', projectionMode: 'mirrored' } },
      protocolBridgeActorUri: ALICE,
      protocolBridgeActivityType: 'Create'
    });
    expect(committed).not.toHaveProperty('bridge');
  });

  test('an activity of another actor or type further down the same call chain gets no bridge', async () => {
    const meta = { protocolBridge: bridge, protocolBridgeActorUri: ALICE, protocolBridgeActivityType: 'Follow' };
    const accept = activity({ type: 'Accept', actor: 'https://pods.example/bob', object: `${ALICE}/data/follow-1` });
    expect((await emitPosted(meta, accept)).committed).not.toHaveProperty('bridge');
    expect((await emitPosted({ ...meta, protocolBridgeActivityType: 'Create' }, accept)).committed).not.toHaveProperty('bridge');
    expect((await emitPosted(meta)).committed).not.toHaveProperty('bridge');
  });

  test('the observation webhook payload carries bridge top-level and meta.protocolBridge', async () => {
    const service = createService();
    service.deliverObservationToSidecar = emitterSchema.methods.deliverObservationToSidecar;
    service.settings.observationWebhookRetries = 1;
    const bodies = [];
    const fetchMock = jest.fn(async (url, init) => {
      bodies.push({ body: JSON.parse(init.body), headers: init.headers });
      return {
        status: 202,
        json: async () => ({
          accepted: true,
          intentId: `apdm-observation:${init.headers['X-Event-Id']}`,
          jobCount: 0,
          observationOnly: true
        })
      };
    });
    const savedFetch = global.fetch;
    global.fetch = fetchMock;
    try {
      const ctx = {
        params: { activity: activity() },
        meta: { protocolBridge: bridge, protocolBridgeActorUri: ALICE, protocolBridgeActivityType: 'Create' },
        call: jest.fn(),
        emit: jest.fn()
      };
      await emitterSchema.events['activitypub.outbox.posted'].handler.call(service, ctx);

      const plainCtx = { params: { activity: activity() }, meta: {}, call: jest.fn(), emit: jest.fn() };
      await emitterSchema.events['activitypub.outbox.posted'].handler.call(service, plainCtx);
    } finally {
      global.fetch = savedFetch;
    }
    expect(bodies).toHaveLength(2);
    expect(bodies[0].body.bridge).toEqual(bridge);
    expect(bodies[0].body.meta.protocolBridge).toEqual(bridge);
    expect(bodies[1].body).not.toHaveProperty('bridge');
    expect(bodies[1].body.meta).not.toHaveProperty('protocolBridge');
  });

  test('sanitizeProtocolBridge keeps the contract fields and bounds them', () => {
    expect(sanitizeProtocolBridge({ ...bridge, activityPubHints: { noteLinkPreviewUrls: ['https://a.example/', 'javascript:x'] } }))
      .toEqual({ ...bridge, activityPubHints: { noteLinkPreviewUrls: ['https://a.example/'] } });
    expect(sanitizeProtocolBridge({ ...bridge, sourceProtocol: 'smtp' })).toBeNull();
    expect(sanitizeProtocolBridge({ ...bridge, canonicalIntentId: 'a\nb' })).toBeNull();
    expect(sanitizeProtocolBridge({ ...bridge, provenance: { ...bridge.provenance, projectionMode: 'other' } })).toBeNull();
    expect(bridgeForPostedActivity(null, activity())).toBeNull();
  });
});
