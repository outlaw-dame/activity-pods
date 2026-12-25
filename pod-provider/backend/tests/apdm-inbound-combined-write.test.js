'use strict';

const fs = require('fs');
const { ServiceBroker } = require('moleculer');
const patch = require('../scripts/patch-semapps-activitypub-inbound-combined-write');
const { assertModuleSyntax } = require('../scripts/lib/semapps-dist-patch');
const { pristine, patchedChain, installedFile, loadPatchedModule } = require('./support/apdm-semapps-1.3.6');

const REGISTRY = Symbol.for('semapps-atproto.apdm.merged-local-delivery');
const REMOTE_ACTOR = 'https://remote.example/users/carol';
const BOB = 'https://pod.example/bob';
const INBOX = 'https://pod.example/bob/inbox';
const ACTIVITIES = 'https://pod.example/bob/data/as/activity';
const ACTIVITY = {
  '@context': 'https://www.w3.org/ns/activitystreams',
  id: 'https://remote.example/activities/1',
  type: 'Create',
  actor: REMOTE_ACTOR,
  object: { id: 'https://remote.example/notes/1', type: 'Note', content: 'hi' }
};

// The patched SemApps inbox service with every collaborator stubbed. processInbox stands in for the
// synchronizer: when merge is true it stores the activity with the object, as the merged path does.
async function startBroker({ merge = false, combinedHandled = true, owners = { [INBOX]: BOB } } = {}) {
  const InboxService = loadPatchedModule('inbox', patchedChain().inbox);
  const calls = [];
  const broker = new ServiceBroker({ logger: false });
  broker.createService({ ...InboxService, settings: { ...InboxService.settings, podProvider: true } });
  broker.createService({
    name: 'activitypub.collections-registry',
    actions: { register() {}, updateCollectionsOptions() {} }
  });
  broker.createService({
    name: 'activitypub.collection',
    actions: {
      getOwner: ctx => owners[ctx.params.collectionUri],
      exist: () => true,
      add: ctx => calls.push(['collection.add', ctx.params.collectionUri])
    }
  });
  broker.createService({ name: 'ldp.resource', actions: { exist: () => true } });
  broker.createService({
    name: 'ldp.remote',
    actions: { store: ctx => calls.push(['remote.store', ctx.meta.dataset]) }
  });
  broker.createService({
    name: 'auth.account',
    actions: { findByWebId: ctx => ({ username: ctx.params.webId.split('/').pop() }) }
  });
  broker.createService({
    name: 'activitypub.activity',
    actions: {
      attach: () => calls.push(['activity.attach']),
      getContainerUri: ctx => {
        calls.push(['getContainerUri', ctx.params.webId, ctx.meta.dataset]);
        return ACTIVITIES;
      }
    }
  });
  broker.createService({
    name: 'activitypub.side-effects',
    actions: {
      processInbox(ctx) {
        const [recipient] = ctx.params.recipients;
        const entry = globalThis[REGISTRY] && globalThis[REGISTRY].get(ctx.params.activity.id);
        calls.push(['processInbox', recipient, entry ? [...entry.recipients] : null]);
        if (merge && entry && entry.recipients.has(recipient)) entry.delivered.add(recipient);
      }
    }
  });
  broker.createService({
    name: 'apdm.local-write',
    actions: {
      storeAndLink(ctx) {
        calls.push(['storeAndLink', ctx.params]);
        return { handled: combinedHandled };
      }
    }
  });
  await broker.start();
  return { broker, calls };
}

const post = (broker, collectionUri = INBOX) =>
  broker.call(
    'activitypub.inbox.post',
    { collectionUri, ...ACTIVITY },
    { meta: { webId: REMOTE_ACTOR, skipSignatureValidation: true } }
  );

describe('combined inbound write (SemApps 1.3.6)', () => {
  const previousEnv = { ...process.env };
  afterEach(() => {
    process.env = { ...previousEnv };
    delete globalThis[REGISTRY];
  });

  test('a Create stored with its object by the synchronizer is not written a second time', async () => {
    const { broker, calls } = await startBroker({ merge: true });
    try {
      await post(broker);
      expect(calls).toEqual([['processInbox', BOB, [BOB]]]);
      expect(globalThis[REGISTRY].has(ACTIVITY.id)).toBe(false);
    } finally {
      await broker.stop();
    }
  });

  test('otherwise the activity goes in one combined write to the inbox and the activities container', async () => {
    const { broker, calls } = await startBroker();
    try {
      await post(broker);
      const store = calls.find(([name]) => name === 'storeAndLink')[1];
      expect(store).toMatchObject({
        webId: BOB,
        dataset: 'bob',
        collectionUris: [INBOX],
        containerUris: [ACTIVITIES]
      });
      expect(store.resource.id).toBe(ACTIVITY.id);
      expect(calls.map(([name]) => name)).not.toContain('remote.store');
    } finally {
      await broker.stop();
    }
  });

  test('when the combined write declines, the upstream three steps run', async () => {
    const { broker, calls } = await startBroker({ combinedHandled: false });
    try {
      await post(broker);
      expect(calls.map(([name]) => name).slice(-3)).toEqual(['remote.store', 'activity.attach', 'collection.add']);
    } finally {
      await broker.stop();
    }
  });

  test('the kill switch restores the upstream path and registers nothing', async () => {
    process.env.APDM_INBOUND_COMBINED_WRITE = 'false';
    const { broker, calls } = await startBroker({ merge: true });
    try {
      await post(broker);
      expect(calls).toEqual([
        ['processInbox', BOB, null],
        ['remote.store', 'bob'],
        ['activity.attach'],
        ['collection.add', INBOX]
      ]);
    } finally {
      await broker.stop();
    }
  });

  test('deliveries of one activity to several inboxes share one entry, removed by the last', async () => {
    const ALICE_INBOX = 'https://pod.example/alice/inbox';
    const { broker } = await startBroker({
      merge: true,
      owners: { [INBOX]: BOB, [ALICE_INBOX]: 'https://pod.example/alice' }
    });
    try {
      await Promise.all([post(broker), post(broker, ALICE_INBOX)]);
      expect(globalThis[REGISTRY].has(ACTIVITY.id)).toBe(false);
    } finally {
      await broker.stop();
    }
  });

  test('a delivery that reuses the id with another body never joins the entry', async () => {
    // The sender chooses the activity id: a second sender can reuse it while the first delivery is in flight.
    const ALICE = 'https://pod.example/alice';
    const ALICE_INBOX = 'https://pod.example/alice/inbox';
    const { broker, calls } = await startBroker({ merge: true, owners: { [INBOX]: BOB, [ALICE_INBOX]: ALICE } });
    const forged = { ...ACTIVITY, object: { ...ACTIVITY.object, content: 'forged copy' } };
    try {
      await Promise.all([
        post(broker),
        broker.call(
          'activitypub.inbox.post',
          { collectionUri: ALICE_INBOX, ...forged },
          { meta: { webId: REMOTE_ACTOR, skipSignatureValidation: true } }
        )
      ]);
      const aliceProcess = calls.find(([name, recipient]) => name === 'processInbox' && recipient === ALICE);
      expect(aliceProcess[2] === null || !aliceProcess[2].includes(ALICE)).toBe(true);
      const aliceStore = calls.find(([name, params]) => name === 'storeAndLink' && params.webId === ALICE);
      expect(aliceStore[1].resource.object.content).toBe('forged copy');
      expect(globalThis[REGISTRY].has(ACTIVITY.id)).toBe(false);
    } finally {
      await broker.stop();
    }
  });

  test('an entry registered by a local post is left alone', async () => {
    const local = { resource: ACTIVITY, recipients: new Set(), delivered: new Set() };
    globalThis[REGISTRY] = new Map([[ACTIVITY.id, local]]);
    const { broker, calls } = await startBroker({ merge: true });
    try {
      await post(broker);
      expect(local.recipients.size).toBe(0);
      expect(globalThis[REGISTRY].get(ACTIVITY.id)).toBe(local);
      expect(calls.map(([name]) => name)).toContain('storeAndLink');
    } finally {
      await broker.stop();
    }
  });

  test('the patch applies once, refuses drift and keeps the file valid', () => {
    const source = pristine('inbox');
    expect(source).not.toContain(patch.MARKER);
    const once = patch.patchInbox(source);
    expect(once.changed).toBe(true);
    expect(() => assertModuleSyntax(once.source, 'test')).not.toThrow();
    expect(patch.patchInbox(once.source).changed).toBe(false);
    expect(() => patch.patchInbox(source.replace(patch.STORE_BEFORE, 'changed upstream'))).toThrow('refusing patch');
    expect(() => patch.patchInbox(`${once.source}\n${patch.STORE_BEFORE}`)).toThrow('drifted');
  });

  test('the installed SemApps inbox carries the patch (after the postinstall chain)', () => {
    expect(fs.readFileSync(installedFile('inbox'), 'utf8')).toContain(patch.MARKER);
  });
});
