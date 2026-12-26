// The write:blocks and write:mutes permissions: with them, an app's block or mute is the owner's own, as if made in
// Settings, on every protocol, and the app may remove any block or mute with the owner's own effect. Without them
// write:moderation keeps recording an app's block in Settings only, and removes no block or mute.
jest.mock('@semapps/activitypub', () => ({
  ActivitiesHandlerMixin: {},
  ACTIVITY_TYPES: { BLOCK: 'Block', UNDO: 'Undo', FOLLOW: 'Follow', ACCEPT: 'Accept', REJECT: 'Reject' }
}));
jest.mock('@semapps/ldp', () => ({
  getDatasetFromUri: (uri: string) => new URL(uri).pathname.split('/')[1],
  getWebIdFromUri: (uri: string) => {
    const url = new URL(uri);
    return `${url.origin}/${url.pathname.split('/')[1]}`;
  }
}));
jest.mock('../config/config', () => ({
  BASE_URL: 'https://pod.example/',
  PORT: 3000,
  FRONTEND_URL: 'https://app.example/'
}));

const fs = require('fs');
const path = require('path');
const { UserSettingsApiService: userSettings } = require('../services/dashboard/user-settings-api.service.mts');
const {
  ActivityPubBlockEnforcementService: apBlockEnforcement
} = require('../services/activitypub-block-enforcement.service.mts');
const { validateAppConsent, KNOWN_CONSENT_SCOPES } = require('../lib/user-settings-validators.mts');
const { scopesFromSpecialRights } = require('../lib/app-block-permissions.mts');
const { createFakePodCall, createFakePodState } = require('./fixtures/block-enforcement-fake-pod');

const ALICE = 'https://pod.example/alice';
const APP = 'https://apps.example/memory';
const MALLORY = 'https://evil.example/users/mallory';
const MALLORY_DID = 'did:plc:mallory';
const LIST = 'at://did:plc:lister/app.bsky.graph.list/3kmod';
const OUTBOX = `${ALICE}/outbox`;
const FOLLOWERS = `${ALICE}/followers`;
const FOLLOWING = `${ALICE}/following`;
const TYPES = {
  blocks: 'apods:Block',
  mutes: 'apods:Mute',
  filters: 'apods:Filter',
  'app-consents': 'apods:AppConsent'
};

// A Settings entry, consent or activity is a JSON-LD document, so only the fields the tests read are named.
interface JsonLdDocument {
  '@id'?: string;
  type?: string;
  [key: string]: unknown;
}

interface PostedActivity extends JsonLdDocument {
  id: string;
  object?: unknown;
}

interface ActivityPubOptions {
  blocked?: string[];
  followers?: string[];
  following?: string[];
}

/** Alice's ActivityPub side: the real block enforcement service over a small model of her Pod. */
function createActivityPub({ blocked = [], followers = [], following = [] }: ActivityPubOptions = {}) {
  const service = {
    name: apBlockEnforcement.name,
    settings: { ...apBlockEnforcement.settings, cacheTtlMs: 60000, baseUrl: 'https://pod.example' },
    logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn(), debug: jest.fn() },
    broker: { call: jest.fn(), broadcast: jest.fn() },
    ...apBlockEnforcement.methods
  };
  apBlockEnforcement.created.call(service);
  service.actorResolver = jest.fn(async subject =>
    subject === MALLORY ? { actorUri: MALLORY, verified: true } : null
  );
  const fake = createFakePodState({ blockedBy: { [ALICE]: [...blocked] }, blockIds: {}, pendingFollows: {} });
  const podCall = createFakePodCall(fake);
  const state: { followers: Set<string>; following: Set<string>; posts: PostedActivity[] } = {
    followers: new Set(followers),
    following: new Set(following),
    posts: []
  };
  const ctx = {
    meta: { webId: ALICE, dataset: 'alice' },
    broadcast: jest.fn(async () => undefined),
    // Moleculer action params (JSON-LD activities among them).
    call: jest.fn(async (action: string, params: any) => {
      if (action.startsWith('triplestore.') || action.startsWith('auth.account.')) return podCall(action, params);
      if (action === 'activitypub.actor.get') {
        return { id: ALICE, outbox: OUTBOX, followers: FOLLOWERS, following: FOLLOWING };
      }
      if (action === 'activitypub.collection.includes') {
        if (params.collectionUri === FOLLOWERS) return state.followers.has(params.itemUri);
        if (params.collectionUri === FOLLOWING) return state.following.has(params.itemUri);
        return false;
      }
      if (action === 'activitypub.follow.removeFollower') {
        state.followers.delete(params.follower);
        return undefined;
      }
      if (action === 'activitypub.outbox.post') {
        const activity = { id: `${ALICE}/activity-${state.posts.length + 1}`, ...params };
        state.posts.push(activity);
        if (params.type === 'Block') fake.blockedBy[ALICE].push(params.object);
        if (params.type === 'Undo' && params.object.type === 'Follow') state.following.delete(params.object.object);
        if (params.type === 'Undo' && params.object.type === 'Block') {
          fake.blockedBy[ALICE] = fake.blockedBy[ALICE].filter((actor: string) => actor !== params.object.object);
        }
        return activity;
      }
      if (action === 'blocked-list-members.among') return { lists: 0, blocked: [], settled: true };
      throw new Error(`unexpected ActivityPub call ${action}`);
    })
  };
  return {
    state,
    fake,
    isBlocked: (actorUri: string) => service.isBlockedBy(ctx, ALICE, actorUri),
    applyPrivate: (params: unknown) =>
      apBlockEnforcement.actions.applyPrivateBlock.handler.call(service, { ...ctx, params }),
    posts: () => state.posts.map(({ type, object }) => ({ type, object })),
    // What the owner's outbox does with each Block it sends (enforceBlock, on emit): cut the follows both ways.
    async processOutbox() {
      for (const activity of state.posts.filter(post => post.type === 'Block')) {
        // eslint-disable-next-line no-await-in-loop
        await apBlockEnforcement.activities.enforceBlock.onEmit.call(service, ctx, activity, ALICE);
      }
    },
    block: (params: unknown) => service.blockFromSettingsEntry(ctx, params),
    unblock: (params: unknown) => service.unblockFromSettingsEntry(ctx, params)
  };
}

/**
 * Alice's Pod as the app endpoints see it: her Settings entries (an in-memory data container), her app consents,
 * the SAI special rights she granted the app, and both protocols' block services.
 */
interface PodOptions {
  entries?: JsonLdDocument[];
  consent?: JsonLdDocument | null;
  specialRights?: string[];
  tokenScope?: string;
  activityPub?: ReturnType<typeof createActivityPub>;
  linked?: Record<string, unknown>;
}

interface AppMeta {
  webId: string;
  impersonatedUser: string;
  tokenPayload: { webid: string; azp: string; scope: string } | null;
}

// Moleculer action params, as the endpoints send them.
type AppCall = jest.Mock<Promise<unknown>, [action: string, params?: any, opts?: { meta?: Record<string, unknown> }]>;

interface AppCtx {
  meta: AppMeta;
  params: unknown;
  call: AppCall;
}

function createPod({
  entries = [],
  consent = null,
  specialRights = [],
  tokenScope,
  activityPub,
  linked = {}
}: PodOptions = {}) {
  const ap = activityPub || createActivityPub();
  const pod: { entries: JsonLdDocument[]; next: number; atproto: [action: string, params: unknown][] } = {
    entries: entries.map((entry, i) => ({ '@id': `${ALICE}/data/entry-${i}`, ...entry })),
    next: 100,
    atproto: []
  };
  if (consent) {
    pod.entries.push({ '@id': `${ALICE}/data/consent`, type: TYPES['app-consents'], clientId: APP, ...consent });
  }
  ap.fake.privatelyBlockedBy = {
    [ALICE]: () =>
      pod.entries
        .filter(entry => entry.type === TYPES.blocks && entry.enforcement === 'private' && entry.subjectActorUri)
        .map(entry => entry.subjectActorUri)
  };
  const ofContainer = (container: keyof typeof TYPES) => pod.entries.filter(entry => entry.type === TYPES[container]);
  const service = {
    settings: {},
    logger: { warn: jest.fn(), info: jest.fn(), error: jest.fn(), debug: jest.fn() },
    ...userSettings.methods,
    listByContainer: jest.fn(async (_ctx, _webId, container) => ofContainer(container))
  };

  function call(meta: AppMeta): AppCall {
    return jest.fn(async (action, params, opts = {}) => {
      if (action === 'user-settings-api.create') {
        // Moleculer: meta merged into the child context.
        return userSettings.actions.create.call(service, {
          ...ctx,
          meta: { ...meta, ...(opts.meta || {}) },
          params
        });
      }
      if (action === 'ldp.container.post') {
        const id = `${ALICE}/data/entry-${(pod.next += 1)}`;
        const data = { ...params.resource };
        delete data['@context'];
        pod.entries.push({ '@id': id, ...data });
        return id;
      }
      if (action === 'ldp.resource.get') return pod.entries.find(entry => entry['@id'] === params.resourceUri);
      if (action === 'ldp.resource.delete') {
        pod.entries = pod.entries.filter(entry => entry['@id'] !== params.resourceUri);
        return undefined;
      }
      if (action === 'ldp.resource.put') {
        pod.entries = pod.entries.map(entry =>
          entry['@id'] === params.resourceUri ? { '@id': entry['@id'], ...params.resource } : entry
        );
        return undefined;
      }
      if (action === 'access-authorizations.getSpecialRights') {
        return params.appUri === APP && params.podOwner === ALICE ? specialRights : [];
      }
      if (action === 'activitypub.block-enforcement.blockFromSettings') return ap.block(params);
      if (action === 'activitypub.block-enforcement.unblockFromSettings') return ap.unblock(params);
      if (action === 'activitypub.block-enforcement.resolveSubject')
        return { actorUri: params.subject, verified: true };
      if (action === 'activitypub.block-enforcement.applyPrivateBlock') return ap.applyPrivate(params);
      if (action === 'moderation-lists.resolveSubscription') return { listUri: params.uri, name: 'Spammers' };
      if (action === 'user-settings-api.createAppModerationPrivateBlock') {
        return userSettings.actions.createAppModerationPrivateBlock.call(service, { ...ctx, params });
      }
      if (action === 'atproto.block-enforcement.findLinkedSubject') return linked[params.subjectCanonicalId] || null;
      if (action.startsWith('atproto.block-enforcement.')) {
        pod.atproto.push([action.replace('atproto.block-enforcement.', ''), params]);
        if (action.endsWith('.subscribeListFromSettings')) return { listUri: params.list, name: 'Spammers' };
        return { written: true };
      }
      throw new Error(`unexpected call ${action}`);
    });
  }

  const meta: AppMeta = {
    webId: APP,
    impersonatedUser: ALICE,
    tokenPayload: tokenScope ? { webid: ALICE, azp: APP, scope: tokenScope } : null
  };
  const ctx: AppCtx = { meta, params: {}, call: call(meta) };
  const atproto = (prefix: string) => pod.atproto.filter(([action]) => action.startsWith(prefix));
  return { pod, service, ctx, ap, atproto, blocks: () => ofContainer('blocks'), mutes: () => ofContainer('mutes') };
}

async function asApp(setup: ReturnType<typeof createPod>, endpoint: string, params: unknown) {
  setup.ctx.params = params;
  const result = await userSettings.actions[endpoint].call(setup.service, setup.ctx);
  await setup.service.flushBlockSyncs();
  return result;
}

const WITH_BLOCKS = { permissions: ['read:moderation', 'write:moderation', 'write:blocks'] };
const MODERATION_ONLY = { permissions: ['read:moderation', 'write:moderation'] };

describe('write:blocks: an app’s block is the owner’s own block', () => {
  test('ActivityPub: the Block is sent, follows are cut both ways, and the entry is no settings-only entry', async () => {
    const activityPub = createActivityPub({ followers: [MALLORY], following: [MALLORY] });
    const setup = createPod({ consent: WITH_BLOCKS, activityPub });

    await asApp(setup, 'createAppModerationBlock', {
      data: { subjectCanonicalId: MALLORY, subjectProtocol: 'ap', enforcement: 'settings-only' }
    });
    await activityPub.processOutbox();

    expect(setup.blocks()).toEqual([
      expect.objectContaining({ subjectCanonicalId: MALLORY, subjectProtocol: 'ap', subjectActorUri: MALLORY })
    ]);
    expect(setup.blocks()[0]!.enforcement).toBeUndefined();
    expect(activityPub.posts()).toEqual([
      { type: 'Block', object: MALLORY },
      { type: 'Undo', object: expect.objectContaining({ type: 'Follow', object: MALLORY }) }
    ]);
    expect(activityPub.state.followers.has(MALLORY)).toBe(false);
    expect(activityPub.state.following.has(MALLORY)).toBe(false);
  });

  test('ATProto: the block record and the listblock record are written', async () => {
    const setup = createPod({ consent: WITH_BLOCKS });

    await asApp(setup, 'createAppModerationBlock', {
      data: { subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto' }
    });
    await asApp(setup, 'createAppModerationBlock', {
      data: { subjectCanonicalId: LIST, subjectProtocol: 'atproto-list' }
    });

    expect(setup.atproto('blockFromSettings')).toEqual([
      ['blockFromSettings', { ownerUri: ALICE, subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto' }]
    ]);
    expect(setup.atproto('subscribeListFromSettings')).toEqual([
      ['subscribeListFromSettings', { ownerUri: ALICE, list: LIST }]
    ]);
    expect(setup.blocks().every(entry => entry.enforcement === undefined)).toBe(true);
  });

  test('the same app unblocks: the Undo is sent and the records are deleted', async () => {
    const activityPub = createActivityPub();
    const setup = createPod({ consent: WITH_BLOCKS, activityPub });
    await asApp(setup, 'createAppModerationBlock', { data: { subjectCanonicalId: MALLORY, subjectProtocol: 'ap' } });
    await asApp(setup, 'createAppModerationBlock', {
      data: { subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto' }
    });
    await asApp(setup, 'createAppModerationBlock', {
      data: { subjectCanonicalId: LIST, subjectProtocol: 'atproto-list' }
    });

    for (const entry of setup.blocks()) {
      // eslint-disable-next-line no-await-in-loop
      await expect(asApp(setup, 'removeAppModerationBlock', { resourceUri: entry['@id'] })).resolves.toEqual({
        deleted: true
      });
    }

    expect(setup.blocks()).toEqual([]);
    expect(activityPub.posts()).toEqual([
      { type: 'Block', object: MALLORY },
      { type: 'Undo', object: expect.objectContaining({ type: 'Block', object: MALLORY }) }
    ]);
    expect(setup.atproto('unblockFromSettings')).toEqual([
      ['unblockFromSettings', { ownerUri: ALICE, subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto' }]
    ]);
    expect(setup.atproto('unsubscribeListFromSettings')).toEqual([
      ['unsubscribeListFromSettings', { ownerUri: ALICE, list: LIST }]
    ]);
  });

  test('it may remove a block the owner made in Settings, with the owner’s own Undo', async () => {
    const activityPub = createActivityPub({ blocked: [MALLORY] });
    const setup = createPod({
      consent: WITH_BLOCKS,
      activityPub,
      entries: [
        { type: TYPES.blocks, subjectCanonicalId: MALLORY, subjectProtocol: 'ap', subjectActorUri: MALLORY },
        { type: TYPES.blocks, subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto', subjectDid: MALLORY_DID }
      ]
    });

    await asApp(setup, 'removeAppModerationBlock', { resourceUri: `${ALICE}/data/entry-0` });
    await asApp(setup, 'removeAppModerationBlock', { resourceUri: `${ALICE}/data/entry-1` });

    expect(setup.blocks()).toEqual([]);
    expect(activityPub.posts()).toEqual([
      { type: 'Undo', object: expect.objectContaining({ type: 'Block', object: MALLORY }) }
    ]);
    expect(setup.atproto('unblockFromSettings')).toHaveLength(1);
  });

  test('the blocks endpoint removes blocks only', async () => {
    const setup = createPod({
      consent: WITH_BLOCKS,
      entries: [{ type: TYPES.filters, pattern: 'spam' }]
    });
    await expect(
      asApp(setup, 'removeAppModerationBlock', { resourceUri: `${ALICE}/data/entry-0` })
    ).rejects.toMatchObject({ code: 403, type: 'RESOURCE_TYPE_MISMATCH' });
    expect(setup.pod.entries).toHaveLength(2);
  });

  test('the permission granted on the SAI authorisation screen counts as the consent does', async () => {
    for (const right of ['apods:WriteBlocks', 'http://activitypods.org/ns/core#WriteBlocks']) {
      const activityPub = createActivityPub();
      const setup = createPod({ consent: MODERATION_ONLY, specialRights: [right], activityPub });
      // eslint-disable-next-line no-await-in-loop
      await asApp(setup, 'createAppModerationBlock', { data: { subjectCanonicalId: MALLORY, subjectProtocol: 'ap' } });
      expect(activityPub.posts()).toEqual([{ type: 'Block', object: MALLORY }]);
      expect(setup.blocks()[0]!.enforcement).toBeUndefined();
    }
  });
});

describe('a private block: enforced here, published nowhere', () => {
  const LINKED = {
    [MALLORY]: { protocol: 'atproto', subjectCanonicalId: MALLORY_DID, did: MALLORY_DID, actorUri: MALLORY },
    [MALLORY_DID]: { protocol: 'ap', subjectCanonicalId: MALLORY, did: MALLORY_DID, actorUri: MALLORY }
  };
  const published = (setup: ReturnType<typeof createPod>) =>
    setup.atproto('').filter(([action]) => action !== 'invalidate');
  const byDid = (setup: ReturnType<typeof createPod>) =>
    setup.blocks().find(entry => entry.subjectProtocol === 'atproto');

  test('ActivityPub: no Block is sent, the actor is blocked here, follows are cut and the linked account too', async () => {
    const activityPub = createActivityPub({ followers: [MALLORY], following: [MALLORY] });
    const setup = createPod({ consent: WITH_BLOCKS, activityPub, linked: LINKED });
    await expect(activityPub.isBlocked(MALLORY)).resolves.toBe(false);

    await asApp(setup, 'createAppModerationPrivateBlock', {
      data: { subjectCanonicalId: MALLORY, subjectProtocol: 'ap' }
    });

    expect(setup.blocks()).toEqual([
      expect.objectContaining({ subjectProtocol: 'ap', subjectActorUri: MALLORY, enforcement: 'private' }),
      expect.objectContaining({ subjectProtocol: 'atproto', subjectDid: MALLORY_DID, enforcement: 'private' })
    ]);
    // Only the owner's own unfollow goes out.
    expect(activityPub.posts()).toEqual([
      { type: 'Undo', object: expect.objectContaining({ type: 'Follow', object: MALLORY }) }
    ]);
    expect(published(setup)).toEqual([]);
    // The cached "not blocked" is gone.
    await expect(activityPub.isBlocked(MALLORY)).resolves.toBe(true);
    expect(activityPub.state.followers.has(MALLORY)).toBe(false);

    await asApp(setup, 'removeAppModerationBlock', { resourceUri: setup.blocks()[0]!['@id'] });
    expect(setup.blocks()).toEqual([]);
    expect(activityPub.posts()).toHaveLength(1);
    expect(published(setup)).toEqual([]);
    await expect(activityPub.isBlocked(MALLORY)).resolves.toBe(false);
  });

  test('ATProto: no record is written or deleted, and the check reads Settings again at once', async () => {
    const setup = createPod({ consent: WITH_BLOCKS, linked: LINKED });
    await asApp(setup, 'createAppModerationPrivateBlock', {
      data: { subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto' }
    });
    expect(setup.blocks().map(entry => entry.enforcement)).toEqual(['private', 'private']);
    expect(setup.atproto('invalidate').length).toBeGreaterThan(0);
    await asApp(setup, 'removeAppModerationBlock', { resourceUri: byDid(setup)!['@id'] });
    expect(setup.blocks()).toEqual([]);
    expect(published(setup)).toEqual([]);
    expect(setup.ap.posts()).toEqual([]);
  });

  test('the owner’s repo does not take a private entry for a record: neither removed nor published by it', async () => {
    const entry = {
      type: TYPES.blocks,
      subjectCanonicalId: MALLORY_DID,
      subjectProtocol: 'atproto',
      enforcement: 'private'
    };
    const setup = createPod({ entries: [entry] });
    const notice = (change: string) =>
      userSettings.actions.applyRepoBlockChange.handler.call(setup.service, {
        ...setup.ctx,
        params: { webId: ALICE, did: MALLORY_DID, change }
      });
    await expect(notice('deleted')).resolves.toMatchObject({ deleted: 0 });
    await expect(notice('created')).resolves.toMatchObject({ created: 1 });
    expect(setup.blocks().map(item => item.enforcement)).toEqual(['private', undefined]);
  });

  test('blocking publicly later sends the Block; taking that back leaves the private block', async () => {
    const activityPub = createActivityPub();
    const setup = createPod({ consent: WITH_BLOCKS, activityPub });
    const data = { subjectCanonicalId: MALLORY, subjectProtocol: 'ap' };
    await asApp(setup, 'createAppModerationPrivateBlock', { data });
    await asApp(setup, 'createAppModerationBlock', { data });
    expect(activityPub.posts()).toEqual([{ type: 'Block', object: MALLORY }]);
    await asApp(setup, 'removeAppModerationBlock', { resourceUri: setup.blocks()[1]!['@id'] });
    expect(activityPub.posts().map(post => post.type)).toEqual(['Block', 'Undo']);
    expect(setup.blocks().map(entry => entry.enforcement)).toEqual(['private']);
    await expect(activityPub.isBlocked(MALLORY)).resolves.toBe(true);
  });

  test('a Bluesky list: checked and named, no listblock record written or deleted', async () => {
    const setup = createPod({ consent: WITH_BLOCKS });
    const answer = await asApp(setup, 'subscribeModerationListPrivately', { list: LIST, as: 'block' });
    expect(answer.data).toMatchObject({ as: 'block', list: LIST, name: 'Spammers', enforcement: 'private' });
    await asApp(setup, 'subscribeModerationListPrivately', { list: LIST, as: 'block' });
    expect(setup.blocks()).toHaveLength(1);
    await asApp(setup, 'unsubscribeModerationList', { list: LIST, as: 'block' });
    expect(setup.blocks()).toEqual([]);
    expect(published(setup)).toEqual([]);
    await expect(asApp(setup, 'subscribeModerationListPrivately', { list: LIST, as: 'mute' })).rejects.toMatchObject({
      code: 400
    });
  });

  test('it takes write:blocks, and is not one of an app’s own settings-only entries', async () => {
    const setup = createPod({ consent: MODERATION_ONLY });
    await expect(
      asApp(setup, 'createAppModerationPrivateBlock', { data: { subjectCanonicalId: MALLORY, subjectProtocol: 'ap' } })
    ).rejects.toMatchObject({ code: 403 });
    expect(setup.blocks()).toEqual([]);
  });
});

describe('without write:blocks, today’s rules', () => {
  test('write:moderation alone: the block is recorded in Settings only, on both protocols', async () => {
    const activityPub = createActivityPub({ followers: [MALLORY] });
    const setup = createPod({ consent: MODERATION_ONLY, activityPub });

    await asApp(setup, 'createAppModerationBlock', { data: { subjectCanonicalId: MALLORY, subjectProtocol: 'ap' } });
    await asApp(setup, 'createAppModerationBlock', {
      data: { subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto' }
    });
    await asApp(setup, 'createAppModerationBlock', {
      data: { subjectCanonicalId: LIST, subjectProtocol: 'atproto-list' }
    });

    expect(setup.blocks()).toHaveLength(3);
    expect(setup.blocks().every(entry => entry.enforcement === 'settings-only')).toBe(true);
    expect(activityPub.posts()).toEqual([]);
    expect(activityPub.state.followers.has(MALLORY)).toBe(true);
    expect(setup.pod.atproto).toEqual([]);
  });

  test('an app without the permission cannot remove a block, the owner’s or its own', async () => {
    const entries = [
      { type: TYPES.blocks, subjectCanonicalId: MALLORY, subjectProtocol: 'ap', subjectActorUri: MALLORY },
      { type: TYPES.blocks, subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto', enforcement: 'settings-only' }
    ];
    for (const consent of [MODERATION_ONLY, { permissions: ['write:mutes'] }, null]) {
      const activityPub = createActivityPub({ blocked: [MALLORY] });
      const setup = createPod({ consent, entries, activityPub });
      for (const index of [0, 1]) {
        // eslint-disable-next-line no-await-in-loop
        await expect(
          asApp(setup, 'removeAppModerationBlock', { resourceUri: `${ALICE}/data/entry-${index}` })
        ).rejects.toMatchObject({ code: 403, type: 'APP_CONSENT_REQUIRED' });
        // Nor through another endpoint (#339).
        // eslint-disable-next-line no-await-in-loop
        await expect(
          asApp(setup, 'removeAppModerationMute', { resourceUri: `${ALICE}/data/entry-${index}` })
        ).rejects.toMatchObject({ code: 403 });
      }
      expect(setup.blocks()).toHaveLength(2);
      expect(activityPub.posts()).toEqual([]);
      expect(setup.pod.atproto).toEqual([]);
    }
  });

  test('a token scope is the app’s ask, not the owner’s grant', async () => {
    const activityPub = createActivityPub({ blocked: [MALLORY] });
    const setup = createPod({
      tokenScope: 'openid webid read:moderation write:moderation write:blocks write:mutes',
      activityPub,
      entries: [{ type: TYPES.blocks, subjectCanonicalId: MALLORY, subjectProtocol: 'ap', subjectActorUri: MALLORY }]
    });

    await asApp(setup, 'createAppModerationBlock', {
      data: { subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto' }
    });
    expect(setup.blocks()[1]!.enforcement).toBe('settings-only');
    await expect(
      asApp(setup, 'removeAppModerationBlock', { resourceUri: `${ALICE}/data/entry-0` })
    ).rejects.toMatchObject({ code: 403, type: 'APP_CONSENT_REQUIRED' });
    await expect(
      asApp(setup, 'removeAppModerationMute', { resourceUri: `${ALICE}/data/entry-0` })
    ).rejects.toMatchObject({ code: 403, type: 'APP_CONSENT_REQUIRED' });
    expect(activityPub.posts()).toEqual([]);
  });

  test('another app’s grant does not count', async () => {
    const setup = createPod({
      consent: { clientId: 'https://apps.example/other', permissions: ['write:blocks', 'write:mutes'] },
      entries: [{ type: TYPES.blocks, subjectCanonicalId: MALLORY, subjectProtocol: 'ap' }]
    });
    await expect(
      asApp(setup, 'removeAppModerationBlock', { resourceUri: `${ALICE}/data/entry-0` })
    ).rejects.toMatchObject({ code: 403, type: 'APP_CONSENT_REQUIRED' });
    expect(setup.blocks()).toHaveLength(1);
  });
});

describe('write:mutes', () => {
  test('a mute an app adds is the Settings mute itself and stays; the app may remove any mute', async () => {
    const setup = createPod({
      consent: { permissions: ['write:mutes'] },
      entries: [{ type: TYPES.mutes, subjectCanonicalId: 'did:plc:noisy', subjectProtocol: 'atproto' }]
    });

    await asApp(setup, 'createAppModerationMute', { data: { subjectCanonicalId: MALLORY, subjectProtocol: 'ap' } });
    await asApp(setup, 'createAppModerationMute', {
      data: { subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto' }
    });
    expect(setup.mutes()).toEqual([
      expect.objectContaining({ subjectCanonicalId: 'did:plc:noisy' }),
      expect.objectContaining({ subjectCanonicalId: MALLORY, subjectProtocol: 'ap', type: TYPES.mutes }),
      expect.objectContaining({ subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto', type: TYPES.mutes })
    ]);
    expect(setup.mutes().every(entry => entry.enforcement === undefined)).toBe(true);

    // The owner's mute too.
    await expect(asApp(setup, 'removeAppModerationMute', { resourceUri: `${ALICE}/data/entry-0` })).resolves.toEqual({
      deleted: true
    });
    expect(setup.mutes().map(entry => entry.subjectCanonicalId)).toEqual([MALLORY, MALLORY_DID]);
    // A mute is private: nothing is sent on either protocol.
    expect(setup.ap.posts()).toEqual([]);
    expect(setup.pod.atproto).toEqual([]);
  });

  test('write:mutes removes mutes only, and grants no block', async () => {
    const setup = createPod({
      consent: { permissions: ['write:mutes'] },
      entries: [{ type: TYPES.blocks, subjectCanonicalId: MALLORY, subjectProtocol: 'ap' }]
    });
    await expect(
      asApp(setup, 'removeAppModerationMute', { resourceUri: `${ALICE}/data/entry-0` })
    ).rejects.toMatchObject({ code: 403, type: 'RESOURCE_TYPE_MISMATCH' });
    await expect(
      asApp(setup, 'createAppModerationBlock', { data: { subjectCanonicalId: MALLORY, subjectProtocol: 'ap' } })
    ).rejects.toMatchObject({ code: 403, type: 'APP_CONSENT_REQUIRED' });
  });

  test('write:moderation still adds mutes as today, but removes none', async () => {
    const setup = createPod({
      consent: MODERATION_ONLY,
      entries: [{ type: TYPES.mutes, subjectCanonicalId: MALLORY, subjectProtocol: 'ap' }]
    });
    await asApp(setup, 'createAppModerationMute', {
      data: { subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto' }
    });
    expect(setup.mutes()).toHaveLength(2);
    await expect(
      asApp(setup, 'removeAppModerationMute', { resourceUri: `${ALICE}/data/entry-0` })
    ).rejects.toMatchObject({ code: 403, type: 'APP_CONSENT_REQUIRED' });
    expect(setup.mutes()).toHaveLength(2);
  });

  test('granted on the SAI authorisation screen', async () => {
    const setup = createPod({
      specialRights: ['apods:WriteMutes'],
      entries: [{ type: TYPES.mutes, subjectCanonicalId: MALLORY, subjectProtocol: 'ap' }]
    });
    await expect(asApp(setup, 'removeAppModerationMute', { resourceUri: `${ALICE}/data/entry-0` })).resolves.toEqual({
      deleted: true
    });
    await expect(asApp(setup, 'listAppModerationMutes', {})).resolves.toEqual({ data: [] });
    // write:mutes is not write:blocks.
    await expect(asApp(setup, 'listAppModerationBlocks', {})).rejects.toMatchObject({ code: 403 });
  });
});

describe('the consent validator and the special rights', () => {
  test('write:blocks and write:mutes are known consent scopes, on their own or with others', () => {
    expect(KNOWN_CONSENT_SCOPES.has('write:blocks')).toBe(true);
    expect(KNOWN_CONSENT_SCOPES.has('write:mutes')).toBe(true);
    expect(validateAppConsent({ clientId: APP, permissions: ['write:blocks'] })).toBeNull();
    expect(validateAppConsent({ clientId: APP, permissions: ['write:mutes', 'read:moderation'] })).toBeNull();
    expect(validateAppConsent({ clientId: APP, permissions: ['write:block'] })).toMatch(/unknown consent scope/);
  });

  test('only the exact special rights grant the scopes', () => {
    expect(scopesFromSpecialRights(['apods:WriteBlocks', 'apods:ReadInbox'])).toEqual(['write:blocks']);
    expect(scopesFromSpecialRights(['http://activitypods.org/ns/core#WriteMutes'])).toEqual(['write:mutes']);
    expect(scopesFromSpecialRights(['apods:WriteBlocksAndMore', 'WriteBlocks', 'write:blocks'])).toEqual([]);
    expect(scopesFromSpecialRights(null)).toEqual([]);
  });

  test('write:moderation never implies the new permissions', async () => {
    const service = { ...userSettings.methods };
    for (const scope of ['write:blocks', 'write:mutes']) {
      expect(service.hasConsentPermission(['read:moderation', 'write:moderation', 'write:trust'], scope)).toBe(false);
    }
  });

  test('a failed special-rights read grants nothing', async () => {
    const setup = createPod({ entries: [{ type: TYPES.mutes, subjectCanonicalId: MALLORY, subjectProtocol: 'ap' }] });
    const original = setup.ctx.call;
    setup.ctx.call = jest.fn(async (action, ...rest) => {
      if (action === 'access-authorizations.getSpecialRights') throw new Error('unavailable');
      return original(action, ...rest);
    });
    await expect(
      asApp(setup, 'removeAppModerationMute', { resourceUri: `${ALICE}/data/entry-0` })
    ).rejects.toMatchObject({ code: 403, type: 'APP_CONSENT_REQUIRED' });
    expect(setup.mutes()).toHaveLength(1);
  });
});

describe('consent wording', () => {
  const frontend = path.join(__dirname, '../../frontend/src');
  // The message files are ES modules: read the keys from their source.
  function authorizationKeys(locale: string) {
    const source = fs.readFileSync(path.join(frontend, `config/messages/${locale}.ts`), 'utf8');
    const block = /authorization: \{([\s\S]*?)\n {4}\}/u.exec(source)![1]!;
    // A long value is on the line after its key (prettier).
    const pairs = [...block.matchAll(/^ +(\w+):\s+(['"])(.+)\2,?$/gmu)];
    return Object.fromEntries(pairs.map(match => [match[1], match[3]]));
  }

  test.each(['en', 'fr'])('%s has the wording of both permissions', locale => {
    const keys = authorizationKeys(locale);
    for (const key of ['write_blocks', 'write_blocks_help', 'write_mutes', 'write_mutes_help']) {
      expect(typeof keys[key]).toBe('string');
      expect(keys[key].length).toBeGreaterThan(10);
    }
  });

  test('the authorisation screen and the App permissions page show both', () => {
    const accessNeeds = fs.readFileSync(path.join(frontend, 'common/list/AccessNeedsList.tsx'), 'utf8');
    expect(accessNeeds).toContain("'apods:WriteBlocks'");
    expect(accessNeeds).toContain("'apods:WriteMutes'");
    expect(accessNeeds).toContain('app.authorization.write_blocks');
    expect(accessNeeds).toContain('app.authorization.write_mutes');
    const permissionsPage = fs.readFileSync(path.join(frontend, 'pages/SettingsPage/AppPermissionsPage.tsx'), 'utf8');
    expect(permissionsPage).toContain("'write:blocks'");
    expect(permissionsPage).toContain("'write:mutes'");
  });
});
