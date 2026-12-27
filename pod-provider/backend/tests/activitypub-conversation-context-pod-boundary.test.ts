'use strict';

jest.mock('../config/config.js', () => ({ BASE_URL: 'https://pods.example/' }));

const {
  ActivityPubConversationContextService: service
} = require('../services/activitypub-conversation-context.service.mts');

const ALICE = 'https://pods.example/alice';
const BOB = 'https://pods.example/bob';
const BOB_NOTE = `${BOB}/data/notes/1`;
const ALICE_NOTE = `${ALICE}/data/notes/1`;

function buildService(settings = {}) {
  const self = {
    ...service.methods,
    settings: { ...service.settings, ...settings },
    logger: { warn: jest.fn(), debug: jest.fn() }
  };
  self.ensureConversationCollections = jest.fn(async () => ({
    contextCollectionUri: `${ALICE_NOTE}/context`,
    historyCollectionUri: `${ALICE_NOTE}/context/history`
  }));
  self.attachHistoryPointer = jest.fn(async () => undefined);
  self.attachContextCollectionAttributedTo = jest.fn(async () => undefined);
  self.addCollectionItem = jest.fn(async () => undefined);
  return self;
}

function postedContext(activity: Record<string, unknown>, resources: Record<string, unknown> = {}) {
  return {
    params: { activity },
    call: jest.fn(async (action, params) => {
      if (action === 'auth.account.findByWebId') return { username: params.webId.split('/').pop() };
      if (action === 'ldp.resource.get') return resources[params.resourceUri] || null;
      throw new Error(`unexpected call ${action}`);
    })
  };
}

const handler = service.events['activitypub.outbox.posted'].handler;

describe('conversation collections stay in the Pod that holds the root post', () => {
  test('isInActorPod matches the actor Pod only', () => {
    const self = buildService();
    expect(self.isInActorPod(ALICE_NOTE, ALICE)).toBe(true);
    expect(self.isInActorPod(ALICE_NOTE, `${ALICE}/`)).toBe(true);
    expect(self.isInActorPod(BOB_NOTE, ALICE)).toBe(false);
    expect(self.isInActorPod('https://pods.example/alice2/data/notes/1', ALICE)).toBe(false);
    expect(self.isInActorPod('https://remote.example/alice/data/notes/1', ALICE)).toBe(false);
    expect(self.isInActorPod(ALICE, ALICE)).toBe(false);
    expect(self.isInActorPod(undefined, ALICE)).toBe(false);
    expect(self.isInActorPod(ALICE_NOTE, undefined)).toBe(false);
  });

  test("a reply to a post in another person's Pod writes nothing to that Pod", async () => {
    const self = buildService();
    const reply = { id: `${ALICE}/data/notes/2`, type: 'Note', inReplyTo: BOB_NOTE };
    const ctx = postedContext({ id: `${ALICE}/data/activities/1`, type: 'Create', actor: ALICE, object: reply });
    await handler.call(self, ctx);
    expect(self.ensureConversationCollections).not.toHaveBeenCalled();
    expect(self.addCollectionItem).not.toHaveBeenCalled();
    expect(self.logger.warn).not.toHaveBeenCalled();
    expect(self.logger.debug).toHaveBeenCalledWith(
      expect.stringContaining('root is in another Pod'),
      expect.objectContaining({ rootObjectUri: BOB_NOTE, actorUri: ALICE })
    );
  });

  test('a reply to a post on another server writes nothing either', async () => {
    const self = buildService();
    const reply = {
      id: `${ALICE}/data/notes/2`,
      type: 'Note',
      inReplyTo: 'https://remote.example/users/carol/statuses/9'
    };
    const ctx = postedContext({ id: `${ALICE}/data/activities/1`, type: 'Create', actor: ALICE, object: reply });
    await handler.call(self, ctx);
    expect(self.ensureConversationCollections).not.toHaveBeenCalled();
  });

  test('a like of a post in another Pod writes nothing to that Pod', async () => {
    const self = buildService();
    const ctx = postedContext(
      { id: `${ALICE}/data/activities/2`, type: 'Like', actor: ALICE, object: BOB_NOTE },
      { [BOB_NOTE]: { id: BOB_NOTE, type: 'Note' } }
    );
    await handler.call(self, ctx);
    expect(self.ensureConversationCollections).not.toHaveBeenCalled();
  });

  test('a reply inside your own thread still records it', async () => {
    const self = buildService();
    const reply = { id: `${ALICE}/data/notes/2`, type: 'Note', inReplyTo: ALICE_NOTE };
    const ctx = postedContext({ id: `${ALICE}/data/activities/1`, type: 'Create', actor: ALICE, object: reply });
    await handler.call(self, ctx);
    expect(self.ensureConversationCollections).toHaveBeenCalledWith(ctx, ALICE_NOTE, ALICE, 'alice');
    expect(self.addCollectionItem).toHaveBeenCalledWith(
      ctx,
      expect.objectContaining({ collectionUri: `${ALICE_NOTE}/context`, itemUri: `${ALICE}/data/notes/2` })
    );
  });

  test('a new post of your own makes no collections until something goes in them', async () => {
    const self = buildService();
    const note = { id: ALICE_NOTE, type: 'Note' };
    const ctx = postedContext({ id: `${ALICE}/data/activities/3`, type: 'Create', actor: ALICE, object: note });
    await handler.call(self, ctx);
    expect(self.ensureConversationCollections).not.toHaveBeenCalled();
    expect(self.addCollectionItem).not.toHaveBeenCalled();
    expect(self.logger.warn).not.toHaveBeenCalled();
  });

  test('with lazy collections switched off, a new post of your own still gets them up front', async () => {
    const self = buildService({ lazyCollections: false });
    const note = { id: ALICE_NOTE, type: 'Note' };
    const ctx = postedContext({ id: `${ALICE}/data/activities/3`, type: 'Create', actor: ALICE, object: note });
    await handler.call(self, ctx);
    expect(self.ensureConversationCollections).toHaveBeenCalledWith(ctx, ALICE_NOTE, ALICE, 'alice');
    expect(self.attachContextCollectionAttributedTo).toHaveBeenCalled();
  });
});
