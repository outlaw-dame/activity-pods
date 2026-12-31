'use strict';

// A post from before its author moved here lands on the profile under its own date, and nobody is told of it.

jest.mock('../config/config.js', () => ({ BASE_URL: 'https://pods.example/' }));

const { createOutboxPostHandler } = require('../lib/activitypub-service-with-delivery-strategy.mts');
const { ActivityPubConversationContextService } = require('../services/activitypub-conversation-context.service.mts');

const ALICE = 'https://pods.example/alice';
const PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';
const POST = `${ALICE}/data/as/note/1`;
const WRITTEN = '2023-05-01T10:00:00.000Z';

type JsonLd = Record<string, unknown>;
interface OutboxThis {
  createJob(queue: string, id: string, data: unknown): void;
  localPost(recipients: string[], activity: unknown): Promise<unknown>;
}
interface OutboxCtx {
  params: JsonLd;
  call(action: string, params?: unknown): Promise<any>;
  emit(event: string, payload: unknown, options?: JsonLd): void;
}

/** The steps of SemApps' own handler, in its order. */
async function semappsPost(this: OutboxThis, ctx: OutboxCtx) {
  // eslint-disable-next-line @typescript-eslint/no-unused-vars -- taken off the activity
  const { collectionUri, ...params } = ctx.params;
  let activity = await ctx.call('activitypub.object.process', { activity: params });
  activity.published = new Date().toISOString();
  const activityUri = await ctx.call('activitypub.activity.post', { resource: activity });
  activity = await ctx.call('activitypub.activity.get', { resourceUri: activityUri });
  await ctx.call('activitypub.side-effects.processOutbox', { activity });
  await ctx.call('activitypub.collection.add', { collectionUri, item: activity });
  this.createJob('remotePost', 'https://remote.example/bob', { activity });
  ctx.emit('activitypub.outbox.posted', { activity }, { meta: { webId: null } });
  await this.localPost(['https://pods.example/carol'], activity);
  return activity;
}

async function run({ meta = { quietPost: true }, object = {}, handled = true, type = 'Create' } = {}) {
  const calls: { action: string; params: any }[] = [];
  const emitted: { event: string; options: any }[] = [];
  const delivered: string[] = [];
  let stored: JsonLd = {};
  const ctx = {
    meta,
    params: {
      collectionUri: `${ALICE}/outbox`,
      type,
      actor: ALICE,
      to: [PUBLIC],
      object: { type: 'Note', attributedTo: ALICE, content: 'hello', published: WRITTEN, to: [PUBLIC], ...object }
    },
    async call(action: string, params: any) {
      calls.push({ action, params });
      if (action === 'activitypub.object.process') {
        return { ...params.activity, object: { ...params.activity.object, id: POST } };
      }
      if (action === 'activitypub.activity.post') {
        stored = { ...params.resource, id: `${ALICE}/data/as/activity/1` };
        return stored.id;
      }
      if (action === 'activitypub.activity.get') return stored;
      if (action === 'apdm.audience-rights.apply') return { handled };
      if (action === 'activitypub.activity.isPublic') return params.activity.to.includes(PUBLIC);
      return undefined;
    },
    emit(event: string, _payload: unknown, options: any) {
      emitted.push({ event, options });
    }
  };
  const service = {
    settings: { remoteDeliveryMode: 'native' },
    createJob: (queue: string) => delivered.push(queue),
    localPost: async () => delivered.push('localPost')
  };
  const activity = await createOutboxPostHandler(semappsPost).call(service, ctx);
  const called = (action: string) => calls.filter(call => call.action === action).map(call => call.params);
  return { activity, called, emitted, delivered };
}

test('an old post is stored under its own date, readable, in the outbox, and announced to nobody', async () => {
  const { activity, called, emitted, delivered } = await run();
  expect(activity).toMatchObject({ type: 'Create', published: WRITTEN, object: { id: POST, published: WRITTEN } });
  expect(called('activitypub.collection.add')).toEqual([{ collectionUri: `${ALICE}/outbox`, item: activity }]);
  expect(called('apdm.audience-rights.apply')).toEqual([{ activity }]);
  expect(called('activitypub.side-effects.processOutbox')).toEqual([]);
  expect(called('activitypub.reply.addReply')).toEqual([]);
  expect(delivered).toEqual([]);
  // Only the service that keeps conversations together hears of it.
  expect(emitted).toEqual([
    {
      event: 'activitypub.outbox.posted',
      options: { meta: { webId: null }, groups: [ActivityPubConversationContextService.name] }
    }
  ]);
});

test("a reply is filed under the account's own post, and left alone under someone else's", async () => {
  const own = await run({ object: { inReplyTo: `${ALICE}/data/as/note/0` } });
  expect(own.called('activitypub.reply.addReply')).toEqual([{ objectUri: `${ALICE}/data/as/note/0`, replyUri: POST }]);
  const other = await run({ object: { inReplyTo: 'https://pods.example/alice2/data/as/note/0' } });
  expect(other.called('activitypub.reply.addReply')).toEqual([]);
});

test('the post is made readable without the combined rights write too', async () => {
  const { activity, called } = await run({ handled: false });
  expect(called('webacl.resource.addRights').map(({ resourceUri }) => resourceUri)).toEqual([activity.id, POST]);
});

test('only a new post with a date can be quiet', async () => {
  await expect(run({ type: 'Update' })).rejects.toThrow('Only a new post');
  await expect(run({ object: { published: undefined } })).rejects.toThrow('Only a new post');
});

test('without the mark a post is dated now, announced and delivered', async () => {
  const { activity, called, emitted, delivered } = await run({ meta: {} as { quietPost: boolean } });
  expect(activity.published).not.toBe(WRITTEN);
  expect(called('activitypub.side-effects.processOutbox')).toHaveLength(1);
  expect(emitted[0]!.options.groups).toBeUndefined();
  expect(delivered).toEqual(['remotePost', 'localPost']);
});
