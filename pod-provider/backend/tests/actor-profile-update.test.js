'use strict';

const { ActorProfileUpdateMiddleware } = require('../middlewares/actor-profile-update.mts');
const { embedSelfActor } = require('../utils/embed-self-actor.mts');

const ACTOR = 'https://pod.example/alice';
const AS_PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';
const flush = () => new Promise(resolve => setImmediate(resolve));

const makeCtx = ({ action = 'ldp.resource.put', resourceUri = ACTOR, webId = ACTOR, meta = {} } = {}) => {
  const calls = [];
  const ctx = {
    params:
      action === 'ldp.resource.put'
        ? { resource: { id: resourceUri, type: 'Person', name: 'Alice' }, webId }
        : { resourceUri, triplesToAdd: [], webId },
    meta: { ...meta },
    call: jest.fn(async (name, params, opts) => {
      calls.push({ name, params, opts });
      if (name === 'activitypub.actor.get') {
        return { id: ACTOR, outbox: `${ACTOR}/outbox`, followers: `${ACTOR}/followers` };
      }
      return null;
    })
  };
  return { ctx, calls };
};

const wrap = (handler, name = 'ldp.resource.put', options = {}) =>
  ActorProfileUpdateMiddleware({ baseUrl: 'https://pod.example/', ...options }).localAction(handler, { name });

describe('ActorProfileUpdateMiddleware', () => {
  test('a person saving their own profile skips the watcher, then posts a public Update to followers', async () => {
    let seenSkip;
    const handler = jest.fn(async ctx => {
      seenSkip = ctx.meta.skipObjectsWatcher;
      return 'saved';
    });
    const { ctx, calls } = makeCtx();
    await expect(wrap(handler)(ctx)).resolves.toBe('saved');
    expect(seenSkip).toBe(true);
    expect(ctx.meta.skipObjectsWatcher).toBeUndefined();
    await flush();
    const post = calls.find(c => c.name === 'activitypub.outbox.post');
    expect(post.params).toMatchObject({
      collectionUri: `${ACTOR}/outbox`,
      type: 'Update',
      actor: ACTOR,
      object: ACTOR,
      to: [AS_PUBLIC],
      cc: [`${ACTOR}/followers`]
    });
    expect(post.params.bto).toBeUndefined();
    expect(post.opts.meta).toMatchObject({ webId: ACTOR, doNotProcessObject: true, skipObjectsWatcher: true });
  });

  test('a PATCH of the profile is announced the same way', async () => {
    const { ctx, calls } = makeCtx({ action: 'ldp.resource.patch' });
    await wrap(async () => undefined, 'ldp.resource.patch')(ctx);
    await flush();
    expect(calls.some(c => c.name === 'activitypub.outbox.post')).toBe(true);
  });

  test.each([
    ['a system write', { webId: 'system' }],
    ['someone else writing the actor', { webId: 'https://pod.example/bob' }],
    ['a resource inside the Pod', { resourceUri: `${ACTOR}/data/note`, webId: `${ACTOR}/data/note` }],
    ['an actor on another server', { resourceUri: 'https://other.example/alice', webId: 'https://other.example/alice' }],
    ['a write that already skips the watcher', { meta: { skipObjectsWatcher: true } }]
  ])('%s is left to the watcher', async (_label, options) => {
    const handler = jest.fn(async ctx => ctx.meta.skipObjectsWatcher);
    const { ctx, calls } = makeCtx(options);
    const before = ctx.meta.skipObjectsWatcher;
    await expect(wrap(handler)(ctx)).resolves.toBe(before);
    await flush();
    expect(calls.some(c => c.name === 'activitypub.outbox.post')).toBe(false);
  });

  test('a failed save posts nothing and restores the watcher', async () => {
    const { ctx, calls } = makeCtx();
    await expect(wrap(async () => { throw new Error('boom'); })(ctx)).rejects.toThrow('boom');
    expect(ctx.meta.skipObjectsWatcher).toBeUndefined();
    await flush();
    expect(calls).toHaveLength(0);
  });

  test('a failed announcement is logged and does not fail the save', async () => {
    const warn = jest.fn();
    const { ctx } = makeCtx();
    ctx.call = jest.fn(async () => { throw new Error('outbox down'); });
    await expect(wrap(async () => 'saved', 'ldp.resource.put', { logger: { warn } })(ctx)).resolves.toBe('saved');
    await flush();
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('could not announce'), expect.objectContaining({ actorUri: ACTOR }));
  });

  test('off switch and other actions pass straight through', () => {
    const handler = async () => undefined;
    expect(wrap(handler, 'ldp.resource.put', { enabled: false })).toBe(handler);
    expect(wrap(handler, 'ldp.container.post')).toBe(handler);
  });
});

describe('embedSelfActor', () => {
  const publicActor = { '@context': ['https://www.w3.org/ns/activitystreams'], id: ACTOR, type: 'Person', icon: { url: 'x' } };
  const read = jest.fn(async () => publicActor);

  test('embeds the public actor in its own Update', async () => {
    const activity = { id: 'a1', type: 'Update', actor: ACTOR, object: ACTOR, to: [AS_PUBLIC] };
    const out = await embedSelfActor(activity, ACTOR, read);
    expect(out.object).toMatchObject({ id: ACTOR, type: 'Person', icon: { url: 'x' } });
    expect(read).toHaveBeenCalledWith('activitypub.actor.get', { actorUri: ACTOR, webId: 'anon' });
    expect(activity.object).toBe(ACTOR);
  });

  test('gives a SemApps actor its one ActivityStreams type, as the bridge and Akkoma expect', async () => {
    const semappsActor = { ...publicActor, type: ['Person', 'foaf:Person'] };
    const activity = { type: 'Update', actor: ACTOR, object: ACTOR, to: [AS_PUBLIC] };
    const out = await embedSelfActor(activity, ACTOR, async () => semappsActor);
    expect(out.object.type).toBe('Person');
    expect(out.object.icon).toEqual({ url: 'x' });
    expect(semappsActor.type).toEqual(['Person', 'foaf:Person']);
  });

  test.each([
    ['another type', { type: 'Create', object: ACTOR }],
    ['an Update of something else', { type: 'Update', object: `${ACTOR}/data/note` }],
    ['an already embedded object', { type: 'Update', object: { id: ACTOR } }]
  ])('leaves %s unchanged', async (_label, activity) => {
    await expect(embedSelfActor(activity, ACTOR, read)).resolves.toBe(activity);
  });

  test('keeps the URI when the actor cannot be read or does not match', async () => {
    const activity = { type: 'Update', object: ACTOR };
    await expect(embedSelfActor(activity, ACTOR, async () => { throw new Error('x'); })).resolves.toBe(activity);
    await expect(embedSelfActor(activity, ACTOR, async () => ({ id: 'https://pod.example/bob' }))).resolves.toBe(activity);
  });
});
