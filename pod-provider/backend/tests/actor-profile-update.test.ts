'use strict';

const { ActorProfileUpdateMiddleware } = require('../middlewares/actor-profile-update.mts');
const { embedSelfActor } = require('../utils/embed-self-actor.mts');

const ACTOR = 'https://pod.example/alice';
const AS_PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';
const flush = () => new Promise(resolve => setImmediate(resolve));

// Moleculer call params and options are free-form objects in these stubs.
type CallArgs = [name: string, params?: any, opts?: any];

interface RecordedCall {
  name: string;
  params: any;
  opts: any;
}

interface CtxOptions {
  action?: string;
  resourceUri?: string;
  webId?: string;
  meta?: Record<string, unknown>;
}

interface HandlerCtx {
  params: any;
  meta: Record<string, unknown>;
}

type Handler = (ctx: HandlerCtx) => unknown;

const makeCtx = ({ action = 'ldp.resource.put', resourceUri = ACTOR, webId = ACTOR, meta = {} }: CtxOptions = {}) => {
  const calls: RecordedCall[] = [];
  const ctx = {
    params:
      action === 'ldp.resource.put'
        ? { resource: { id: resourceUri, type: 'Person', name: 'Alice' }, webId }
        : { resourceUri, triplesToAdd: [], webId },
    meta: { ...meta } as Record<string, unknown>,
    call: jest.fn<Promise<unknown>, CallArgs>(async (name, params, opts) => {
      calls.push({ name, params, opts });
      if (name === 'activitypub.actor.get') {
        return { id: ACTOR, outbox: `${ACTOR}/outbox`, followers: `${ACTOR}/followers` };
      }
      return null;
    })
  };
  return { ctx, calls };
};

const wrap = (handler: Handler, name = 'ldp.resource.put', options: Record<string, unknown> = {}) =>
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
    const post = calls.find(c => c.name === 'activitypub.outbox.post')!;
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
    [
      'an actor on another server',
      { resourceUri: 'https://other.example/alice', webId: 'https://other.example/alice' }
    ],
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
    await expect(
      wrap(async () => {
        throw new Error('boom');
      })(ctx)
    ).rejects.toThrow('boom');
    expect(ctx.meta.skipObjectsWatcher).toBeUndefined();
    await flush();
    expect(calls).toHaveLength(0);
  });

  test('a failed announcement is logged and does not fail the save', async () => {
    const warn = jest.fn();
    const { ctx } = makeCtx();
    ctx.call = jest.fn<Promise<unknown>, CallArgs>(async () => {
      throw new Error('outbox down');
    });
    await expect(wrap(async () => 'saved', 'ldp.resource.put', { logger: { warn } })(ctx)).resolves.toBe('saved');
    await flush();
    expect(warn).toHaveBeenCalledWith(
      expect.stringContaining('could not announce'),
      expect.objectContaining({ actorUri: ACTOR })
    );
  });

  test('off switch and other actions pass straight through', () => {
    const handler = async () => undefined;
    expect(wrap(handler, 'ldp.resource.put', { enabled: false })).toBe(handler);
    expect(wrap(handler, 'ldp.container.post')).toBe(handler);
  });
});

describe("the watcher's profile Update", () => {
  const post = (params: Record<string, unknown>, meta: Record<string, unknown> = { webId: ACTOR }) => {
    let seen: Record<string, unknown> | undefined;
    const handler = jest.fn(async ctx => {
      seen = ctx.params;
      return 'posted';
    });
    const ctx = { params, meta, call: jest.fn() };
    return { run: () => wrap(handler, 'activitypub.outbox.post')(ctx), seen: () => seen, handler };
  };

  test('goes to Public with the followers in cc, as Mastodon sends it', async () => {
    const { run, seen } = post({
      collectionUri: `${ACTOR}/outbox`,
      '@context': 'https://www.w3.org/ns/activitystreams',
      type: 'Update',
      object: ACTOR,
      bto: [`${ACTOR}/followers`, AS_PUBLIC]
    });
    await expect(run()).resolves.toBe('posted');
    expect(seen()).toMatchObject({ type: 'Update', object: ACTOR, to: [AS_PUBLIC], cc: [`${ACTOR}/followers`] });
    expect(seen()!.bto).toBeUndefined();
  });

  test('keeps other blind recipients blind', async () => {
    const { run, seen } = post({ type: 'Update', object: ACTOR, bto: ['https://pod.example/bob', 'as:Public'] });
    await run();
    expect(seen()).toMatchObject({ to: [AS_PUBLIC], cc: [`${ACTOR}/followers`], bto: ['https://pod.example/bob'] });
  });

  test("keeps someone named in to or cc, and never takes another actor's followers for ours", async () => {
    const { run, seen } = post({
      type: 'Update',
      object: ACTOR,
      to: ['https://elsewhere.example/carol', AS_PUBLIC],
      bto: ['https://pod.example/bob/followers', `${ACTOR}/followers`]
    });
    await run();
    expect(seen()).toMatchObject({
      to: [AS_PUBLIC],
      cc: [`${ACTOR}/followers`, 'https://elsewhere.example/carol'],
      bto: ['https://pod.example/bob/followers']
    });
  });

  test.each([
    ['a private profile', { type: 'Update', object: ACTOR, bto: ['https://pod.example/bob'] }],
    ['an Update of something else', { type: 'Update', object: `${ACTOR}/data/note`, bto: [AS_PUBLIC] }],
    ['another activity', { type: 'Create', object: ACTOR, bto: [AS_PUBLIC] }],
    ["another actor's profile", { type: 'Update', object: 'https://pod.example/bob', bto: [AS_PUBLIC] }]
  ])('leaves %s as it is', async (_label, params) => {
    const { run, seen } = post({ ...params });
    await run();
    expect(seen()).toEqual(params);
  });

  test('leaves a remote actor alone, and the off switch turns it off', async () => {
    const remote = {
      type: 'Update',
      object: 'https://elsewhere.example/alice',
      actor: 'https://elsewhere.example/alice',
      bto: [AS_PUBLIC]
    };
    const a = post({ ...remote });
    await a.run();
    expect(a.seen()).toEqual(remote);

    const handler = jest.fn(async () => 'x');
    const off = ActorProfileUpdateMiddleware({ baseUrl: 'https://pod.example/', enabled: false }).localAction(handler, {
      name: 'activitypub.outbox.post'
    });
    expect(off).toBe(handler);
  });
});

describe('embedSelfActor', () => {
  const publicActor = {
    '@context': ['https://www.w3.org/ns/activitystreams'],
    id: ACTOR,
    type: 'Person',
    icon: { url: 'x' }
  };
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

  test('sends the key under the id the account signs with, so that servers keep accepting its signatures', async () => {
    const keyUri = `${ACTOR}/data/key-1`;
    const key = { id: keyUri, owner: ACTOR, publicKeyPem: 'PEM' };
    const activity = { type: 'Update', actor: ACTOR, object: ACTOR, to: [AS_PUBLIC] };
    const reader = (publicKey: unknown, stored: unknown) => async (action: string) => {
      if (action === 'activitypub.actor.get') return { ...publicActor, publicKey };
      if (!stored) throw new Error('not found');
      return stored;
    };
    // Inside the Pod the actor only names its key.
    for (const publicKey of [key, keyUri, { id: keyUri }]) {
      const out = await embedSelfActor(activity, ACTOR, reader(publicKey, key));
      expect(out.object.publicKey).toEqual({ id: `${ACTOR}#main-key`, owner: ACTOR, publicKeyPem: 'PEM' });
    }
    // Without its key the actor isn't sent: servers then read it themselves.
    await expect(embedSelfActor(activity, ACTOR, reader(keyUri, null))).resolves.toBe(activity);
    await expect(
      embedSelfActor(activity, ACTOR, reader(keyUri, { ...key, owner: 'https://x.example/b' }))
    ).resolves.toBe(activity);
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
    await expect(
      embedSelfActor(activity, ACTOR, async () => {
        throw new Error('x');
      })
    ).resolves.toBe(activity);
    await expect(embedSelfActor(activity, ACTOR, async () => ({ id: 'https://pod.example/bob' }))).resolves.toBe(
      activity
    );
  });
});
