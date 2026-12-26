/**
 * End-to-end encrypted DMs (MLS in ActivityPub): the pure checks, the outbox middleware and the Pod collections
 * service, with a fake broker.
 */
jest.mock('@semapps/activitypub', () => ({
  ActivitiesHandlerMixin: {},
  ACTIVITY_TYPES: { CREATE: 'Create', ADD: 'Add', REMOVE: 'Remove', DELETE: 'Delete' }
}));
jest.mock('@semapps/ldp', () => ({ getDatasetFromUri: (uri: string) => new URL(uri).pathname.split('/')[1] }));

const lib = require('../lib/mls-activitypub.mts');
const { MlsOutboxMiddleware, mlsActivityOf, withMlsContext } = require('../middlewares/mls-outbox.mts');
const {
  ActivityPubMlsService: service,
  encodeCursor,
  decodeCursor,
  pageQuery
} = require('../services/activitypub-mls.service.mts');
const { MLS_CONTEXT_URI } = require('../utils/mls-jsonld-terms.mts');

const ALICE = 'https://pod.example/alice';
const BOB = 'https://remote.example/users/bob';
const AS_CONTEXT = 'https://www.w3.org/ns/activitystreams';

// A call a fake context received: the action and its params.
type BrokerCall = [action: string, params: Record<string, unknown>];
// The fake context the collections service is called with.
interface FakeCtx {
  calls: BrokerCall[];
  params?: Record<string, unknown>;
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}
type ServiceMethod = (this: unknown, ...args: unknown[]) => unknown;

const keyPackage = (extra = {}) => ({
  type: ['Object', 'KeyPackage'],
  mediaType: 'message/mls',
  encoding: 'base64',
  ciphersuite: 'MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519',
  content: 'AAECAw==',
  ...extra
});
const privateMessage = (extra = {}) => ({
  type: 'PrivateMessage',
  mediaType: 'message/mls',
  encoding: 'base64',
  content: 'AAECAw==',
  ...extra
});

describe('MLS object checks', () => {
  test('recognises every spelling of an MLS type', () => {
    expect(lib.mlsTypeOf({ type: 'PrivateMessage' })).toBe('PrivateMessage');
    expect(lib.mlsTypeOf({ type: 'mls:Welcome' })).toBe('Welcome');
    expect(lib.mlsTypeOf({ '@type': 'https://purl.archive.org/socialweb/mls#KeyPackage' })).toBe('KeyPackage');
    expect(lib.mlsTypeOf({ type: 'Note' })).toBeNull();
    expect(lib.isMlsMessage(keyPackage())).toBe(false);
    expect(lib.isKeyPackage(keyPackage())).toBe(true);
  });

  test('accepts what the spec describes', () => {
    expect(lib.checkMlsObject(keyPackage())).toEqual({ ok: true });
    expect(lib.checkMlsObject(privateMessage())).toEqual({ ok: true });
  });

  test.each([
    ['another media type', privateMessage({ mediaType: 'text/plain' })],
    ['another encoding', privateMessage({ encoding: 'hex' })],
    ['content that is not base64', privateMessage({ content: 'not base64!' })],
    ['empty content', privateMessage({ content: '' })],
    ['a KeyPackage without its ciphersuite', keyPackage({ ciphersuite: undefined })],
    ['a KeyPackage over 16 KiB', keyPackage({ content: Buffer.alloc(16 * 1024 + 1).toString('base64') })],
    ['a message over 1 MiB', privateMessage({ content: Buffer.alloc(1024 * 1024 + 3).toString('base64') })]
  ])('refuses %s', (_label, object) => {
    expect(lib.checkMlsObject(object).ok).toBe(false);
  });

  test('a message names actors, never the public or the sender’s own collections', () => {
    const actor = { followers: `${ALICE}/followers`, following: `${ALICE}/following` };
    expect(lib.checkMlsMessageAddressing({ to: [BOB] }, actor).ok).toBe(true);
    expect(lib.checkMlsMessageAddressing({}, actor).ok).toBe(false);
    expect(lib.checkMlsMessageAddressing({ to: [BOB], cc: 'as:Public' }, actor).ok).toBe(false);
    expect(lib.checkMlsMessageAddressing({ to: `${ALICE}/followers` }, actor).ok).toBe(false);
    expect(lib.checkMlsMessageAddressing({ bcc: [`${ALICE}/following`] }, actor).ok).toBe(false);
  });

  test('every recipient is in plain view in to, and the Create and its object name the same people', () => {
    const actor = { followers: `${ALICE}/followers`, following: `${ALICE}/following` };
    const CAROL = 'https://carol.example/users/carol';
    // no hidden or side recipients, on the Create or its object
    for (const key of ['cc', 'bto', 'bcc', 'audience']) {
      const onCreate = lib.checkMlsMessageAddressing({ to: [BOB], [key]: [CAROL] }, actor);
      expect(onCreate).toEqual({ ok: false, reason: `an MLS message names its recipients in to only, not ${key}` });
      const onObject = lib.checkMlsMessageAddressing({ to: [BOB], object: { to: [BOB], [key]: CAROL } }, actor);
      expect(onObject.ok).toBe(false);
    }
    // an empty cc is no recipient
    expect(lib.checkMlsMessageAddressing({ to: [BOB], cc: [] }, actor).ok).toBe(true);
    // delivered to one person while the message says it is for another
    expect(lib.checkMlsMessageAddressing({ to: [BOB, CAROL], object: { to: [BOB] } }, actor)).toEqual({
      ok: false,
      reason: 'the Create and its MLS object must name the same recipients'
    });
    expect(lib.checkMlsMessageAddressing({ to: [BOB], object: { to: [CAROL] } }, actor).ok).toBe(false);
    expect(lib.checkMlsMessageAddressing({ to: [BOB, CAROL], object: { to: [{ id: CAROL }, BOB] } }, actor).ok).toBe(
      true
    );
    // a mention tag adds no recipient and needs no check: delivery follows to alone
    expect(
      lib.checkMlsMessageAddressing(
        { to: [BOB], object: { to: [BOB], tag: [{ type: 'Mention', href: CAROL }] } },
        actor
      ).ok
    ).toBe(true);
  });

  test('a copy counts as received only by an actor it names', () => {
    expect(lib.isAddressedTo({ to: [{ id: BOB }] }, BOB)).toBe(true);
    expect(lib.isAddressedTo({ cc: [BOB] }, BOB)).toBe(true);
    expect(lib.isAddressedTo({ to: [`${ALICE}/followers`] }, BOB)).toBe(false);
  });
});

describe('page cursors', () => {
  test('round trip', () => {
    const item = { uri: `${ALICE}/data/mls-messages/m1`, published: '2026-12-18T10:00:00.000Z' };
    expect(decodeCursor(encodeCursor(item))).toEqual(item);
    expect(decodeCursor(encodeCursor({ uri: item.uri, published: null }))).toEqual({ uri: item.uri, published: null });
  });

  test('refuses anything that could reach the query', () => {
    const bad = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
    expect(decodeCursor(bad({ u: 'https://x.example/a> } ; DROP ALL #', p: null }))).toBeNull();
    expect(decodeCursor(bad({ u: 'https://x.example/a', p: '2026-12-18" } #' }))).toBeNull();
    expect(decodeCursor(bad({ u: 'javascript:alert(1)', p: null }))).toBeNull();
    expect(decodeCursor('%%%')).toBeNull();
    expect(decodeCursor('x'.repeat(3000))).toBeNull();
  });

  test('the page query reads limit + 1 rows, newest first, after the cursor', () => {
    const query = pageQuery(`${ALICE}/messages`, 20, { uri: `${ALICE}/m1`, published: '2026-12-18T10:00:00Z' });
    expect(query).toContain('LIMIT 21');
    expect(query).toContain('DESC(?published)');
    expect(query).toContain('"2026-12-18T10:00:00Z"^^<http://www.w3.org/2001/XMLSchema#dateTime>');
    expect(pageQuery(`${ALICE}/messages`, 5, null)).not.toContain('FILTER');
  });
});

describe('MlsOutboxMiddleware', () => {
  const setup = ({
    owner = ALICE,
    containerExists = false,
    registered = [],
    env = {}
  }: { owner?: string; containerExists?: boolean; registered?: string[]; env?: Record<string, string> } = {}) => {
    const calls: BrokerCall[] = [];
    const ctx = {
      params: null as Record<string, unknown> | null,
      call: jest.fn(async (action: string, params: Record<string, unknown>) => {
        calls.push([action, params]);
        switch (action) {
          case 'activitypub.collection.getOwner':
            return owner;
          case 'ldp.registry.getByType':
            return params.type === 'mls:KeyPackage'
              ? { path: '/mls-key-packages', acceptedTypes: ['mls:KeyPackage'], typeIndex: 'public' }
              : { path: '/mls-messages', acceptedTypes: ['mls:PrivateMessage'], typeIndex: 'private' };
          case 'type-registrations.findContainersUris':
            return registered;
          case 'solid-storage.getUrl':
            return `${ALICE}/data`;
          case 'ldp.container.exist':
            return containerExists;
          default:
            return undefined;
        }
      })
    };
    const next = jest.fn(async c => c.params);
    const handler = MlsOutboxMiddleware({ env }).localAction(next, { name: 'activitypub.outbox.post' });
    return { ctx, next, handler, calls };
  };

  test('leaves other actions and other activities alone', async () => {
    const next = jest.fn();
    expect(MlsOutboxMiddleware().localAction(next, { name: 'activitypub.inbox.post' })).toBe(next);
    const { ctx, next: n, handler, calls } = setup();
    ctx.params = { collectionUri: `${ALICE}/outbox`, type: 'Create', object: { type: 'Note', content: 'hi' } };
    await handler(ctx);
    expect(n).toHaveBeenCalled();
    expect(calls).toEqual([]);
  });

  test('a KeyPackage gets its owner, the MLS context and its container', async () => {
    const { ctx, handler, calls } = setup();
    ctx.params = {
      collectionUri: `${ALICE}/outbox`,
      '@context': AS_CONTEXT,
      type: 'Create',
      to: 'as:Public',
      object: keyPackage()
    };
    const posted = await handler(ctx);
    expect(posted.object.attributedTo).toBe(ALICE);
    expect(posted['@context']).toEqual([AS_CONTEXT, MLS_CONTEXT_URI]);
    expect(posted.collectionUri).toBe(`${ALICE}/outbox`);
    expect(calls.map(c => c[0])).toContain('ldp.container.createAndAttach');
    const created = calls.find(c => c[0] === 'ldp.container.createAndAttach')![1];
    expect(created.containerUri).toBe(`${ALICE}/data/mls-key-packages`);
    expect(created.webId).toBe(ALICE);
  });

  test('registers an existing container the type index lacks, before the post goes on', async () => {
    const { ctx, handler, calls, next } = setup({ containerExists: true });
    ctx.params = { collectionUri: `${ALICE}/outbox`, type: 'Create', to: 'as:Public', object: keyPackage() };
    await handler(ctx);
    const register = calls.find(c => c[0] === 'type-registrations.register');
    expect(register![1]).toEqual({
      types: ['mls:KeyPackage'],
      containerUri: `${ALICE}/data/mls-key-packages`,
      webId: ALICE,
      isPrivate: false
    });
    const order = calls.map(c => c[0]);
    expect(order.indexOf('type-registrations.register')).toBeGreaterThan(-1);
    expect(next).toHaveBeenCalledTimes(1);
    expect(calls.filter(c => c[0] === 'ldp.container.createAndAttach')).toHaveLength(0);
  });

  test('a private container is registered in the private index, and nothing is registered twice', async () => {
    const { ctx, handler, calls } = setup({ containerExists: true });
    ctx.params = { collectionUri: `${ALICE}/outbox`, type: 'Create', to: [BOB], object: privateMessage() };
    await handler(ctx);
    expect(calls.find(c => c[0] === 'type-registrations.register')![1].isPrivate).toBe(true);
    const again = setup({ containerExists: true, registered: [`${ALICE}/data/mls-messages`] });
    again.ctx.params = { collectionUri: `${ALICE}/outbox`, type: 'Create', to: [BOB], object: privateMessage() };
    await again.handler(again.ctx);
    expect(again.calls.filter(c => c[0] === 'type-registrations.register')).toHaveLength(0);
  });

  test('checks each container once per process', async () => {
    const { ctx, handler, calls } = setup({ containerExists: true });
    for (let i = 0; i < 2; i += 1) {
      ctx.params = { collectionUri: `${ALICE}/outbox`, type: 'Create', to: [BOB], object: privateMessage() };
      await handler(ctx);
    }
    expect(calls.filter(c => c[0] === 'ldp.container.exist')).toHaveLength(1);
    expect(calls.filter(c => c[0] === 'ldp.container.createAndAttach')).toHaveLength(0);
  });

  test('a bare MLS object is wrapped in a Create with its recipients', async () => {
    const { ctx, handler } = setup({ containerExists: true });
    ctx.params = { collectionUri: `${ALICE}/outbox`, ...privateMessage(), to: [BOB] };
    const posted = await handler(ctx);
    expect(posted.type).toBe('Create');
    expect(posted.to).toEqual([BOB]);
    expect(posted.object.type).toBe('PrivateMessage');
    expect(posted.object.to).toBeUndefined();
  });

  test.each([
    ['a public message', { to: 'https://www.w3.org/ns/activitystreams#Public' }, privateMessage()],
    ['a message to followers', { to: `${ALICE}/followers` }, privateMessage()],
    ['a message with no recipient', {}, privateMessage()],
    ['a message that is not base64', { to: [BOB] }, privateMessage({ content: '***' })]
  ])('refuses %s with 400 before anything is stored', async (_label, addressing, object) => {
    const { ctx, handler, next } = setup();
    ctx.params = { collectionUri: `${ALICE}/outbox`, type: 'Create', ...addressing, object };
    await expect(handler(ctx)).rejects.toMatchObject({ code: 400 });
    expect(next).not.toHaveBeenCalled();
  });

  test('off switch', async () => {
    const { ctx, handler, next, calls } = setup({ env: { MLS_OUTBOX_CHECK: 'false' } });
    ctx.params = { collectionUri: `${ALICE}/outbox`, type: 'Create', to: 'as:Public', object: privateMessage() };
    await handler(ctx);
    expect(next).toHaveBeenCalled();
    expect(calls).toEqual([]);
  });

  test('helpers', () => {
    expect(withMlsContext([AS_CONTEXT, MLS_CONTEXT_URI])).toEqual([AS_CONTEXT, MLS_CONTEXT_URI]);
    expect(withMlsContext(undefined)).toBeUndefined();
    expect(mlsActivityOf({ type: 'Create', object: 'https://x.example/m1' })).toBeNull();
  });
});

describe('activitypub.mls collections', () => {
  const instance = () => {
    const self: {
      settings: unknown;
      logger: { warn: jest.Mock };
      knownCollections: Set<string>;
      [method: string]: unknown;
    } = {
      settings: service.settings,
      logger: { warn: jest.fn() },
      knownCollections: new Set()
    };
    for (const [name, fn] of Object.entries(service.methods as Record<string, ServiceMethod>))
      self[name] = fn.bind(self);
    return self;
  };
  const fakeCtx = ({ exists = false }: { exists?: boolean } = {}): FakeCtx => {
    const calls: BrokerCall[] = [];
    return {
      calls,
      call: jest.fn(async (action, params) => {
        calls.push([action, params]);
        if (action === 'activitypub.collection.exist') return exists;
        return undefined;
      })
    };
  };
  const handler = (key: string, kind: string) => service.activities[key][kind];

  test('a sent message goes in the sender’s messages, made at its first item', async () => {
    const self = instance();
    const ctx = fakeCtx();
    const activity = { id: `${ALICE}/data/as/activity/a1`, type: 'Create', to: [BOB], object: privateMessage() };
    await handler('createMlsMessage', 'onEmit').call(self, ctx, activity, ALICE);
    await handler('createMlsMessage', 'onEmit').call(self, ctx, { ...activity, id: `${ALICE}/a2` }, ALICE);
    const actions = ctx.calls.map(c => c[0]);
    expect(actions.filter(a => a === 'activitypub.collections-registry.createAndAttachCollection')).toHaveLength(1);
    const adds = ctx.calls.filter(c => c[0] === 'activitypub.collection.add').map(c => c[1]);
    expect(adds).toEqual([
      { collectionUri: `${ALICE}/messages`, itemUri: `${ALICE}/data/as/activity/a1` },
      { collectionUri: `${ALICE}/messages`, itemUri: `${ALICE}/a2` }
    ]);
  });

  test('a received message is kept only by a recipient it names, and only if well formed', async () => {
    const self = instance();
    const ctx = fakeCtx();
    const onReceive = handler('createMlsMessage', 'onReceive');
    const base = { id: `${BOB}/activities/1`, type: 'Create', object: privateMessage() };
    await onReceive.call(self, ctx, { ...base, to: [`${BOB}/followers`] }, ALICE);
    await onReceive.call(
      self,
      ctx,
      { ...base, to: [ALICE], object: privateMessage({ mediaType: 'text/html' }) },
      ALICE
    );
    await onReceive.call(self, ctx, { ...base, id: `${BOB}/activities/1#frag`, to: [ALICE] }, ALICE);
    expect(ctx.calls.filter(c => c[0] === 'activitypub.collection.add')).toHaveLength(0);
    await onReceive.call(self, ctx, { ...base, to: [ALICE] }, ALICE);
    expect(ctx.calls.filter(c => c[0] === 'activitypub.collection.add').map(c => c[1])).toEqual([
      { collectionUri: `${ALICE}/messages`, itemUri: `${BOB}/activities/1` }
    ]);
  });

  test('a message sent or received is announced to the account’s open screens, without saying whose it is', async () => {
    const self = instance();
    const ctx = fakeCtx();
    const message = { id: `${BOB}/activities/1`, type: 'Create', to: [ALICE], object: privateMessage() };
    await handler('createMlsMessage', 'onReceive').call(self, ctx, message, ALICE);
    await handler('createMlsMessage', 'onEmit').call(self, ctx, { ...message, id: `${ALICE}/a1`, to: [BOB] }, ALICE);
    // not one of the account's messages, so nothing to say
    await handler('createMlsMessage', 'onReceive').call(self, ctx, { ...message, to: [`${BOB}/followers`] }, ALICE);
    const words = ctx.calls.filter(c => c[0] === 'realtime-private-emitter.publish').map(c => c[1]);
    expect(words).toHaveLength(2);
    for (const word of words) {
      expect(word).toMatchObject({ topic: 'notifications', event: 'notification', principal: ALICE });
      expect(word.payload).toEqual({ type: 'chat' });
      expect(word.id).toMatch(/^chat:[0-9a-f]{64}$/);
    }
    // the message is stored first, so a screen that reads at once finds it
    const actions = ctx.calls.map(c => c[0]);
    expect(actions.indexOf('activitypub.collection.add')).toBeLessThan(
      actions.indexOf('realtime-private-emitter.publish')
    );
  });

  test('a message is kept when its announcement fails', async () => {
    const self = instance();
    const ctx = fakeCtx();
    const { call } = ctx;
    ctx.call = jest.fn(async (action, params) => {
      if (action === 'realtime-private-emitter.publish') throw new Error('Valkey is away');
      return call(action, params);
    });
    const message = { id: `${BOB}/activities/1`, type: 'Create', to: [ALICE], object: privateMessage() };
    await handler('createMlsMessage', 'onReceive').call(self, ctx, message, ALICE);
    expect(ctx.calls.filter(c => c[0] === 'activitypub.collection.add')).toHaveLength(1);
    expect(self.logger.warn).toHaveBeenCalledTimes(1);
  });

  test('a published KeyPackage goes in keyPackages; Add only for the actor’s own, Remove takes it out', async () => {
    const self = instance();
    const ctx = fakeCtx({ exists: true });
    const kpUri = `${ALICE}/data/mls-key-packages/kp1`;
    await handler('createKeyPackage', 'onEmit').call(
      self,
      ctx,
      { type: 'Create', object: keyPackage({ id: kpUri, attributedTo: ALICE }) },
      ALICE
    );
    await handler('addKeyPackage', 'onEmit').call(
      self,
      ctx,
      { type: 'Add', target: `${ALICE}/keyPackages`, object: keyPackage({ id: `${BOB}/kp`, attributedTo: BOB }) },
      ALICE
    );
    await handler('removeKeyPackage', 'onEmit').call(
      self,
      ctx,
      { type: 'Remove', target: `${ALICE}/keyPackages`, object: kpUri },
      ALICE
    );
    expect(ctx.calls.filter(c => c[0] === 'activitypub.collection.add').map(c => c[1].itemUri)).toEqual([kpUri]);
    expect(ctx.calls.filter(c => c[0] === 'activitypub.collection.remove').map(c => c[1].itemUri)).toEqual([kpUri]);
  });

  test('a Remove or Delete does not make a collection that was never there', async () => {
    const self = instance();
    const ctx = fakeCtx({ exists: false });
    await handler('deleteKeyPackage', 'onEmit').call(
      self,
      ctx,
      { type: 'Delete', object: `${ALICE}/data/mls-key-packages/kp9` },
      ALICE
    );
    const actions = ctx.calls.map(c => c[0]);
    expect(actions).not.toContain('activitypub.collections-registry.createAndAttachCollection');
    expect(actions).not.toContain('activitypub.collection.remove');
  });

  test('matchers', async () => {
    const self = instance();
    const m = (key: string, activity: Record<string, unknown>, fetcher?: () => Promise<unknown>) =>
      service.activities[key].match.call(self, activity, fetcher);
    expect((await m('createMlsMessage', { type: 'Create', object: privateMessage() })).match).toBe(true);
    expect((await m('createMlsMessage', { type: 'Create', object: keyPackage() })).match).toBe(false);
    expect((await m('createKeyPackage', { type: 'Create', object: { type: 'Note' } })).match).toBe(false);
    const fetched = await m('createMlsMessage', { type: 'Create', object: 'https://x/m' }, async () =>
      privateMessage()
    );
    expect(fetched.match).toBe(true);
    expect(fetched.dereferencedActivity.object.type).toBe('PrivateMessage');
    expect((await m('addKeyPackage', { type: 'Add', target: `${ALICE}/liked`, object: keyPackage() })).match).toBe(
      false
    );
    // Deleting a post is not a KeyPackage removal, so it costs no read or write here.
    expect((await m('deleteKeyPackage', { type: 'Delete', object: `${ALICE}/data/as/note/n1` })).match).toBe(false);
    expect((await m('deleteKeyPackage', { type: 'Delete', object: `${ALICE}/data/mls-key-packages/kp1` })).match).toBe(
      true
    );
    expect(
      (
        await m('deleteKeyPackage', {
          type: 'Delete',
          object: { id: `${ALICE}/x`, type: 'Tombstone', formerType: 'KeyPackage' }
        })
      ).match
    ).toBe(true);
  });

  test('listing pages through the collection and skips what is not well formed', async () => {
    const self = instance();
    const rows = [
      { item: { value: `${BOB}/a3` }, published: { value: '2026-12-18T10:03:00Z' } },
      { item: { value: `${BOB}/a2` }, published: { value: '2026-12-18T10:02:00Z' } },
      { item: { value: `${BOB}/a1` }, published: { value: '2026-12-18T10:01:00Z' } }
    ];
    const stored: Record<string, unknown> = {
      [`${BOB}/a3`]: { id: `${BOB}/a3`, type: 'Create', object: `${BOB}/o3` },
      [`${BOB}/o3`]: { '@context': 'x', id: `${BOB}/o3`, ...privateMessage() },
      [`${BOB}/a2`]: { id: `${BOB}/a2`, type: 'Create', object: privateMessage({ encoding: 'hex' }) }
    };
    const ctx = {
      params: { actorUri: ALICE, limit: 2 },
      call: jest.fn(async (action: string, params: { resourceUri: string }) => {
        if (action === 'activitypub.collection.exist') return true;
        if (action === 'triplestore.query') return rows;
        if (action === 'ldp.remote.isRemote') return true;
        if (action === 'ldp.remote.getStored') return stored[params.resourceUri] ?? null;
        return undefined;
      })
    };
    const page = await service.actions.listMessages.handler.call(self, ctx);
    expect(page.items).toHaveLength(1);
    expect(page.items[0].object.id).toBe(`${BOB}/o3`);
    expect(page.items[0].object['@context']).toBeUndefined();
    expect(decodeCursor(page.next)).toEqual({ uri: `${BOB}/a2`, published: '2026-12-18T10:02:00Z' });
  });

  test('an actor with no collection yet has an empty page, with no query', async () => {
    const self = instance();
    const ctx = fakeCtx({ exists: false });
    ctx.params = { actorUri: ALICE };
    expect(await service.actions.listKeyPackages.handler.call(self, ctx)).toEqual({ items: [], next: null });
    expect(ctx.calls.map(c => c[0])).not.toContain('triplestore.query');
  });
});
