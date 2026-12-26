/**
 * Blocks of a list, enforced by the Pod (services/blocked-list-members.service.mts), through the two block services
 * that ask it: a member of a blocked list is refused as someone blocked by name is, on both networks.
 */
jest.mock('@semapps/activitypub', () => ({
  ActivitiesHandlerMixin: {},
  ACTIVITY_TYPES: { BLOCK: 'Block', UNDO: 'Undo', FOLLOW: 'Follow', ACCEPT: 'Accept', REJECT: 'Reject' }
}));
jest.mock('@semapps/ldp', () => ({
  getDatasetFromUri: (uri: string) => new URL(uri).pathname.split('/')[1],
  getWebIdFromUri: (uri: string) => uri
}));

const { BlockedListMembersService: lists } = require('../services/blocked-list-members.service.mts');
const { ActivityPubBlockEnforcementService: ap } = require('../services/activitypub-block-enforcement.service.mts');
const { AtprotoBlockEnforcementService: at } = require('../services/atproto-block-enforcement.service.mts');
const { createFakePodCall, createFakePodState } = require('./fixtures/block-enforcement-fake-pod');

const ALICE = 'https://pod.example/alice';
const ALICE_DID = 'did:plc:aliceaaaaaaaaaaaaaaaaaaa';
const BOB = 'https://pod.example/bob';
const BOB_DID = 'did:plc:bobbbbbbbbbbbbbbbbbbbbbb';
const MALLORY = 'https://evil.example/users/mallory';
const CAROL = 'https://good.example/users/carol';
const MALLORY_DID = 'did:plc:malloryaaaaaaaaaaaaaaaa';
const AP_LIST = 'https://lists.example/lists/1';
const AT_LIST = 'at://did:plc:modmodmodmodmodmodmodmod/app.bsky.graph.list/3kabc';

interface ListSubscription {
  protocol: string;
  uri: string;
  expires?: string;
}

/** What the fake list server and the fake Pod answer with, and what they count. */
interface FakeListState {
  subscriptions: ListSubscription[];
  members: Record<string, string[]>;
  reads: number;
  queries: number;
  error: Error | null;
  gate?: Promise<unknown>;
  complete?: boolean;
}

interface SetupOptions {
  subscriptions?: ListSubscription[];
  members?: Record<string, string[]>;
  relationships?: Record<string, unknown>;
}

/** A service definition as the tests build an instance of it. */
interface ServiceDefinition {
  name: string;
  methods?: object;
  settings?: object;
  created: (this: object) => void;
}

function setup({
  subscriptions = [{ protocol: 'activitypub-list', uri: AP_LIST }],
  members = {},
  relationships = {}
}: SetupOptions = {}) {
  const state: FakeListState = { subscriptions, members, reads: 0, queries: 0, error: null };
  const fakePod = createFakePodCall(createFakePodState({ blockedBy: { [ALICE]: [], [BOB]: [] } }));
  const logger = { info: jest.fn(), warn: jest.fn(), error: jest.fn(), debug: jest.fn() };
  const bindings: Record<string, string> = { [ALICE]: ALICE_DID, [BOB]: BOB_DID };
  // Moleculer service instances: each definition's methods, settings, logger and broker.
  const services = {} as Record<'lists' | 'ap' | 'at', any>;
  // Moleculer call params: each action takes its own shape.
  const call: jest.Mock<Promise<unknown>, [string, any]> = jest.fn(async (action: string, params: any) => {
    if (action === 'blocked-list-members.among')
      return lists.actions.among.handler.call(services.lists, { params, call });
    if (action === 'moderation-lists.membersOf') {
      state.reads += 1;
      if (state.gate) await state.gate;
      if (state.error) throw state.error;
      const found = state.members[params.uri] || [];
      return {
        members: found.map(id => ({ subjectCanonicalId: id })),
        complete: state.complete !== false
      };
    }
    if (action === 'identitybindings.getByCanonicalAccountId') {
      const did = bindings[params.canonicalAccountId];
      return did ? { atprotoDid: did } : null;
    }
    if (action === 'identitybindings.getByDid') {
      const account = Object.keys(bindings).find(uri => bindings[uri] === params.atprotoDid);
      return account ? { canonicalAccountId: account } : null;
    }
    if (action === 'triplestore.query' && /activitypub-list/u.test(params.query)) {
      state.queries += 1;
      return params.query.includes(`${ALICE}/data/`)
        ? state.subscriptions.map(s => ({
            protocol: { value: s.protocol },
            list: { value: s.uri },
            ...(s.expires ? { expires: { value: s.expires } } : {})
          }))
        : [];
    }
    if (action === 'triplestore.query' && /ASK/u.test(params.query)) return false;
    return fakePod(action, params);
  });
  const broker = { call, broadcast: jest.fn() };
  const make = (definition: ServiceDefinition, extra = {}) => {
    const service = {
      ...definition.methods,
      name: definition.name,
      settings: { ...definition.settings },
      logger,
      broker,
      ...extra
    };
    definition.created.call(service);
    return service;
  };
  services.lists = make(lists);
  services.lists.settings.firstReadWaitMs = 50;
  services.ap = make(ap);
  services.at = make(at, {
    sidecarRequest: jest.fn(async (_method, _path, body) => ({ relationships: { ...relationships }, for: body }))
  });
  broker.broadcast.mockImplementation((event, params) => lists.events[event]?.call(services.lists, { params }));
  const ctx = { call, broadcast: jest.fn(), params: {}, meta: {} };
  const among = (ids: string[], ownerUri = ALICE) =>
    lists.actions.among.handler.call(services.lists, { call, params: { ownerUri, ids } });
  return { state, services, ctx, among, logger, broker };
}

describe('members of a blocked list', () => {
  test('their activities are refused, and nobody else’s, for the owner who blocks the list only', async () => {
    const { services, ctx } = setup({ members: { [AP_LIST]: [MALLORY] } });
    const filter = (actorUri: string) =>
      ap.actions.filterRecipients.handler.call(services.ap, { ...ctx, params: { actorUri, recipients: [ALICE, BOB] } });
    expect(await filter(MALLORY)).toMatchObject({ blocked: [ALICE] });
    expect(await filter(CAROL)).toMatchObject({ blocked: [] });
  });

  test('the owner’s posts are not delivered to them, and they cannot read the Pod', async () => {
    const { services, ctx } = setup({ members: { [AP_LIST]: [MALLORY] } });
    expect(
      await ap.actions.blockedByOwner.handler.call(services.ap, {
        ...ctx,
        params: { ownerUri: ALICE, actorUris: [CAROL, MALLORY] }
      })
    ).toEqual({ blocked: [MALLORY], unknown: [] });
    expect(await services.ap.isBlockedBy(ctx, ALICE, MALLORY)).toBe(true);
    expect(await services.ap.isBlockedBy(ctx, ALICE, MALLORY, { fresh: true })).toBe(true);
  });

  test('a boost of a member’s post is refused though the owner blocks nobody by name', async () => {
    const { services, ctx } = setup({ members: { [AP_LIST]: [MALLORY] } });
    services.ap.authorsOfObject = jest.fn(async () => [MALLORY]);
    const params = { actorUri: CAROL, objectUri: 'https://evil.example/notes/1', recipients: [ALICE, BOB] };
    expect(await ap.actions.filterRecipients.handler.call(services.ap, { ...ctx, params })).toEqual({
      blocked: [ALICE],
      unknown: []
    });
  });

  test('a Bluesky list blocked privately, and a DID on a fediverse list, block on ATProto', async () => {
    for (const subscription of [
      { protocol: 'atproto-list', uri: AT_LIST },
      { protocol: 'activitypub-list', uri: AP_LIST }
    ]) {
      const { services, ctx } = setup({
        subscriptions: [subscription],
        members: { [subscription.uri]: [MALLORY_DID] }
      });
      // eslint-disable-next-line no-await-in-loop
      expect(await services.at.relationshipOf(ctx, ALICE, MALLORY_DID)).toEqual({ blocking: true, blockedBy: false });
      // eslint-disable-next-line no-await-in-loop
      expect(await services.at.relationshipOf(ctx, BOB, MALLORY_DID)).toEqual({ blocking: false, blockedBy: false });
    }
  });

  test('someone with an account here is matched by either id, whichever the list names', async () => {
    const byDid = setup({
      subscriptions: [{ protocol: 'atproto-list', uri: AT_LIST }],
      members: { [AT_LIST]: [BOB_DID] }
    });
    expect((await byDid.among([BOB])).blocked).toEqual([BOB]);
    const byActor = setup({ members: { [AP_LIST]: [BOB] } });
    expect((await byActor.among([BOB_DID])).blocked).toEqual([BOB_DID]);
  });

  test('the owner is never blocked by a list they are on', async () => {
    const { among } = setup({ members: { [AP_LIST]: [ALICE, ALICE_DID, MALLORY] } });
    expect((await among([ALICE, ALICE_DID, MALLORY])).blocked).toEqual([MALLORY]);
  });

  test('a block that has ended blocks nobody', async () => {
    const { among } = setup({
      subscriptions: [{ protocol: 'activitypub-list', uri: AP_LIST, expires: '2020-01-01T00:00:00Z' }],
      members: { [AP_LIST]: [MALLORY] }
    });
    expect(await among([MALLORY])).toEqual({ lists: 0, blocked: [], settled: true });
  });
});

describe('reading blocked lists', () => {
  test('members and subscriptions are kept: many checks, one read of each', async () => {
    const { among, state } = setup({ members: { [AP_LIST]: [MALLORY] } });
    await Promise.all([among([MALLORY]), among([CAROL]), among([MALLORY])]);
    await among([MALLORY]);
    expect(state.reads).toBe(1);
  });

  test('a list whose server stops answering keeps blocking who was on it', async () => {
    const { among, state, services, logger } = setup({ members: { [AP_LIST]: [MALLORY] } });
    await among([MALLORY]);
    services.lists.settings.membersTtlMs = 0;
    state.error = Object.assign(new Error('down'), { code: 502 });
    await among([MALLORY]);
    await new Promise(resolve => setImmediate(resolve));
    expect(logger.warn).toHaveBeenCalled();
    expect((await among([MALLORY])).blocked).toEqual([MALLORY]);
  });

  test('a list read only in part takes nobody off; one read in full does; one that is gone blocks nobody', async () => {
    const { among, state, services } = setup({ members: { [AP_LIST]: [MALLORY, CAROL] } });
    const reread = async () => {
      services.lists.lists.forEach((list: { readAt?: number }) => Object.assign(list, { readAt: 0 }));
      await among([]);
      await new Promise(resolve => setImmediate(resolve));
      return (await among([MALLORY, CAROL])).blocked;
    };
    await among([]);
    Object.assign(state, { members: { [AP_LIST]: [MALLORY] }, complete: false });
    expect(await reread()).toEqual([MALLORY, CAROL]);
    state.complete = true;
    expect(await reread()).toEqual([MALLORY]);
    state.error = Object.assign(new Error('gone'), { code: 404 });
    expect(await reread()).toEqual([]);
  });

  test('a slow first read holds a check only briefly, says so, and counts once it answers', async () => {
    const { among, state, services, ctx } = setup({ members: { [AP_LIST]: [MALLORY, MALLORY_DID] } });
    let open: ((value?: unknown) => void) | undefined;
    state.gate = new Promise(resolve => {
      open = resolve;
    });
    expect(await among([MALLORY])).toEqual({ lists: 1, blocked: [], settled: false });
    // Not kept by the ATProto check: the next one sees the members.
    expect((await services.at.relationshipOf(ctx, ALICE, MALLORY_DID)).blocking).toBe(false);
    // Set by the Promise executor above, which runs at once.
    open!();
    await new Promise(resolve => setImmediate(resolve));
    expect((await among([MALLORY])).blocked).toEqual([MALLORY]);
    expect((await services.at.relationshipOf(ctx, ALICE, MALLORY_DID)).blocking).toBe(true);
    expect(state.reads).toBe(1);
  });

  test('a list that has never answered holds what it decides, for a limited time only', async () => {
    const { state, services, ctx } = setup();
    state.error = new Error('list server gone');
    const filter = () =>
      ap.actions.filterRecipients.handler.call(services.ap, {
        ...ctx,
        params: { actorUri: CAROL, recipients: [ALICE, BOB] }
      });
    expect(await filter()).toEqual({ blocked: [], unknown: [ALICE] });
    await expect(services.ap.isBlockedBy(ctx, ALICE, CAROL)).rejects.toThrow('has not been read yet');
    services.lists.settings.unreadHoldMs = 0;
    expect(await filter()).toEqual({ blocked: [], unknown: [] });
  });

  test('blocking or leaving a list, and a change of a list kept here, count at once', async () => {
    const { among, state, services, broker } = setup({ subscriptions: [], members: { [AP_LIST]: [MALLORY] } });
    expect((await among([MALLORY])).lists).toBe(0);
    state.subscriptions = [{ protocol: 'activitypub-list', uri: AP_LIST }];
    await lists.actions.forget.handler.call(services.lists, { params: { ownerUri: ALICE } });
    expect((await among([MALLORY])).blocked).toEqual([MALLORY]);

    state.members = { [AP_LIST]: [MALLORY, CAROL] };
    lists.events['moderation-lists.changed'].call(services.lists, { params: { listUri: AP_LIST } });
    expect(broker.broadcast).toHaveBeenLastCalledWith('blocked-list-members.list-changed', { listUri: AP_LIST });
    await among([]);
    await new Promise(resolve => setImmediate(resolve));
    expect((await among([CAROL])).blocked).toEqual([CAROL]);

    // Apps keep the members too: who blocks the list is named to them, and nobody else.
    lists.events['blocked-list-members.list-changed'].call(services.lists, { params: { listUri: AP_LIST } });
    expect(broker.call).toHaveBeenLastCalledWith('atproto.block-enforcement.noteChanged', { ownerUris: [ALICE] });
    broker.call.mockClear();
    lists.events['blocked-list-members.list-changed'].call(services.lists, { params: { listUri: `${AP_LIST}2` } });
    expect(broker.call).not.toHaveBeenCalled();
  });

  test('a list read only in part is asked for again within seconds', async () => {
    const { among, state } = setup({ members: { [AP_LIST]: [MALLORY] } });
    state.complete = false;
    await among([]);
    const at = Date.now();
    const clock = jest.spyOn(Date, 'now').mockReturnValue(at + 6000);
    try {
      state.members = { [AP_LIST]: [MALLORY, CAROL] };
      await among([]);
      await new Promise(resolve => setImmediate(resolve));
      expect((await among([CAROL])).blocked).toEqual([CAROL]);
    } finally {
      clock.mockRestore();
    }
  });
});
