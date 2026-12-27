// Bluesky block lists, mutes and preferences at the Pod: Settings block-list entries write (delete) listblock
// records and follow the repo, list blocks reach inbound enforcement through the sidecar's relationships answer,
// ATProto mutes are the private Settings mutes the sidecar serves to ATProto apps, and labelers stay in step with the
// ATProto preferences the sidecar keeps — with no AppView read for accounts hosted here.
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

const { UserSettingsApiService: userSettings } = require('../services/dashboard/user-settings-api.service.mts');
const {
  AtprotoBlockEnforcementService: enforcementDefinition
} = require('../services/atproto-block-enforcement.service.mts');
const { INVALIDATE_EVENT, splitAtprotoRecipients } = require('../lib/atproto-block-enforcement.mts');

const ALICE = 'https://pod.example/alice';
const BOB = 'https://pod.example/bob';
const LIST = 'at://did:plc:lister/app.bsky.graph.list/3kmod';
const MALLORY_DID = 'did:plc:mallory';
const LABELER = 'did:plc:labeler';
const DEFAULT_LABELER = 'did:plc:ar7c4by46qjdydhdevvrndac';
const ORIGINAL_SWITCH = process.env.POD_BLOCK_ENFORCEMENT;

afterEach(() => {
  if (ORIGINAL_SWITCH === undefined) delete process.env.POD_BLOCK_ENFORCEMENT;
  else process.env.POD_BLOCK_ENFORCEMENT = ORIGINAL_SWITCH;
});

// A Settings entry is a JSON-LD document, so only the fields the tests read are named.
interface SettingsEntry {
  '@id'?: string;
  type?: string;
  subjectCanonicalId?: string;
  subjectDid?: string;
  [key: string]: unknown;
}

interface PodOptions {
  containers?: Record<string, SettingsEntry[]>;
  answers?: Record<string, unknown>;
  binding?: Record<string, unknown>;
}

// Moleculer action params, as the Settings service sends them.
type PodCall = jest.Mock<Promise<unknown>, [action: string, params: any]>;

interface PodCtx {
  meta: { webId: string };
  params?: Record<string, unknown>;
  call: PodCall;
}

interface ActionCtx {
  meta: Record<string, unknown>;
  params: Record<string, unknown>;
  call: jest.Mock;
}

/** Alice's Pod: Settings containers in memory, other calls answered from `answers`. */
function createPod({
  containers = {},
  answers = {},
  binding = { atprotoDid: 'did:plc:alice', atprotoPdsUrl: 'https://pds.example' }
}: PodOptions = {}) {
  const pod: { containers: Record<string, SettingsEntry[]>; next: number } = { containers: {}, next: 100 };
  for (const [name, entries] of Object.entries(containers)) {
    pod.containers[name] = entries.map((entry, i) => ({ '@id': `${ALICE}/data/${name}-${i}`, ...entry }));
  }
  const containerOf = (type: string) =>
    (
      ({
        'apods:Block': 'blocks',
        'apods:Mute': 'mutes',
        'apods:TrustSource': 'trust-sources'
      }) as Record<string, string>
    )[type];
  const service = {
    settings: {
      blueskyDefaultLabelerDid: DEFAULT_LABELER,
      blueskyDefaultLabelerHandle: 'moderation.bsky.app'
    },
    logger: { warn: jest.fn(), info: jest.fn(), error: jest.fn(), debug: jest.fn() },
    ...userSettings.methods,
    listByContainer: jest.fn(async (_ctx, _webId, container) => [...(pod.containers[container] || [])])
  };
  service.actions = {};
  const ctx: PodCtx = {
    meta: { webId: ALICE },
    call: jest.fn(async (action, params) => {
      if (action === 'ldp.container.post') {
        const container = containerOf(params.resource.type)!;
        const id = `${ALICE}/data/${container}-${(pod.next += 1)}`;
        const data = { ...params.resource };
        delete data['@context'];
        pod.containers[container] = [...(pod.containers[container] || []), { '@id': id, ...data }];
        return id;
      }
      if (action === 'ldp.resource.get') {
        return Object.values(pod.containers)
          .flat()
          .find(e => e['@id'] === params.resourceUri);
      }
      if (action === 'ldp.resource.delete') {
        for (const name of Object.keys(pod.containers)) {
          pod.containers[name] = pod.containers[name]!.filter(e => e['@id'] !== params.resourceUri);
        }
        return undefined;
      }
      if (action === 'ldp.resource.put') {
        for (const name of Object.keys(pod.containers)) {
          pod.containers[name] = pod.containers[name]!.map(e =>
            e['@id'] === params.resourceUri ? { ...params.resource } : e
          );
        }
        return undefined;
      }
      if (action === 'identitybindings.getByCanonicalAccountId') return binding;
      if (action in answers) {
        const answer = answers[action];
        return typeof answer === 'function' ? answer(params) : answer;
      }
      if (action === 'atproto.block-enforcement.findLinkedSubject') return null;
      throw new Error(`unexpected call ${action}`);
    })
  };
  return { pod, service, ctx };
}

function calls(ctx: PodCtx, action: string) {
  return ctx.call.mock.calls.filter(([name]) => name === action).map(([, params]) => params);
}

describe('Settings block lists (atproto-list entries)', () => {
  test('a bsky.app link subscribes to the list; the entry names the list by its at:// URI and keeps its name', async () => {
    const { pod, service, ctx } = createPod({
      answers: {
        'atproto.block-enforcement.subscribeListFromSettings': { written: true, listUri: LIST, name: 'Spammers' }
      }
    });
    ctx.params = {
      container: 'blocks',
      data: {
        subjectCanonicalId: 'https://bsky.app/profile/lister.example.com/lists/3kmod',
        subjectProtocol: 'atproto-list'
      }
    };
    await userSettings.actions.create.call(service, ctx);
    await service.flushBlockSyncs();

    expect(calls(ctx, 'atproto.block-enforcement.subscribeListFromSettings')).toEqual([
      { ownerUri: ALICE, list: 'https://bsky.app/profile/lister.example.com/lists/3kmod' }
    ]);
    expect(pod.containers.blocks).toEqual([
      expect.objectContaining({ subjectCanonicalId: LIST, subjectProtocol: 'atproto-list', name: 'Spammers' })
    ]);
    // Not an account block: no block record, no ActivityPub Block, no DID lookup.
    expect(calls(ctx, 'atproto.block-enforcement.blockFromSettings')).toEqual([]);
    expect(calls(ctx, 'atproto.block-enforcement.describeSubject')).toEqual([]);
    expect(ctx.call.mock.calls.filter(([name]) => name.startsWith('activitypub.'))).toEqual([]);
  });

  test('subscribing again keeps one entry per list', async () => {
    const { pod, service, ctx } = createPod({
      containers: { blocks: [{ type: 'apods:Block', subjectCanonicalId: LIST, subjectProtocol: 'atproto-list' }] },
      answers: { 'atproto.block-enforcement.subscribeListFromSettings': { written: false, listUri: LIST } }
    });
    ctx.params = { container: 'blocks', data: { subjectCanonicalId: LIST, subjectProtocol: 'atproto-list' } };
    const result = await userSettings.actions.create.call(service, ctx);
    expect(result.data.subjectCanonicalId).toBe(LIST);
    expect(pod.containers.blocks).toHaveLength(1);
  });

  test('a curation list (or an unreadable one) is refused and leaves no entry', async () => {
    const refusal = Object.assign(new Error('not a moderation list'), { status: 400, code: 'NotAModerationList' });
    const { pod, service, ctx } = createPod({
      answers: {
        'atproto.block-enforcement.subscribeListFromSettings': () => {
          throw refusal;
        }
      }
    });
    ctx.params = { container: 'blocks', data: { subjectCanonicalId: LIST, subjectProtocol: 'atproto-list' } };
    await expect(userSettings.actions.create.call(service, ctx)).rejects.toMatchObject({
      code: 400,
      type: 'NotAModerationList'
    });
    expect(pod.containers.blocks || []).toEqual([]);
  });

  test('removing the entry leaves the list, unless another entry still names it', async () => {
    const entry = { type: 'apods:Block', subjectCanonicalId: LIST, subjectProtocol: 'atproto-list' };
    const single = createPod({
      containers: { blocks: [entry] },
      answers: { 'atproto.block-enforcement.unsubscribeListFromSettings': { deleted: 1, listUri: LIST } }
    });
    single.ctx.params = { resourceUri: `${ALICE}/data/blocks-0` };
    await userSettings.actions.remove.call(single.service, single.ctx);
    await single.service.flushBlockSyncs();
    expect(calls(single.ctx, 'atproto.block-enforcement.unsubscribeListFromSettings')).toEqual([
      { ownerUri: ALICE, list: LIST }
    ]);

    const twice = createPod({ containers: { blocks: [entry, entry] } });
    twice.ctx.params = { resourceUri: `${ALICE}/data/blocks-0` };
    await userSettings.actions.remove.call(twice.service, twice.ctx);
    await twice.service.flushBlockSyncs();
    expect(calls(twice.ctx, 'atproto.block-enforcement.unsubscribeListFromSettings')).toEqual([]);
  });

  test('Settings follows listblock records written or deleted by ATProto apps', async () => {
    const { pod, service, ctx } = createPod();
    const apply = userSettings.actions.applyRepoListBlockChange.handler;
    ctx.params = { webId: ALICE, listUri: LIST, change: 'created' };
    expect(await apply.call(service, ctx)).toEqual({ created: 1, deleted: 0 });
    expect(await apply.call(service, ctx)).toEqual({ created: 0, deleted: 0 });
    expect(pod.containers.blocks).toEqual([
      expect.objectContaining({ subjectCanonicalId: LIST, subjectProtocol: 'atproto-list' })
    ]);
    ctx.params = { webId: ALICE, listUri: LIST, change: 'deleted' };
    expect(await apply.call(service, ctx)).toEqual({ created: 0, deleted: 1 });
    expect(pod.containers.blocks).toEqual([]);
  });

  test('reconciling with the repo: records get entries, unsubscribed lists go, entries without a record get one', async () => {
    const other = 'at://did:plc:lister/app.bsky.graph.list/3kother';
    const gone = 'at://did:plc:lister/app.bsky.graph.list/3kgone';
    const { pod, service, ctx } = createPod({
      containers: {
        blocks: [
          {
            type: 'apods:Block',
            subjectCanonicalId: gone,
            subjectProtocol: 'atproto-list',
            createdAt: '2026-12-01T00:00:00.000Z'
          },
          {
            type: 'apods:Block',
            subjectCanonicalId: other,
            subjectProtocol: 'atproto-list',
            createdAt: '2026-12-01T00:00:00.000Z'
          }
        ]
      },
      answers: {
        'atproto.block-enforcement.listRepoListBlocks': {
          lists: [{ listUri: LIST }],
          removed: [{ listUri: gone, deletedAt: '2026-12-02T00:00:00.000Z' }]
        },
        'atproto.block-enforcement.subscribeListFromSettings': { written: true, listUri: other }
      }
    });
    expect(await service.reconcileRepoListBlocks(ctx, ALICE)).toEqual({ created: 1, deleted: 1, rewritten: 1 });
    expect(pod.containers.blocks!.map(e => e.subjectCanonicalId).sort()).toEqual([LIST, other].sort());
    expect(calls(ctx, 'atproto.block-enforcement.subscribeListFromSettings')).toEqual([
      { ownerUri: ALICE, list: other }
    ]);
  });
});

describe('ATProto mutes are the private Settings mutes', () => {
  test('add (idempotent), list (handles resolved and kept) and remove; nothing is blocked or written to a repo', async () => {
    const { pod, service, ctx } = createPod({
      containers: {
        mutes: [
          { type: 'apods:Mute', subjectCanonicalId: 'zed.example.com', subjectProtocol: 'atproto' },
          { type: 'apods:Mute', subjectCanonicalId: 'https://social.example/users/x', subjectProtocol: 'ap' }
        ]
      },
      answers: { 'atproto.block-enforcement.describeSubject': { did: 'did:plc:zed' } }
    });
    const add = userSettings.actions.addAtprotoMute.handler;
    ctx.params = { webId: ALICE, did: MALLORY_DID };
    expect(await add.call(service, ctx)).toEqual({ created: true });
    expect(await add.call(service, ctx)).toEqual({ created: false });

    ctx.params = { webId: ALICE };
    expect(await userSettings.actions.listAtprotoMuteDids.handler.call(service, ctx)).toEqual({
      dids: ['did:plc:zed', MALLORY_DID]
    });
    expect(pod.containers.mutes!.find(e => e.subjectCanonicalId === 'zed.example.com')!.subjectDid).toBe('did:plc:zed');

    ctx.params = { webId: ALICE, did: MALLORY_DID };
    expect(await userSettings.actions.removeAtprotoMute.handler.call(service, ctx)).toEqual({ deleted: 1 });
    expect(pod.containers.mutes!.map(e => e.subjectCanonicalId)).toEqual([
      'zed.example.com',
      'https://social.example/users/x'
    ]);
    const actions = ctx.call.mock.calls.map(([name]) => name);
    // Only a DID lookup for the handle: no block record, no block list, nothing on ActivityPub.
    expect(actions.filter(name => name.startsWith('atproto.') || name.startsWith('activitypub.'))).toEqual([
      'atproto.block-enforcement.describeSubject'
    ]);
  });

  test('unmuteActor before getMutes resolved a mute added by handle: the handle is resolved, the mute removed', async () => {
    const { pod, service, ctx } = createPod({
      containers: {
        mutes: [
          // Added in Settings by handle, never resolved yet.
          { type: 'apods:Mute', subjectCanonicalId: '@Mallory.Example.com', subjectProtocol: 'atproto' },
          { type: 'apods:Mute', subjectCanonicalId: 'zed.example.com', subjectProtocol: 'atproto' }
        ]
      },
      answers: {
        'atproto.block-enforcement.describeSubject': ({ subject }: { subject: string }) =>
          (
            ({ 'mallory.example.com': { did: MALLORY_DID }, 'zed.example.com': { did: 'did:plc:zed' } }) as Record<
              string,
              { did: string }
            >
          )[subject]
      }
    });
    ctx.params = { webId: ALICE, did: MALLORY_DID };
    expect(await userSettings.actions.removeAtprotoMute.handler.call(service, ctx)).toEqual({ deleted: 1 });
    // The other handle keeps the DID it was resolved to.
    expect(pod.containers.mutes).toEqual([
      expect.objectContaining({ subjectCanonicalId: 'zed.example.com', subjectDid: 'did:plc:zed' })
    ]);

    ctx.params = { webId: ALICE };
    expect(await userSettings.actions.listAtprotoMuteDids.handler.call(service, ctx)).toEqual({
      dids: ['did:plc:zed']
    });
  });

  test('unresolvable handles cannot starve a later handle: lookups rotate across calls', async () => {
    const ghosts = Array.from({ length: 20 }, (_, i) => ({
      type: 'apods:Mute',
      subjectCanonicalId: `ghost${i}.example.com`,
      subjectProtocol: 'atproto'
    }));
    const { pod, service, ctx } = createPod({
      containers: {
        mutes: [
          ...ghosts,
          { type: 'apods:Mute', subjectCanonicalId: 'mallory.example.com', subjectProtocol: 'atproto' }
        ]
      },
      answers: {
        'atproto.block-enforcement.describeSubject': ({ subject }: { subject: string }) => {
          if (subject === 'mallory.example.com') return { did: MALLORY_DID };
          throw Object.assign(new Error('gone'), { code: 'SubjectNotFound', status: 404 });
        }
      }
    });
    ctx.params = { webId: ALICE };
    // First call: the 20 never-tried ghosts take the budget.
    expect(await userSettings.actions.listAtprotoMuteDids.handler.call(service, ctx)).toEqual({ dids: [] });
    // Next call: the never-tried handle goes first.
    expect(await userSettings.actions.listAtprotoMuteDids.handler.call(service, ctx)).toEqual({
      dids: [MALLORY_DID]
    });
    expect(pod.containers.mutes!.at(-1)!.subjectDid).toBe(MALLORY_DID);
  });

  test('unmute is not held back forever by handles that name no account', async () => {
    const ghosts = Array.from({ length: 20 }, (_, i) => ({
      type: 'apods:Mute',
      subjectCanonicalId: `ghost${i}.example.com`,
      subjectProtocol: 'atproto'
    }));
    const { pod, service, ctx } = createPod({
      containers: {
        mutes: [
          ...ghosts,
          { type: 'apods:Mute', subjectCanonicalId: 'mallory.example.com', subjectProtocol: 'atproto' }
        ]
      },
      answers: {
        'atproto.block-enforcement.describeSubject': ({ subject }: { subject: string }) => {
          if (subject === 'mallory.example.com') return { did: MALLORY_DID };
          throw Object.assign(new Error('gone'), { code: 'SubjectNotFound', status: 404 });
        }
      }
    });
    const remove = () => {
      ctx.params = { webId: ALICE, did: MALLORY_DID };
      return userSettings.actions.removeAtprotoMute.handler.call(service, ctx);
    };
    // The first call can't reach the 21st handle yet: retryable, nothing removed.
    await expect(remove()).rejects.toMatchObject({ code: 503, type: 'ATPROTO_MUTE_UNRESOLVED' });
    // The retry looks it up (the ghosts are known to name no account) and removes the mute.
    expect(await remove()).toEqual({ deleted: 1 });
    expect(pod.containers.mutes!.some(e => e.subjectCanonicalId === 'mallory.example.com')).toBe(false);
  });

  test('creating a mute never keeps a subjectDid from the request', async () => {
    const { pod, service, ctx } = createPod();
    const create = userSettings.actions.create.handler || userSettings.actions.create;
    ctx.params = {
      container: 'mutes',
      data: { subjectCanonicalId: 'did:plc:intended', subjectProtocol: 'atproto', subjectDid: 'did:plc:other' }
    };
    await create.call(service, ctx);
    ctx.params = {
      container: 'mutes',
      data: { subjectCanonicalId: 'zed.example.com', subjectProtocol: 'atproto', subjectDid: 'did:plc:other' }
    };
    await create.call(service, ctx);
    expect(pod.containers.mutes!.map(e => [e.subjectCanonicalId, e.subjectDid])).toEqual([
      ['did:plc:intended', 'did:plc:intended'],
      ['zed.example.com', undefined]
    ]);
  });

  test('changing the subject of a mute drops the DID resolved for the old one; a request never sets subjectDid', async () => {
    const { pod, service, ctx } = createPod({
      containers: {
        mutes: [
          {
            type: 'apods:Mute',
            subjectCanonicalId: 'zed.example.com',
            subjectProtocol: 'atproto',
            subjectDid: 'did:plc:zed'
          }
        ]
      },
      answers: {
        'atproto.block-enforcement.describeSubject': ({ subject }: { subject: string }) =>
          (
            ({ 'mallory.example.com': { did: MALLORY_DID }, 'zed.example.com': { did: 'did:plc:zed' } }) as Record<
              string,
              { did: string }
            >
          )[subject]
      }
    });
    const update = userSettings.actions.update.handler || userSettings.actions.update;
    const resourceUri = pod.containers.mutes![0]!['@id'];

    // Same subject: the resolved DID stays, and a DID in the request is ignored.
    ctx.params = { resourceUri, data: { subjectDid: 'did:plc:other', note: 'x' } };
    await update.call(service, ctx);
    expect(pod.containers.mutes![0]!.subjectDid).toBe('did:plc:zed');

    // New handle: the old DID goes and the new handle is resolved on the next read.
    ctx.params = { resourceUri, data: { subjectCanonicalId: 'mallory.example.com' } };
    await update.call(service, ctx);
    expect(pod.containers.mutes![0]!.subjectDid).toBeUndefined();
    ctx.params = { webId: ALICE };
    expect(await userSettings.actions.listAtprotoMuteDids.handler.call(service, ctx)).toEqual({
      dids: [MALLORY_DID]
    });

    // New subject typed as a DID: it names the account at once.
    ctx.params = { resourceUri, data: { subjectCanonicalId: 'did:plc:Zed' } };
    await update.call(service, ctx);
    expect(pod.containers.mutes![0]!.subjectDid).toBe('did:plc:zed');
  });

  test('unmuteActor fails closed (retryable, nothing removed) while a handle cannot be resolved', async () => {
    const { pod, service, ctx } = createPod({
      containers: {
        mutes: [
          { type: 'apods:Mute', subjectCanonicalId: 'mallory.example.com', subjectProtocol: 'atproto' },
          { type: 'apods:Mute', subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto', subjectDid: MALLORY_DID }
        ]
      },
      answers: {
        'atproto.block-enforcement.describeSubject': () => {
          throw Object.assign(new Error('The sidecar answered 502'), { status: 502, code: 'SidecarError' });
        }
      }
    });
    ctx.params = { webId: ALICE, did: MALLORY_DID };
    await expect(userSettings.actions.removeAtprotoMute.handler.call(service, ctx)).rejects.toMatchObject({
      code: 503,
      type: 'ATPROTO_MUTE_UNRESOLVED',
      data: { retryable: true, unresolved: 1 }
    });
    expect(pod.containers.mutes).toHaveLength(2);
  });

  test('a handle that names no account any more does not hold an unmute back', async () => {
    const { pod, service, ctx } = createPod({
      containers: {
        mutes: [
          { type: 'apods:Mute', subjectCanonicalId: 'gone.example.com', subjectProtocol: 'atproto' },
          { type: 'apods:Mute', subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto', subjectDid: MALLORY_DID }
        ]
      },
      answers: {
        'atproto.block-enforcement.describeSubject': () => {
          throw Object.assign(new Error('unknown'), { status: 404, code: 'SubjectNotFound' });
        }
      }
    });
    ctx.params = { webId: ALICE, did: MALLORY_DID };
    expect(await userSettings.actions.removeAtprotoMute.handler.call(service, ctx)).toEqual({ deleted: 1 });
    expect(pod.containers.mutes!.map(e => e.subjectCanonicalId)).toEqual(['gone.example.com']);
  });

  test('the sidecar unmute route answers a retryable 503 when Settings could not resolve a handle', async () => {
    const service = createEnforcement();
    const unresolved = Object.assign(new Error('not resolved yet'), { code: 503, type: 'ATPROTO_MUTE_UNRESOLVED' });
    const ctx: ActionCtx = {
      meta: {},
      params: { canonicalAccountId: ALICE, did: MALLORY_DID },
      call: jest.fn().mockRejectedValue(unresolved)
    };
    expect(await enforcementDefinition.actions.sidecarRemoveMute.handler.call(service, ctx)).toMatchObject({
      error: 'TemporarilyUnavailable',
      retryable: true
    });
    expect(ctx.meta.$statusCode).toBe(503);
    ctx.call.mockRejectedValue(new Error('other'));
    await expect(enforcementDefinition.actions.sidecarRemoveMute.handler.call(service, ctx)).rejects.toThrow('other');
  });

  test('the sidecar mutes route validates its input', async () => {
    const service = createEnforcement();
    const ctx: ActionCtx = { meta: {}, params: { canonicalAccountId: ALICE, did: 'not-a-did' }, call: jest.fn() };
    expect(await enforcementDefinition.actions.sidecarAddMute.handler.call(service, ctx)).toMatchObject({
      error: 'invalid_request'
    });
    expect(ctx.meta.$statusCode).toBe(400);
    ctx.params = { canonicalAccountId: ALICE, did: MALLORY_DID };
    ctx.call.mockResolvedValue({ created: true });
    expect(await enforcementDefinition.actions.sidecarAddMute.handler.call(service, ctx)).toEqual({ created: true });
    expect(ctx.call).toHaveBeenCalledWith('user-settings-api.addAtprotoMute', { webId: ALICE, did: MALLORY_DID });
  });
});

describe('labelers and ATProto preferences, both ways', () => {
  test('a labeler added in Settings becomes the labelersPref (enabled ones, the default Bluesky labeler implicit)', async () => {
    const { service, ctx } = createPod({
      containers: {
        'trust-sources': [
          { type: 'apods:TrustSource', source: DEFAULT_LABELER, sourceType: 'atproto-labeler', enabled: true },
          { type: 'apods:TrustSource', source: 'did:plc:off', sourceType: 'atproto-labeler', enabled: false },
          { type: 'apods:TrustSource', source: 'https://relay.example', sourceType: 'relay', enabled: true }
        ]
      },
      answers: { 'atproto.block-enforcement.setLabelers': { changed: true } }
    });
    ctx.params = {
      container: 'trust-sources',
      data: {
        source: LABELER,
        sourceType: 'atproto-labeler',
        scopes: ['label:content'],
        enabled: true,
        weight: 1
      }
    };
    await userSettings.actions.create.call(service, ctx);
    await service.flushBlockSyncs();
    expect(calls(ctx, 'atproto.block-enforcement.setLabelers')).toEqual([{ ownerUri: ALICE, labelers: [LABELER] }]);
  });

  test('an account hosted elsewhere keeps its preferences on its own PDS (nothing pushed)', async () => {
    const { service, ctx } = createPod({
      binding: {
        atprotoDid: 'did:plc:alice',
        atprotoPdsUrl: 'https://bsky.social',
        atprotoSource: 'external',
        atprotoManaged: false
      }
    });
    expect(await service.pushLabelersToPreferences(ctx, ALICE)).toBeNull();
    expect(calls(ctx, 'atproto.block-enforcement.setLabelers')).toEqual([]);
  });

  test('labelers chosen in an ATProto app become trust sources', async () => {
    const { pod, service, ctx } = createPod({
      answers: {
        'atproto.block-enforcement.getPreferences': { did: 'did:plc:alice', preferences: [], labelers: [LABELER] }
      }
    });
    ctx.params = { webId: ALICE };
    expect(await userSettings.actions.applyAtprotoPreferencesChange.handler.call(service, ctx)).toEqual({
      labelers: 1
    });
    expect(pod.containers['trust-sources']).toEqual([
      expect.objectContaining({
        source: LABELER,
        sourceType: 'atproto-labeler',
        syncOrigin: 'atproto-preferences-sync'
      })
    ]);
    // Mirror entries are written directly: nothing is pushed back.
    expect(calls(ctx, 'atproto.block-enforcement.setLabelers')).toEqual([]);
  });

  test('accounts hosted here: lists come from Settings, the repo and the sidecar, never from an AppView', async () => {
    const { service, ctx } = createPod({
      containers: {
        mutes: [{ type: 'apods:Mute', subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto' }]
      },
      answers: {
        'atproto.block-enforcement.listRepoBlocks': {
          blocks: [{ subjectDid: 'did:plc:zed', uri: 'at://x', createdAt: 'x' }]
        },
        'atproto.block-enforcement.getPreferences': { labelers: [LABELER] }
      }
    });
    const fetchSpy = jest.spyOn(global, 'fetch').mockImplementation(() => {
      throw new Error('no AppView read expected');
    });
    try {
      const result = await userSettings.actions.fetchAtprotoUserLists.call(service, ctx);
      expect(result.data).toMatchObject({
        mutes: [{ did: MALLORY_DID }],
        blocks: [{ did: 'did:plc:zed', uri: 'at://x', createdAt: 'x' }],
        mutesSource: 'settings',
        blocksSource: 'repo'
      });
      expect(result.data.mutesUnavailable).toBeUndefined();
      const state = await service.fetchAtprotoModerationState(ctx, ALICE, { atprotoDid: 'did:plc:alice' });
      expect(state.labelerDids).toEqual([LABELER]);
      expect(fetchSpy).not.toHaveBeenCalled();
    } finally {
      fetchSpy.mockRestore();
    }
  });
});

// ------------------------------------------------------------------------------------- the enforcement service

function jsonResponse(status: number, body: unknown) {
  return { ok: status >= 200 && status < 300, status, text: async () => JSON.stringify(body) };
}

interface SidecarRequest {
  method: string;
  path: string;
  search: string;
  body: any;
}

function createEnforcement({ relationships = {} }: { relationships?: Record<string, Record<string, unknown>> } = {}) {
  const requests: SidecarRequest[] = [];
  const service = {
    name: enforcementDefinition.name,
    settings: {
      ...enforcementDefinition.settings,
      sidecarBaseUrl: 'http://fedify-sidecar:8080',
      token: 'internal-token'
    },
    logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn(), debug: jest.fn() },
    broker: { call: jest.fn(), broadcast: jest.fn() },
    ...enforcementDefinition.methods
  };
  enforcementDefinition.created.call(service);
  service.requests = requests;
  service.fetchImpl = jest.fn(async (url: string, init: { method: string; body?: string }) => {
    const { pathname, search } = new URL(url);
    const body = init.body ? JSON.parse(init.body) : null;
    requests.push({ method: init.method, path: pathname, search, body });
    switch (pathname) {
      case '/api/internal/atproto/blocks/lists':
        if (init.method === 'GET') return jsonResponse(200, { did: 'did:plc:alice', lists: [], removed: [] });
        return jsonResponse(200, { created: true, listUri: LIST, uri: 'at://alice/lb/1', rkey: '1', name: 'Spam' });
      case '/api/internal/atproto/blocks/lists/remove':
        return jsonResponse(200, { deleted: 1, listUri: LIST });
      case '/api/internal/atproto/blocks/relationships': {
        const answers: Record<string, unknown> = {};
        for (const did of body.dids)
          answers[did] = (relationships[body.canonicalAccountId] || {})[did] || { blocking: false, blockedBy: false };
        return jsonResponse(200, { did: 'did:plc:alice', relationships: answers });
      }
      case '/api/internal/atproto/preferences':
        return jsonResponse(200, { did: 'did:plc:alice', preferences: [], labelers: [LABELER] });
      case '/api/internal/atproto/preferences/labelers':
        return jsonResponse(200, { did: 'did:plc:alice', labelers: body.labelers, changed: true });
      default:
        return jsonResponse(404, { error: 'NotFound' });
    }
  });
  return service;
}

function enforcementCtx(params: Record<string, unknown> = {}) {
  return {
    meta: {} as Record<string, unknown>,
    params,
    broadcast: jest.fn(async () => undefined),
    call: jest.fn(async (action: string) => {
      if (action === 'triplestore.query') return false;
      if (action === 'blocked-list-members.among') return { lists: 0, blocked: [], settled: true };
      if (action.startsWith('user-settings-api.')) return { ok: true };
      throw new Error(`unexpected call ${action}`);
    })
  };
}

describe('atproto.block-enforcement: block lists, preferences and notices', () => {
  test('subscribe / unsubscribe go to the sidecar and drop cached answers', async () => {
    const service = createEnforcement();
    const ctx = enforcementCtx({ ownerUri: ALICE, list: ' https://bsky.app/profile/lister.example.com/lists/3kmod ' });
    expect(await enforcementDefinition.actions.subscribeListFromSettings.handler.call(service, ctx)).toEqual({
      written: true,
      reason: undefined,
      listUri: LIST,
      name: 'Spam',
      uri: 'at://alice/lb/1'
    });
    expect(service.requests[0]).toMatchObject({
      method: 'POST',
      path: '/api/internal/atproto/blocks/lists',
      body: { canonicalAccountId: ALICE, list: 'https://bsky.app/profile/lister.example.com/lists/3kmod' }
    });
    ctx.params = { ownerUri: ALICE, list: LIST };
    expect(await enforcementDefinition.actions.unsubscribeListFromSettings.handler.call(service, ctx)).toEqual({
      deleted: 1,
      listUri: LIST
    });
    expect(ctx.broadcast).toHaveBeenCalledWith(INVALIDATE_EVENT, { ownerUri: ALICE });
  });

  test('POD_BLOCK_ENFORCEMENT=false: no record written for a Settings block list', async () => {
    process.env.POD_BLOCK_ENFORCEMENT = 'false';
    const service = createEnforcement();
    const ctx = enforcementCtx({ ownerUri: ALICE, list: LIST });
    expect(await enforcementDefinition.actions.subscribeListFromSettings.handler.call(service, ctx)).toEqual({
      written: false,
      reason: 'disabled'
    });
    expect(service.requests).toEqual([]);
  });

  test('a list block answered by the sidecar keeps the interaction away from the owner, mutually', async () => {
    const service = createEnforcement({
      relationships: {
        [ALICE]: { [MALLORY_DID]: { blocking: true, blockedBy: false, blockingByList: LIST } },
        [BOB]: { [MALLORY_DID]: { blocking: false, blockedBy: true, blockedByList: LIST } }
      }
    });
    const ctx = enforcementCtx();
    const caller = {
      call: async (action: string, params: unknown) =>
        enforcementDefinition.actions.filterRecipients.handler.call(service, { ...ctx, params })
    };
    const result = await splitAtprotoRecipients(caller, service.logger, {
      did: MALLORY_DID,
      recipients: [ALICE, BOB, 'https://pod.example/carol']
    });
    expect(result).toEqual({ allowed: ['https://pod.example/carol'], blocked: [ALICE, BOB], unknown: [] });
  });

  test('notices: a listblock change updates Settings; a list change drops the answers of subscribers and members', async () => {
    const service = createEnforcement();
    const ctx = enforcementCtx();
    expect(
      await service.receiveNotification(ctx, {
        event: 'listblock.created',
        subscriberDid: 'did:plc:alice',
        listUri: LIST,
        rkey: '3k',
        subscriberCanonicalAccountId: ALICE
      })
    ).toEqual({ ok: true, settings: { ok: true } });
    expect(ctx.call).toHaveBeenCalledWith('user-settings-api.applyRepoListBlockChange', {
      webId: ALICE,
      listUri: LIST,
      change: 'created'
    });
    expect(ctx.meta.$statusCode).toBe(202);

    const listCtx = enforcementCtx();
    await service.receiveNotification(listCtx, {
      event: 'list.members.changed',
      listUri: LIST,
      added: [MALLORY_DID],
      removed: [],
      subscriberCanonicalAccountIds: [ALICE],
      memberCanonicalAccountIds: [BOB, 'not-a-uri']
    });
    expect(listCtx.broadcast).toHaveBeenCalledWith(INVALIDATE_EVENT, { ownerUri: ALICE });
    expect(listCtx.broadcast).toHaveBeenCalledWith(INVALIDATE_EVENT, { ownerUri: BOB });
    expect(listCtx.broadcast).toHaveBeenCalledTimes(2);
  });

  test('notices: a preferences change syncs labelers; unknown or invalid notices are refused', async () => {
    const service = createEnforcement();
    const ctx = enforcementCtx();
    await service.receiveNotification(ctx, {
      event: 'preferences.updated',
      did: 'did:plc:alice',
      canonicalAccountId: ALICE
    });
    expect(ctx.call).toHaveBeenCalledWith('user-settings-api.applyAtprotoPreferencesChange', { webId: ALICE });

    const bad = enforcementCtx();
    expect(await service.receiveNotification(bad, { event: 'something.else' })).toMatchObject({
      error: 'invalid_request'
    });
    expect(bad.meta.$statusCode).toBe(400);
    expect(
      await service.receiveNotification(enforcementCtx(), {
        event: 'listblock.created',
        subscriberDid: 'did:plc:alice',
        listUri: 'at://alice.example.com/app.bsky.graph.list/x'
      })
    ).toMatchObject({ error: 'invalid_request' });
  });

  test('preferences: read and labelers set through the sidecar', async () => {
    const service = createEnforcement();
    const ctx = enforcementCtx({ ownerUri: ALICE });
    expect(await enforcementDefinition.actions.getPreferences.handler.call(service, ctx)).toMatchObject({
      labelers: [LABELER]
    });
    expect(service.requests[0].search).toBe(`?canonicalAccountId=${encodeURIComponent(ALICE)}`);
    ctx.params = { ownerUri: ALICE, labelers: [LABELER] };
    expect(await enforcementDefinition.actions.setLabelers.handler.call(service, ctx)).toMatchObject({ changed: true });
    expect(service.requests[1].body).toEqual({ canonicalAccountId: ALICE, labelers: [LABELER] });
  });
});
