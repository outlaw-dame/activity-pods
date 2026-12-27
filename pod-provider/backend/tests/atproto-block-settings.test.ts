// The Settings "blocks" list and ATProto: an ATProto entry writes (deletes) the block record in the owner's repo,
// the list follows the repo both ways, a block of a verifiably linked person applies to both of their accounts,
// and ATProto interactions from a blocked or blocking DID do not reach the owner.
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
  InternalBridgeCanonicalNotificationApiService: canonicalNotifications
} = require('../services/internal-bridge-canonical-notification-api.service.mts');

// Settings entries are JSON-LD resources with free-form fields.
type SettingsEntry = Record<string, any>;

interface PodOptions {
  entries?: SettingsEntry[];
  // An answer per action: a value, or a function of the call's params.
  answers?: Record<string, unknown>;
}

// Moleculer call params are free-form objects in this stub.
type PodCallArgs = [action: string, params?: any];

interface PodCtx {
  meta: { webId: string };
  params?: any;
  broadcast?: jest.Mock;
  call: jest.Mock<Promise<any>, PodCallArgs>;
}

const ALICE = 'https://pod.example/alice';
const MALLORY_DID = 'did:plc:mallory';
const MALLORY_ACTOR = 'https://social.example/users/mallory';
const ORIGINAL_SWITCH = process.env.POD_BLOCK_ENFORCEMENT;

afterEach(() => {
  if (ORIGINAL_SWITCH === undefined) delete process.env.POD_BLOCK_ENFORCEMENT;
  else process.env.POD_BLOCK_ENFORCEMENT = ORIGINAL_SWITCH;
});

/**
 * Alice's Pod: the blocks entries (an in-memory container) and the block services, answering from `answers`.
 */
function createPod({ entries = [], answers = {} }: PodOptions = {}) {
  const pod: { entries: SettingsEntry[]; next: number } = {
    entries: entries.map((entry, i) => ({ '@id': `${ALICE}/data/block-${i}`, ...entry })),
    next: 100
  };
  const service = {
    settings: {},
    logger: { warn: jest.fn(), info: jest.fn(), error: jest.fn(), debug: jest.fn() },
    ...userSettings.methods,
    listByContainer: jest.fn(async (_ctx: unknown, _webId: string, container: string) =>
      container === 'blocks' ? [...pod.entries] : []
    )
  };
  const ctx: PodCtx = {
    meta: { webId: ALICE },
    call: jest.fn(async (action, params) => {
      if (action === 'ldp.container.post') {
        const id = `${ALICE}/data/block-${(pod.next += 1)}`;
        const data = { ...params.resource };
        delete data['@context'];
        delete data.type;
        pod.entries.push({ '@id': id, ...data });
        return id;
      }
      if (action === 'ldp.resource.get') return pod.entries.find(e => e['@id'] === params.resourceUri);
      if (action === 'ldp.resource.delete') {
        pod.entries = pod.entries.filter(e => e['@id'] !== params.resourceUri);
        return undefined;
      }
      if (action === 'ldp.resource.put') {
        pod.entries = pod.entries.map(e => (e['@id'] === params.resourceUri ? { ...params.resource } : e));
        return undefined;
      }
      if (action in answers) {
        const answer = answers[action];
        return typeof answer === 'function' ? answer(params) : answer;
      }
      if (action === 'atproto.block-enforcement.findLinkedSubject') return null;
      if (action.endsWith('.blockFromSettings') || action.endsWith('.unblockFromSettings')) return { sent: true };
      throw new Error(`unexpected call ${action}`);
    })
  };
  return { pod, service, ctx };
}

function calls(ctx: PodCtx, prefix: string) {
  return ctx.call.mock.calls.filter(([action]) => action.startsWith(prefix));
}

describe('ATProto entries in the Settings blocks list', () => {
  test('a handle is resolved to its DID, kept on the entry, and the record is written for that DID only', async () => {
    const { pod, service, ctx } = createPod({
      answers: { 'atproto.block-enforcement.describeSubject': { did: MALLORY_DID, handle: 'mallory.example.com' } }
    });
    ctx.params = {
      container: 'blocks',
      data: { subjectCanonicalId: '@mallory.example.com', subjectProtocol: 'atproto' }
    };

    await userSettings.actions.create.call(service, ctx);

    await service.flushBlockSyncs();

    expect(pod.entries).toEqual([
      expect.objectContaining({
        subjectCanonicalId: '@mallory.example.com',
        subjectProtocol: 'atproto',
        subjectDid: MALLORY_DID
      })
    ]);
    expect(calls(ctx, 'atproto.block-enforcement.blockFromSettings')).toEqual([
      [
        'atproto.block-enforcement.blockFromSettings',
        { ownerUri: ALICE, subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto' }
      ]
    ]);
    // An ATProto block is not an ActivityPub Block: no Block, no follow changes.
    expect(calls(ctx, 'activitypub.')).toEqual([]);
  });

  test('a DID needs no lookup; an unresolvable handle keeps the entry and writes nothing', async () => {
    const byDid = createPod();
    byDid.ctx.params = { container: 'blocks', data: { subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto' } };
    await userSettings.actions.create.call(byDid.service, byDid.ctx);
    await byDid.service.flushBlockSyncs();
    expect(calls(byDid.ctx, 'atproto.block-enforcement.describeSubject')).toEqual([]);
    expect(byDid.pod.entries[0]!.subjectDid).toBe(MALLORY_DID);

    const unresolved = createPod({
      answers: {
        'atproto.block-enforcement.describeSubject': () => {
          throw new Error('SubjectNotFound');
        },
        'atproto.block-enforcement.blockFromSettings': () => {
          throw new Error('Handle nobody.example.com does not resolve to a DID');
        }
      }
    });
    unresolved.ctx.params = {
      container: 'blocks',
      data: { subjectCanonicalId: 'nobody.example.com', subjectProtocol: 'atproto' }
    };
    await expect(userSettings.actions.create.call(unresolved.service, unresolved.ctx)).resolves.toBeDefined();
    await unresolved.service.flushBlockSyncs();
    expect(unresolved.pod.entries).toHaveLength(1);
    expect(unresolved.pod.entries[0]!.subjectDid).toBeUndefined();
    expect(unresolved.service.logger.warn).toHaveBeenCalled();
  });

  test('removing the entry deletes the record; another entry for the same DID keeps it', async () => {
    const single = createPod({
      entries: [
        {
          type: 'apods:Block',
          subjectCanonicalId: 'mallory.example.com',
          subjectProtocol: 'atproto',
          subjectDid: MALLORY_DID
        }
      ]
    });
    single.ctx.params = { resourceUri: `${ALICE}/data/block-0` };
    await userSettings.actions.remove.call(single.service, single.ctx);
    await single.service.flushBlockSyncs();
    expect(calls(single.ctx, 'atproto.block-enforcement.unblockFromSettings')).toEqual([
      [
        'atproto.block-enforcement.unblockFromSettings',
        { ownerUri: ALICE, subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto' }
      ]
    ]);

    const twice = createPod({
      entries: [
        {
          type: 'apods:Block',
          subjectCanonicalId: 'mallory.example.com',
          subjectProtocol: 'atproto',
          subjectDid: MALLORY_DID
        },
        { type: 'apods:Block', subjectCanonicalId: MALLORY_DID, subjectProtocol: 'at' }
      ]
    });
    twice.ctx.params = { resourceUri: `${ALICE}/data/block-0` };
    await userSettings.actions.remove.call(twice.service, twice.ctx);
    await twice.service.flushBlockSyncs();
    expect(calls(twice.ctx, 'atproto.block-enforcement.unblockFromSettings')).toEqual([]);
  });

  test('POD_BLOCK_ENFORCEMENT=false: no lookup and no linking (the services write nothing either)', async () => {
    process.env.POD_BLOCK_ENFORCEMENT = 'false';
    const { service, ctx } = createPod();
    ctx.params = {
      container: 'blocks',
      data: { subjectCanonicalId: 'mallory.example.com', subjectProtocol: 'atproto' }
    };
    await userSettings.actions.create.call(service, ctx);
    await service.flushBlockSyncs();
    expect(calls(ctx, 'atproto.block-enforcement.describeSubject')).toEqual([]);
    expect(calls(ctx, 'atproto.block-enforcement.findLinkedSubject')).toEqual([]);
  });
});

describe('one block, both accounts', () => {
  test('blocking a linked ActivityPub actor also blocks the ATProto account, with its own entry', async () => {
    const { pod, service, ctx } = createPod({
      answers: {
        'atproto.block-enforcement.findLinkedSubject': {
          protocol: 'atproto',
          subjectCanonicalId: MALLORY_DID,
          did: MALLORY_DID,
          actorUri: MALLORY_ACTOR
        }
      }
    });
    ctx.params = { container: 'blocks', data: { subjectCanonicalId: MALLORY_ACTOR, subjectProtocol: 'ap' } };

    await userSettings.actions.create.call(service, ctx);

    await service.flushBlockSyncs();

    expect(ctx.call).toHaveBeenCalledWith('atproto.block-enforcement.findLinkedSubject', {
      subjectCanonicalId: MALLORY_ACTOR,
      subjectProtocol: 'ap',
      fresh: true
    });
    expect(calls(ctx, 'activitypub.block-enforcement.blockFromSettings')).toHaveLength(1);
    expect(calls(ctx, 'atproto.block-enforcement.blockFromSettings')).toEqual([
      [
        'atproto.block-enforcement.blockFromSettings',
        { ownerUri: ALICE, subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto' }
      ]
    ]);
    expect(pod.entries.map(e => [e.subjectProtocol, e.subjectCanonicalId])).toEqual([
      ['ap', MALLORY_ACTOR],
      ['atproto', MALLORY_DID]
    ]);
  });

  test('unblocking either undoes both', async () => {
    const { pod, service, ctx } = createPod({
      entries: [
        { type: 'apods:Block', subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto', subjectDid: MALLORY_DID },
        { type: 'apods:Block', subjectCanonicalId: MALLORY_ACTOR, subjectProtocol: 'ap' }
      ],
      answers: {
        'atproto.block-enforcement.findLinkedSubject': {
          protocol: 'ap',
          subjectCanonicalId: MALLORY_ACTOR,
          did: MALLORY_DID,
          actorUri: MALLORY_ACTOR
        }
      }
    });
    ctx.params = { resourceUri: `${ALICE}/data/block-0` };

    await userSettings.actions.remove.call(service, ctx);

    await service.flushBlockSyncs();

    expect(calls(ctx, 'atproto.block-enforcement.unblockFromSettings')).toHaveLength(1);
    expect(calls(ctx, 'activitypub.block-enforcement.unblockFromSettings')).toEqual([
      [
        'activitypub.block-enforcement.unblockFromSettings',
        // The link check verified the actor: its id goes with the Undo (no second resolution).
        { ownerUri: ALICE, subjectCanonicalId: MALLORY_ACTOR, subjectProtocol: 'ap', subjectActorUri: MALLORY_ACTOR }
      ]
    ]);
    expect(pod.entries).toEqual([]);
  });

  test('without a verified link only the named account is blocked', async () => {
    const { pod, service, ctx } = createPod();
    ctx.params = { container: 'blocks', data: { subjectCanonicalId: MALLORY_ACTOR, subjectProtocol: 'ap' } };
    await userSettings.actions.create.call(service, ctx);
    await service.flushBlockSyncs();
    expect(calls(ctx, 'atproto.block-enforcement.blockFromSettings')).toEqual([]);
    expect(pod.entries).toHaveLength(1);
  });
});

describe('the Settings list follows the repo', () => {
  test('a block record written by an ATProto app adds an entry once; its deletion removes it', async () => {
    const { pod, service, ctx } = createPod();
    const apply = (change: string) =>
      userSettings.actions.applyRepoBlockChange.handler.call(service, {
        ...ctx,
        params: { webId: ALICE, did: MALLORY_DID, change }
      });

    expect(await apply('created')).toEqual({ created: 1, deleted: 0 });
    expect(await apply('created')).toEqual({ created: 0, deleted: 0 });
    expect(pod.entries).toEqual([
      expect.objectContaining({ subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto', subjectDid: MALLORY_DID })
    ]);
    expect(await apply('deleted')).toEqual({ created: 0, deleted: 1 });
    expect(pod.entries).toEqual([]);
    // Nothing is sent: the repo already changed.
    expect(calls(ctx, 'atproto.block-enforcement.')).toEqual([]);
  });

  test('reconcile: records without entries get one, app-deleted records lose theirs, entries without records get one written', async () => {
    const { pod, service, ctx } = createPod({
      entries: [
        { subjectCanonicalId: 'did:plc:gone', subjectProtocol: 'atproto', createdAt: '2026-12-01T00:00:00.000Z' },
        { subjectCanonicalId: 'did:plc:reblocked', subjectProtocol: 'atproto', createdAt: '2026-12-03T00:00:00.000Z' },
        { subjectCanonicalId: 'did:plc:unwritten', subjectProtocol: 'atproto', createdAt: '2026-12-01T00:00:00.000Z' },
        { subjectCanonicalId: 'did:plc:kept', subjectProtocol: 'atproto', createdAt: '2026-12-01T00:00:00.000Z' },
        { subjectCanonicalId: MALLORY_ACTOR, subjectProtocol: 'ap', createdAt: '2026-12-01T00:00:00.000Z' }
      ],
      answers: {
        'atproto.block-enforcement.listRepoBlocks': {
          did: 'did:plc:alice',
          blocks: [
            { subjectDid: 'did:plc:kept', uri: 'at://did:plc:alice/app.bsky.graph.block/1' },
            { subjectDid: 'did:plc:fromapp', uri: 'at://did:plc:alice/app.bsky.graph.block/2' }
          ],
          removed: [
            { subjectDid: 'did:plc:gone', deletedAt: '2026-12-02T00:00:00.000Z' },
            { subjectDid: 'did:plc:reblocked', deletedAt: '2026-12-02T00:00:00.000Z' }
          ]
        }
      }
    });

    const result = await service.reconcileRepoBlocks(ctx, ALICE);

    expect(result).toMatchObject({ created: 1, deleted: 1, rewritten: 2 });
    expect(pod.entries.map(e => e.subjectCanonicalId).sort()).toEqual(
      ['did:plc:fromapp', 'did:plc:kept', 'did:plc:reblocked', 'did:plc:unwritten', MALLORY_ACTOR].sort()
    );
    expect(
      calls(ctx, 'atproto.block-enforcement.blockFromSettings')
        .map(([, p]) => p.subjectCanonicalId)
        .sort()
    ).toEqual(['did:plc:reblocked', 'did:plc:unwritten']);
  });

  test('accounts hosted here read blocks from their repo, never from the AppView', async () => {
    const { service, ctx } = createPod({
      answers: {
        'identitybindings.getByCanonicalAccountId': {
          atprotoDid: 'did:plc:alice',
          atprotoPdsUrl: 'https://pds.example'
        },
        'atproto.block-enforcement.listRepoBlocks': { did: 'did:plc:alice', blocks: [], removed: [] },
        'atproto.block-enforcement.listRepoListBlocks': { did: 'did:plc:alice', lists: [], removed: [] },
        'atproto.block-enforcement.getPreferences': { did: 'did:plc:alice', preferences: [], labelers: [] }
      }
    });
    service.settings = { atprotoMirrorMinIntervalSeconds: 300 };
    service._atprotoMirrorInFlightByWebId = new Set();
    service._atprotoMirrorLastRunByWebId = new Map();
    service.fetchAtprotoModerationState = jest.fn().mockResolvedValue(null);
    service.syncAtprotoLabelersIntoTrustSources = jest.fn().mockResolvedValue(undefined);

    await service.maybeSyncAtprotoModerationMirror(ctx, ALICE, 'blocks');

    // Blocks and block lists from the repo, labelers from the preferences the sidecar keeps; mutes are the Settings
    // mutes themselves. No AppView read at all.
    expect(ctx.call).toHaveBeenCalledWith('atproto.block-enforcement.listRepoBlocks', { ownerUri: ALICE });
    expect(ctx.call).toHaveBeenCalledWith('atproto.block-enforcement.listRepoListBlocks', { ownerUri: ALICE });
    expect(service.syncAtprotoLabelersIntoTrustSources).toHaveBeenCalledWith(ctx, ALICE, []);
    expect(service.fetchAtprotoModerationState).not.toHaveBeenCalled();
  });
});

describe('one implementation for both protocols: subject keys and "still listed"', () => {
  const LIST = 'at://did:plc:lister/app.bsky.graph.list/3kmod';

  test('blockSubjectKeys: ActivityPub actor and typed subject, ATProto DID and handle, a list by its URI', () => {
    const { service } = createPod();
    expect([
      ...service.blockSubjectKeys({
        subjectCanonicalId: '@Mallory@social.example',
        subjectProtocol: 'ap',
        subjectActorUri: MALLORY_ACTOR
      })
    ]).toEqual([`ap:actor:${MALLORY_ACTOR}`, 'ap:subject:mallory@social.example']);
    expect([
      ...service.blockSubjectKeys({
        subjectCanonicalId: '@Mallory.Example.com',
        subjectProtocol: 'atproto',
        subjectDid: MALLORY_DID
      })
    ]).toEqual([`atproto:did:${MALLORY_DID}`, 'atproto:subject:mallory.example.com']);
    expect([...service.blockSubjectKeys({ subjectCanonicalId: `at://${MALLORY_DID}`, subjectProtocol: 'at' })]).toEqual(
      [`atproto:did:${MALLORY_DID}`]
    );
    expect([...service.blockSubjectKeys({ subjectCanonicalId: LIST, subjectProtocol: 'atproto-list' })]).toEqual([
      `atproto-list:${LIST}`
    ]);
    expect([...service.blockSubjectKeys({ subjectCanonicalId: 'x', subjectProtocol: 'nostr' })]).toEqual([]);
  });

  test('isBlockSubjectStillListed answers for ActivityPub and ATProto subjects alike', async () => {
    const entries = [
      // ActivityPub, typed as a handle, resolved to the actor.
      {
        '@id': `${ALICE}/data/a`,
        subjectCanonicalId: '@mallory@social.example',
        subjectProtocol: 'ap',
        subjectActorUri: MALLORY_ACTOR
      },
      // ATProto, typed as a DID (protocol alias "at").
      { '@id': `${ALICE}/data/b`, subjectCanonicalId: `at://${MALLORY_DID}`, subjectProtocol: 'at' },
      // A block list.
      { '@id': `${ALICE}/data/c`, subjectCanonicalId: LIST, subjectProtocol: 'atproto-list' }
    ];
    const { service, ctx } = createPod({ entries });
    service.listByContainer = jest.fn(async () => entries);

    // ActivityPub: the actor URI as typed, or the resolved actor.
    expect(
      await service.isBlockSubjectStillListed(ctx, ALICE, {
        subjectCanonicalId: MALLORY_ACTOR,
        subjectProtocol: 'activitypub'
      })
    ).toBe(true);
    // ATProto: a handle entry that was resolved to the same DID.
    expect(
      await service.isBlockSubjectStillListed(ctx, ALICE, {
        subjectCanonicalId: 'mallory.example.com',
        subjectProtocol: 'atproto',
        subjectDid: MALLORY_DID
      })
    ).toBe(true);
    // A list.
    expect(
      await service.isBlockSubjectStillListed(ctx, ALICE, { subjectCanonicalId: LIST, subjectProtocol: 'atproto-list' })
    ).toBe(true);
    // Never across protocols, and the removed entry itself does not count.
    expect(
      await service.isBlockSubjectStillListed(ctx, ALICE, { subjectCanonicalId: MALLORY_DID, subjectProtocol: 'ap' })
    ).toBe(false);
    expect(await service.isBlockSubjectStillListed(ctx, ALICE, entries[1])).toBe(false);
    // The Settings list is read as is (no AppView mirror run on the way).
    expect(service.listByContainer).toHaveBeenCalledWith(ctx, ALICE, 'blocks', { skipAtprotoMirror: true });
  });

  test('subjects are folded only where case does not matter: handles, did:plc, a did:web host; never a path', async () => {
    const listed = async (remaining: SettingsEntry, removed: SettingsEntry) => {
      const { service, ctx } = createPod();
      service.listByContainer = jest.fn(async () => [{ '@id': `${ALICE}/data/other`, ...remaining }]);
      return service.isBlockSubjectStillListed(ctx, ALICE, { '@id': `${ALICE}/data/removed`, ...removed });
    };
    const at = (subjectCanonicalId: string) => ({ subjectCanonicalId, subjectProtocol: 'atproto' });
    // The same account: a handle in any case, a did:plc in any case, a did:web whose host differs in case.
    expect(await listed(at('@Mallory.Example.COM'), at('mallory.example.com'))).toBe(true);
    expect(await listed(at('did:plc:MALLORY'), at(MALLORY_DID))).toBe(true);
    expect(await listed(at('at://DID:PLC:Mallory'), { ...at('mallory.example.com'), subjectDid: MALLORY_DID })).toBe(
      true
    );
    expect(await listed(at('did:web:Example.COM:u:alice'), at('did:web:example.com:u:alice'))).toBe(true);
    // Two accounts: a did:web path is case-sensitive; so is an ActivityPub URI path; so is a list's record key.
    expect(await listed(at('did:web:example.com:u:Alice'), at('did:web:example.com:u:alice'))).toBe(false);
    expect(
      await listed(
        { subjectCanonicalId: 'https://social.example/users/Mallory', subjectProtocol: 'ap' },
        { subjectCanonicalId: MALLORY_ACTOR, subjectProtocol: 'ap' }
      )
    ).toBe(false);
    expect(
      await listed(
        { subjectCanonicalId: `${LIST.slice(0, -5)}3KMOD`, subjectProtocol: 'atproto-list' },
        { subjectCanonicalId: LIST, subjectProtocol: 'atproto-list' }
      )
    ).toBe(false);
  });

  test('a repo change or an ATProto unmute names the DID canonically: an entry typed in another case is found', async () => {
    const { pod, service, ctx } = createPod({
      entries: [{ subjectCanonicalId: 'did:plc:MALLORY', subjectProtocol: 'atproto' }]
    });
    ctx.params = { webId: ALICE, did: MALLORY_DID, change: 'deleted' };
    await expect(userSettings.actions.applyRepoBlockChange.handler.call(service, ctx)).resolves.toEqual({
      created: 0,
      deleted: 1
    });
    expect(pod.entries).toEqual([]);
  });

  test('an app’s settings-only entry never keeps a block listed, on either protocol', async () => {
    const entries = [
      { subjectCanonicalId: MALLORY_ACTOR, subjectProtocol: 'ap', enforcement: 'settings-only' },
      { subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto', enforcement: 'settings-only' },
      { subjectCanonicalId: LIST, subjectProtocol: 'atproto-list', enforcement: 'settings-only' }
    ];
    const { service, ctx } = createPod();
    service.listByContainer = jest.fn(async () => entries);
    for (const entry of entries) {
      // eslint-disable-next-line no-await-in-loop
      expect(await service.isBlockSubjectStillListed(ctx, ALICE, { ...entry, enforcement: undefined })).toBe(false);
    }
  });

  test('a block removed while its record is written: the echo does not bring the entry back, the unblock runs', async () => {
    const OWN_RECORD = 'at://did:plc:alice/app.bsky.graph.block/3kown';
    const order: string[] = [];
    let release!: () => void;
    const { pod, service, ctx } = createPod({
      answers: {
        'atproto.block-enforcement.blockFromSettings': () =>
          new Promise(resolve => {
            release = () => {
              order.push('block');
              resolve({ written: true, subjectDid: MALLORY_DID, uri: OWN_RECORD });
            };
          }),
        'atproto.block-enforcement.unblockFromSettings': () => {
          order.push('unblock');
          return { deleted: 1 };
        }
      }
    });
    ctx.params = { container: 'blocks', data: { subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto' } };
    const answer = await userSettings.actions.create.call(service, ctx);
    await new Promise(resolve => setImmediate(resolve));
    expect(release).toEqual(expect.any(Function)); // the record write is in flight

    // The owner removes the entry; its unblock waits behind the write.
    pod.entries[0]!.type = 'apods:Block';
    ctx.params = { resourceUri: answer.data['@id'] };
    await userSettings.actions.remove.call(service, ctx);
    expect(pod.entries).toEqual([]);

    // The sidecar's notice of the record arrives before the write answers: it is the Pod's own write.
    ctx.params = { webId: ALICE, did: MALLORY_DID, change: 'created' };
    await expect(userSettings.actions.applyRepoBlockChange.handler.call(service, ctx)).resolves.toEqual({
      created: 0,
      deleted: 0,
      skipped: 'own-write'
    });
    expect(pod.entries).toEqual([]);

    release();
    await service.flushBlockSyncs();
    expect(order).toEqual(['block', 'unblock']);

    // A late notice of that same record is its echo too; a later record (another key) is a block made elsewhere.
    ctx.params = { webId: ALICE, did: MALLORY_DID, change: 'created', rkey: '3kown' };
    await expect(userSettings.actions.applyRepoBlockChange.handler.call(service, ctx)).resolves.toMatchObject({
      created: 0,
      skipped: 'own-write'
    });
    ctx.params = { webId: ALICE, did: MALLORY_DID, change: 'created', rkey: '3kother' };
    await expect(userSettings.actions.applyRepoBlockChange.handler.call(service, ctx)).resolves.toEqual({
      created: 1,
      deleted: 0
    });
    expect(pod.entries).toEqual([expect.objectContaining({ subjectDid: MALLORY_DID, subjectProtocol: 'atproto' })]);
  });

  test('a record written for a Settings entry is known on every node, and a write never goes back to running', async () => {
    const { service, ctx } = createPod({
      answers: { 'atproto.block-enforcement.blockFromSettings': { written: true, subjectDid: MALLORY_DID } }
    });
    ctx.broadcast = jest.fn(async () => undefined);
    await service.sendBlockForEntry(
      ctx,
      ALICE,
      { subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto', subjectDid: MALLORY_DID },
      'atproto',
      'block'
    );
    const events = ctx.broadcast.mock.calls.map(([name, write]) => [name, write.state]);
    expect(events).toEqual([
      ['user-settings-api.atproto-own-block-write', 'pending'],
      ['user-settings-api.atproto-own-block-write', 'done']
    ]);

    // Another node hears of it by the event: a notice it handles is then known as an echo.
    const { service: other } = createPod();
    const [, pending] = ctx.broadcast.mock.calls[0];
    const [, done] = ctx.broadcast.mock.calls[1];
    const onEvent = userSettings.events['user-settings-api.atproto-own-block-write'];
    expect(other.isOwnRepoBlockEcho(ALICE, MALLORY_DID)).toBe(false);
    onEvent.call(other, { params: done });
    onEvent.call(other, { params: pending }); // late: stays done
    expect(other._ownRepoBlockWrites.get(`${ALICE}\n${MALLORY_DID}`).get(done.writeId).done).toBe(true);
    expect(other.isOwnRepoBlockEcho(ALICE, MALLORY_DID)).toBe(true);
    expect(other.isOwnRepoBlockEcho(ALICE, 'did:plc:someone')).toBe(false);
  });

  test('an ATProto record write runs after the answer, and an unblock never overtakes its block', async () => {
    const order: string[] = [];
    let release!: () => void;
    const { pod, service, ctx } = createPod({
      answers: {
        'atproto.block-enforcement.describeSubject': () =>
          new Promise(resolve => {
            release = () => resolve({ did: MALLORY_DID });
          }),
        'atproto.block-enforcement.blockFromSettings': () => {
          order.push('block');
          return { written: true, subjectDid: MALLORY_DID };
        },
        'atproto.block-enforcement.unblockFromSettings': () => {
          order.push('unblock');
          return { deleted: 1 };
        }
      }
    });
    ctx.params = {
      container: 'blocks',
      data: { subjectCanonicalId: 'mallory.example.com', subjectProtocol: 'atproto' }
    };
    // Answered while the handle is still being resolved.
    const answer = await userSettings.actions.create.call(service, ctx);
    expect(answer.data).toMatchObject({ subjectCanonicalId: 'mallory.example.com' });
    expect(order).toEqual([]);

    // (This in-memory container drops the type on write; the real one keeps it.)
    pod.entries[0]!.type = 'apods:Block';
    ctx.params = { resourceUri: answer.data['@id'] };
    await userSettings.actions.remove.call(service, ctx);
    await new Promise(resolve => setImmediate(resolve));
    expect(order).toEqual([]);
    release();
    await service.flushBlockSyncs();
    expect(order).toEqual(['block', 'unblock']);
  });

  test('what another node says of its writes is bounded: a few per account and subject, fields of sane size', () => {
    const { service } = createPod();
    const onEvent = userSettings.events['user-settings-api.atproto-own-block-write'];
    for (let i = 0; i < 1000; i += 1) {
      onEvent.call(service, { params: { webId: ALICE, did: MALLORY_DID, writeId: `w${i}`, state: 'pending' } });
    }
    expect(service._ownRepoBlockWrites.get(`${ALICE}\n${MALLORY_DID}`).size).toBeLessThanOrEqual(32);
    onEvent.call(service, { params: { webId: ALICE, did: 'did:plc:other', writeId: 'x'.repeat(65), state: 'done' } });
    onEvent.call(service, { params: { webId: 'x'.repeat(5000), did: 'did:plc:other', writeId: 'w', state: 'done' } });
    expect(service.isOwnRepoBlockEcho(ALICE, 'did:plc:other')).toBe(false);
    expect(service._ownRepoBlockWrites.size).toBe(1);
  });

  test('a block removed on another node while it is sent is undone, on either protocol', async () => {
    for (const [protocol, subjectCanonicalId, prefix] of [
      ['atproto', MALLORY_DID, 'atproto.block-enforcement.'],
      ['ap', MALLORY_ACTOR, 'activitypub.block-enforcement.']
    ]) {
      const blocked = new Set();
      let release!: () => void;
      const { pod, service, ctx } = createPod({
        answers: {
          [`${prefix}blockFromSettings`]: () =>
            new Promise(resolve => {
              release = () => {
                blocked.add(subjectCanonicalId);
                resolve({ written: true, subjectDid: MALLORY_DID, actorUri: MALLORY_ACTOR });
              };
            }),
          [`${prefix}unblockFromSettings`]: () => ({ deleted: Number(blocked.delete(subjectCanonicalId)) })
        }
      });
      ctx.params = { container: 'blocks', data: { subjectCanonicalId, subjectProtocol: protocol } };
      await userSettings.actions.create.call(service, ctx);
      await new Promise(resolve => setImmediate(resolve));
      expect(release).toEqual(expect.any(Function));

      // Another node removes the entry and runs its unblock first: nothing to undo yet.
      pod.entries = [];
      await ctx.call(`${prefix}unblockFromSettings`, { ownerUri: ALICE, subjectCanonicalId });
      release();
      await service.flushBlockSyncs();

      expect(blocked.size).toBe(0);
      expect(calls(ctx, `${prefix}unblockFromSettings`)).toHaveLength(2);
      expect(pod.entries).toEqual([]);
    }
  });

  test('a repo sync while a Settings unblock runs (or just ran) never brings the entry back or rewrites its record', async () => {
    const RECORD = { subjectDid: MALLORY_DID, uri: 'at://did:plc:alice/app.bsky.graph.block/3kold' };
    let release!: () => void;
    const { pod, service, ctx } = createPod({
      entries: [
        {
          type: 'apods:Block',
          subjectCanonicalId: MALLORY_DID,
          subjectProtocol: 'atproto',
          subjectDid: MALLORY_DID,
          createdAt: '2026-12-01T00:00:00.000Z'
        }
      ],
      answers: {
        'atproto.block-enforcement.unblockFromSettings': () =>
          new Promise(resolve => {
            release = () => resolve({ deleted: 1 });
          }),
        // Read before the record is deleted.
        'atproto.block-enforcement.listRepoBlocks': { blocks: [RECORD], removed: [] }
      }
    });
    const removed = pod.entries[0]!;
    ctx.params = { resourceUri: removed['@id'] };
    await userSettings.actions.remove.call(service, ctx);
    await new Promise(resolve => setImmediate(resolve));
    expect(release).toEqual(expect.any(Function)); // the record delete is in flight

    expect(await service.reconcileRepoBlocks(ctx, ALICE)).toMatchObject({ created: 0 });
    expect(pod.entries).toEqual([]);
    release();
    await service.flushBlockSyncs();
    // Just after: a sync that read the repo before the delete does not bring the entry back either.
    expect(await service.reconcileRepoBlocks(ctx, ALICE)).toMatchObject({ created: 0 });
    expect(pod.entries).toEqual([]);

    // A sync that read the entry before it was removed does not write its record again.
    service.listByContainer = jest.fn(async () => [removed]);
    ctx.call.mockClear();
    const stale = await service.reconcileRepoBlocks(
      {
        ...ctx,
        call: (action: string, params?: any) =>
          action.endsWith('listRepoBlocks') ? { blocks: [] } : ctx.call(action, params)
      },
      ALICE
    );
    expect(stale).toMatchObject({ rewritten: 0 });
    expect(calls(ctx, 'atproto.block-enforcement.blockFromSettings')).toEqual([]);
  });

  test('a late notice that the removed record is gone leaves an entry added again since in place', async () => {
    const { pod, service, ctx } = createPod({
      entries: [{ type: 'apods:Block', subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto' }]
    });
    ctx.params = { resourceUri: `${ALICE}/data/block-0` };
    await userSettings.actions.remove.call(service, ctx);
    await service.flushBlockSyncs();
    expect(calls(ctx, 'atproto.block-enforcement.unblockFromSettings')).toHaveLength(1);

    // Blocked again at once; the sidecar's notice of the first record's deletion comes after.
    ctx.params = { container: 'blocks', data: { subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto' } };
    await userSettings.actions.create.call(service, ctx);
    await service.flushBlockSyncs();
    ctx.params = { webId: ALICE, did: MALLORY_DID, change: 'deleted' };
    await expect(userSettings.actions.applyRepoBlockChange.handler.call(service, ctx)).resolves.toMatchObject({
      deleted: 0
    });
    expect(pod.entries).toEqual([expect.objectContaining({ subjectDid: MALLORY_DID })]);
  });

  test('a block list left from Settings is not brought back by a repo sync or a late notice', async () => {
    const LIST = 'at://did:plc:lister/app.bsky.graph.list/3kmod';
    let release!: () => void;
    const { pod, service, ctx } = createPod({
      answers: {
        'atproto.block-enforcement.subscribeListFromSettings': {
          written: true,
          listUri: LIST,
          uri: 'at://did:plc:alice/app.bsky.graph.listblock/3ksub'
        },
        'atproto.block-enforcement.unsubscribeListFromSettings': () =>
          new Promise(resolve => {
            release = () => resolve({ deleted: 1, listUri: LIST });
          }),
        // Read before the subscription is deleted.
        'atproto.block-enforcement.listRepoListBlocks': { lists: [{ listUri: LIST }], removed: [] }
      }
    });
    ctx.params = { container: 'blocks', data: { subjectCanonicalId: LIST, subjectProtocol: 'atproto-list' } };
    const answer = await userSettings.actions.create.call(service, ctx);
    pod.entries[0]!.type = 'apods:Block';
    ctx.params = { resourceUri: answer.data['@id'] };
    await userSettings.actions.remove.call(service, ctx);
    await new Promise(resolve => setImmediate(resolve));
    expect(release).toEqual(expect.any(Function));

    expect(await service.reconcileRepoListBlocks(ctx, ALICE)).toMatchObject({ created: 0 });
    release();
    await service.flushBlockSyncs();
    expect(await service.reconcileRepoListBlocks(ctx, ALICE)).toMatchObject({ created: 0 });
    // A late notice of the subscription made from Settings is its echo.
    ctx.params = { webId: ALICE, listUri: LIST, change: 'created' };
    await expect(userSettings.actions.applyRepoListBlockChange.handler.call(service, ctx)).resolves.toMatchObject({
      created: 0
    });
    expect(pod.entries).toEqual([]);
  });
});

describe('a block an app adds (settings-only) writes no ATProto record', () => {
  const LIST = 'at://did:plc:lister/app.bsky.graph.list/3kmod';

  test('an app’s ATProto account block: no lookup, no record, no link; removing it deletes no record', async () => {
    const { pod, service, ctx } = createPod();
    ctx.params = {
      container: 'blocks',
      data: { subjectCanonicalId: 'mallory.example.com', subjectProtocol: 'atproto', enforcement: 'settings-only' }
    };
    await userSettings.actions.create.call(service, ctx);
    await service.flushBlockSyncs();
    expect(pod.entries).toEqual([expect.objectContaining({ enforcement: 'settings-only' })]);

    ctx.params = { resourceUri: pod.entries[0]!['@id'] };
    await userSettings.actions.remove.call(service, ctx);
    await service.flushBlockSyncs();

    expect(pod.entries).toEqual([]);
    expect(calls(ctx, 'atproto.')).toEqual([]);
    expect(calls(ctx, 'activitypub.')).toEqual([]);
  });

  test('an app’s block list: no listblock record is written, and removing it deletes none', async () => {
    const { pod, service, ctx } = createPod();
    ctx.params = {
      container: 'blocks',
      data: { subjectCanonicalId: LIST, subjectProtocol: 'atproto-list', enforcement: 'settings-only' }
    };
    await userSettings.actions.create.call(service, ctx);
    await service.flushBlockSyncs();
    expect(pod.entries).toEqual([
      expect.objectContaining({
        subjectCanonicalId: LIST,
        subjectProtocol: 'atproto-list',
        enforcement: 'settings-only'
      })
    ]);

    ctx.params = { resourceUri: pod.entries[0]!['@id'] };
    await userSettings.actions.remove.call(service, ctx);
    await service.flushBlockSyncs();

    expect(calls(ctx, 'atproto.')).toEqual([]);
  });

  test('createAppModerationBlock marks an app’s ATProto block settings-only', async () => {
    const service = {
      ...userSettings.methods,
      requireDelegatedModerationAccess: jest
        .fn()
        .mockResolvedValue({ ownerWebId: ALICE, clientId: 'https://app.example/client' })
    };
    const ctx = {
      meta: {},
      params: { data: { subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto' } },
      call: jest.fn().mockResolvedValue({ data: {} })
    };
    await userSettings.actions.createAppModerationBlock.call(service, ctx);
    expect(ctx.call).toHaveBeenCalledWith(
      'user-settings-api.create',
      {
        container: 'blocks',
        data: { subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto', enforcement: 'settings-only' }
      },
      { meta: { webId: ALICE } }
    );
  });

  test('the repo sync neither writes records for settings-only entries nor removes them with a record', async () => {
    const { pod, service, ctx } = createPod({
      entries: [
        {
          subjectCanonicalId: 'did:plc:app',
          subjectProtocol: 'atproto',
          enforcement: 'settings-only',
          createdAt: '2026-12-01T00:00:00.000Z'
        },
        {
          subjectCanonicalId: LIST,
          subjectProtocol: 'atproto-list',
          enforcement: 'settings-only',
          createdAt: '2026-12-01T00:00:00.000Z'
        }
      ],
      answers: {
        'atproto.block-enforcement.listRepoBlocks': {
          blocks: [],
          removed: [{ subjectDid: 'did:plc:app', deletedAt: '2026-12-02T00:00:00.000Z' }]
        },
        'atproto.block-enforcement.listRepoListBlocks': {
          lists: [],
          removed: [{ listUri: LIST, deletedAt: '2026-12-02T00:00:00.000Z' }]
        }
      }
    });

    expect(await service.reconcileRepoBlocks(ctx, ALICE)).toMatchObject({ created: 0, deleted: 0, rewritten: 0 });
    expect(await service.reconcileRepoListBlocks(ctx, ALICE)).toMatchObject({ created: 0, deleted: 0, rewritten: 0 });
    expect(
      await userSettings.actions.applyRepoBlockChange.handler.call(service, {
        ...ctx,
        params: { webId: ALICE, did: 'did:plc:app', change: 'deleted' }
      })
    ).toEqual({ created: 0, deleted: 0 });
    expect(pod.entries).toHaveLength(2);
    expect(calls(ctx, 'atproto.block-enforcement.blockFromSettings')).toEqual([]);
    expect(calls(ctx, 'atproto.block-enforcement.subscribeListFromSettings')).toEqual([]);
  });

  test('removing the owner’s entry deletes the record even while an app’s settings-only entry names the DID', async () => {
    const { service, ctx } = createPod({
      entries: [
        { type: 'apods:Block', subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto', subjectDid: MALLORY_DID },
        {
          type: 'apods:Block',
          subjectCanonicalId: MALLORY_DID,
          subjectProtocol: 'atproto',
          enforcement: 'settings-only'
        }
      ]
    });
    ctx.params = { resourceUri: `${ALICE}/data/block-0` };
    await userSettings.actions.remove.call(service, ctx);
    await service.flushBlockSyncs();
    expect(calls(ctx, 'atproto.block-enforcement.unblockFromSettings')).toHaveLength(1);
  });
});

describe('app endpoints (delegatedContainer) and ATProto blocks', () => {
  const LIST = 'at://did:plc:lister/app.bsky.graph.list/3kmod';
  const ownerEntries = [
    { type: 'apods:Block', subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto', subjectDid: MALLORY_DID },
    { type: 'apods:Block', subjectCanonicalId: LIST, subjectProtocol: 'atproto-list' }
  ];

  test('an app cannot remove or change the owner’s ATProto block or block list: no record is deleted', async () => {
    for (const delegatedContainer of ['blocks', 'filters', 'trust-sources', 'preferences']) {
      for (const index of [0, 1]) {
        const { pod, service, ctx } = createPod({ entries: ownerEntries });
        const resourceUri = `${ALICE}/data/block-${index}`;
        ctx.params = { resourceUri, delegatedContainer };
        // eslint-disable-next-line no-await-in-loop
        await expect(userSettings.actions.remove.call(service, ctx)).rejects.toMatchObject({ code: 403 });
        ctx.params = { resourceUri, delegatedContainer, data: { name: 'renamed' } };
        // eslint-disable-next-line no-await-in-loop
        await expect(userSettings.actions.update.call(service, ctx)).rejects.toMatchObject({ code: 403 });
        // eslint-disable-next-line no-await-in-loop
        await service.flushBlockSyncs();
        expect(pod.entries).toHaveLength(2);
        expect(calls(ctx, 'atproto.')).toEqual([]);
        expect(calls(ctx, 'ldp.resource.delete')).toEqual([]);
        expect(calls(ctx, 'ldp.resource.put')).toEqual([]);
      }
    }
  });

  test('an app removing its own settings-only ATProto entry or list deletes the entry and writes nothing', async () => {
    const { pod, service, ctx } = createPod({
      entries: ownerEntries.map(entry => ({ ...entry, enforcement: 'settings-only' }))
    });
    for (const index of [0, 1]) {
      ctx.params = { resourceUri: `${ALICE}/data/block-${index}`, delegatedContainer: 'blocks' };
      // eslint-disable-next-line no-await-in-loop
      await expect(userSettings.actions.remove.call(service, ctx)).resolves.toEqual({ deleted: true });
    }
    await service.flushBlockSyncs();
    expect(pod.entries).toEqual([]);
    expect(calls(ctx, 'atproto.')).toEqual([]);
    expect(calls(ctx, 'activitypub.')).toEqual([]);
  });

  test('the owner’s own route still deletes the record and leaves the list', async () => {
    const { service, ctx } = createPod({ entries: ownerEntries });
    for (const index of [0, 1]) {
      ctx.params = { resourceUri: `${ALICE}/data/block-${index}` };
      // eslint-disable-next-line no-await-in-loop
      await userSettings.actions.remove.call(service, ctx);
    }
    await service.flushBlockSyncs();
    expect(calls(ctx, 'atproto.block-enforcement.unblockFromSettings')).toHaveLength(1);
    expect(calls(ctx, 'atproto.block-enforcement.unsubscribeListFromSettings')).toEqual([
      ['atproto.block-enforcement.unsubscribeListFromSettings', { ownerUri: ALICE, list: LIST }]
    ]);
  });

  test('a type in the request cannot turn another kind of entry into an ATProto block', async () => {
    const { pod, service, ctx } = createPod({ answers: { 'atproto.block-enforcement.subscribeListFromSettings': {} } });
    service.resourceTypeForContainer = (container: string) => (container === 'mutes' ? 'apods:Mute' : 'apods:Block');
    ctx.params = {
      container: 'mutes',
      data: { subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto', type: 'apods:Block', '@id': 'x' }
    };
    await userSettings.actions.create.call(service, ctx);
    await service.flushBlockSyncs();
    const [, posted] = ctx.call.mock.calls.find(([action]) => action === 'ldp.container.post')!;
    expect(posted.resource.type).toBe('apods:Mute');
    expect(posted.resource['@id']).toBeUndefined();
    expect(pod.entries).toHaveLength(1);
    expect(calls(ctx, 'atproto.')).toEqual([]);
  });
});

describe('the DID of an ATProto block is set by the server and immutable', () => {
  test('a subjectDid in the request is ignored; a DID subject is its own subjectDid', async () => {
    const { pod, service, ctx } = createPod({
      answers: { 'atproto.block-enforcement.describeSubject': { did: MALLORY_DID } }
    });
    ctx.params = {
      container: 'blocks',
      data: { subjectCanonicalId: 'mallory.example.com', subjectProtocol: 'atproto', subjectDid: 'did:plc:someoneelse' }
    };
    await userSettings.actions.create.call(service, ctx);
    const [, posted] = ctx.call.mock.calls.find(([action]) => action === 'ldp.container.post')!;
    expect(posted.resource.subjectDid).toBeUndefined();
    await service.flushBlockSyncs();
    expect(pod.entries[0]!.subjectDid).toBe(MALLORY_DID);
    expect(calls(ctx, 'atproto.block-enforcement.blockFromSettings')[0]![1].subjectCanonicalId).toBe(MALLORY_DID);

    const byDid = createPod();
    byDid.ctx.params = {
      container: 'blocks',
      data: { subjectCanonicalId: `at://${MALLORY_DID}`, subjectProtocol: 'atproto', subjectDid: 'did:plc:someoneelse' }
    };
    await userSettings.actions.create.call(byDid.service, byDid.ctx);
    await byDid.service.flushBlockSyncs();
    expect(byDid.pod.entries[0]!.subjectDid).toBe(MALLORY_DID);
  });

  test('subjectDid cannot be changed in place', async () => {
    const { service, ctx } = createPod({
      entries: [
        {
          type: 'apods:Block',
          subjectCanonicalId: 'mallory.example.com',
          subjectProtocol: 'atproto',
          subjectDid: MALLORY_DID
        }
      ]
    });
    service.containerForResource = () => 'blocks';
    ctx.params = { resourceUri: `${ALICE}/data/block-0`, data: { subjectDid: 'did:plc:someoneelse' } };
    await expect(userSettings.actions.update.call(service, ctx)).rejects.toThrow('subjectDid is immutable');

    // Unchanged values, and other fields, are accepted.
    ctx.params = { resourceUri: `${ALICE}/data/block-0`, data: { subjectDid: MALLORY_DID, name: 'Mallory' } };
    await expect(userSettings.actions.update.call(service, ctx)).resolves.toBeDefined();
  });
});

describe('ATProto interactions across a block do not reach the owner', () => {
  function ingestService(filterAnswer: (action: string, params?: any) => Promise<unknown>) {
    const service = {
      name: canonicalNotifications.name,
      settings: { baseUrl: 'https://pod.example' },
      logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn(), debug: jest.fn() },
      broker: { call: jest.fn(filterAnswer) },
      processedIds: new Set(),
      heldSince: new Map(),
      ...canonicalNotifications.methods
    };
    return service;
  }

  function ingestCtx() {
    return {
      meta: {},
      call: jest.fn(async action => {
        if (action === 'auth.account.findByWebId') return { webId: ALICE };
        if (action === 'internal-identity-projection.getByDid') return null;
        if (action === 'activitypub.actor.get') return { id: ALICE, inbox: `${ALICE}/inbox` };
        if (action === 'activitypub.inbox.post') return undefined;
        throw new Error(`unexpected call ${action}`);
      })
    };
  }

  const follow = {
    canonicalIntentId: 'intent-1',
    kind: 'FollowAdd',
    sourceProtocol: 'atproto',
    actor: { did: MALLORY_DID },
    subject: { activityPubActorUri: ALICE },
    createdAt: '2026-12-04T10:00:00.000Z'
  };

  test('dropped for a recipient in a block relationship with the DID (either direction)', async () => {
    const service = ingestService(async (action, params) => {
      expect(action).toBe('atproto.block-enforcement.filterRecipients');
      expect(params).toEqual({ did: MALLORY_DID, recipients: [ALICE] });
      return { blocked: [ALICE] };
    });
    const ctx = ingestCtx();
    const result = await canonicalNotifications.actions.ingest.handler.call(service, { ...ctx, params: follow });
    expect(result).toMatchObject({ ok: true, delivered: false, recipients: [] });
    expect(ctx.call).not.toHaveBeenCalledWith('activitypub.inbox.post', expect.anything(), expect.anything());
  });

  test('delivered when there is no block; held (503) while the check fails', async () => {
    const clear = ingestService(async () => ({ blocked: [] }));
    const ctx = ingestCtx();
    expect(await canonicalNotifications.actions.ingest.handler.call(clear, { ...ctx, params: follow })).toMatchObject({
      delivered: true,
      recipients: [ALICE]
    });

    const broken = ingestService(async () => {
      throw new Error('service unavailable');
    });
    const ctx2 = ingestCtx();
    await expect(
      canonicalNotifications.actions.ingest.handler.call(broken, {
        ...ctx2,
        params: { ...follow, canonicalIntentId: 'intent-2' }
      })
    ).rejects.toMatchObject({ code: 503 });
    expect(ctx2.call).not.toHaveBeenCalledWith('activitypub.inbox.post', expect.anything(), expect.anything());
    expect(broken.processedIds.has('intent-2')).toBe(false);
    expect(broken.logger.warn).toHaveBeenCalled();
  });
});
