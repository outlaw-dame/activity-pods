// The Settings "blocks" list and ATProto: an ATProto entry writes (deletes) the block record in the owner's repo,
// the list follows the repo both ways, a block of a verifiably linked person applies to both of their accounts,
// and ATProto interactions from a blocked or blocking DID do not reach the owner.
jest.mock('@semapps/ldp', () => ({
  getDatasetFromUri: uri => new URL(uri).pathname.split('/')[1],
  getWebIdFromUri: uri => {
    const url = new URL(uri);
    return `${url.origin}/${url.pathname.split('/')[1]}`;
  }
}));

jest.mock('../config/config', () => ({
  BASE_URL: 'https://pod.example/',
  PORT: 3000,
  FRONTEND_URL: 'https://app.example/'
}));

const userSettings = require('../services/dashboard/user-settings-api.service');
const canonicalNotifications = require('../services/internal-bridge-canonical-notification-api.service');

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
function createPod({ entries = [], answers = {} } = {}) {
  const pod = { entries: entries.map((entry, i) => ({ '@id': `${ALICE}/data/block-${i}`, ...entry })), next: 100 };
  const service = {
    settings: {},
    logger: { warn: jest.fn(), info: jest.fn(), error: jest.fn(), debug: jest.fn() },
    ...userSettings.methods,
    listByContainer: jest.fn(async (_ctx, _webId, container) => (container === 'blocks' ? [...pod.entries] : []))
  };
  const ctx = {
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

function calls(ctx, prefix) {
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
    expect(calls(byDid.ctx, 'atproto.block-enforcement.describeSubject')).toEqual([]);
    expect(byDid.pod.entries[0].subjectDid).toBe(MALLORY_DID);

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
    expect(unresolved.pod.entries).toHaveLength(1);
    expect(unresolved.pod.entries[0].subjectDid).toBeUndefined();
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

    expect(calls(ctx, 'atproto.block-enforcement.unblockFromSettings')).toHaveLength(1);
    expect(calls(ctx, 'activitypub.block-enforcement.unblockFromSettings')).toEqual([
      [
        'activitypub.block-enforcement.unblockFromSettings',
        { ownerUri: ALICE, subjectCanonicalId: MALLORY_ACTOR, subjectProtocol: 'ap' }
      ]
    ]);
    expect(pod.entries).toEqual([]);
  });

  test('without a verified link only the named account is blocked', async () => {
    const { pod, service, ctx } = createPod();
    ctx.params = { container: 'blocks', data: { subjectCanonicalId: MALLORY_ACTOR, subjectProtocol: 'ap' } };
    await userSettings.actions.create.call(service, ctx);
    expect(calls(ctx, 'atproto.block-enforcement.blockFromSettings')).toEqual([]);
    expect(pod.entries).toHaveLength(1);
  });
});

describe('the Settings list follows the repo', () => {
  test('a block record written by an ATProto app adds an entry once; its deletion removes it', async () => {
    const { pod, service, ctx } = createPod();
    const apply = change =>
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

describe('ATProto interactions across a block do not reach the owner', () => {
  function ingestService(filterAnswer) {
    const service = {
      name: canonicalNotifications.name,
      settings: { baseUrl: 'https://pod.example' },
      logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn(), debug: jest.fn() },
      broker: { call: jest.fn(filterAnswer) },
      processedIds: new Set(),
      ...canonicalNotifications.methods
    };
    return service;
  }

  function ingestCtx() {
    return {
      meta: {},
      call: jest.fn(async action => {
        if (action === 'activitypub.actor.isLocal') return true;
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

  test('delivered when there is no block, and when the check fails (fail open)', async () => {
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
    expect(
      await canonicalNotifications.actions.ingest.handler.call(broken, {
        ...ctx2,
        params: { ...follow, canonicalIntentId: 'intent-2' }
      })
    ).toMatchObject({ delivered: true });
    expect(broken.logger.warn).toHaveBeenCalled();
  });
});
