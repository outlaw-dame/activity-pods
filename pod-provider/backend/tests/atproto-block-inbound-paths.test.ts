// Both inbound block checks on one path: an ATProto interaction reaches an owner's inbox through the
// canonical-notification ingest (the ATProto check: either side's ATProto block, mutual) and then
// activitypub.inbox.post, where BlockEnforcementMiddleware applies the owner's ActivityPub blocks to the bridged
// actor. A real broker with the middleware; the block services answer from fixed lists.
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

const { ServiceBroker }: typeof import('moleculer') = require('moleculer');
const { BlockEnforcementMiddleware } = require('../middlewares/block-enforcement.mts');
const {
  InternalBridgeCanonicalNotificationApiService: canonicalNotifications
} = require('../services/internal-bridge-canonical-notification-api.service.mts');

const ALICE = 'https://pod.example/alice';
const MALLORY_DID = 'did:plc:mallory';
const MALLORY_BRIDGED = 'https://bridge.example/ap/did:plc:mallory';
const ORIGINAL_SWITCH = process.env.POD_BLOCK_ENFORCEMENT;

/**
 * atprotoBlocked: owners in a block relationship with MALLORY_DID on ATProto (either direction).
 * apBlocked: owners whose ActivityPub blocked collection lists MALLORY_BRIDGED.
 */
async function createPodBroker({
  atprotoBlocked = [],
  apBlocked = [],
  unreadable = []
}: { atprotoBlocked?: string[]; apBlocked?: string[]; unreadable?: string[] } = {}) {
  const broker = new ServiceBroker({ logger: false, middlewares: [BlockEnforcementMiddleware()] });
  const delivered: { inbox: string; type: string; actor: string }[] = [];
  const checks = { atproto: 0, activitypub: 0, rejects: 0 };

  broker.createService({
    name: 'activitypub.inbox',
    actions: {
      post(ctx) {
        delivered.push({ inbox: ctx.params.collectionUri, type: ctx.params.type, actor: ctx.params.actor });
        return undefined;
      }
    }
  });
  broker.createService({
    name: 'activitypub.actor',
    actions: {
      get: ctx => ({ id: ctx.params.actorUri, inbox: `${ctx.params.actorUri}/inbox` })
    }
  });
  // The Pod's accounts (SemApps' actor service has no isLocal action).
  broker.createService({
    name: 'auth.account',
    actions: {
      findByWebId: ctx => (ctx.params.webId.startsWith('https://pod.example/') ? { webId: ctx.params.webId } : null)
    }
  });
  broker.createService({
    name: 'internal-identity-projection',
    actions: { getByDid: () => ({ activityPubActorId: MALLORY_BRIDGED }) }
  });
  broker.createService({
    name: 'atproto.block-enforcement',
    actions: {
      filterRecipients(ctx) {
        checks.atproto += 1;
        expect(ctx.params.did).toBe(MALLORY_DID);
        return {
          blocked: ctx.params.recipients.filter((uri: string) => atprotoBlocked.includes(uri)),
          unknown: ctx.params.recipients.filter((uri: string) => unreadable.includes(uri))
        };
      }
    }
  });
  broker.createService({
    name: 'activitypub.block-enforcement',
    actions: {
      filterRecipients(ctx) {
        checks.activitypub += 1;
        const actors = [ctx.params.actorUri, ...(ctx.params.actorUris || [])].filter(Boolean);
        const blocked = actors.includes(MALLORY_BRIDGED)
          ? ctx.params.recipients.filter((uri: string) => apBlocked.includes(uri))
          : [];
        return { blocked };
      },
      rejectFollow() {
        checks.rejects += 1;
        return { sent: true };
      }
    }
  });
  broker.createService({ ...canonicalNotifications, dependencies: [], started() {} });

  await broker.start();
  return { broker, delivered, checks };
}

const follow = (id: string) => ({
  canonicalIntentId: id,
  kind: 'FollowAdd',
  sourceProtocol: 'atproto',
  actor: { did: MALLORY_DID },
  subject: { activityPubActorUri: ALICE },
  createdAt: '2026-12-04T10:00:00.000Z'
});

describe('an ATProto interaction meets the ATProto check and the ActivityPub inbound check', () => {
  let pod: Awaited<ReturnType<typeof createPodBroker>> | null | undefined;
  afterEach(async () => {
    if (ORIGINAL_SWITCH === undefined) delete process.env.POD_BLOCK_ENFORCEMENT;
    else process.env.POD_BLOCK_ENFORCEMENT = ORIGINAL_SWITCH;
    if (pod) await pod.broker.stop();
    pod = null;
  });

  test('no block on either protocol: delivered, after both checks', async () => {
    pod = await createPodBroker();
    const result = await pod.broker.call('internal-bridge-canonical-notification-api.ingest', follow('i-1'));
    expect(result).toMatchObject({ delivered: true, recipients: [ALICE] });
    expect(pod.delivered).toEqual([{ inbox: `${ALICE}/inbox`, type: 'Follow', actor: MALLORY_BRIDGED }]);
    expect(pod.checks).toMatchObject({ atproto: 1, activitypub: 1 });
  });

  test('an ATProto block (either side) stops it before the inbox', async () => {
    pod = await createPodBroker({ atprotoBlocked: [ALICE] });
    const result = await pod.broker.call('internal-bridge-canonical-notification-api.ingest', follow('i-2'));
    expect(result).toMatchObject({ delivered: false, recipients: [] });
    expect(pod.delivered).toEqual([]);
    expect(pod.checks.activitypub).toBe(0);
  });

  test('an ActivityPub block of the bridged actor stops it at inbox.post (the middleware), Follow rejected', async () => {
    pod = await createPodBroker({ apBlocked: [ALICE] });
    await pod.broker.call('internal-bridge-canonical-notification-api.ingest', follow('i-3'));
    expect(pod.delivered).toEqual([]);
    expect(pod.checks).toMatchObject({ atproto: 1, activitypub: 1, rejects: 1 });
  });

  test('while the blocks cannot be read it is held (503) and can be sent again; after two minutes left out', async () => {
    const unreadable = [ALICE];
    pod = await createPodBroker({ unreadable });
    const ingest = (id: string) => pod!.broker.call('internal-bridge-canonical-notification-api.ingest', follow(id));
    await expect(ingest('i-5')).rejects.toMatchObject({ code: 503 });
    expect(pod.delivered).toEqual([]);
    unreadable.length = 0;
    expect(await ingest('i-5')).toMatchObject({ delivered: true });

    unreadable.push(ALICE);
    await expect(ingest('i-6')).rejects.toMatchObject({ code: 503 });
    const clock = jest.spyOn(Date, 'now').mockReturnValue(Date.now() + 121000);
    try {
      expect(await ingest('i-6')).toMatchObject({ delivered: false });
    } finally {
      clock.mockRestore();
    }
    expect(pod.delivered).toHaveLength(1);
  });

  test('POD_BLOCK_ENFORCEMENT=false turns both checks off', async () => {
    process.env.POD_BLOCK_ENFORCEMENT = 'false';
    pod = await createPodBroker({ atprotoBlocked: [ALICE], apBlocked: [ALICE] });
    await pod.broker.call('internal-bridge-canonical-notification-api.ingest', follow('i-4'));
    expect(pod.delivered).toHaveLength(1);
    expect(pod.checks).toMatchObject({ atproto: 0, activitypub: 0 });
  });
});
