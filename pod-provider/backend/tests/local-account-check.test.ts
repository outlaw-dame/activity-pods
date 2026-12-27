/**
 * "Is this one of our accounts?" must use a check the Pod really has. SemApps 1.3.6's activitypub.actor service has
 * no isLocal action, so code that called it got an error on every call: the canonical endpoint found no local
 * recipient for any Bluesky like, repost, follow, reply or mention, and recorded no notification.
 *
 * These run the real SemApps actor service in the broker, so a call to an action it doesn't have fails here as it
 * does in a running Pod.
 */
jest.mock('../config/config', () => ({ BASE_URL: 'https://pod.example/', PORT: 3000 }));

import type { Context, ServiceBroker as Broker } from 'moleculer';

const { ServiceBroker }: typeof import('moleculer') = require('moleculer');
// The actor service exactly as SemApps ships it (the Pod runs SemApps 1.3.6).
const SemAppsActorModule = require('@semapps/activitypub/dist/services/activitypub/subservices/actor.js');
const { isLocalAccount, isOnThisProvider } = require('../lib/local-account.mts');
const {
  InternalBridgeCanonicalNotificationApiService
} = require('../services/internal-bridge-canonical-notification-api.service.mts');

const ALICE = 'https://pod.example/alice';

/** The real SemApps actor service, its start-up dependencies left out (nothing here needs them). */
function realActorService() {
  const ActorService = SemAppsActorModule.default || SemAppsActorModule;
  expect(ActorService?.name).toBe('activitypub.actor');
  return {
    ...ActorService,
    dependencies: [],
    events: {},
    settings: { ...ActorService.settings, baseUri: 'https://pod.example/' }
  };
}

// What the canonical endpoint passes to notifications.recordIntent.
interface IntentParams {
  perAccount: { account: string }[];
}

describe('the Pod’s own check for its accounts', () => {
  let broker: Broker;
  afterEach(async () => broker && broker.stop());

  test('the real actor service has no isLocal action, so the old check always failed', async () => {
    broker = new ServiceBroker({ logger: false });
    broker.createService(realActorService());
    await broker.start();
    await expect(broker.call('activitypub.actor.isLocal', { actorUri: ALICE })).rejects.toThrow(/not found/i);
  });

  test('an account is one of ours when it is under this provider and has an account here', async () => {
    broker = new ServiceBroker({ logger: false });
    broker.createService({
      name: 'auth.account',
      actions: {
        findByWebId: (ctx: Context<{ webId: string }>) =>
          ctx.params.webId === ALICE ? { webId: ALICE, username: 'alice' } : null
      }
    });
    await broker.start();
    const ctx = { call: (action: string, params: Record<string, unknown>) => broker.call(action, params) };
    await expect(isLocalAccount(ctx, ALICE, 'https://pod.example')).resolves.toBe(true);
    await expect(isLocalAccount(ctx, 'https://pod.example/nobody', 'https://pod.example')).resolves.toBe(false);
    await expect(isLocalAccount(ctx, 'https://remote.example/alice', 'https://pod.example')).resolves.toBe(false);
    await expect(isLocalAccount(ctx, 'https://pod.example.evil/alice', 'https://pod.example')).resolves.toBe(false);
    expect(isOnThisProvider('https://pod.example/alice', 'https://pod.example/')).toBe(true);
    expect(isOnThisProvider('https://pod.examplex/alice', 'https://pod.example')).toBe(false);
    expect(isOnThisProvider(42, 'https://pod.example')).toBe(false);
  });
});

describe('a Bluesky like reaches the post’s owner, with the real actor service in the broker', () => {
  let broker: Broker;
  afterEach(async () => broker && broker.stop());

  test('the canonical endpoint records the like for Alice', async () => {
    broker = new ServiceBroker({ logger: false });
    const recorded: IntentParams[] = [];
    broker.createService(realActorService());
    broker.createService({
      name: 'notifications',
      actions: {
        isDurable: () => true,
        recordIntent(ctx: Context<IntentParams>) {
          recorded.push(ctx.params);
          return { duplicate: false, recipients: ctx.params.perAccount.length };
        }
      }
    });
    broker.createService({ name: 'api', actions: { addRoute: () => undefined } });
    broker.createService({
      name: 'auth.account',
      actions: {
        findByWebId: (ctx: Context<{ webId: string }>) => (ctx.params.webId === ALICE ? { webId: ALICE } : null)
      }
    });
    broker.createService({ name: 'activitypub.inbox', actions: { post: () => undefined } });
    broker.createService({
      name: 'ldp.resource',
      actions: {
        get: (ctx: Context<{ resourceUri: string }>) =>
          ctx.params.resourceUri.startsWith(`${ALICE}/`) ? { attributedTo: ALICE } : null
      }
    });
    broker.createService({
      name: 'internal-identity-projection',
      actions: {
        getByDid: (ctx: Context<{ atprotoDid: string }>) =>
          ctx.params.atprotoDid === 'did:plc:alice' ? { webId: ALICE } : null
      }
    });
    broker.createService({
      name: 'atproto.block-enforcement',
      actions: {
        filterRecipients: (ctx: Context<{ recipients: unknown }>) => ({ allowed: ctx.params.recipients, blocked: [] })
      }
    });
    broker.createService({
      ...InternalBridgeCanonicalNotificationApiService,
      settings: {
        ...InternalBridgeCanonicalNotificationApiService.settings,
        auth: { bearerToken: 't' },
        baseUrl: 'https://pod.example'
      }
    });
    await broker.start();

    await broker.call(
      'internal-bridge-canonical-notification-api.ingest',
      {
        canonicalIntentId: 'i-real-like',
        kind: 'ReactionAdd',
        sourceProtocol: 'atproto',
        actor: { did: 'did:plc:bobbobbobbobbobbobbobbob', handle: 'bob.bsky.social' },
        object: { atUri: 'at://did:plc:alice/app.bsky.feed.post/3k', activityPubObjectId: `${ALICE}/data/notes/n1` },
        createdAt: '2026-12-25T00:00:00Z'
      },
      { meta: {} }
    );
    expect(recorded).toHaveLength(1);
    expect(recorded[0]!.perAccount.map(p => p.account)).toEqual([ALICE]);
  });
});
