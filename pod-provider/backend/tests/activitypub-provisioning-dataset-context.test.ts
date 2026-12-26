const {
  ActivityPubProvisioningService: activityPubProvisioning,
  actorReadyWait
} = require('../services/activitypub-provisioning.mts');

const WEB_ID = 'https://pod.example/alice';
const DATASET = 'alice';

interface RecordedCall {
  action: string;
  params: unknown;
  options: unknown;
}

function makeContext({
  account = { username: DATASET },
  actor
}: { account?: { username: string } | null; actor?: Record<string, unknown> } = {}) {
  const calls: RecordedCall[] = [];
  const ctx = {
    params: {
      canonicalAccountId: WEB_ID,
      webId: WEB_ID,
      username: DATASET,
      profile: {}
    },
    async call(action: string, params: unknown, options?: unknown) {
      calls.push({ action, params, options });
      if (action === 'auth.account.findByWebId') return account;
      if (action === 'activitypub.actor.awaitCreateComplete') {
        return (
          actor || {
            id: WEB_ID,
            preferredUsername: DATASET,
            inbox: `${WEB_ID}/inbox`,
            outbox: `${WEB_ID}/outbox`,
            followers: `${WEB_ID}/followers`,
            following: `${WEB_ID}/following`
          }
        );
      }
      throw new Error(`Unexpected action ${action}`);
    }
  };
  return { ctx, calls };
}

describe('ActivityPub provisioning dataset authority', () => {
  test('resolves the owner dataset and scopes actor completeness polling to it', async () => {
    const { ctx, calls } = makeContext();

    const result = await activityPubProvisioning.actions.provisionForAccount.handler(ctx);

    expect(calls[0]).toEqual({
      action: 'auth.account.findByWebId',
      params: { webId: WEB_ID },
      options: undefined
    });
    expect(calls[1]).toEqual({
      action: 'activitypub.actor.awaitCreateComplete',
      params: {
        actorUri: WEB_ID,
        additionalKeys: ['preferredUsername', 'inbox', 'outbox', 'followers', 'following'],
        delayMs: 250,
        maxTries: 360
      },
      options: { meta: { dataset: DATASET } }
    });
    expect(result).toEqual({
      actorId: WEB_ID,
      handle: '@alice@pod.example',
      inbox: `${WEB_ID}/inbox`,
      outbox: `${WEB_ID}/outbox`,
      followers: `${WEB_ID}/followers`,
      following: `${WEB_ID}/following`
    });
  });

  test('fails closed when the local account cannot establish dataset authority', async () => {
    const { ctx, calls } = makeContext({ account: null });

    await expect(activityPubProvisioning.actions.provisionForAccount.handler(ctx)).rejects.toMatchObject({
      type: 'ACTIVITYPUB_PROVISIONING_DATASET_UNAVAILABLE'
    });
    expect(calls.map(call => call.action)).toEqual(['auth.account.findByWebId']);
  });

  test('fails closed when caller username conflicts with the authoritative account dataset', async () => {
    const { ctx, calls } = makeContext({ account: { username: 'mallory' } });

    await expect(activityPubProvisioning.actions.provisionForAccount.handler(ctx)).rejects.toMatchObject({
      type: 'ACTIVITYPUB_PROVISIONING_DATASET_MISMATCH'
    });
    expect(calls.map(call => call.action)).toEqual(['auth.account.findByWebId']);
  });
});

describe('ActivityPub actor readiness wait', () => {
  test('waits up to 90 seconds by default, polling 4 times a second', () => {
    expect(actorReadyWait({})).toEqual({ delayMs: 250, maxTries: 360 });
  });

  test('takes a longer budget and another poll interval from the environment', () => {
    expect(
      actorReadyWait({ ACTIVITYPUB_ACTOR_READY_TIMEOUT_MS: '120000', ACTIVITYPUB_ACTOR_READY_POLL_MS: '500' })
    ).toEqual({ delayMs: 500, maxTries: 240 });
  });

  test('never waits less than SemApps own 20 seconds, nor polls faster than 4 times a second', () => {
    expect(
      actorReadyWait({ ACTIVITYPUB_ACTOR_READY_TIMEOUT_MS: '1000', ACTIVITYPUB_ACTOR_READY_POLL_MS: '10' })
    ).toEqual({ delayMs: 250, maxTries: 80 });
  });

  test('ignores values that are not numbers and caps the wait at 10 minutes', () => {
    expect(actorReadyWait({ ACTIVITYPUB_ACTOR_READY_TIMEOUT_MS: 'soon', ACTIVITYPUB_ACTOR_READY_POLL_MS: '' })).toEqual(
      {
        delayMs: 250,
        maxTries: 360
      }
    );
    expect(actorReadyWait({ ACTIVITYPUB_ACTOR_READY_TIMEOUT_MS: '99999999' })).toEqual({
      delayMs: 250,
      maxTries: 2400
    });
  });
});
