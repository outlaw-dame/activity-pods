'use strict';

const {
  buildDeliveryPlanV1,
  createDeliveryIntentId,
  determineVisibility,
  isFollowersCollectionUri,
  mapWithConcurrency
} = require('../utils/activitypub-delivery-planner.mts');
const { validateDeliveryPlanV1 } = require('../utils/activitypub-delivery-plan.mts');
const { toSidecarOutboxPayload } = require('../utils/activitypub-delivery-handoff.mts');
import type { RemoteDeliveryTarget } from '../utils/activitypub-delivery-plan.mts';

/** An Activity as these tests build it. */
interface TestActivity {
  id: string;
  type: string;
  actor: string;
  to: string[];
  cc: string[];
  object: {
    id: string;
    type: string;
    attributedTo: string;
    content: string;
    inReplyTo?: string;
    to?: string[];
    cc?: string[];
  };
}

/** What the stubbed actions read from their params (each action reads its own). */
interface ActionParams {
  actorUri?: string;
  dataset?: string;
  webId?: string;
  query?: string;
}

const ACTOR = 'https://pods.example/alice';
const ACTIVITY_ID = 'https://pods.example/alice/activities/phase3';

function createActivity(overrides: Partial<TestActivity> = {}): TestActivity {
  return {
    id: ACTIVITY_ID,
    type: 'Create',
    actor: ACTOR,
    to: ['https://www.w3.org/ns/activitystreams#Public'],
    cc: [`${ACTOR}/followers`],
    object: {
      id: 'https://pods.example/alice/objects/phase3',
      type: 'Note',
      attributedTo: ACTOR,
      content: 'phase 3'
    },
    ...overrides
  };
}

function createRemoteOnlyContext() {
  return {
    async call(action: string, params: { actorUri: string }) {
      if (action === 'activitypub.actor.get') {
        const url = new URL(params.actorUri);
        return {
          id: params.actorUri,
          inbox: `${url.origin}${url.pathname}/inbox`,
          endpoints: { sharedInbox: `${url.origin}/inbox` }
        };
      }
      throw new Error(`Unexpected call ${action}`);
    }
  };
}

describe('APDM Phase 3 authoritative delivery planner', () => {
  test('builds concrete local and remote targets from the already-expanded SemApps partition', async () => {
    const calls: { action: string; params: ActionParams; options: unknown }[] = [];
    const ctx = {
      async call(action: string, params: ActionParams, options: unknown) {
        calls.push({ action, params, options });
        if (action === 'auth.account.findByWebId') return { username: 'bob' };
        if (action === 'triplestore.query') {
          return [{ inboxUri: { value: 'https://pods.example/bob/inbox' } }];
        }
        if (action === 'activitypub.actor.get') {
          return {
            id: params.actorUri,
            inbox: 'https://remote.example/users/carol/inbox',
            endpoints: { sharedInbox: 'https://remote.example/inbox' }
          };
        }
        throw new Error(`Unexpected call ${action}`);
      }
    };

    const plan = await buildDeliveryPlanV1(ctx, {
      activity: createActivity(),
      localRecipientUris: ['https://pods.example/bob'],
      remoteRecipientUris: ['https://remote.example/users/carol']
    });

    expect(validateDeliveryPlanV1(plan)).toBe(true);
    expect(plan.localRecipients).toEqual([
      {
        actorUri: 'https://pods.example/bob',
        dataset: 'bob',
        inboxUri: 'https://pods.example/bob/inbox'
      }
    ]);
    expect(plan.remoteRecipients).toEqual([
      {
        actorUri: 'https://remote.example/users/carol',
        inboxUrl: 'https://remote.example/users/carol/inbox',
        sharedInboxUrl: 'https://remote.example/inbox',
        targetDomain: 'remote.example'
      }
    ]);
    expect(plan.remoteRecipients.some((target: RemoteDeliveryTarget) => target.actorUri.endsWith('/followers'))).toBe(
      false
    );
    expect(plan.meta).toEqual({ visibility: 'public', isPublicActivity: true });
    const localInboxQuery = calls.find(call => call.action === 'triplestore.query');
    expect(localInboxQuery).toBeDefined();
    expect(localInboxQuery!.params).toEqual(expect.objectContaining({ dataset: 'bob', webId: 'system' }));
    expect(localInboxQuery!.params.query).toContain('<https://pods.example/bob> ldp:inbox ?inboxUri');
    expect(localInboxQuery!.params.query).toMatch(/LIMIT 2/u);
    expect(calls.some(call => call.action === 'activitypub.actor.getCollectionUri')).toBe(false);
  });

  test('captures an exact provider actor consent observation on a fresh zero-target public handoff', async () => {
    const activity = createActivity({ cc: [] });
    activity.object.to = activity.to;
    const call = jest.fn(async () => ({ id: ACTOR, indexable: true, discoverable: true }));
    const plan = await buildDeliveryPlanV1({ call }, { activity, captureSearchConsent: true });
    expect(validateDeliveryPlanV1(plan)).toBe(true);
    expect(plan.remoteRecipients).toEqual([]);
    expect(plan.localRecipients).toEqual([]);
    expect(plan.meta).toMatchObject({
      visibility: 'public',
      isPublicActivity: true,
      isPublicIndexable: true,
      searchConsent: { isPublic: true, explicitlySet: true, source: 'actor_indexable', actorIndexable: true }
    });
    expect(call).toHaveBeenCalledWith(
      'activitypub.actor.get',
      { actorUri: ACTOR, webId: 'system' },
      { timeout: 1000, retries: 0 }
    );
    expect(toSidecarOutboxPayload(plan).meta).toMatchObject(plan.meta);
    const reconstructed = await buildDeliveryPlanV1({ call: jest.fn() }, { activity });
    expect(reconstructed.intentId).toBe(plan.intentId);
    expect(reconstructed.meta).toEqual({ visibility: 'public', isPublicActivity: true });
  });

  test('retains zero-target observation but excludes missing, opted-out or mismatched consent', async () => {
    for (const actor of [
      null,
      { id: ACTOR, indexable: false },
      { id: ACTOR, indexable: true, discoverable: false },
      { id: ACTOR, indexable: true, summary: '#NoIndex' },
      { id: 'https://pods.example/other', indexable: true },
      { id: ACTOR, '@id': 'https://pods.example/other', indexable: true }
    ]) {
      const activity = createActivity({ cc: [] });
      activity.object.to = activity.to;
      const plan = await buildDeliveryPlanV1({ call: async () => actor }, { activity, captureSearchConsent: true });
      expect(plan.meta).toMatchObject({ visibility: 'public', isPublicActivity: true, isPublicIndexable: false });
      expect(plan.remoteRecipients).toEqual([]);
    }
    const activity = createActivity({ cc: [] });
    activity.object.to = activity.to;
    const failed = await buildDeliveryPlanV1(
      {
        call: async () => {
          throw new Error('provider unavailable');
        }
      },
      { activity, captureSearchConsent: true }
    );
    expect(failed.meta.isPublicIndexable).toBe(false);
    expect(failed.meta.isPublicActivity).toBe(true);
    expect(failed.meta.searchConsent).toMatchObject({ explicitlySet: false, unresolved: true });
  });

  test('reads the author again after a passing failure, but not when there is no such author', async () => {
    const activity = createActivity({ cc: [] });
    activity.object.to = activity.to;
    const recovering = jest
      .fn()
      .mockRejectedValueOnce(new Error('timeout'))
      .mockRejectedValueOnce(new Error('timeout'))
      .mockResolvedValue({ id: ACTOR, indexable: true });
    const plan = await buildDeliveryPlanV1({ call: recovering }, { activity, captureSearchConsent: true });
    expect(plan.meta.isPublicIndexable).toBe(true);
    expect(recovering).toHaveBeenCalledTimes(3);

    const gone = jest.fn().mockRejectedValue(Object.assign(new Error('Not found'), { code: 404 }));
    const missing = await buildDeliveryPlanV1({ call: gone }, { activity, captureSearchConsent: true });
    expect(gone).toHaveBeenCalledTimes(1);
    expect(missing.meta.searchConsent.unresolved).toBeUndefined();
    expect(missing.meta.isPublicIndexable).toBe(false);
  });

  test('an edit to followers-only is handed over even with no recipients, so search can drop the public copy', async () => {
    const activity = createActivity({ type: 'Update', to: [`${ACTOR}/followers`], cc: [] });
    activity.object.to = activity.to;
    const plan = await buildDeliveryPlanV1(
      { call: jest.fn() },
      {
        activity,
        localRecipientUris: [],
        remoteRecipientUris: [],
        captureSearchConsent: true
      }
    );
    const payload = toSidecarOutboxPayload(plan);
    expect(payload.remoteTargets).toEqual([]);
    expect(payload.meta).toMatchObject({ visibility: 'followers', isPublicActivity: false });
    expect(payload.activity).toMatchObject({
      type: 'Update',
      actor: ACTOR,
      object: { id: activity.object.id, attributedTo: ACTOR, to: activity.to }
    });
  });

  test('does not broaden object visibility or perform provider lookup for nonpublic plans', async () => {
    const call = jest.fn(async () => ({ id: ACTOR, indexable: true }));
    const activity = createActivity({ cc: [] });
    const missingObjectAudience = await buildDeliveryPlanV1({ call }, { activity, captureSearchConsent: true });
    expect(missingObjectAudience.meta.isPublicIndexable).toBe(false);
    expect(call).not.toHaveBeenCalled();
    const unlisted = createActivity({ to: [], cc: activity.to });
    unlisted.object.cc = activity.to;
    const plan = await buildDeliveryPlanV1({ call }, { activity: unlisted, captureSearchConsent: true });
    expect(plan.meta).toEqual({ visibility: 'unlisted', isPublicActivity: true });
    expect(call).not.toHaveBeenCalled();
  });

  test('followers-only addressing produces concrete remote follower targets, never the collection URI', async () => {
    const remoteFollower = 'https://remote.example/users/follower';
    const activity = createActivity({
      id: 'https://pods.example/alice/activities/followers-only',
      to: [`${ACTOR}/followers`],
      cc: []
    });

    const plan = await buildDeliveryPlanV1(createRemoteOnlyContext(), {
      activity,
      remoteRecipientUris: [remoteFollower]
    });

    expect(plan.meta).toEqual({ visibility: 'followers', isPublicActivity: false });
    expect(plan.remoteRecipients).toHaveLength(1);
    expect(plan.remoteRecipients[0]).toEqual(
      expect.objectContaining({
        actorUri: remoteFollower,
        inboxUrl: `${remoteFollower}/inbox`,
        sharedInboxUrl: 'https://remote.example/inbox',
        targetDomain: 'remote.example'
      })
    );
    expect(
      plan.remoteRecipients.some((target: RemoteDeliveryTarget) => isFollowersCollectionUri(target.actorUri))
    ).toBe(false);
  });

  test('refuses an unresolved followers collection before attempting actor resolution', async () => {
    const ctx = { call: jest.fn() };

    await expect(
      buildDeliveryPlanV1(ctx, {
        activity: createActivity({ to: [`${ACTOR}/followers`], cc: [] }),
        remoteRecipientUris: [`${ACTOR}/followers`]
      })
    ).rejects.toThrow(/unresolved remote followers collection/u);

    expect(ctx.call).not.toHaveBeenCalled();
  });

  test('direct mention addressing remains a concrete direct plan', async () => {
    const recipient = 'https://remote.example/users/direct';
    const plan = await buildDeliveryPlanV1(createRemoteOnlyContext(), {
      activity: createActivity({
        id: 'https://pods.example/alice/activities/direct',
        to: [recipient],
        cc: []
      }),
      remoteRecipientUris: [recipient]
    });

    expect(plan.meta.visibility).toBe('direct');
    expect(plan.remoteRecipients.map((target: RemoteDeliveryTarget) => target.actorUri)).toEqual([recipient]);
  });

  test('reply addressing preserves the concrete addressed actor', async () => {
    const recipient = 'https://remote.example/users/replied-to';
    const activity = createActivity({
      id: 'https://pods.example/alice/activities/reply',
      to: [recipient],
      cc: [],
      object: {
        id: 'https://pods.example/alice/objects/reply',
        type: 'Note',
        attributedTo: ACTOR,
        inReplyTo: 'https://remote.example/objects/original',
        content: 'reply'
      }
    });

    const plan = await buildDeliveryPlanV1(createRemoteOnlyContext(), {
      activity,
      remoteRecipientUris: [recipient]
    });

    expect(plan.meta.visibility).toBe('direct');
    expect(plan.remoteRecipients[0].actorUri).toBe(recipient);
    expect(plan.activity.object.inReplyTo).toBe('https://remote.example/objects/original');
  });

  test('Follow addressing resolves the Follow object actor as a concrete remote target', async () => {
    const followee = 'https://remote.example/users/followee';
    const activity = {
      id: 'https://pods.example/alice/activities/follow',
      type: 'Follow',
      actor: ACTOR,
      object: followee,
      to: [followee],
      cc: []
    };

    const plan = await buildDeliveryPlanV1(createRemoteOnlyContext(), {
      activity,
      remoteRecipientUris: [followee]
    });

    expect(validateDeliveryPlanV1(plan)).toBe(true);
    expect(plan.meta.visibility).toBe('direct');
    expect(plan.remoteRecipients[0].actorUri).toBe(followee);
  });

  test('deduplicates expanded recipient URIs without collapsing distinct actors that share an inbox', async () => {
    const ctx = createRemoteOnlyContext();
    const plan = await buildDeliveryPlanV1(ctx, {
      activity: createActivity(),
      remoteRecipientUris: [
        'https://remote.example/users/a',
        'https://remote.example/users/a',
        'https://remote.example/users/b'
      ]
    });

    expect(plan.remoteRecipients.map((target: RemoteDeliveryTarget) => target.actorUri)).toEqual([
      'https://remote.example/users/a',
      'https://remote.example/users/b'
    ]);
    expect(plan.remoteRecipients.map((target: RemoteDeliveryTarget) => target.sharedInboxUrl)).toEqual([
      'https://remote.example/inbox',
      'https://remote.example/inbox'
    ]);
  });

  test('intent IDs are deterministic and independent of recipient ordering or duplicates', () => {
    const first = createDeliveryIntentId({
      activityId: ACTIVITY_ID,
      actorUri: ACTOR,
      localRecipientUris: ['https://pods.example/b', 'https://pods.example/a'],
      remoteRecipientUris: ['https://remote.example/z', 'https://remote.example/y', 'https://remote.example/z']
    });
    const second = createDeliveryIntentId({
      activityId: ACTIVITY_ID,
      actorUri: ACTOR,
      localRecipientUris: ['https://pods.example/a', 'https://pods.example/b', 'https://pods.example/a'],
      remoteRecipientUris: ['https://remote.example/y', 'https://remote.example/z']
    });

    expect(first).toBe(second);
    expect(first).toMatch(/^apdm-v1-[a-f0-9]{64}$/u);
  });

  test('fails closed when a remote actor has no concrete inbox', async () => {
    const ctx = {
      async call(action: string) {
        if (action === 'activitypub.actor.get') return { id: 'https://remote.example/users/missing' };
        throw new Error(`Unexpected call ${action}`);
      }
    };

    await expect(
      buildDeliveryPlanV1(ctx, {
        activity: createActivity(),
        remoteRecipientUris: ['https://remote.example/users/missing']
      })
    ).rejects.toThrow(/Unable to resolve remote inbox/u);
  });

  test('fails closed when a local actor has no dataset metadata', async () => {
    const ctx = {
      async call(action: string) {
        if (action === 'auth.account.findByWebId') return { username: '' };
        throw new Error(`Unexpected call ${action}`);
      }
    };

    await expect(
      buildDeliveryPlanV1(ctx, {
        activity: createActivity(),
        localRecipientUris: ['https://pods.example/bob']
      })
    ).rejects.toThrow(/Unable to resolve local dataset/u);
  });

  test('enforces the configured resolver concurrency bound', async () => {
    let active = 0;
    let maxActive = 0;
    const values = Array.from({ length: 12 }, (_, index) => index);

    const result = await mapWithConcurrency(values, 3, async (value: number) => {
      active += 1;
      maxActive = Math.max(maxActive, active);
      await new Promise(resolve => setTimeout(resolve, 5));
      active -= 1;
      return value * 2;
    });

    expect(result).toEqual(values.map(value => value * 2));
    expect(maxActive).toBeLessThanOrEqual(3);
    expect(maxActive).toBe(3);
  });

  test('visibility classification preserves public, unlisted, followers, and direct semantics', () => {
    expect(determineVisibility(createActivity())).toBe('public');
    expect(
      determineVisibility(
        createActivity({
          to: ['https://remote.example/users/a'],
          cc: ['https://www.w3.org/ns/activitystreams#Public']
        })
      )
    ).toBe('unlisted');
    expect(determineVisibility(createActivity({ to: [`${ACTOR}/followers`], cc: [] }))).toBe('followers');
    expect(determineVisibility(createActivity({ to: ['https://remote.example/users/a'], cc: [] }))).toBe('direct');
  });
});
