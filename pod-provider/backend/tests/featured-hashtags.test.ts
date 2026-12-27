jest.mock('node-fetch', () => jest.fn());

const { UserSettingsApiService: settings } = require('../services/dashboard/user-settings-api.service.mts');
const {
  ActivityPubFeaturedTagsService: featuredTags,
  FEATURED_TAGS_PREDICATE
} = require('../services/activitypub-featured-tags.service.mts');
const { mediaTerms } = require('../utils/media-jsonld-terms.mts');

const WEB_ID = 'https://pod.example/alice';
const COLLECTION = 'https://pod.example/api/featured-tags/alice';

interface Entry { '@id': string; category: unknown; value: unknown }

function settingsHarness({ publishFails = false, unread = 0 } = {}) {
  let stored: Entry | null = null;
  const published: unknown[] = [];
  const service = {
    settings: {},
    logger: { warn: jest.fn(), info: jest.fn(), error: jest.fn() },
    ...settings.methods,
    listByContainer: async (
      _ctx: unknown,
      _webId: string,
      _container: string,
      options: { unread?: { count: number } }
    ) => {
      if (options.unread) options.unread.count = unread;
      return stored ? [stored] : [];
    },
    createSettingsResource: async (_ctx: unknown, _webId: string, _container: string, data: Omit<Entry, '@id'>) => {
      stored = { '@id': `${WEB_ID}/data/preferences/1`, ...data };
    }
  };
  const ctx = {
    meta: { webId: WEB_ID },
    params: {} as Record<string, unknown>,
    call: jest.fn(async (action: string, params: { resourceUri: string; resource: Entry }) => {
      if (action === 'ldp.resource.put') {
        stored = { '@id': params.resourceUri, category: params.resource.category, value: params.resource.value };
        return true;
      }
      if (action === 'identitybindings.getByCanonicalAccountId') return { canonicalAccountId: WEB_ID };
      if (action === 'activitypub-featured-tags.publish') {
        if (publishFails) throw new Error('down');
        published.push(params);
        return undefined;
      }
      throw new Error(`Unexpected action call: ${action}`);
    })
  };
  const save = (hashtags: unknown) => {
    ctx.params = { hashtags };
    return settings.actions.updateFeaturedHashtags.call(service, ctx);
  };
  const list = () => settings.actions.listFeaturedHashtags.call(service, ctx);
  return { service, ctx, published, save, list };
}

describe('featured hashtags of the owner', () => {
  test('keeps the order and spelling, drops repeats, and announces each change once', async () => {
    const h = settingsHarness();
    await h.save(['#StreetPhoto', 'film', 'streetphoto']);
    expect((await h.list()).data).toEqual({
      canonicalAccountId: WEB_ID,
      version: 'v1',
      max: 10,
      hashtags: [
        { tag: 'streetphoto', name: 'StreetPhoto' },
        { tag: 'film', name: 'film' }
      ]
    });
    expect(h.published).toEqual([{ webId: WEB_ID, unchanged: false }]);

    await h.save(['StreetPhoto', 'film']);
    expect(h.published[1]).toEqual({ webId: WEB_ID, unchanged: true });

    await h.save([]);
    expect((await h.list()).data.hashtags).toEqual([]);
    expect(h.published[2]).toEqual({ webId: WEB_ID, unchanged: false });
    await h.save([]);
    expect(h.published).toHaveLength(3);
  });

  test('refuses more than ten, something that is no list and a name that is no hashtag', async () => {
    const h = settingsHarness();
    await expect(h.save(Array.from({ length: 11 }, (_, n) => `tag${n}`))).rejects.toMatchObject({
      type: 'FEATURED_HASHTAGS_LIMIT'
    });
    await expect(h.save('film')).rejects.toMatchObject({ code: 400 });
    await expect(h.save(['two words'])).rejects.toMatchObject({ code: 400 });
    await expect(h.save([null])).rejects.toMatchObject({ code: 400 });
    expect(h.published).toEqual([]);
  });

  test('a list that could not be read is not taken for an empty one', async () => {
    const h = settingsHarness({ unread: 1 });
    await expect(h.list()).rejects.toMatchObject({ code: 503 });
    await expect(h.save(['film'])).rejects.toMatchObject({ code: 503 });
  });

  test('the save stands when the announcement fails', async () => {
    const h = settingsHarness({ publishFails: true });
    expect((await h.save(['film'])).data.hashtags).toEqual([{ tag: 'film', name: 'film' }]);
    expect((await h.list()).data.hashtags).toHaveLength(1);
  });
});

describe('the featuredTags collection', () => {
  const service = { settings: featuredTags.settings, ...featuredTags.methods };

  function context(params: object, answers: Record<string, unknown>) {
    const calls: [string, Record<string, any>][] = [];
    return {
      calls,
      ctx: {
        params,
        meta: {} as Record<string, unknown>,
        call: jest.fn(async (action: string, input: Record<string, any>) => {
          calls.push([action, input]);
          return answers[action];
        })
      }
    };
  }

  test('lists the tags as Mastodon reads them', async () => {
    const { ctx } = context(
      { username: 'alice' },
      {
        'auth.account.findByUsername': { webId: WEB_ID, username: 'alice' },
        'user-settings-api.readFeaturedHashtags': [{ tag: 'streetphoto', name: 'StreetPhoto' }]
      }
    );
    expect(await featuredTags.actions.get.call(service, ctx)).toMatchObject({
      id: COLLECTION,
      type: 'Collection',
      attributedTo: WEB_ID,
      totalItems: 1,
      items: [{ type: 'Hashtag', name: '#StreetPhoto', href: 'https://pod.example/tags/streetphoto' }]
    });
    expect((ctx.meta.$responseHeaders as Record<string, string>)['Content-Type']).toMatch('application/activity+json');
  });

  test('is not there for an unknown or a deleted account', async () => {
    for (const account of [null, { webId: WEB_ID, username: 'alice', deletedAt: '2026-12-01T00:00:00Z' }]) {
      const { ctx } = context({ username: 'alice' }, { 'auth.account.findByUsername': account });
      await expect(featuredTags.actions.get.call(service, ctx)).rejects.toMatchObject({ code: 404 });
    }
  });

  const actor = { id: WEB_ID, outbox: `${WEB_ID}/outbox`, followers: `${WEB_ID}/followers` };
  const publish = async (stored: object, unchanged = false) => {
    const { ctx, calls } = context(
      { webId: WEB_ID, unchanged },
      { 'auth.account.findByWebId': { webId: WEB_ID, username: 'alice' }, 'activitypub.actor.get': stored }
    );
    await featuredTags.actions.publish.handler.call(service, ctx);
    return {
      patch: calls.find(([action]) => action === 'ldp.resource.patch')?.[1],
      update: calls.find(([action]) => action === 'activitypub.outbox.post')?.[1]
    };
  };

  test('goes on the actor the first time, with an Update to the followers', async () => {
    const { patch, update } = await publish(actor);
    expect(patch?.triplesToAdd).toHaveLength(1);
    expect(patch?.triplesToAdd[0].predicate.value).toBe(FEATURED_TAGS_PREDICATE);
    expect(patch?.triplesToAdd[0].object.value).toBe(COLLECTION);
    expect(update).toMatchObject({ type: 'Update', actor: WEB_ID, object: WEB_ID });
    expect(update?.to).toContain(`${WEB_ID}/followers`);
  });

  test('later changes only send the Update, and an older address is replaced', async () => {
    const again = await publish({ ...actor, featuredTags: COLLECTION });
    expect(again.patch).toBeUndefined();
    expect(again.update).toBeDefined();
    const moved = await publish({ ...actor, featuredTags: 'https://old.example/tags' });
    expect(moved.patch?.triplesToRemove[0].object.value).toBe('https://old.example/tags');
  });

  test('an unchanged list is announced only when the actor lacks the collection', async () => {
    const missed = await publish(actor, true);
    expect(missed.patch?.triplesToAdd).toHaveLength(1);
    expect(missed.update).toBeDefined();
    const fine = await publish({ ...actor, featuredTags: COLLECTION }, true);
    expect(fine).toEqual({ patch: undefined, update: undefined });
  });

  test('has its JSON-LD term, so storing a profile keeps it', () => {
    expect(mediaTerms.jsonldContext).toMatchObject({ featuredTags: { '@id': 'toot:featuredTags', '@type': '@id' } });
  });
});
