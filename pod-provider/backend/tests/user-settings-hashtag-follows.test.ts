jest.mock('node-fetch', () => jest.fn());

const fetch = require('node-fetch');
const { UserSettingsApiService: serviceDefinition } = require('../services/dashboard/user-settings-api.service.mts');

interface PreferenceResource {
  '@id': string;
  category: unknown;
  value: unknown;
}
interface FollowedHashtag {
  tag: string;
  notify?: boolean;
  includeCrossProtocol?: boolean;
}

describe('user-settings hashtag follows', () => {
  function createServiceContext() {
    const service = {
      settings: {
        atprotoMirrorMinIntervalSeconds: 300,
        blueskyDefaultLabelerEnabled: false
      },
      logger: {
        warn: jest.fn(),
        info: jest.fn(),
        error: jest.fn()
      },
      ...serviceDefinition.methods,
      followedTagsLockRedis: async () => ({ eval: async () => 1 }),
      broker: { call: jest.fn() }
    };

    let preferenceResource: PreferenceResource | null = null;

    service.listByContainer = async (_ctx: unknown, _webId: string, container: string) => {
      if (container !== 'preferences') return [];
      return preferenceResource ? [preferenceResource] : [];
    };

    service.createSettingsResource = async (
      _ctx: unknown,
      _webId: string,
      _container: string,
      data: { category: unknown; value: unknown }
    ) => {
      preferenceResource = {
        '@id': 'http://localhost:3000/alice/data/settings/preferences/followed-hashtags',
        category: data.category,
        value: data.value
      };
      return preferenceResource['@id'];
    };

    const ctx: { meta: Record<string, unknown>; params: object; call: jest.Mock } = {
      meta: {
        webId: 'http://localhost:3000/alice/profile/card#me'
      },
      params: {},
      call: jest.fn(async (actionName, params) => {
        if (actionName === 'identitybindings.getByCanonicalAccountId') {
          return {
            canonicalAccountId: params.canonicalAccountId
          };
        }

        if (actionName === 'ldp.resource.put') {
          preferenceResource = {
            '@id': params.resourceUri,
            category: params.resource.category,
            value: params.resource.value
          };
          return true;
        }

        throw new Error(`Unexpected action call: ${actionName}`);
      })
    };

    return { service, ctx };
  }

  test('follows, lists, imports, and unfollows hashtags with canonical context', async () => {
    const { service, ctx } = createServiceContext();

    ctx.params = { data: { tag: '#Привет', includeCrossProtocol: true, includeRelated: true, notify: true } };
    const followResult = await serviceDefinition.actions.followHashtag.call(service, ctx);

    expect(followResult.data.canonicalAccountId).toBe('http://localhost:3000/alice/profile/card#me');
    expect(followResult.data.hashtag).toBe('привет');
    expect(followResult.data.hashtags).toHaveLength(1);

    ctx.params = {};
    const listResult = await serviceDefinition.actions.listFollowedHashtags.call(service, ctx);
    expect(listResult.data.hashtags.map((item: FollowedHashtag) => item.tag)).toEqual(['привет']);

    ctx.params = { data: { tags: '#Hello #Привет #ぼっち・ざ・ろっく', replace: false } };
    const importResult = await serviceDefinition.actions.importFollowedHashtags.call(service, ctx);
    expect(importResult.data.added).toBe(2);
    expect(importResult.data.total).toBe(3);

    ctx.params = { data: { tag: '#hello' } };
    const unfollowResult = await serviceDefinition.actions.unfollowHashtag.call(service, ctx);
    expect(unfollowResult.data.hashtags.map((item: FollowedHashtag) => item.tag)).toEqual([
      'привет',
      'ぼっち・ざ・ろっく'
    ]);
  });

  test('an import can follow its tags without notifications', async () => {
    const { service, ctx } = createServiceContext();

    ctx.params = { data: { tags: ['#AI', 'ArtificialIntelligence', '#ai'], options: { notify: false } } };
    const importResult = await serviceDefinition.actions.importFollowedHashtags.call(service, ctx);
    expect(importResult.data.added).toBe(2);
    expect(
      importResult.data.hashtags.map((item: FollowedHashtag) => [item.tag, item.notify, item.includeCrossProtocol])
    ).toEqual([
      ['ai', false, true],
      ['artificialintelligence', false, true]
    ]);

    // Without options an import keeps notifications on, as before.
    ctx.params = { data: { tags: '#Hello' } };
    const defaultImport = await serviceDefinition.actions.importFollowedHashtags.call(service, ctx);
    expect(defaultImport.data.hashtags.find((item: FollowedHashtag) => item.tag === 'hello').notify).toBe(true);
  });

  test('tells the sidecar the whole followed-tag list after each change, without failing the save', async () => {
    const { service, ctx } = createServiceContext();
    service.settings.followedTagsSidecarUrl = 'http://sidecar:8080';
    service.settings.followedTagsSidecarToken = 'secret';
    service.settings.followedTagsSidecarSync = true;
    // With the hashtags of the feeds the person made, which don't become followed ones.
    service.broker.call.mockResolvedValue(['nier', 'ai']);
    fetch.mockReset();
    fetch.mockResolvedValue({ ok: true, status: 200 });

    ctx.params = { data: { tags: ['#AI', 'ArtificialIntelligence'], options: { notify: false } } };
    await serviceDefinition.actions.importFollowedHashtags.call(service, ctx);
    await new Promise(resolve => setImmediate(resolve));

    expect(fetch).toHaveBeenCalledTimes(1);
    const [url, init] = fetch.mock.calls[0];
    expect(url).toBe('http://sidecar:8080/internal/followed-tags');
    expect(init).toMatchObject({ method: 'PUT', headers: { authorization: 'Bearer secret' } });
    expect(JSON.parse(init.body)).toEqual({
      webId: 'http://localhost:3000/alice/profile/card#me',
      tags: ['ai', 'artificialintelligence', 'nier']
    });
    expect(service.broker.call).toHaveBeenCalledWith('custom-feeds.tagsOf', {
      webId: 'http://localhost:3000/alice/profile/card#me'
    });
    ctx.params = {};
    const { data } = await serviceDefinition.actions.listFollowedHashtags.call(service, ctx);
    expect(data.hashtags.map((item: FollowedHashtag) => item.tag)).toEqual(['ai', 'artificialintelligence']);

    // A sidecar that is down costs one retry and a log line, never the person's change.
    fetch.mockReset();
    fetch.mockRejectedValue(new Error('down'));
    ctx.params = { data: { tag: '#llm' } };
    await expect(serviceDefinition.actions.followHashtag.call(service, ctx)).resolves.toBeTruthy();
    await new Promise(resolve => setTimeout(resolve, 1100));
    expect(fetch).toHaveBeenCalledTimes(2);
    expect(service.logger.warn).toHaveBeenCalled();
  });

  test('two servers of the provider send one person one after the other, and the last sent is the newest', async () => {
    const webId = 'http://localhost:3000/alice/profile/card#me';
    let holder: unknown = null;
    const redis = {
      eval: async (script: string, _keys: number, _key: string, token: string) => {
        if (script.includes("'NX'")) return holder ? 0 : ((holder = token), 1);
        if (script.includes("'DEL'") && holder === token) holder = null;
        return 1;
      }
    };
    let ofFeeds = ['old'];
    const [one, other] = [createServiceContext(), createServiceContext()].map(({ service }) => {
      Object.assign(service.settings, {
        followedTagsSidecarUrl: 'http://sidecar:8080',
        followedTagsSidecarToken: 'secret',
        followedTagsSidecarSync: true
      });
      service.followedTagsLockRedis = async () => redis;
      service.broker.call.mockImplementation(async () => ofFeeds);
      return service;
    });
    const arrived: string[][] = [];
    fetch.mockReset();
    // The first list takes long to arrive.
    fetch.mockImplementation(async (_url: string, init: { body: string }) => {
      await new Promise(resolve => setTimeout(resolve, fetch.mock.calls.length === 1 ? 150 : 0));
      arrived.push(JSON.parse(init.body).tags);
      return { ok: true, status: 200 };
    });

    const first = one.sendFollowedTags(webId);
    await new Promise(resolve => setTimeout(resolve, 20));
    ofFeeds = ['new'];
    await Promise.all([first, other.sendFollowedTags(webId)]);
    expect(arrived).toEqual([['old'], ['new']]);

    // Without the lock store the list still goes out.
    one.followedTagsLockRedis = async () => {
      throw new Error('down');
    };
    await one.sendFollowedTags(webId);
    expect(arrived).toHaveLength(3);
  });

  test('rejects oversized hashtag import payloads', async () => {
    const { service, ctx } = createServiceContext();

    ctx.params = { data: { tags: '#a '.repeat(6000), replace: false } };
    await expect(serviceDefinition.actions.importFollowedHashtags.call(service, ctx)).rejects.toMatchObject({
      code: 400,
      type: 'VALIDATION_ERROR'
    });
  });

  test('rejects unreasonably long hashtag input', async () => {
    const { service, ctx } = createServiceContext();
    const tooLongTag = `#${'a'.repeat(300)}`;

    ctx.params = { data: { tag: tooLongTag } };
    await expect(serviceDefinition.actions.followHashtag.call(service, ctx)).rejects.toMatchObject({
      code: 400,
      type: 'VALIDATION_ERROR'
    });
  });

  describe('an app acting for the owner', () => {
    const ALICE = 'http://localhost:3000/alice/profile/card#me';
    const APP = 'https://memory.example/app';

    function createAppContext(scope: string) {
      const { service, ctx } = createServiceContext();
      const owners: string[] = [];
      const list = service.listByContainer;
      service.listByContainer = async (c: unknown, webId: string, container: string, options: unknown) => {
        owners.push(webId);
        return list(c, webId, container, options);
      };
      const create = service.createSettingsResource;
      service.createSettingsResource = async (c: unknown, webId: string, container: string, data: unknown) => {
        owners.push(webId);
        return create(c, webId, container, data);
      };
      service.findAppConsentForClient = jest.fn(async () => null);
      service.appSpecialRightPermissions = jest.fn(async () => []);
      ctx.meta = { webId: APP, impersonatedUser: ALICE, tokenPayload: { scope } };
      return { service, ctx, owners };
    }

    test("changes and reads the owner's followed hashtags, never its own", async () => {
      const { service, ctx, owners } = createAppContext('openid webid write:moderation');

      ctx.params = { data: { tags: ['jazz'], options: { notify: false } } };
      await serviceDefinition.actions.importFollowedHashtags.call(service, ctx);
      ctx.params = { data: { tag: 'Vinyl' } };
      const followed = await serviceDefinition.actions.followHashtag.call(service, ctx);
      expect(followed.data.canonicalAccountId).toBe(ALICE);
      ctx.params = {};
      const listed = await serviceDefinition.actions.listFollowedHashtags.call(service, ctx);
      expect(listed.data.hashtags.map((item: FollowedHashtag) => item.tag)).toEqual(['jazz', 'vinyl']);
      ctx.params = {};
      ctx.meta.$query = { tag: 'jazz' };
      const left = await serviceDefinition.actions.unfollowHashtag.call(service, ctx);
      expect(left.data.hashtags.map((item: FollowedHashtag) => item.tag)).toEqual(['vinyl']);

      expect(new Set(owners)).toEqual(new Set([ALICE]));
      for (const [action, params] of ctx.call.mock.calls) {
        if (action === 'ldp.resource.put') expect(params.webId).toBe(ALICE);
      }
    });

    test('needs the scopes that open the preferences', async () => {
      const reader = createAppContext('openid webid read:moderation');
      await expect(
        serviceDefinition.actions.listFollowedHashtags.call(reader.service, reader.ctx)
      ).resolves.toBeTruthy();
      reader.ctx.params = { data: { tag: 'jazz', tags: ['jazz'] } };
      for (const action of ['followHashtag', 'unfollowHashtag', 'importFollowedHashtags']) {
        await expect(serviceDefinition.actions[action].call(reader.service, reader.ctx)).rejects.toMatchObject({
          code: 403,
          type: 'APP_CONSENT_REQUIRED'
        });
      }

      const none = createAppContext('openid webid');
      await expect(serviceDefinition.actions.listFollowedHashtags.call(none.service, none.ctx)).rejects.toMatchObject({
        code: 403
      });
      expect(none.owners).toEqual([]);
    });
  });

  test('a list that cannot be read is never taken for an empty one', async () => {
    const { service, ctx } = createServiceContext();
    service.createSettingsResource = jest.fn();
    service.listByContainer = async (
      _ctx: unknown,
      _webId: string,
      _container: string,
      options?: { unread?: { count: number } }
    ) => {
      if (options?.unread) options.unread.count += 1;
      return [];
    };

    const refused = { code: 503, type: 'FOLLOWED_HASHTAGS_UNREADABLE' };
    await expect(serviceDefinition.actions.listFollowedHashtags.call(service, ctx)).rejects.toMatchObject(refused);
    ctx.params = { data: { tag: 'jazz' } };
    await expect(serviceDefinition.actions.followHashtag.call(service, ctx)).rejects.toMatchObject(refused);
    await expect(serviceDefinition.actions.unfollowHashtag.call(service, ctx)).rejects.toMatchObject(refused);
    ctx.params = { data: { tags: ['jazz'] } };
    await expect(serviceDefinition.actions.importFollowedHashtags.call(service, ctx)).rejects.toMatchObject(refused);
    expect(service.createSettingsResource).not.toHaveBeenCalled();
  });

  test('two changes made at once both count', async () => {
    const { service, ctx } = createServiceContext();
    const follow = (tag: string) =>
      serviceDefinition.actions.followHashtag.call(service, { ...ctx, params: { data: { tag } } });
    await Promise.all([follow('jazz'), follow('vinyl'), follow('blues')]);
    const listed = await serviceDefinition.actions.listFollowedHashtags.call(service, { ...ctx, params: {} });
    expect(listed.data.hashtags.map((item: FollowedHashtag) => item.tag)).toEqual(['blues', 'jazz', 'vinyl']);
  });
});
