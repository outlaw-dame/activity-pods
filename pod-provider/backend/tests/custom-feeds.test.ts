/**
 * The feeds a person makes (lib/custom-feeds.mts, services/custom-feeds.service.mts) and their routes
 * (services/dashboard/user-settings-api.service.mts): the input rules, what is stored and read back, the limit, who may
 * act, and the hashtags passed on. The store and the lock are doubles.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

jest.mock('@semapps/ldp', () => ({
  ControlledContainerMixin: {},
  getDatasetFromUri: (uri: string) => new URL(uri).pathname.split('/')[1]
}));
jest.mock('@semapps/mime-types', () => ({ MIME_TYPES: { JSON: 'application/ld+json' } }));
jest.mock('../config/config.js', () => ({ BASE_URL: 'https://pods.example.org/' }));
jest.mock('../utils/provider-invitations.mts', () => ({
  providerInvitationRedis: jest.fn(),
  invitationRequired: jest.fn(() => false)
}));

const lib = require('../lib/custom-feeds.mts');
const { CustomFeedsService: definition } = require('../services/custom-feeds.service.mts');
const { UserSettingsApiService: settings } = require('../services/dashboard/user-settings-api.service.mts');

const ALICE = 'https://pods.example.org/alice';
const CONTAINER = `${ALICE}/data/custom-feeds/`;
const DID = 'did:plc:abcdefghijklmnopqrstuvwx';
const word = (value: string) => ({ type: 'word', value });

/** The service on a store that is a map of resources. `files`: what is at the address of a file. */
function pod(files: Record<string, Record<string, unknown>> = {}) {
  const store = new Map<string, Record<string, unknown>>();
  const told: unknown[] = [];
  const open = new Set<string>();
  /** An action that fails, and for which resource, after doing what it does. */
  const broken: { action?: string; uri?: string } = {};
  const call = jest.fn(async (action: string, params: Record<string, any>): Promise<unknown> => {
    if (action === broken.action && (!broken.uri || broken.uri === params.resourceUri)) {
      if (action === 'webacl.resource.addRights') open.add(params.resourceUri);
      throw new Error('Store unavailable');
    }
    switch (action) {
      case 'identitybindings.getByCanonicalAccountId':
        return { atprotoDid: DID };
      case 'webacl.resource.hasRights':
        return { read: open.has(params.resourceUri) };
      case 'rate-limiter.check':
        return { allowed: true };
      case 'ldp.container.exist':
        return true;
      case 'ldp.container.post':
        store.set(params.forcedResourceUri, params.resource);
        return params.forcedResourceUri;
      case 'ldp.resource.put':
        store.set(params.resource.id, params.resource);
        return true;
      case 'ldp.resource.get':
        if (!files[params.resourceUri]) throw Object.assign(new Error('Not found'), { code: 404 });
        return files[params.resourceUri];
      case 'ldp.resource.exist':
        return store.has(params.resourceUri);
      case 'ldp.resource.delete':
        return store.delete(params.resourceUri) || delete files[params.resourceUri];
      case 'triplestore.query':
        if (params.query.includes('ASK')) {
          const [, file, self] = /<([^>]+)> \.\s+FILTER\(\?subject NOT IN \(<([^>]+)>/.exec(params.query)!;
          return [...store].some(([uri, r]) => uri !== self && (r.icon === file || r.image === file));
        }
        return [...store].map(([uri, r]) => ({
          feed: { value: uri },
          name: { value: r.name },
          ...(r.summary ? { summary: { value: r.summary } } : {}),
          rules: { value: r.feedRules },
          onHome: { value: String(r.feedOnHome) },
          ...(r.icon ? { icon: { value: r.icon } } : {}),
          ...(r.image ? { image: { value: r.image } } : {}),
          ...(r.publishedAs ? { as: { value: r.publishedAs } } : {}),
          published: { value: r.published },
          updated: { value: r.updated }
        }));
      case 'webacl.resource.addRights':
        return open.add(params.resourceUri);
      case 'webacl.resource.removeRights':
        return open.delete(params.resourceUri);
      case 'user-settings-api.syncFollowedTags':
        told.push(params);
        return undefined;
      default:
        throw new Error(`Unexpected action call: ${action}`);
    }
  });
  const service: Record<string, any> = {
    settings: { ...definition.settings },
    logger: { warn: jest.fn() },
    actions: { getContainerUri: async () => CONTAINER },
    ...definition.methods,
    withOwnerLock: (_owner: string, task: () => Promise<unknown>) => task()
  };
  const act = (action: string, params: Record<string, unknown> = {}, webId = ALICE, meta = {}) =>
    definition.actions[action].handler.call(service, { params, meta: Object.assign(meta, { webId }), call });
  return { store, told, act, service, open, broken };
}

describe('feed rules', () => {
  test('one entry for a word and its hashtag, on one line, without the #', () => {
    const { include, exclude } = lib.prepareFeed({
      name: '  My \n games ',
      include: [word('#NieR'), word('nier'), word(' Final  Fantasy '), word('FinalFantasy')],
      exclude: [word('spoilers'), { type: 'account', value: DID, handle: '@a.example' }]
    });
    expect(include).toEqual([word('NieR'), word('Final Fantasy')]);
    // Two hashtags of their own.
    // What a word means is kept with it, and the same word is still one entry.
    const cloud = { ...word('Cloud'), about: { id: 'Q1798592', name: 'Cloud Strife' } };
    const meant = lib.prepareFeed({ name: 'Games', include: [cloud, word('#cloud')] });
    expect(meant.include).toEqual([cloud]);
    const stored = lib.feedToResource({ ...meant, uri: null, owner: ALICE, createdAt: '', updatedAt: '' });
    expect(lib.rulesFromText(stored.feedRules)).toMatchObject({ include: [cloud] });
    for (const about of [{ id: 'Cloud', name: 'x' }, { id: 'Q1' }, 'Q1', []]) {
      expect(() => lib.prepareFeed({ name: 'Games', include: [{ ...word('Cloud'), about }] })).toThrow(/Wikidata/);
    }
    expect(() => lib.prepareFeed({ name: 'Games', include: [word('a')], exclude: [cloud] })).toThrow(/goes in/);
    const both = [word('foo_bar'), word('foobar')];
    expect(lib.prepareFeed({ name: 'Tags', include: both }).include).toEqual(both);
    expect(exclude).toEqual([word('spoilers'), { type: 'account', value: DID, handle: '@a.example' }]);
  });

  test('refuses what a feed cannot have', () => {
    const feed = { name: 'Games', include: [word('NieR')] };
    for (const [change, field] of [
      [{ name: ' ' }, 'name'],
      [{ name: 'x'.repeat(25) }, 'name'],
      [{ description: 'x'.repeat(301) }, 'description'],
      [{ include: [] }, 'include'],
      [{ include: [word('...')] }, 'include'],
      [{ include: Array.from({ length: 51 }, (_, i) => word(`w${i}`)) }, 'include'],
      [{ exclude: [{ type: 'list', value: 'x' }] }, 'exclude'],
      [{ exclude: [{ type: 'account', value: 'http://other.example/u' }] }, 'exclude'],
      [{ onHome: 'yes' }, 'onHome'],
      [{ nmae: 'x' }, 'nmae']
    ] as const) {
      expect(() => lib.prepareFeed({ ...feed, ...change })).toThrow(expect.objectContaining({ field }));
    }
    expect(() => lib.prepareFeed({}, { partial: true })).toThrow(/nothing to change/);
  });

  test('lists and starter packs go in by their address, up to ten, and never stay out', () => {
    const list = `at://${DID}/app.bsky.graph.list/3k`;
    const pack = `at://${DID}/app.bsky.graph.starterpack/3k`;
    const feed = (include: unknown[], more = {}) => lib.prepareFeed({ name: 'Games', include, ...more });
    expect(
      feed([
        { type: 'list', value: list, name: ' Game \n composers ' },
        { type: 'list', value: list },
        { type: 'pack', value: pack },
        { type: 'pack', value: 'https://social.example/collections/7', name: '' },
        { type: 'community', value: 'https://lemmy.example/c/games', name: 'Games' }
      ]).include
    ).toEqual([
      { type: 'list', value: list, name: 'Game composers' },
      { type: 'pack', value: pack },
      { type: 'pack', value: 'https://social.example/collections/7' },
      { type: 'community', value: 'https://lemmy.example/c/games', name: 'Games' }
    ]);
    for (const wrong of [
      { type: 'list', value: pack },
      { type: 'pack', value: list },
      { type: 'community', value: list },
      { type: 'list', value: 'https://social.example/lists/7' },
      { type: 'pack', value: 'http://social.example/collections/7' },
      { type: 'pack', value: 'https://me:secret@social.example/7' }
    ]) {
      expect(() => feed([wrong])).toThrow(expect.objectContaining({ field: 'include' }));
    }
    const many = Array.from({ length: 11 }, (_, i) => ({ type: 'list', value: `${list}${i}` }));
    expect(feed(many.slice(0, 10)).include).toHaveLength(10);
    expect(() => feed(many)).toThrow(/at most 10/);
    expect(() => feed([word('NieR')], { exclude: [{ type: 'list', value: list }] })).toThrow(/only go in/);
    expect(lib.tagsOfFeeds([feed([{ type: 'list', value: list }, word('NieR')])])).toEqual(['nier']);
  });

  test('whether words and people must come together is kept with the rules', () => {
    const feed = lib.prepareFeed({ name: 'Games', include: [word('NieR')], together: true });
    const stored = lib.feedToResource({ ...feed, uri: null, owner: ALICE, createdAt: '', updatedAt: '' });
    expect(lib.rulesFromText(stored.feedRules)).toMatchObject({ include: [word('NieR')], together: true });
    // Rules from before there was a choice.
    expect(lib.rulesFromText('{"version":1,"include":[],"exclude":[]}').together).toBe(false);
    expect(() => lib.prepareFeed({ together: 'yes' }, { partial: true })).toThrow(/true or false/);
  });

  test('the order is kept with the rules, and is the newest first unless said', () => {
    const feed = lib.prepareFeed({ name: 'Games', include: [word('NieR')], order: 'popular' });
    const stored = lib.feedToResource({ ...feed, uri: null, owner: ALICE, createdAt: '', updatedAt: '' });
    expect(lib.rulesFromText(stored.feedRules)).toMatchObject({ order: 'popular' });
    expect(lib.prepareFeed({ name: 'Games', include: [word('NieR')] }).order).toBe('newest');
    expect(lib.rulesFromText('{"version":1,"include":[],"exclude":[],"order":"odd"}').order).toBe('newest');
    expect(() => lib.prepareFeed({ order: 'odd' }, { partial: true })).toThrow(/order must be/);
  });

  test('a hashtag with a dot or joiner inside stays as it is written', () => {
    const tag = (value: string) => lib.tagsOfFeeds([{ include: [word(value)], exclude: [] }])[0];
    expect(tag('初音ミク・ライブ')).toBe('初音ミク・ライブ');
    expect(tag('paral·lel')).toBe('paral·lel');
    expect(tag("Baldur's Gate 3")).toBe('baldursgate3');
    const both = [word('paral·lel'), word('parallel')];
    expect(lib.prepareFeed({ name: 'Tags', include: both }).include).toEqual(both);
  });

  test('hashtags: every feed gets its turn, up to the limit', () => {
    const many = { include: Array.from({ length: 50 }, (_, i) => word(`tag${i}`)), exclude: [] };
    const feeds = [many, many, { include: [word("Baldur's Gate 3"), word('2026')], exclude: [word('giveaway')] }];
    expect(lib.tagsOfFeeds(feeds)[1]).toBe('baldursgate3');
    expect(lib.tagsOfFeeds(feeds)).not.toContain('giveaway');
    const distinct = Array.from({ length: 5 }, (_, f) => ({
      include: Array.from({ length: 50 }, (__, i) => word(`f${f}t${i}`)),
      exclude: []
    }));
    expect(lib.tagsOfFeeds(distinct)).toHaveLength(200);
  });
});

describe('custom-feeds service', () => {
  test('makes, reads, changes and deletes a feed; the sidecar hears only of other hashtags', async () => {
    const { act, store, told } = pod();
    const { data: made } = await act('createFeed', {
      name: 'Games',
      description: '"Quoted"',
      onHome: true,
      include: [word('NieR')],
      exclude: [word('spoilers')]
    });
    expect(made.uri).toBe(`${CONTAINER}${made.id}`);
    expect(told).toEqual([{ webId: ALICE }]);
    expect((await act('listMine')).data.feeds).toEqual([made]);

    const { data: renamed } = await act('updateFeed', { id: made.id, name: 'JRPGs', description: null });
    expect(renamed).toMatchObject({ name: 'JRPGs', description: null, onHome: true, include: [word('NieR')] });
    await act('updateFeed', { id: made.id, exclude: [] });
    expect(told).toHaveLength(1);
    await act('updateFeed', { id: made.id, include: [word('Persona')] });
    expect(told).toHaveLength(2);
    expect((await act('getMine', { id: made.id })).data.include).toEqual([word('Persona')]);

    await act('removeFeed', { id: made.id });
    expect(store.size).toBe(0);
    expect(told).toHaveLength(3);
    await expect(act('removeFeed', { id: made.id })).rejects.toMatchObject({ code: 404 });
    await expect(act('getMine', { id: '../x' })).rejects.toMatchObject({ code: 404 });
  });

  test('keeps to the limit, and to what is directly in the feeds container', async () => {
    const { act, store, service } = pod();
    service.settings.maxFeedsPerOwner = 1;
    await act('createFeed', { name: 'One', include: [word('a')] });
    await expect(act('createFeed', { name: 'Two', include: [word('b')] })).rejects.toMatchObject({
      code: 422,
      type: 'FEED_LIMIT_REACHED'
    });
    const [stored] = [...store.values()];
    store.set(`${CONTAINER}x/y`, stored!);
    expect((await act('listMine')).data.feeds).toHaveLength(1);
  });

  test('a feed whose rules cannot be read is not shown as an empty one, and can be deleted', async () => {
    const { act, store } = pod();
    store.set(`${CONTAINER}bad`, { name: 'Bad', feedRules: '{"version":9}', published: '2026-01-01' });
    // Named without rules, so that no app takes it for deleted.
    expect((await act('listMine')).data.feeds).toEqual([
      { id: 'bad', uri: `${CONTAINER}bad`, name: 'Bad', publishedAs: null }
    ]);
    await expect(act('updateFeed', { id: 'bad', name: 'Good' })).rejects.toMatchObject({ code: 404 });
    await act('removeFeed', { id: 'bad' });
    expect(store.size).toBe(0);
  });

  test('a picture and banner of its own: images on the same Pod, which only the owner gets', async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'feeds-'));
    const file = (name: string, mimeType: string, at = path.join(root, name)) => {
      fs.writeFileSync(path.join(root, name), name);
      return { 'semapps:localPath': at, 'semapps:mimeType': mimeType };
    };
    const at = (name: string) => `${ALICE}/data/semapps/file/${name}`;
    const files: Record<string, Record<string, unknown>> = {
      [at('a.webp')]: file('a.webp', 'image/webp'),
      [at('b.png')]: file('b.png', 'image/png'),
      [at('c.svg')]: file('c.svg', 'image/svg+xml'),
      [at('d.png')]: file('d.png', 'image/png', '/etc/hostname')
    };
    const { act, service, open, broken } = pod(files);
    service.settings.uploadsRoot = root;
    try {
      const feed = { name: 'Games', include: [word('NieR')] };
      const { data: plain } = await act('createFeed', feed);
      expect(plain).toMatchObject({ avatar: null, banner: null });
      await expect(act('picture', { id: plain.id, kind: 'avatar' })).rejects.toMatchObject({ code: 404 });

      const { data: made } = await act('createFeed', { ...feed, avatar: at('a.webp'), banner: at('b.png') });
      expect((await act('getMine', { id: made.id })).data).toMatchObject({
        avatar: at('a.webp'),
        banner: at('b.png')
      });
      const meta: Record<string, any> = {};
      const picture = await act('picture', { id: made.id, kind: 'avatar' }, ALICE, meta);
      expect(Buffer.concat(await picture.toArray()).toString()).toBe('a.webp');
      expect(meta).toMatchObject({ $responseType: 'image/webp', $responseHeaders: { 'Content-Length': '6' } });
      await expect(act('picture', { id: made.id, kind: 'rules' })).rejects.toMatchObject({ code: 404 });

      // While it is published, anyone may read them; not one of another feed that shows it, once it isn't.
      const publishedAs = `at://${DID}/app.bsky.feed.generator/${made.id}`;
      expect([made.publishedAs, open.size]).toEqual([null, 0]);
      // One that can't be published leaves its pictures private, but for one that anyone could read before.
      open.add(at('a.webp'));
      for (const failing of [
        { action: 'webacl.resource.addRights', uri: at('b.png') },
        { action: 'ldp.resource.put', uri: undefined }
      ]) {
        Object.assign(broken, failing);
        await expect(act('updateFeed', { id: made.id, publishedAs })).rejects.toThrow('unavailable');
        expect([...open]).toEqual([at('a.webp')]);
      }
      Object.assign(broken, { action: undefined, uri: undefined });
      open.clear();
      expect((await act('updateFeed', { id: made.id, publishedAs })).data.publishedAs).toBe(publishedAs);
      expect((await act('getMine', { id: made.id })).data.publishedAs).toBe(publishedAs);
      expect([...open]).toEqual([at('a.webp'), at('b.png')]);
      const { data: also } = await act('createFeed', { ...feed, avatar: at('b.png') });
      await act('updateFeed', { id: also.id, publishedAs: `at://${DID}/app.bsky.feed.generator/${also.id}` });
      await act('updateFeed', { id: made.id, publishedAs: null });
      expect([...open]).toEqual([at('b.png')]);
      await act('removeFeed', { id: also.id });
      // Only as its own record: never as someone else's feed, or another of the same account.
      const others = [
        `at://did:plc:other/app.bsky.feed.generator/${made.id}`,
        `at://${DID}/app.bsky.feed.generator/3k`
      ];
      await expect(act('createFeed', { ...feed, publishedAs })).rejects.toMatchObject({ code: 400 });
      for (const wrong of [...others, `at://${DID}/app.bsky.feed.post/${made.id}`, 'https://a.example', 7]) {
        await expect(act('updateFeed', { id: made.id, publishedAs: wrong })).rejects.toMatchObject({ code: 400 });
      }

      // One stays when the other goes, and both when something else changes.
      await act('updateFeed', { id: made.id, name: 'JRPGs' });
      const { data: changed } = await act('updateFeed', { id: made.id, avatar: null });
      expect(changed).toMatchObject({ avatar: null, banner: at('b.png') });
      // Its file goes with it, but not one that another feed has too.
      expect(Object.keys(files)).toEqual([at('b.png'), at('c.svg'), at('d.png')]);
      const { data: other } = await act('createFeed', { ...feed, avatar: at('b.png'), banner: at('b.png') });
      await act('removeFeed', { id: made.id });
      await act('updateFeed', { id: other.id, avatar: null });
      expect(files[at('b.png')]).toBeDefined();

      for (const wrong of [at('c.svg'), at('d.png'), at('gone.png')]) {
        await expect(act('updateFeed', { id: other.id, avatar: wrong })).rejects.toMatchObject({ code: 400 });
      }
      for (const wrong of ['https://pods.example.org/bob/data/semapps/file/a.webp', `${ALICE}/../bob/x.png`]) {
        await expect(act('updateFeed', { id: other.id, banner: wrong })).rejects.toMatchObject({ code: 403 });
      }
      await expect(act('updateFeed', { id: other.id, banner: 7 })).rejects.toMatchObject({ code: 400 });
      // The change that had the lock first took the file away: the one that waited finds it gone.
      const lock = service.withOwnerLock;
      service.withOwnerLock = async (owner: string, task: () => Promise<unknown>) => {
        delete files[at('a2.png')];
        return lock(owner, task);
      };
      for (const [action, params] of [
        ['updateFeed', { id: other.id }],
        ['createFeed', feed]
      ] as const) {
        files[at('a2.png')] = file('a2.png', 'image/png');
        await expect(act(action, { ...params, avatar: at('a2.png') })).rejects.toMatchObject({ code: 400 });
      }
      service.withOwnerLock = lock;
      await act('removeFeed', { id: other.id });
      expect(files[at('b.png')]).toBeUndefined();
    } finally {
      fs.rmSync(root, { recursive: true });
    }
  });

  test('is for people of this provider, and not written through the LDP API', async () => {
    const { act } = pod();
    for (const webId of ['anon', 'system', 'https://other.example/alice']) {
      await expect(act('listMine', {}, webId)).rejects.toMatchObject({ code: 401 });
    }
    for (const action of ['post', 'put', 'patch', 'delete']) {
      expect(() => act(action, { webId: ALICE })).toThrow(/dashboard\/feeds\/mine/);
    }
  });
});

describe('the routes of own feeds', () => {
  const APP = 'https://memory.example/app';
  const appCtx = (scope: string, params: Record<string, unknown> = {}) => ({
    meta: { webId: APP, impersonatedUser: ALICE, tokenPayload: { scope } },
    params,
    call: jest.fn(async () => ({ data: {} }))
  });
  const service = { settings: {}, logger: { warn: jest.fn() }, ...settings.methods };

  test('an app that may change feeds acts for the owner, with only the fields of a feed', async () => {
    const ctx = appCtx('openid webid read:feeds write:feeds', {
      id: 'f1',
      name: 'B',
      together: true,
      order: 'mixed',
      webId: 'https://evil.example/'
    });
    await settings.actions.updateOwnFeed.call(service, ctx);
    expect(ctx.call).toHaveBeenCalledWith(
      'custom-feeds.updateFeed',
      { id: 'f1', name: 'B', together: true, order: 'mixed' },
      { meta: { webId: ALICE } }
    );
  });

  test('an app puts only a picture on a feed that it may read itself', async () => {
    const avatar = `${ALICE}/data/semapps/file/a.webp`;
    for (const read of [true, false]) {
      const ctx = appCtx('openid webid write:feeds', { id: 'f1', avatar });
      ctx.call.mockImplementation((async (action: string) =>
        action === 'webacl.resource.hasRights' ? { read } : { data: {} }) as never);
      const change = settings.actions.updateOwnFeed.call(service, ctx);
      if (read) await change;
      else await expect(change).rejects.toMatchObject({ code: 403 });
      expect(ctx.call).toHaveBeenCalledWith('webacl.resource.hasRights', {
        resourceUri: avatar,
        rights: { read: true },
        webId: APP
      });
      expect(ctx.call).toHaveBeenCalledTimes(read ? 2 : 1);
    }
  });

  test('an app that may only read them cannot change them', async () => {
    const readOnly = { ...service, findAppConsentForClient: async () => null };
    const ctx = appCtx('openid webid read:feeds', { id: 'f1' });
    await settings.actions.listOwnFeeds.call(readOnly, ctx);
    expect(ctx.call).toHaveBeenCalledWith('custom-feeds.listMine', {}, { meta: { webId: ALICE } });
    await expect(settings.actions.removeOwnFeed.call(readOnly, ctx)).rejects.toMatchObject({ code: 403 });
  });
});
