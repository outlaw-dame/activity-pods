/**
 * Stories from other apps and servers: what is kept, who sees it, and how it stands beside stories posted here.
 *
 * The store tests need Postgres: set NOTIFICATIONS_TEST_PG_URL (a throwaway database). Without it they are skipped.
 */
import type { PoolLike } from '../utils/notifications-store.mts';
import type { OutsideStoriesStore as StoreClass, OutsideStory } from '../utils/outside-stories-store.mts';
import type { StoryItem } from '../utils/story-people.mts';

jest.mock('../config/config', () => ({ BASE_URL: 'https://pod.example/', PORT: 3000 }));

const { newTid } = require('../lib/stories.mts');
const { StoriesService } = require('../services/stories.service.mts');
const {
  InternalBridgeCanonicalNotificationApiService
} = require('../services/internal-bridge-canonical-notification-api.service.mts');
const { NotificationsService } = require('../services/notifications.service.mts');
const { OutsideStories } = require('../utils/outside-stories.mts');
const { OutsideStoriesStore, outsideStoryOf } = require('../utils/outside-stories-store.mts');
const { LinksUnavailableError, linkKey } = require('../utils/remote-media-links.mts');
const { personViews } = require('../utils/story-people.mts');

const BASE = 'https://pod.example';
const ALICE = `${BASE}/alice`;
const DAN = 'did:plc:abcdefghijklmnopqrstuvwx';
const ALICE_DID = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa';
const PIA = 'https://pixel.example/users/pia';
const CID = 'bafkreibm6jg3ux5qumhcn2b3flc3tyu6dmlb4xa7u5bf44yegnrjhc4yeq';

const ago = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString();
const sent = (over: Record<string, unknown> = {}) => ({
  uri: `at://${DAN}/so.sprk.story.post/${newTid()}`,
  author: DAN,
  type: 'image',
  media: `https://pds.example/xrpc/com.atproto.sync.getBlob?did=${DAN}&cid=${CID}`,
  mediaType: 'image/jpeg',
  alt: 'Waves',
  text: '',
  warning: null,
  seconds: null,
  width: 1080,
  height: 1920,
  createdAt: ago(5),
  expiresAt: ago(-1435),
  ...over
});
const kept = (over: Record<string, unknown> = {}): OutsideStory => outsideStoryOf(sent(over));

test('only what has an author, a file and its times is a story', () => {
  expect(kept()).toMatchObject({ author: DAN, did: DAN, seconds: null });
  expect(kept({ author: PIA, uri: 'https://pixel.example/s/1' })).toMatchObject({ author: PIA, did: null });
  for (const wrong of [
    { author: 'dan' },
    { media: 'http://pds.example/a.jpg' },
    { media: 'javascript:alert(1)' },
    { type: 'audio' },
    { expiresAt: 'later' },
    { uri: '' }
  ]) {
    expect(kept(wrong)).toBeNull();
  }
  expect(outsideStoryOf(null)).toBeNull();
  expect(kept({ warning: 'spoiler', width: -1 })).toMatchObject({ warning: null, width: null });
});

describe('by person', () => {
  const item = (over: Partial<Omit<StoryItem, 'view'>> & { view?: Record<string, unknown> } = {}): StoryItem => ({
    uri: null,
    did: DAN,
    address: `at://${DAN}/so.sprk.story.post/${newTid()}`,
    ...over,
    view: { createdAt: ago(5), alt: 'Waves', warning: null, media: { url: 'https://cdn.example/a' }, ...over.view }
  });

  test('one story in two formats is shown once, as the copy that warns or describes; the same file twice is two', () => {
    const flashes = item({ address: `at://${DAN}/blue.flashes.story.post/${newTid()}`, view: { alt: '' } });
    const spark = item();
    const warned = item({ address: `at://${DAN}/social.grain.story/${newTid()}`, view: { warning: 'nudity' } });
    expect(personViews([flashes, spark], [], null)[0].items).toMatchObject([{ alt: 'Waves' }]);
    expect(personViews([spark, warned], [], null)[0].items).toMatchObject([{ warning: 'nudity' }]);
    expect(personViews([spark, item()], [], null)[0].items).toHaveLength(2);
  });

  test('someone on both networks is one person when the bell knows both, and one id is one story', () => {
    const tid = newTid();
    const theirs = [
      item({ uri: PIA, did: null, address: `https://pixel.example/stories/${tid}`, view: { createdAt: ago(9) } }),
      item({ address: `at://${DAN}/so.sprk.story.post/${tid}`, view: { createdAt: ago(9) } }),
      item({ view: { createdAt: ago(3) } })
    ];
    const pair = [{ uri: PIA, did: DAN }];
    const [person, ...others] = personViews(theirs, pair, new Map([[DAN, Date.now() - 5 * 60_000]]));
    expect(others).toEqual([]);
    expect(person).toMatchObject({ account: { uri: PIA, did: DAN }, unseen: true });
    expect(person.items.map((one: any) => one.unseen)).toEqual([false, true]);
    // Not known to be the same: two people, the newest first.
    expect(personViews(theirs, [], null).map((one: any) => one.account)).toEqual([
      { uri: null, did: DAN },
      { uri: PIA, did: null }
    ]);
  });
});

const nothing: (...asked: any[]) => Promise<any[]> = async () => [];

function setup({ followers = [ALICE], links = {} as any, answers = {} as Record<string, any> } = {}) {
  const store = {
    put: jest.fn(async () => undefined),
    remove: jest.fn(async () => ['https://pds.example/old.jpg']),
    replace: jest.fn(async () => []),
    liveOf: jest.fn(nothing),
    sameAs: jest.fn(async (): Promise<any[]> => []),
    prune: jest.fn(async () => [])
  };
  const call = jest.fn(async (action: string, params: any = {}) => {
    if (action in answers) return typeof answers[action] === 'function' ? answers[action](params) : answers[action];
    if (action === 'local-follow-index.followersOf') return followers;
    if (action === 'identitybindings.getByDid') {
      return params.atprotoDid === ALICE_DID ? { canonicalAccountId: ALICE } : null;
    }
    return null;
  });
  const outside = new OutsideStories({
    store,
    call,
    postedHere: jest.fn(async (_did: string, ids: string[]) => new Set(ids.filter(id => id === 'here'))),
    publicUrl: jest.fn(async () => 'https://cdn.example/a.jpg'),
    sidecar: { origin: 'http://sidecar:8080', token: 'secret' },
    media: {
      links: {
        linksFor: async (entries: any[]) =>
          new Map(entries.map(({ url, account }) => [linkKey(url, account), `https://media.example/${account}`])),
        ...links
      },
      pipeline: 'http://pipeline:9000',
      token: 'token',
      localOrigins: ['https://cdn.example']
    },
    logger: { warn: jest.fn() }
  });
  return { outside, store, call };
}

describe('what is kept and shown', () => {
  const realFetch = global.fetch;
  let fetchMock: jest.Mock;
  beforeEach(() => {
    fetchMock = jest.fn(async () => new Response(JSON.stringify({ stories: [] }), { status: 200 }));
    global.fetch = fetchMock as unknown as typeof fetch;
  });
  afterEach(() => {
    global.fetch = realFetch;
  });

  test('a fediverse story only when someone here follows its author; one that is over goes, its copy too', async () => {
    const pixel = sent({ author: PIA, uri: 'https://pixel.example/s/1' });
    const { outside, store } = setup();
    await outside.receive({
      stories: [pixel, 'nonsense'],
      gone: [{ author: DAN }, { author: PIA, uri: 'x' }, {}, null]
    });
    expect(store.put).toHaveBeenCalledWith([expect.objectContaining({ author: PIA })]);
    expect(store.remove.mock.calls).toEqual([
      [DAN, null],
      [PIA, 'x']
    ]);
    await new Promise(resolve => setImmediate(resolve));
    const [url, init] = fetchMock.mock.calls[0]!;
    expect(url).toBe('http://pipeline:9000/internal/remote-media/forget');
    expect(JSON.parse(init.body)).toEqual({ urls: ['https://pds.example/old.jpg'] });

    const unfollowed = setup({ followers: [] });
    await unfollowed.outside.receive({ stories: [pixel] });
    expect(unfollowed.store.put).toHaveBeenCalledWith([]);
    // Not knowing yet who follows is for later, not a no.
    const early = setup({ answers: { 'local-follow-index.followersOf': () => Promise.reject(new Error('building')) } });
    await expect(early.outside.receive({ stories: [pixel] })).rejects.toThrow('building');
  });

  test('what an account here posts with another app is its own story; what it posted here isn’t kept twice', async () => {
    const { outside, store } = setup();
    const mine = (rkey: string) => sent({ author: ALICE_DID, uri: `at://${ALICE_DID}/so.sprk.story.post/${rkey}` });
    await outside.receive({ stories: [mine('here'), mine('elsewhere')] });
    expect(store.put).toHaveBeenCalledWith([
      expect.objectContaining({
        author: ALICE,
        did: ALICE_DID,
        uri: expect.stringMatching(/elsewhere$/u),
        media: 'https://cdn.example/a.jpg'
      })
    ]);
  });

  test('files come through the media pipeline; one with no link is left out, never shown from its own server', async () => {
    const own = { ...kept({ media: 'https://cdn.example/a.jpg' }), id: newTid() };
    const other = { ...kept(), id: newTid() };
    const { outside, store } = setup();
    store.liveOf.mockResolvedValue([own, other]);
    const urls = async (from: any) => (await from.liveOf({ uris: [], dids: [DAN] })).map((one: any) => one.mediaUrl);
    expect(await urls(outside)).toEqual(['https://cdn.example/a.jpg', `https://media.example/${DAN}`]);
    const down = setup({
      links: {
        linksFor: async () =>
          Promise.reject(new LinksUnavailableError('down', { links: new Map(), answered: new Set() }))
      }
    });
    down.store.liveOf.mockResolvedValue([own, other]);
    expect(await urls(down.outside)).toEqual(['https://cdn.example/a.jpg']);
  });

  test('someone’s own repo says what they have up; when it can’t be read, what is here stands', async () => {
    const { outside, store } = setup();
    fetchMock.mockResolvedValueOnce(new Response(JSON.stringify({ stories: [sent(), sent({ author: ALICE_DID })] })));
    await outside.refresh(DAN);
    expect(store.replace).toHaveBeenCalledWith(DAN, [expect.objectContaining({ author: DAN })]);
    fetchMock.mockResolvedValueOnce(new Response('{}', { status: 503 }));
    await outside.refresh(DAN);
    expect(store.replace).toHaveBeenCalledTimes(1);
  });

  describe('in the Stories API', () => {
    const api = (answers: Record<string, any> = {}) => {
      const parts = setup();
      const call = jest.fn(async (action: string, params: any) => {
        const given = answers[action];
        if (given !== undefined) return typeof given === 'function' ? given(params) : given;
        return parts.call(action, params);
      });
      const service: any = {
        settings: { ...StoriesService.settings, baseUrl: BASE },
        broker: { call },
        logger: { warn: jest.fn() },
        outside: parts.outside,
        repo: {
          session: jest.fn(async () => ({ did: ALICE_DID, accessJwt: 'jwt' })),
          remove: jest.fn(async () => undefined)
        },
        store: {
          liveOf: jest.fn(async () => []),
          seen: jest.fn(async () => new Map()),
          end: jest.fn(async () => false),
          markSeen: jest.fn()
        }
      };
      for (const [name, method] of Object.entries<any>(StoriesService.methods)) service[name] = method.bind(service);
      const run = (action: string, params: any = {}, meta: any = { webId: ALICE }) =>
        StoriesService.actions[action].handler.call(service, { params, meta, call });
      return { ...parts, service, run };
    };
    const dans = () => ({ ...kept(), id: newTid() });

    test('the row holds followed people from elsewhere, by address or identity, and never a muted one', async () => {
      const answers: Record<string, any> = {
        'atproto.block-enforcement.relationships': { [DAN]: { blocking: false, blockedBy: false } },
        'triplestore.query': [{ followed: { value: PIA } }],
        'notifications.storyPeople': { bells: [{ uri: PIA, did: 'did:web:pia' }], close: [DAN], followedDids: [DAN] },
        'user-settings-api.notificationExclusions': { actorUris: [], dids: ['did:web:pia'] }
      };
      const { run, store } = api(answers);
      const one = dans();
      store.liveOf.mockImplementation(async (of: any) => (of.dids.length > 0 ? [one] : []));
      const answer = await run('list');
      expect(store.liveOf).toHaveBeenLastCalledWith(
        { uris: [PIA], dids: ['did:web:pia', DAN] },
        expect.objectContaining({
          followed: { uris: [PIA], dids: [DAN] },
          except: expect.arrayContaining([ALICE, 'did:web:pia', PIA])
        })
      );
      expect(answer.people).toMatchObject([
        {
          account: { uri: null, did: DAN },
          unseen: true,
          items: [
            { id: one.id, uri: one.uri, author: DAN, media: { url: `https://media.example/${DAN}` }, seconds: null }
          ]
        }
      ]);
      expect(JSON.stringify(answer)).not.toContain('pds.example');
      // They blocked the account since, or that can't be checked now.
      answers['atproto.block-enforcement.relationships'] = { [DAN]: { blocking: false, blockedBy: true } };
      expect((await run('list')).people).toEqual([]);
      answers['atproto.block-enforcement.relationships'] = () => Promise.reject(new Error('down'));
      expect((await run('list')).people).toEqual([]);
    });

    test('a block on ATProto hides someone’s fediverse stories too, when the bell knows both identities', async () => {
      const blocks = jest.fn(({ dids }: any) => ({ [dids[0]]: { blockedBy: true } }));
      const { run, store } = api({
        'atproto.block-enforcement.relationships': blocks,
        'triplestore.query': [{ followed: { value: PIA } }],
        'notifications.storyPeople': { bells: [{ uri: PIA, did: DAN }], close: [], followedDids: [] }
      });
      const theirs = { ...kept({ author: PIA, uri: 'https://pixel.example/s/1' }), id: newTid() };
      store.liveOf.mockImplementation(async (of: any) => (of.uris.includes(PIA) ? [theirs] : []));
      expect((await run('list')).people).toEqual([]);
      expect(blocks).toHaveBeenCalledWith(expect.objectContaining({ dids: [DAN] }));
    });

    test('a profile: a fediverse story for followers only, an ATProto one for anyone, unless blocked', async () => {
      const answers: Record<string, any> = {
        'triplestore.query': false,
        'activitypub.block-enforcement.isBlocked': false,
        'atproto.block-enforcement.relationship': {}
      };
      const { run, store, outside, service } = api(answers);
      outside.refresh = jest.fn(async () => undefined);
      store.liveOf.mockImplementation(async (of: any) =>
        of.dids.includes(DAN) || of.uris.includes(PIA) ? [dans()] : []
      );
      expect(await run('ofAccount', { uri: PIA })).toMatchObject({ account: null });
      answers['triplestore.query'] = true;
      expect(await run('ofAccount', { uri: PIA })).toMatchObject({ unseen: true });
      expect(outside.refresh).not.toHaveBeenCalled();
      expect(await run('ofAccount', { did: DAN })).toMatchObject({ account: { did: DAN }, items: [{ unseen: true }] });
      expect(outside.refresh).toHaveBeenCalledWith(DAN);
      answers['atproto.block-enforcement.relationship'] = { blockedBy: true };
      expect(await run('ofAccount', { did: DAN })).toMatchObject({ account: null });
      // Somebody here is never looked for elsewhere.
      await run('ofAccount', { did: ALICE_DID });
      expect(outside.refresh).toHaveBeenCalledTimes(2);
      expect(store.liveOf).toHaveBeenLastCalledWith({ uris: [ALICE], dids: [] }, undefined);
      await run('seen', { author: DAN, to: ago(1) });
      expect(service.store.markSeen).toHaveBeenCalledWith(ALICE, DAN, expect.any(String));
      await expect(run('seen', { author: 'dan', to: ago(1) })).rejects.toMatchObject({ code: 400 });
    });

    test('an account can delete here what it posted with another app, every record of it', async () => {
      const { run, store, service } = api();
      const uris = ['so.sprk.story.post/a', 'blue.flashes.story.post/b'].map(path => `at://${ALICE_DID}/${path}`);
      store.sameAs.mockResolvedValueOnce(uris.map(uri => ({ ...kept({ author: ALICE_DID, uri }), author: ALICE })));
      expect(await run('remove', { id: newTid() })).toEqual({});
      expect(service.repo.remove.mock.calls.map(([, ...record]: unknown[]) => record)).toEqual([
        ['so.sprk.story.post', 'a'],
        ['blue.flashes.story.post', 'b']
      ]);
      expect(store.remove.mock.calls).toEqual(uris.map(uri => [ALICE, uri]));
    });

    test('only the sidecar’s route reaches what takes them in, and the server says it takes stories', async () => {
      const { run, store, service } = api();
      await expect(run('receive', { stories: [sent()] })).rejects.toMatchObject({ code: 404 });
      await run('receive', { stories: [sent()] }, { internalStoriesCaller: true });
      expect(store.put).toHaveBeenCalledTimes(1);
      const id = `${BASE}/api/stories-activitypub/server`;
      expect(service.serverUrl()).toBe(id);
      expect(await run('server')).toMatchObject({
        id,
        type: 'Application',
        inbox: `${BASE}/inbox`,
        implements: [{ href: 'https://pixelfed.org/ns#Story' }]
      });
    });
  });
});

test('likes, reposts, replies and mentions of people elsewhere count for how close they are', async () => {
  const ties: any[] = [];
  const service: any = {
    settings: { baseUrl: BASE },
    logger: { warn: jest.fn(), debug: jest.fn() }
  };
  const methods = InternalBridgeCanonicalNotificationApiService.methods;
  for (const [name, method] of Object.entries<any>(methods)) service[name] = method.bind(service);
  const ctx = {
    call: jest.fn(async (action: string, params: any) => {
      if (action === 'notifications.countTies') ties.push(params);
      if (action === 'internal-identity-projection.getByDid')
        return params.atprotoDid === ALICE_DID ? { webId: ALICE } : null;
      if (action === 'ldp.resource.get') return { attributedTo: PIA };
      if (action === 'auth.account.findByWebId') return { webId: params.webId };
      return params?.webId === ALICE || params?.actorUri === ALICE ? { webId: ALICE, id: ALICE } : null;
    })
  };
  const count = async (kind: string, params: any) => {
    ties.length = 0;
    await service.countTies(ctx, { actor: { did: ALICE_DID }, ...params }, 'intent-1', kind);
    expect(ties.every(({ intentId }) => intentId === 'intent-1')).toBe(true);
    return ties.flatMap(({ account, ties: some }) => some.map((tie: any) => [account, tie.person, tie.kind]));
  };
  expect(await count('ReactionAdd', { object: { atUri: `at://${DAN}/app.bsky.feed.post/1` } })).toEqual([
    [ALICE, DAN, 'favourite']
  ]);
  expect(await count('ShareAdd', { object: { activityPubObjectId: 'https://pixel.example/p/1' } })).toEqual([
    [ALICE, PIA, 'reblog']
  ]);
  expect(
    await count('PostCreate', {
      inReplyTo: { atUri: `at://${DAN}/app.bsky.feed.post/1` },
      mentions: [DAN, PIA, ALICE_DID, `${BASE}/bob`]
    })
  ).toEqual([
    [ALICE, DAN, 'reply'],
    [ALICE, PIA, 'mention']
  ]);
  // What others do doesn't count.
  expect(
    await count('ReactionAdd', { actor: { did: DAN }, object: { atUri: `at://${ALICE_DID}/app.bsky.feed.post/1` } })
  ).toEqual([]);
});

test('an interaction that is delivered again counts once', async () => {
  const seen = new Set<string>();
  const service: any = {
    isLocalActor: (uri: string) => uri.startsWith(`${BASE}/`),
    store: { recordIntent: jest.fn(async (id: string) => ({ duplicate: seen.has(id) || !seen.add(id) })) },
    tiesStore: { add: jest.fn(async () => undefined) }
  };
  const params = { intentId: 'intent-1', account: ALICE, ties: [{ person: DAN, kind: 'favourite' }] };
  for (let time = 0; time < 2; time += 1)
    await NotificationsService.actions.countTies.handler.call(service, { params });
  expect(service.tiesStore.add.mock.calls).toEqual([[ALICE, DAN, 'favourite']]);
});

const PG_URL = process.env.NOTIFICATIONS_TEST_PG_URL;
const describePg = PG_URL ? describe : describe.skip;

describePg('the store (Postgres)', () => {
  let pool: PoolLike & { end: () => Promise<void> };
  let store: StoreClass;
  beforeAll(async () => {
    const { Pool } = require('pg');
    pool = new Pool({ connectionString: PG_URL, max: 2 });
    await pool.query('DROP TABLE IF EXISTS pod_outside_stories');
    store = new OutsideStoriesStore(pool);
    await store.ensureSchema();
  });
  afterAll(async () => {
    await pool?.end();
  });
  beforeEach(async () => {
    await pool.query('DELETE FROM pod_outside_stories');
  });
  const live = async (...args: Parameters<typeof store.liveOf>) => (await store.liveOf(...args)).map(({ uri }) => uri);
  const dan = { uris: [], dids: [DAN] };

  test('one that comes again keeps its id, and another author can’t take its place', async () => {
    const one = kept();
    await store.put([one, one]);
    const [first] = await store.liveOf(dan);
    await store.put([{ ...one, alt: 'Better' }]);
    expect(await store.liveOf(dan)).toEqual([{ ...one, alt: 'Better', id: first!.id }]);
    await store.put([{ ...one, author: PIA, did: null, alt: 'Mine' }]);
    expect(await store.liveOf({ uris: [PIA], dids: [] })).toEqual([]);
    expect(await store.liveOf(dan)).toMatchObject([{ alt: 'Better' }]);
  });

  test('over means gone; so does what its own server no longer has, unless it only just came', async () => {
    const [old, fresh, over] = [kept(), kept({ createdAt: ago(1) }), kept({ expiresAt: ago(1) })];
    await store.put([old, fresh, over]);
    expect(await live(dan)).toEqual([old.uri, fresh.uri]);
    expect(await store.prune()).toEqual([over.media]);
    await pool.query(`UPDATE pod_outside_stories SET received_at = now() - interval '5 minutes' WHERE uri = $1`, [
      old.uri
    ]);
    const found = kept({ createdAt: ago(9) });
    expect(await store.replace(DAN, [found])).toEqual([old.media]);
    expect(await live(dan)).toEqual([found.uri, fresh.uri]);
    expect(await store.remove(PIA, found.uri)).toEqual([]);
    expect(await store.remove(DAN, found.uri)).toEqual([found.media]);
    await store.remove(DAN);
    expect(await live(dan)).toEqual([]);
  });

  test('an account’s own from another app is found by either identity, with its other records', async () => {
    const own = (path: string, over = {}) => ({
      ...kept({ author: ALICE_DID, uri: `at://${ALICE_DID}/${path}`, ...over }),
      author: ALICE
    });
    const stories = [own('so.sprk.story.post/a'), own('blue.flashes.story.post/b'), own('so.sprk.story.post/c')];
    await store.put(stories);
    expect(await live({ uris: [ALICE], dids: [] })).toHaveLength(3);
    const [first] = (await store.liveOf({ uris: [], dids: [ALICE_DID] })).filter(({ uri }) => uri.endsWith('/a'));
    expect((await store.sameAs(first!.id, ALICE)).map(({ uri }) => uri).sort()).toEqual([
      stories[1]!.uri,
      stories[0]!.uri
    ]);
    expect(await store.sameAs(first!.id, PIA)).toEqual([]);
  });

  test('the newest people are shown, only followed ones, nobody left out; and a hundred each at most', async () => {
    const pia = kept({ author: PIA, uri: 'https://pixel.example/s/1', createdAt: ago(1) });
    await store.put([kept(), pia]);
    const both = { uris: [PIA], dids: [DAN] };
    expect(await live(both, { people: 1 })).toEqual([pia.uri]);
    expect(await live(both, { followed: { uris: [], dids: [DAN] } })).toHaveLength(1);
    expect(await live(both, { except: [DAN] })).toEqual([pia.uri]);
    await store.put(Array.from({ length: 103 }, (_, index) => kept({ createdAt: ago(200 - index) })));
    expect(await live(dan)).toHaveLength(100);
  });
});
