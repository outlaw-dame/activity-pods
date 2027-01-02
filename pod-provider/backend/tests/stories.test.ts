/**
 * Stories: their form on each network, posting one, who sees it, and taking it down everywhere.
 *
 * The store tests need Postgres: set NOTIFICATIONS_TEST_PG_URL (a throwaway database). Without it they are skipped.
 */
import type { AtBlob, Story } from '../lib/stories.mts';
import type { PoolLike } from '../utils/notifications-store.mts';
import type { People, StoryRow, StoriesStore as StoriesStoreClass } from '../utils/stories-store.mts';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

jest.mock('../utils/activitypub-delivery-planner.mts', () => ({
  buildDeliveryPlanV1: jest.fn(async (_ctx, { activity, remoteRecipientUris }) => ({ activity, remoteRecipientUris })),
  resolveRemoteDeliveryTarget: jest.fn(async (_ctx, actorUri: string) => {
    const { host } = new URL(actorUri);
    if (host === 'gone.example') throw new Error('no answer');
    return { actorUri, inboxUrl: `${actorUri}/inbox`, sharedInboxUrl: `https://${host}/f/inbox`, targetDomain: host };
  })
}));

const {
  addActivity,
  checkStory,
  deleteActivity,
  fileUsedElsewhereQuery,
  fitsPixelfed,
  flashesRecord,
  jpegSize,
  newTid,
  pastStoriesQuery,
  sha256OfCid,
  sparkRecord,
  STORY_CONTEXT,
  storyObject,
  storyOfResource,
  storyResource,
  tappables,
  TID
} = require('../lib/stories.mts');
const { StoriesService } = require('../services/stories.service.mts');
const { rangeOf } = require('../utils/file-parts.mts');
const { StoryObjectsService } = require('../services/story-objects.service.mts');
const { StoriesStore } = require('../utils/stories-store.mts');
const { StoryRepo } = require('../utils/story-atproto.mts');
const { storyServerActor, StoryServers } = require('../utils/story-servers.mts');

const BASE = 'https://pod.example';
const ALICE = `${BASE}/alice`;
const BOB = `${BASE}/bob`;
const FILE = `${ALICE}/data/semapps/file/beach.jpg`;
const CID = 'bafkreibm6jg3ux5qumhcn2b3flc3tyu6dmlb4xa7u5bf44yegnrjhc4yeq';
const SHA = '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824';
const CDN = `https://cdn.example/${SHA}.jpg`;

const blob = (over: Partial<AtBlob> = {}): AtBlob => ({
  $type: 'blob',
  ref: { $link: CID },
  mimeType: 'image/jpeg',
  size: 400_000,
  ...over
});

function story(over: Partial<Story> = {}): Story {
  const id = over.id ?? newTid();
  const now = Date.now();
  return {
    id,
    uri: `${ALICE}/data/stories/${id}`,
    author: ALICE,
    type: 'image',
    file: FILE,
    alt: 'Waves on a beach',
    text: 'Low tide #Beach https://tides.example/today',
    warning: null,
    seconds: 5,
    width: 1080,
    height: 1920,
    createdAt: new Date(now).toISOString(),
    expiresAt: new Date(now + 86_400_000).toISOString(),
    ...over
  };
}

/** The start of a JPEG: an application segment, then a frame header with this size. */
function jpeg(width: number, height: number): Buffer {
  const frame = Buffer.from([0xff, 0xc2, 0, 17, 8, 0, 0, 0, 0, 3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
  frame.writeUInt16BE(height, 5);
  frame.writeUInt16BE(width, 7);
  return Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0, 6, 1, 2, 3, 4]), frame, Buffer.from([0xff, 0xd9])]);
}

describe('what a story may hold', () => {
  const picture = { type: 'image', alt: 'Waves' };

  test('a picture needs alt text, and gets the size and time every app expects', () => {
    expect(checkStory(picture)).toEqual({
      ok: true,
      value: { type: 'image', alt: 'Waves', text: '', warning: null, seconds: 5, width: 1080, height: 1920 }
    });
    expect(checkStory({ type: 'image', alt: '  ' }).ok).toBe(false);
    expect(checkStory({ ...picture, text: 'a'.repeat(501) }).ok).toBe(false);
    expect(checkStory({ ...picture, text: '👩‍🚀'.repeat(10) }).ok).toBe(true);
    expect(checkStory({ ...picture, warning: 'spoiler' }).ok).toBe(false);
    expect(checkStory({ ...picture, warning: 'nudity' }).value.warning).toBe('nudity');
    expect(checkStory({ type: 'audio', alt: 'Waves' }).ok).toBe(false);
  });

  test('a video is at most 60 seconds', () => {
    const video = { type: 'video', alt: 'Waves', seconds: 59.4, width: 1080, height: 1920 };
    expect(checkStory(video).value.seconds).toBe(60);
    expect(checkStory({ ...video, seconds: 60.5 }).ok).toBe(false);
    expect(checkStory({ ...video, seconds: undefined }).ok).toBe(false);
    expect(checkStory({ ...video, width: 0 }).ok).toBe(false);
  });

  test('a JPEG’s size is read from its frame header', () => {
    expect(jpegSize(jpeg(1080, 1920))).toEqual({ width: 1080, height: 1920 });
    expect(jpegSize(Buffer.from('\x89PNG not a jpeg at all', 'latin1'))).toBeNull();
    expect(jpegSize(jpeg(1080, 1920).subarray(0, 14))).toBeNull();
  });

  test('ids sort by time and are ATProto record keys', () => {
    const first = newTid(1_800_000_000_000);
    const later = newTid(1_800_000_000_001);
    expect(first).toMatch(TID);
    expect(later > first).toBe(true);
  });

  test('a blob’s CID gives the hash its public address is made of', () => {
    expect(sha256OfCid(CID)).toBe(SHA);
    expect(sha256OfCid('bafyreib2rxk3rybk3aobmv5cjuql3bm2twh4jo5uxgf5kpqcsgz7soitae')).toBeNull();
    expect(sha256OfCid('../../etc')).toBeNull();
  });

  test('hashtags, links and fediverse mentions in the words can be tapped, once each', () => {
    expect(
      tappables('Hey #Beach, @maya@pixel.example (https://a.example/x). #123 a#b #beach mail@x.example @maya')
    ).toEqual([
      { type: 'hashtag', content: '#Beach' },
      { type: 'mention', content: 'maya@pixel.example' },
      { type: 'url', content: 'https://a.example/x' }
    ]);
  });
});

describe('its form on each network', () => {
  test('Spark: the picture with its words in the alt text, and a warning as a self-label', () => {
    const one = story({ warning: 'nudity' });
    expect(sparkRecord(one, blob())).toEqual({
      $type: 'so.sprk.story.post',
      media: {
        $type: 'so.sprk.media.image',
        image: blob(),
        alt: `Waves on a beach\n${one.text}`,
        aspectRatio: { width: 1080, height: 1920 }
      },
      labels: { $type: 'com.atproto.label.defs#selfLabels', values: [{ val: 'nudity' }] },
      createdAt: one.createdAt
    });
    const video = sparkRecord(story({ type: 'video' }), blob({ mimeType: 'video/mp4' }));
    expect(video.media).toMatchObject({ $type: 'so.sprk.media.video', video: { mimeType: 'video/mp4' } });
    // A text card's alt text is its words: they aren't said twice.
    expect(sparkRecord(story({ alt: 'Hello', text: 'Hello' }), blob()).media).toMatchObject({ alt: 'Hello' });
  });

  test('Flashes: what can be tapped, and nothing its format can’t hold', () => {
    const record = flashesRecord(story({ text: 'Été #Plage https://a.example/x @maya@pixel.example' }), blob());
    expect(record).toMatchObject({
      $type: 'blue.flashes.story.post',
      image: blob(),
      text: '#Plage https://a.example/x',
      expiresInMinutes: 1440
    });
    expect(record.facets.map((facet: { index: unknown }) => facet.index)).toEqual([
      { byteStart: 0, byteEnd: 6 },
      { byteStart: 7, byteEnd: 26 }
    ]);
    expect(flashesRecord(story({ text: '' }), blob())).not.toHaveProperty('text');
    expect(flashesRecord(story({ warning: 'sexual' }), blob())).toBeNull();
    expect(flashesRecord(story({ type: 'video' }), blob())).toBeNull();
  });

  test('Pixelfed: a notice with a bearcap, the story behind it, and its Delete', () => {
    const one = story();
    expect(addActivity(one, `${BASE}/api/stories-activitypub/${one.id}`, 'k'.repeat(43))).toMatchObject({
      id: `${one.uri}#add`,
      type: 'Add',
      actor: ALICE,
      to: [`${ALICE}/followers`],
      object: {
        id: one.uri,
        type: 'Story',
        object: `bear:?t=${'k'.repeat(43)}&u=${BASE}/api/stories-activitypub/${one.id}`
      }
    });
    // What Pixelfed's StoryValidator and StoryFetch require.
    const object = storyObject(one, { url: CDN, mimeType: 'image/jpeg' });
    expect(object).toMatchObject({
      type: 'Story',
      attributedTo: ALICE,
      published: one.createdAt,
      expiresAt: one.expiresAt,
      duration: 5,
      can_reply: false,
      can_react: false,
      attachment: { type: 'Image', url: CDN, mediaType: 'image/jpeg' },
      overlays: [
        { type: 'hashtag', content: '#Beach' },
        { type: 'url', content: 'https://tides.example/today' }
      ]
    });
    expect(deleteActivity(one)).toMatchObject({ type: 'Delete', object: { id: one.uri, type: 'Story' } });
    expect(fitsPixelfed(one, blob())).toBe(true);
    expect(fitsPixelfed(story({ warning: 'nudity' }), blob())).toBe(false);
    expect(fitsPixelfed(one, blob({ size: 16_000_000 }))).toBe(false);
  });

  test('the author’s copy reads back as the same story', () => {
    const one = story({ warning: 'graphic-media' });
    const { '@context': context, ...resource } = storyResource(one);
    expect(context).toBe(STORY_CONTEXT);
    expect(storyOfResource({ id: one.uri, ...resource, seconds: '5' }, ALICE)).toEqual(one);
    expect(storyOfResource({ id: `${ALICE}/data/notes/1`, ...resource }, ALICE)).toBeNull();
    expect(pastStoriesQuery(`${ALICE}/data/stories/`, one.createdAt, 20)).toContain('LIMIT 21');
    expect(fileUsedElsewhereQuery(FILE, one.uri)).toContain(`?predicate <${FILE}>`);
  });

  test('the author’s copy can only be written through the Stories API', () => {
    const ctx = { params: { webId: ALICE }, meta: { webId: ALICE }, call: jest.fn() };
    expect(() => StoryObjectsService.actions.post.handler(ctx)).toThrow(/api\/stories/);
    expect(StoryObjectsService.settings).toMatchObject({ permissions: {}, newResourcesPermissions: {} });
  });
});

describe('which fediverse servers get a story', () => {
  const answer = (body: unknown) => ({ ok: true, status: 200, statusText: 'OK', body, isText: false, headers: {} });
  const nodeinfo = (host: string, name: string) => ({
    [`https://${host}/.well-known/nodeinfo`]: {
      links: [
        { rel: 'http://nodeinfo.diaspora.software/ns/schema/2.0', href: `https://${host}/nodeinfo/2.0` },
        { rel: 'https://www.w3.org/ns/activitystreams#Application', href: `https://${host}/actor` }
      ]
    },
    [`https://${host}/nodeinfo/2.0`]: { software: { name } }
  });

  test('Pixelfed’s and those that say they take stories, each for itself, asked once', async () => {
    const says = (host: string) => storyServerActor(`https://${host}/actor`, `https://${host}/inbox`);
    const pages: Record<string, unknown> = {
      ...nodeinfo('pixel.example', 'Pixelfed'),
      ...nodeinfo('masto.example', 'mastodon'),
      'https://masto.example/actor': { ...says('masto.example'), implements: { href: 'https://example.org/other' } },
      ...nodeinfo('otherpod.example', 'activitypods'),
      'https://otherpod.example/actor': says('otherpod.example'),
      ...nodeinfo('copy.example', 'activitypods'),
      'https://copy.example/actor': says('otherpod.example'),
      'https://liar.example/.well-known/nodeinfo': {
        links: [{ rel: 'http://nodeinfo.diaspora.software/ns/schema/2.0', href: 'https://pixel.example/nodeinfo/2.0' }]
      }
    };
    const fetchPage = jest.fn(async ({ url }: { url: string }) =>
      pages[url] ? answer(pages[url]) : { ok: false, status: 404, statusText: 'Not Found', unavailable: false }
    );
    const servers = new StoryServers(fetchPage);
    const hosts = [
      'pixel.example',
      'masto.example',
      'otherpod.example',
      'copy.example',
      'liar.example',
      'gone.example'
    ];
    const showing = async () => [...(await servers.among(hosts))].sort();
    expect(await showing()).toEqual(['otherpod.example', 'pixel.example']);
    const asked = fetchPage.mock.calls.length;
    expect(await showing()).toEqual(['otherpod.example', 'pixel.example']);
    expect(fetchPage).toHaveBeenCalledTimes(asked);
  });
});

describe('the story’s records on ATProto', () => {
  const realFetch = global.fetch;
  afterEach(() => {
    global.fetch = realFetch;
  });
  const respond = (status: number, body: unknown) => {
    const fetchMock = jest.fn(async () => new Response(JSON.stringify(body), { status }));
    global.fetch = fetchMock as unknown as typeof fetch;
    return fetchMock;
  };
  const session = { did: 'did:plc:abc', accessJwt: 'jwt' };
  const repo = new StoryRepo('http://sidecar:8080', 'secret');

  test('a refusal says why, and an outage can be tried again', async () => {
    respond(400, { error: 'InvalidRequest', message: "This story contains a word this server doesn't allow" });
    await expect(repo.put(session, 'so.sprk.story.post', 'x', {})).rejects.toMatchObject({
      code: 422,
      message: expect.stringContaining("doesn't allow")
    });
    respond(503, {});
    await expect(repo.put(session, 'so.sprk.story.post', 'x', {})).rejects.toMatchObject({ code: 503 });
  });

  test('deleting is done when the record is already gone, not when the server only failed', async () => {
    respond(404, { error: 'RecordNotFound' });
    await expect(repo.remove(session, 'so.sprk.story.post', 'x')).resolves.toBeUndefined();
    respond(502, { error: 'UpstreamFailure' });
    await expect(repo.remove(session, 'so.sprk.story.post', 'x')).rejects.toMatchObject({ code: 503 });
  });

  test('an account without an ATProto identity has no session; a missing route is an outage', async () => {
    respond(404, { error: 'ATProto identity binding not found' });
    await expect(repo.session(ALICE)).resolves.toBeNull();
    respond(404, { error: 'Not Found', message: 'Route POST not found' });
    await expect(repo.session(ALICE)).rejects.toMatchObject({ code: 503 });
  });
});

describe('the Stories API', () => {
  let uploads: string;
  beforeAll(() => {
    uploads = fs.mkdtempSync(path.join(os.tmpdir(), 'stories-'));
    fs.writeFileSync(path.join(uploads, 'beach.jpg'), jpeg(1080, 1920));
    fs.writeFileSync(path.join(uploads, 'wide.jpg'), jpeg(1920, 1080));
  });
  afterAll(() => fs.rmSync(uploads, { recursive: true, force: true }));

  const setup = ({
    answers = {},
    liveOf = {}
  }: { answers?: Record<string, any>; liveOf?: Record<string, any> } = {}) => {
    const calls: { action: string; params: any }[] = [];
    const defaults: Record<string, any> = {
      'stories.objects.getContainerUri': `${ALICE}/data/stories/`,
      'solid-storage.getUrl': `${ALICE}/data`,
      'ldp.container.exist': true,
      'ldp.resource.get': ({ resourceUri }: { resourceUri: string }) => ({
        'semapps:localPath': path.join(uploads, path.basename(resourceUri)),
        'semapps:mimeType': 'image/jpeg'
      }),
      'triplestore.query': ({ query }: { query: string }) => (query.includes('ASK') ? false : [])
    };
    const call = jest.fn(async (action: string, params: any) => {
      calls.push({ action, params });
      const given = action in answers ? answers[action] : defaults[action];
      return typeof given === 'function' ? given(params) : given;
    });
    const service: any = {
      settings: {
        ...StoriesService.settings,
        baseUrl: BASE,
        uploadsRoot: uploads,
        externalDelivery: true,
        pipeline: '',
        pipelineToken: ''
      },
      broker: { call },
      logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn() },
      repo: {
        session: jest.fn(async () => ({ did: 'did:plc:abc', accessJwt: 'jwt' })),
        uploadPicture: jest.fn(async () => blob()),
        prepareVideo: jest.fn(async () => blob({ mimeType: 'video/mp4' })),
        put: jest.fn(async () => undefined),
        remove: jest.fn(async () => undefined)
      },
      servers: { among: jest.fn(async (hosts: string[]) => new Set(hosts.filter(host => host !== 'masto.example'))) },
      store: {
        count: jest.fn(async () => 0),
        begin: jest.fn(async () => true),
        ofFile: jest.fn(async () => null),
        publish: jest.fn(async () => true),
        sending: jest.fn(async () => true),
        sent: jest.fn(async () => true),
        end: jest.fn(async () => true),
        takeBack: jest.fn(async () => undefined),
        endAll: jest.fn(async () => undefined),
        retry: jest.fn(async () => undefined),
        remove: jest.fn(async () => undefined),
        live: jest.fn(async () => null),
        liveOf: jest.fn(
          async (of: People, { followed, except = [] }: { followed?: People; except?: string[] } = {}) => {
            const isIn = (people: People, one: any) =>
              people.uris.includes(one.author) || people.dids.includes(one.did);
            return Object.values(liveOf)
              .flat()
              .filter(({ story: one }) => isIn(of, one) && (!followed || isIn(followed, one)))
              .filter(({ story: one }) => !except.includes(one.author) && !except.includes(one.did));
          }
        ),
        seen: jest.fn(async () => new Map()),
        markSeen: jest.fn(async () => undefined)
      }
    };
    for (const [name, method] of Object.entries<any>(StoriesService.methods)) service[name] = method.bind(service);
    service.tick = jest.fn(async () => undefined);
    const run = (action: string, params: any = {}, meta: any = { webId: ALICE }) => {
      const ctx = { params, meta, call };
      return { ctx, answer: StoriesService.actions[action].handler.call(service, ctx) as Promise<any> };
    };
    return { service, calls, run };
  };
  const row = (over: Partial<StoryRow> = {}): StoryRow => ({
    story: story(),
    state: 'live',
    key: 'k'.repeat(43),
    blob: blob(),
    mediaUrl: CDN,
    targets: null,
    keepCopy: true,
    attempts: 1,
    ...over
  });

  test('posting keeps a private copy, writes the record and answers without the file’s address', async () => {
    const { service, calls, run } = setup();
    const { ctx, answer } = run('post', { type: 'image', media: FILE, alt: 'Waves', text: 'Low tide' });
    const posted = await answer;
    expect(ctx.meta.$statusCode).toBe(201);
    expect(posted).toMatchObject({ author: ALICE, type: 'image', alt: 'Waves', text: 'Low tide' });
    expect(JSON.stringify(posted)).not.toContain(FILE);
    expect(new Date(posted.expiresAt).getTime() - new Date(posted.createdAt).getTime()).toBe(86_400_000);
    const copy = calls.find(({ action }) => action === 'ldp.container.post')!.params;
    expect(copy).toMatchObject({ webId: 'system', forcedResourceUri: posted.uri, resource: { file: FILE } });
    expect(service.repo.put).toHaveBeenCalledWith(
      expect.anything(),
      'so.sprk.story.post',
      posted.id,
      expect.anything()
    );
    expect(service.store.publish).toHaveBeenCalledWith(posted.id, blob(), null);
  });

  test('the same file sent again gets the story that is up, also while the first is still being posted', async () => {
    const live = { story: story(), mediaUrl: CDN, mimeType: 'image/jpeg' };
    const again = { type: 'image', media: FILE, alt: 'Waves' };
    const { service, run } = setup();
    service.store.ofFile.mockResolvedValueOnce('posting').mockResolvedValueOnce(live);
    expect((await run('post', again).answer).id).toBe(live.story.id);
    expect(service.store.begin).not.toHaveBeenCalled();
    // Both looked before either was there: only one of them posts.
    service.store.begin.mockResolvedValueOnce(false);
    service.store.ofFile.mockResolvedValueOnce(null).mockResolvedValueOnce(live);
    expect((await run('post', again).answer).id).toBe(live.story.id);
    expect(service.repo.put).not.toHaveBeenCalled();
  });

  test('a picture of another size, another account’s file and an app without the right are refused first', async () => {
    const { service, run } = setup({
      answers: { 'app-registrations.isRegistered': true, 'access-authorizations.getSpecialRights': [] }
    });
    const wide = { type: 'image', alt: 'x', media: FILE.replace('beach', 'wide') };
    await expect(run('post', wide).answer).rejects.toMatchObject({ code: 400 });
    await expect(run('post', { ...wide, media: `${BOB}/data/semapps/file/beach.jpg` }).answer).rejects.toMatchObject({
      code: 403
    });
    const app = { webId: 'https://app.example/app', impersonatedUser: ALICE };
    await expect(run('post', { ...wide, media: FILE }, app).answer).rejects.toMatchObject({ code: 403 });
    expect(service.store.begin).not.toHaveBeenCalled();
  });

  test('a story the server refuses is taken back, and the app keeps its file', async () => {
    const { service, calls, run } = setup();
    service.repo.put.mockRejectedValueOnce(Object.assign(new Error('not allowed'), { code: 422 }));
    await expect(run('post', { type: 'image', media: FILE, alt: 'x' }).answer).rejects.toMatchObject({ code: 422 });
    expect(service.store.takeBack).toHaveBeenCalledWith(expect.objectContaining({ author: ALICE }), expect.any(String));
    expect(service.store.publish).not.toHaveBeenCalled();
    const failed = row({ state: 'ending', blob: null, keepCopy: false });
    await service.work(failed);
    const deleted = calls
      .filter(({ action }) => action === 'ldp.resource.delete')
      .map(({ params }) => params.resourceUri);
    expect(deleted).toEqual([failed.story.uri]);
  });

  test('a story taken down while it is being posted leaves nothing behind', async () => {
    const { service, run } = setup();
    service.store.publish.mockResolvedValueOnce(false);
    await expect(run('post', { type: 'image', media: FILE, alt: 'x' }).answer).rejects.toMatchObject({ code: 404 });
    expect(service.store.takeBack).toHaveBeenCalledTimes(1);
  });

  test('the row: people whose bell is on and close ones, the newest first, without muted ones; what was opened is seen', async () => {
    const carol = `${BASE}/carol`;
    const muted = `${BASE}/muted`;
    const dave = `${BASE}/dave`;
    const erin = `${BASE}/erin`;
    const at = (author: string, minutes: number) => ({
      story: story({
        author,
        did: `did:web:${author.split('/').at(-1)}`,
        createdAt: new Date(Date.now() - minutes * 60_000).toISOString()
      }),
      mediaUrl: CDN,
      mimeType: 'image/jpeg'
    });
    const { service, run } = setup({
      answers: {
        'triplestore.query': [ALICE, BOB, muted, dave].map(value => ({ followed: { value } })),
        // Carol is followed on Bluesky, and her bell was turned on there. Erin's bell stayed after an unfollow.
        'notifications.storyPeople': {
          bells: [
            { uri: null, did: 'did:web:carol' },
            { uri: muted, did: null },
            { uri: erin, did: null }
          ],
          close: [BOB],
          followedDids: ['did:web:carol']
        },
        'user-settings-api.notificationExclusions': { actorUris: [], dids: ['did:web:muted'] },
        'atproto.block-enforcement.relationships': ({ dids }: any) =>
          Object.fromEntries(dids.map((did: string) => [did, { blocking: false, blockedBy: false }]))
      },
      liveOf: {
        [ALICE]: [at(ALICE, 1)],
        [BOB]: [at(BOB, 50), at(BOB, 30)],
        [carol]: [at(carol, 5)],
        [muted]: [at(muted, 2)],
        [dave]: [at(dave, 3)],
        [erin]: [at(erin, 4)]
      }
    });
    service.store.seen.mockResolvedValueOnce(new Map([[BOB, Date.now() - 40 * 60_000]]));
    const answer = await run('list').answer;
    expect(answer.own).toHaveLength(1);
    expect(answer.people.map((person: any) => person.account.uri)).toEqual([carol, BOB]);
    expect(answer.people[1].items.map((item: any) => item.unseen)).toEqual([false, true]);
    expect(JSON.stringify(answer)).not.toContain(FILE);
    // The setting that shows everyone followed.
    const all = await run('list', { people: 'following' }).answer;
    expect(all.people.map((person: any) => person.account.uri)).toEqual([dave, carol, BOB]);
    await expect(run('list', { people: 'x' }).answer).rejects.toMatchObject({ code: 400 });
  });

  test('anyone’s stories are on their profile, by either address, unless one blocked the other', async () => {
    const live = { story: story({ author: BOB, did: 'did:web:bob' }), mediaUrl: CDN, mimeType: 'image/jpeg' };
    const answers: Record<string, any> = {
      'identitybindings.getByCanonicalAccountId': { atprotoDid: 'did:web:alice' },
      'activitypub.block-enforcement.isBlocked': false,
      'atproto.block-enforcement.relationship': { blocking: false, blockedBy: false }
    };
    const { service, run } = setup({ answers, liveOf: { [BOB]: [live] } });
    for (const who of [{ uri: BOB }, { did: 'did:web:bob' }]) {
      expect(await run('ofAccount', who).answer).toMatchObject({
        account: { uri: BOB, did: 'did:web:bob' },
        unseen: true,
        items: [{ id: live.story.id, unseen: true }]
      });
    }
    // One's own is never new.
    expect(await run('ofAccount', { uri: BOB }, { webId: BOB }).answer).toMatchObject({ unseen: false });
    const none = { account: null, unseen: false, items: [] };
    expect(await run('ofAccount', { uri: `${BASE}/carol` }).answer).toEqual(none);
    answers['activitypub.block-enforcement.isBlocked'] = ({ ownerUri }: any) => ownerUri === BOB;
    expect(await run('ofAccount', { uri: BOB }).answer).toEqual(none);
    answers['activitypub.block-enforcement.isBlocked'] = false;
    answers['atproto.block-enforcement.relationship'] = ({ did }: any) => ({ blockedBy: did === 'did:web:bob' });
    expect(await run('ofAccount', { uri: BOB }).answer).toEqual(none);
    // Not knowing is not a no.
    answers['atproto.block-enforcement.relationship'] = () => Promise.reject(new Error('down'));
    await expect(run('ofAccount', { uri: BOB }).answer).rejects.toMatchObject({ code: 503 });
    await expect(run('ofAccount').answer).rejects.toMatchObject({ code: 400 });
    expect(service.logger.warn).toHaveBeenCalled();
  });

  test('after posting: Flashes’ record, and a notice to one follower on each Pixelfed server that answers', async () => {
    const followers = [
      'https://pixel.example/users/a',
      'https://pixel.example/users/b',
      'https://masto.example/users/c',
      'https://gone.example/users/d'
    ];
    const { service, calls } = setup({
      answers: { 'triplestore.query': followers.map(value => ({ follower: { value } })) }
    });
    const live = row();
    await service.work(live);
    expect(service.repo.put).toHaveBeenCalledWith(
      expect.anything(),
      'blue.flashes.story.post',
      live.story.id,
      expect.anything()
    );
    const { deliveryPlan } = calls.find(({ action }) => action === 'activitypub.outbox.enqueueDeliveryHandoff')!.params;
    expect(deliveryPlan.remoteRecipientUris).toEqual([followers[0]]);
    expect(deliveryPlan.activity.type).toBe('Add');
    expect(service.store.sent).toHaveBeenCalledWith(
      live.story.id,
      [expect.objectContaining({ targetDomain: 'pixel.example' })],
      CDN
    );
  });

  test('where SemApps delivers, the notices go through its own queue', async () => {
    const bob = 'https://pixel.example/users/a';
    const { service, calls } = setup({ answers: { 'triplestore.query': [{ follower: { value: bob } }] } });
    service.settings.externalDelivery = false;
    await service.work(row());
    await service.work(
      row({
        state: 'ending',
        targets: [{ actorUri: bob, inboxUrl: 'https://pixel.example/i', targetDomain: 'pixel.example' }]
      })
    );
    const sent = calls.filter(({ action }) => action.startsWith('activitypub.outbox.'));
    expect(sent.map(({ action }) => action)).toEqual([
      'activitypub.outbox.enqueueRemotePosts',
      'activitypub.outbox.enqueueRemotePosts'
    ]);
    expect(sent.map(({ params }) => params)).toEqual([
      { activity: expect.objectContaining({ type: 'Add', actor: ALICE }), recipientUris: [bob] },
      { activity: expect.objectContaining({ type: 'Delete', actor: ALICE }), recipientUris: [bob] }
    ]);
  });

  test('a story with a warning goes to neither Flashes nor Pixelfed', async () => {
    const { service, calls } = setup({
      answers: { 'triplestore.query': [{ follower: { value: 'https://pixel.example/users/a' } }] }
    });
    const live = row({ story: story({ warning: 'nudity' }) });
    await service.work(live);
    expect(service.repo.put).not.toHaveBeenCalled();
    expect(calls.some(({ action }) => action === 'activitypub.outbox.enqueueDeliveryHandoff')).toBe(false);
    expect(service.store.sent).toHaveBeenCalledWith(live.story.id, [], CDN);
  });

  test('when its time is up it comes down everywhere it went, and the author’s copy stays', async () => {
    const { service, calls } = setup();
    const target = {
      actorUri: 'https://pixel.example/users/a',
      inboxUrl: 'https://pixel.example/i',
      targetDomain: 'pixel.example'
    };
    const over = row({ state: 'ending', targets: [target] });
    await service.work(over);
    expect(service.repo.remove.mock.calls.map((args: unknown[]) => args[1])).toEqual([
      'so.sprk.story.post',
      'blue.flashes.story.post'
    ]);
    const { deliveryPlan } = calls.find(({ action }) => action === 'activitypub.outbox.enqueueDeliveryHandoff')!.params;
    expect(deliveryPlan.activity).toMatchObject({ type: 'Delete', object: { id: over.story.uri } });
    expect(calls.some(({ action }) => action === 'ldp.resource.delete')).toBe(false);
    expect(service.store.remove).toHaveBeenCalledWith(over.story.id, over.attempts);
  });

  test('a story taken down while its servers are being found goes to none of them', async () => {
    const { service, calls } = setup();
    service.storyServersOf = jest.fn(async () => [
      { actorUri: 'https://pixel.example/a', inboxUrl: 'https://pixel.example/i', targetDomain: 'pixel.example' }
    ]);
    service.deliver = jest.fn(async () => undefined);
    service.store.sending.mockResolvedValueOnce(false);
    await service.work(row());
    expect(service.deliver).not.toHaveBeenCalled();
    expect(service.repo.remove).toHaveBeenCalledWith(expect.anything(), 'blue.flashes.story.post', expect.any(String));
    expect(service.store.sent).toHaveBeenLastCalledWith(expect.any(String), [], CDN);
    // One that an earlier try can have reached is still told of the end.
    const reached = { actorUri: 'https://p.example/a', inboxUrl: 'https://p.example/i', targetDomain: 'p.example' };
    service.store.sending.mockResolvedValueOnce(false);
    await service.work(row({ targets: [reached] }));
    expect(service.deliver).not.toHaveBeenCalled();
    expect(service.store.sent).toHaveBeenLastCalledWith(expect.any(String), [reached], CDN);
    // Taken down in the moment it went out: the servers hear of that last.
    service.store.sent.mockResolvedValueOnce(false);
    await service.work(row());
    expect(service.deliver.mock.calls.map(([activity]: any[]) => activity.type)).toEqual(['Add', 'Delete']);
    expect(calls.some(({ action }) => action === 'ldp.resource.delete')).toBe(false);
  });

  test('a step that fails is tried again and nothing is forgotten', async () => {
    const { service } = setup();
    service.repo.remove.mockRejectedValueOnce(new Error('down'));
    const over = row({ state: 'ending', attempts: 3 });
    await service.work(over);
    expect(service.store.remove).not.toHaveBeenCalled();
    expect(service.store.retry).toHaveBeenCalledWith(over.story.id, 3);
  });

  test('deleting removes the file too, unless a post holds it', async () => {
    const { service, calls } = setup();
    const gone = row({ state: 'ending', keepCopy: false });
    const deleted = () =>
      calls.filter(({ action }) => action === 'ldp.resource.delete').map(({ params }) => params.resourceUri);
    await service.work(gone);
    expect(deleted()).toEqual([FILE, gone.story.uri]);
    const shared = setup({ answers: { 'triplestore.query': true } });
    await shared.service.work(gone);
    expect(
      shared.calls.filter(({ action }) => action === 'ldp.resource.delete').map(({ params }) => params.resourceUri)
    ).toEqual([gone.story.uri]);
  });

  test('a server gets the story with its key, and the same answer for a wrong key as for no story', async () => {
    const { service, run } = setup();
    const live = row();
    service.store.live.mockResolvedValue(live);
    const good = run('forServer', { id: live.story.id }, { storyKey: live.key });
    await expect(good.answer).resolves.toMatchObject({ id: live.story.uri, attachment: { url: CDN } });
    expect(good.ctx.meta.$responseType).toBe('application/activity+json');
    await expect(run('forServer', { id: live.story.id }, { storyKey: 'wrong' }).answer).rejects.toMatchObject({
      code: 404
    });
    await expect(run('forServer', { id: live.story.id }, {}).answer).rejects.toMatchObject({ code: 404 });
    service.store.live.mockResolvedValue(null);
    await expect(run('forServer', { id: live.story.id }, { storyKey: live.key }).answer).rejects.toMatchObject({
      code: 404
    });
  });

  test('a picture is served as a picture, whatever its upload said it was', async () => {
    const { service, run } = setup({
      answers: {
        'ldp.resource.get': { 'semapps:localPath': path.join(uploads, 'beach.jpg'), 'semapps:mimeType': 'text/html' }
      }
    });
    const live = row();
    service.store.live.mockResolvedValue(live);
    const { ctx, answer } = run('media', { id: live.story.id });
    const chunks: Buffer[] = [];
    for await (const chunk of await answer) chunks.push(chunk);
    expect(Buffer.concat(chunks)).toEqual(jpeg(1080, 1920));
    expect(ctx.meta.$responseType).toBe('image/jpeg');
  });

  test('an app that may post but not read what was posted gets no past stories', async () => {
    const { run } = setup({
      answers: {
        'app-registrations.isRegistered': true,
        'access-authorizations.getSpecialRights': ['apods:PostOutbox']
      }
    });
    const app = { webId: 'https://app.example/app', impersonatedUser: ALICE };
    await expect(run('past', {}, app).answer).rejects.toMatchObject({ code: 403 });
    await expect(run('past').answer).resolves.toEqual({ items: [], next: null });
  });

  test('deleting an account takes its stories down, and an ordinary Delete does not', async () => {
    const { service } = setup();
    const posted = StoriesService.events['activitypub.outbox.posted'].handler;
    await posted.call(service, {
      params: { activity: { type: 'Delete', actor: ALICE, object: `${ALICE}/data/notes/1` } }
    });
    expect(service.store.endAll).not.toHaveBeenCalled();
    await posted.call(service, { params: { activity: { type: 'Delete', actor: ALICE, object: ALICE } } });
    expect(service.store.endAll).toHaveBeenCalledWith(ALICE);
  });

  test('a player can ask for part of a video', () => {
    expect(rangeOf(undefined, 100)).toBeNull();
    expect(rangeOf('bytes=0-1', 100)).toEqual([0, 1]);
    expect(rangeOf('bytes=90-', 100)).toEqual([90, 99]);
    expect(rangeOf('bytes=-10', 100)).toEqual([90, 99]);
    expect(rangeOf('bytes=50-900', 100)).toEqual([50, 99]);
    expect(rangeOf('bytes=100-', 100)).toBe(false);
    expect(rangeOf('bytes=0-1,5-6', 100)).toBeNull();
  });
});

const PG_URL = process.env.NOTIFICATIONS_TEST_PG_URL;
const describePg = PG_URL ? describe : describe.skip;

describePg('the clock (Postgres)', () => {
  let pool: PoolLike & { end: () => Promise<void> };
  let store: StoriesStoreClass;
  beforeAll(async () => {
    const { Pool } = require('pg');
    pool = new Pool({ connectionString: PG_URL, max: 3 });
    await pool.query('DROP TABLE IF EXISTS pod_stories, pod_story_seen');
    store = new StoriesStore(pool);
    await store.ensureSchema();
  });
  afterAll(async () => {
    await pool?.end();
  });
  beforeEach(async () => {
    await pool.query('DELETE FROM pod_stories');
  });
  const claimed = async () =>
    (await store.claim(10)).map(row => ({ id: row.story.id, state: row.state, keep: row.keepCopy }));

  test('nobody sees a story before it is up; then it is sent once and waits for its end', async () => {
    const one = story({ did: 'did:web:alice' });
    await store.begin(one, 'key');
    expect(await claimed()).toEqual([]);
    expect(await store.liveOf({ uris: [ALICE], dids: [] })).toEqual([]);
    expect(await store.publish(one.id, blob(), null)).toBe(true);
    expect([...(await store.postedHere('did:web:alice', [one.id, newTid()]))]).toEqual([one.id]);
    expect((await store.postedHere('did:web:bob', [one.id])).size).toBe(0);
    const [row] = await store.claim(10);
    expect(row).toMatchObject({ story: one, state: 'live', blob: blob(), attempts: 1, targets: null });
    expect(await claimed()).toEqual([]);
    expect(await store.sending(one.id, [])).toBe(true);
    await store.sent(one.id, [], CDN);
    expect(await claimed()).toEqual([]);
    expect(await store.liveOf({ uris: [ALICE], dids: [] })).toEqual([
      { story: one, mediaUrl: CDN, mimeType: 'image/jpeg' }
    ]);
    // At rest, so taking it down starts at once.
    await store.end(one.id, ALICE, false);
    expect(await claimed()).toEqual([{ id: one.id, state: 'ending', keep: false }]);
  });

  test('after its day it is taken down with the copy kept; one whose posting never finished is cleaned up', async () => {
    const old = story({ expiresAt: new Date(Date.now() - 1000).toISOString() });
    await store.begin(old, 'key');
    await store.publish(old.id, blob(), CDN);
    expect(await store.liveOf({ uris: [ALICE], dids: [] })).toEqual([]);
    expect(await claimed()).toEqual([{ id: old.id, state: 'ending', keep: true }]);
    const stuck = story();
    await store.begin(stuck, 'key');
    await pool.query('UPDATE pod_stories SET next_at = now() WHERE id = $1', [stuck.id]);
    expect(await claimed()).toEqual([{ id: stuck.id, state: 'ending', keep: false }]);
    expect(await store.publish(stuck.id, blob(), null)).toBe(false);
  });

  test('one deleted while it is being sent comes down once the servers it went to are known', async () => {
    const one = story();
    await store.begin(one, 'key');
    await store.publish(one.id, blob(), CDN);
    await store.claim(10);
    expect(await store.end(one.id, BOB, false)).toBe(false);
    expect(await store.end(one.id, ALICE, false)).toBe(true);
    expect(await store.live(one.id)).toBeNull();
    expect(await claimed()).toEqual([]);
    const target = {
      actorUri: 'https://pixel.example/a',
      inboxUrl: 'https://pixel.example/i',
      targetDomain: 'pixel.example'
    };
    // Asking twice, or deleting the account, doesn't cut the sender's time short.
    await store.end(one.id, ALICE, false);
    await store.endAll(ALICE);
    expect(await claimed()).toEqual([]);
    expect(await store.sending(one.id, [target])).toBe(false);
    expect(await store.sent(one.id, [target], CDN)).toBe(true);
    const [row] = await store.claim(10);
    expect(row).toMatchObject({ state: 'ending', targets: [target], keepCopy: false });
    await store.retry(one.id, row!.attempts);
    expect(await claimed()).toEqual([]);
  });

  test('taking a story back works after the clock has finished with it too', async () => {
    const one = story();
    await store.begin(one, 'key');
    await store.endAll(ALICE);
    await pool.query('UPDATE pod_stories SET next_at = now()');
    const [first] = await store.claim(10);
    // The record came while the first try was at work: finishing that try doesn't drop the new one.
    await store.takeBack(one, 'key');
    await store.remove(one.id, first!.attempts);
    const [second] = await store.claim(10);
    expect(second).toMatchObject({ state: 'ending', keepCopy: false });
    await store.remove(one.id, second!.attempts);
    expect(await claimed()).toEqual([]);
    await store.takeBack(one, 'key');
    expect(await claimed()).toEqual([{ id: one.id, state: 'ending', keep: false }]);
  });

  test('one file is one story until it comes down', async () => {
    const [one, same] = [story(), story()];
    expect(await Promise.all([store.begin(one, 'key'), store.begin(same, 'key')])).toEqual(
      expect.arrayContaining([true, false])
    );
    expect(await store.ofFile(ALICE, FILE)).toBe('posting');
    const [row] = (await pool.query('SELECT id FROM pod_stories')).rows;
    await store.publish(String(row!.id), blob(), CDN);
    expect(await store.ofFile(ALICE, FILE)).toMatchObject({ mediaUrl: CDN });
    await store.end(String(row!.id), ALICE, false);
    expect(await store.ofFile(ALICE, FILE)).toBeNull();
    expect(await store.begin(story(), 'key')).toBe(true);
  });

  test('with more people than fit, those who posted last are the ones shown', async () => {
    const early = story({ author: BOB, did: 'did:web:bob', createdAt: new Date(Date.now() - 60_000).toISOString() });
    const late = story();
    for (const one of [late, early]) {
      await store.begin(one, 'key');
      await store.publish(one.id, blob(), CDN);
    }
    expect((await store.liveOf({ uris: [ALICE, BOB], dids: [] })).map(live => live.story.author)).toEqual([BOB, ALICE]);
    expect(
      (await store.liveOf({ uris: [ALICE, BOB], dids: [] }, { people: 1 })).map(live => live.story.author)
    ).toEqual([ALICE]);
    // Someone left out takes nobody's place, and only followed people are there when that is asked.
    const authors = async (...args: Parameters<typeof store.liveOf>) =>
      (await store.liveOf(...args)).map(live => live.story.author);
    const both = { uris: [ALICE], dids: ['did:web:bob'] };
    expect(await authors(both, { people: 1, except: [ALICE] })).toEqual([BOB]);
    expect(await authors(both, { except: ['did:web:bob'] })).toEqual([ALICE]);
    expect(await authors(both, { followed: { uris: [], dids: ['did:web:bob'] } })).toEqual([BOB]);
    expect(await authors(both, { followed: { uris: [], dids: [] } })).toEqual([]);
  });

  test('what was seen only moves forward, and never past now', async () => {
    await store.markSeen(BOB, ALICE, new Date().toISOString());
    await store.markSeen(BOB, ALICE, '2020-01-01T00:00:00Z');
    await store.markSeen(BOB, ALICE, '2099-01-01T00:00:00Z');
    expect(Math.abs((await store.seen(BOB)).get(ALICE)! - Date.now())).toBeLessThan(10_000);
  });
});
