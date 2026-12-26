/**
 * Apps reading straight from a pod get other servers' media as the media
 * pipeline's processed copy; anonymous readers and other servers get objects
 * unchanged. Links carry the posting account, so suspending it stops them.
 */

const { RemoteMediaProxyMiddleware } = require('../middlewares/remote-media-proxy.mts');
const {
  RemoteMediaLinks,
  LinksUnavailableError,
  readRemoteMediaSettings,
  linkKey
} = require('../utils/remote-media-links.mts');

const BASE = 'https://pod.example/';
const ALICE = 'https://pod.example/alice';
const BOB = 'https://mastodon.example/users/bob';
const REMOTE_IMG = 'https://mastodon.example/system/media/a.jpg';
const REMOTE_AVATAR = 'https://mastodon.example/system/avatars/b.png';
const ATPROTO_BLOB = 'https://pds.remote.example/xrpc/com.atproto.sync.getBlob?did=did%3Aplc%3Abob&cid=bafkreiabc';
const OWN_FILE = 'https://pod.example/alice/data/semapps/file/photo.png';
const CDN_FILE = 'https://cdn.example/abc.webp';

const proxied = (url: string, account?: string) =>
  `https://media.example/media/proxy/sig/${Buffer.from(url).toString('base64url')}${
    account ? `/${Buffer.from(account).toString('base64url')}` : ''
  }`;

// fail: the pipeline answers and refuses every URL. unavailable: it can't answer.
interface LinkEntry {
  url: string;
  account?: string;
}
interface FakeLinks {
  calls: LinkEntry[][];
  linksFor(entries: LinkEntry[]): Promise<Map<string, string>>;
}
const fakeLinks = ({ fail = false, unavailable = false } = {}): FakeLinks => ({
  calls: [],
  async linksFor(entries) {
    this.calls.push(entries);
    if (unavailable) throw new LinksUnavailableError('down', { links: new Map(), answered: new Set() });
    if (fail) return new Map();
    return new Map(entries.map(({ url, account }) => [linkKey(url, account), proxied(url, account)]));
  }
});

const settings = {
  enabled: true,
  pipelineOrigin: 'http://pipeline:8090',
  token: 't',
  localOrigins: ['https://cdn.example'],
  timeoutMs: 1000
};

const note = () => ({
  id: 'https://mastodon.example/statuses/1',
  type: 'Note',
  attachment: [
    { type: 'Image', url: REMOTE_IMG, mediaType: 'image/jpeg', name: 'A cat' },
    { type: 'Image', url: OWN_FILE },
    { type: 'Image', url: CDN_FILE },
    { type: 'Video', url: [{ type: 'Link', href: ATPROTO_BLOB, mediaType: 'video/mp4' }] }
  ],
  attributedTo: { id: BOB, icon: { type: 'Image', url: REMOTE_AVATAR } },
  tag: [{ type: 'Emoji', name: ':blob:', icon: { type: 'Image', url: 'https://mastodon.example/emoji/blob.png' } }]
});

interface RunOptions {
  /** What the wrapped action answers: a JSON-LD object, its JSON text, or bytes. */
  result?: unknown;
  webId?: string;
  links?: FakeLinks;
  action?: string;
  headers?: Record<string, string>;
}

const run = async ({ result, webId, links = fakeLinks(), action = 'ldp.api.get', headers }: RunOptions = {}) => {
  const ctx = { meta: { webId, $responseHeaders: headers }, service: { logger: { warn: () => {} } } };
  const handler = RemoteMediaProxyMiddleware({ baseUrl: BASE, settings, links }).localAction(async () => result, {
    name: action
  });
  return { output: await handler(ctx), ctx, links };
};

describe('RemoteMediaProxyMiddleware', () => {
  test("an app reading for a pod user gets other servers' media as proxy links, ours unchanged", async () => {
    const { output } = await run({ result: note(), webId: ALICE });
    expect(output.attachment[0]).toEqual({
      type: 'Image',
      url: proxied(REMOTE_IMG, BOB),
      mediaType: 'image/jpeg',
      name: 'A cat'
    });
    expect(output.attachment[1].url).toBe(OWN_FILE);
    expect(output.attachment[2].url).toBe(CDN_FILE);
    expect(output.attachment[3].url[0].href).toBe(proxied(ATPROTO_BLOB, BOB));
    expect(output.attributedTo.icon.url).toBe(proxied(REMOTE_AVATAR, BOB));
    expect(output.tag[0].icon.url).toBe(proxied('https://mastodon.example/emoji/blob.png', BOB));
    expect(output.id).toBe('https://mastodon.example/statuses/1');
  });

  test('collections: items embedded in a pod collection are rewritten too', async () => {
    const { output } = await run({
      result: { type: 'OrderedCollectionPage', orderedItems: [{ type: 'Create', actor: BOB, object: note() }] },
      webId: ALICE
    });
    expect(output.orderedItems[0].object.attachment[0].url).toBe(proxied(REMOTE_IMG, BOB));
  });

  test("an actor's own avatar and banner are linked to that actor", async () => {
    const actor = { id: BOB, type: 'Person', icon: { url: REMOTE_AVATAR }, image: { url: REMOTE_IMG } };
    const { output } = await run({ result: actor, webId: ALICE });
    expect(output.icon.url).toBe(proxied(REMOTE_AVATAR, BOB));
    expect(output.image.url).toBe(proxied(REMOTE_IMG, BOB));
  });

  test('anonymous readers and other servers get the object unchanged', async () => {
    for (const webId of [undefined, 'anon', BOB, 'system']) {
      const result = note();
      const { output, links } = await run({ result, webId });
      expect(output).toBe(result);
      expect(links.calls).toHaveLength(0);
    }
  });

  test('when the pipeline refuses links, remote media is removed, never handed out', async () => {
    const { output } = await run({ result: note(), webId: ALICE, links: fakeLinks({ fail: true }) });
    expect(output.attachment.map((item: { url: string }) => item.url)).toEqual([OWN_FILE, CDN_FILE]);
    expect(output.attributedTo.icon).toBeUndefined();
    expect(output.tag[0].icon).toBeUndefined();
    expect(JSON.stringify(output)).not.toContain('mastodon.example/system');
    expect(JSON.stringify(output)).not.toContain('pds.remote.example');
  });

  test('past the depth limit, media is removed rather than passed through', async () => {
    let nested: object = { type: 'Note', attachment: [{ url: REMOTE_IMG }] };
    for (let index = 0; index < 40; index += 1) nested = { wrapper: nested };
    const { output } = await run({ result: nested, webId: ALICE });
    expect(JSON.stringify(output)).not.toContain('mastodon.example');
  });

  test("the pod's /proxy: JSON string bodies are rewritten and the stale Content-Length dropped", async () => {
    const headers = { 'content-type': 'application/activity+json', 'content-length': '999' };
    const { output, ctx } = await run({
      result: JSON.stringify(note()),
      webId: ALICE,
      action: 'signature.proxy.api_query',
      headers
    });
    expect(JSON.parse(output).attachment[0].url).toBe(proxied(REMOTE_IMG, BOB));
    expect(ctx.meta.$responseHeaders!['content-length']).toBeUndefined();
  });

  test('file bytes and other actions pass straight through', async () => {
    const bytes = Buffer.from('png');
    const { output } = await run({ result: bytes, webId: ALICE });
    expect(output).toBe(bytes);
    const mw = RemoteMediaProxyMiddleware({ baseUrl: BASE, settings, links: fakeLinks() });
    const next = () => 'next';
    expect(mw.localAction(next, { name: 'ldp.resource.get' })).toBe(next);
  });

  test('off without pipeline settings', () => {
    expect(readRemoteMediaSettings({}).enabled).toBe(false);
    const mw = RemoteMediaProxyMiddleware({ baseUrl: BASE, settings: readRemoteMediaSettings({}) });
    const next = () => 'next';
    expect(mw.localAction(next, { name: 'ldp.api.get' })).toBe(next);
  });
});

describe('RemoteMediaProxyMiddleware: what counts as media', () => {
  const ARTICLE = 'https://news.example/2026/12/story.html';

  test('link previews and other links under attachment are left as they are', async () => {
    const result = {
      id: 'https://mastodon.example/statuses/2',
      type: 'Note',
      attributedTo: BOB,
      attachment: [
        { type: 'Link', mediaType: 'text/html', href: ARTICLE, name: 'A story' },
        { type: 'Link', href: ARTICLE, rel: 'alternate' },
        { type: 'PropertyValue', name: 'Site', value: ARTICLE },
        { type: 'Image', url: REMOTE_IMG }
      ]
    };
    for (const links of [fakeLinks(), fakeLinks({ fail: true })]) {
      const { output } = await run({ result, webId: ALICE, links });
      expect(output.attachment.slice(0, 3)).toEqual(result.attachment.slice(0, 3));
      expect(links.calls.flat().map(entry => entry.url)).toEqual([REMOTE_IMG]);
    }
  });

  test("a video's page link is left, its media links are proxied", async () => {
    const result = {
      type: 'Video',
      attributedTo: BOB,
      attachment: {
        type: 'Video',
        url: [
          { type: 'Link', mediaType: 'text/html', href: ARTICLE },
          { type: 'Link', mediaType: 'video/mp4', href: 'https://mastodon.example/v.mp4' }
        ]
      }
    };
    const { output } = await run({ result, webId: ALICE });
    expect(output.attachment.url[0].href).toBe(ARTICLE);
    expect(output.attachment.url[1].href).toBe(proxied('https://mastodon.example/v.mp4', BOB));
  });

  test('preview images are proxied like other media', async () => {
    const result = {
      type: 'Note',
      attributedTo: BOB,
      attachment: [
        { type: 'Video', url: 'https://mastodon.example/v.mp4', preview: { type: 'Image', url: REMOTE_IMG } }
      ],
      preview: REMOTE_AVATAR
    };
    const { output } = await run({ result, webId: ALICE });
    expect(output.attachment[0].url).toBe(proxied('https://mastodon.example/v.mp4', BOB));
    expect(output.attachment[0].preview.url).toBe(proxied(REMOTE_IMG, BOB));
    expect(output.preview).toBe(proxied(REMOTE_AVATAR, BOB));
  });

  test('a PeerTube video: its page link stays, its MP4s are proxied, its HLS manifest is removed', async () => {
    const MP4 = 'https://peertube.example/static/web-videos/abc-720.mp4';
    const HLS = 'https://peertube.example/static/streaming-playlists/hls/abc/master.m3u8';
    const PAGE = 'https://peertube.example/w/abc';
    const result = {
      id: 'https://peertube.example/videos/watch/abc',
      type: 'Video',
      attributedTo: BOB,
      url: [
        { type: 'Link', mediaType: 'text/html', href: PAGE },
        { type: 'Link', mediaType: 'video/mp4', href: MP4, height: 720 },
        {
          type: 'Link',
          mediaType: 'application/x-mpegURL',
          href: HLS,
          tag: [{ type: 'Link', mediaType: 'video/mp4', href: MP4 }]
        }
      ],
      icon: [{ type: 'Image', url: 'https://peertube.example/lazy-static/thumbnails/abc.jpg' }]
    };
    const { output, links } = await run({ result, webId: ALICE });
    expect(output.id).toBe(result.id);
    expect(output.url).toEqual([
      { type: 'Link', mediaType: 'text/html', href: PAGE },
      { type: 'Link', mediaType: 'video/mp4', href: proxied(MP4, BOB), height: 720 }
    ]);
    expect(output.icon[0].url).toBe(proxied('https://peertube.example/lazy-static/thumbnails/abc.jpg', BOB));
    expect(links.calls.flat().map(entry => entry.url)).not.toContain(HLS);
  });

  test('a manifest is removed even when nothing else in the response needs a proxy link', async () => {
    const HLS = 'https://peertube.example/static/streaming-playlists/hls/only/master.m3u8';
    const result = {
      type: 'Video',
      attributedTo: BOB,
      url: [{ type: 'Link', mediaType: 'application/x-mpegURL', href: HLS }]
    };
    const links = fakeLinks();
    const { output } = await run({ result, webId: ALICE, links });
    expect(output.url).toBeUndefined();
    expect(links.calls).toEqual([]);
    const asString = await run({
      result: JSON.stringify(result),
      webId: ALICE,
      headers: { 'content-type': 'application/activity+json' }
    });
    expect(JSON.parse(asString.output).url).toBeUndefined();
  });

  test('a Note keeps its own url (its page) untouched', async () => {
    const result = { type: 'Note', attributedTo: BOB, url: 'https://mastodon.example/@bob/1', attachment: [] };
    const { output } = await run({ result, webId: ALICE });
    expect(output.url).toBe('https://mastodon.example/@bob/1');
  });

  test('an audio post from Funkwhale or Castopod has its file proxied', async () => {
    const result = {
      type: 'Audio',
      attributedTo: BOB,
      url: [{ type: 'Link', mediaType: 'audio/mpeg', href: 'https://audio.example/listen/1.mp3' }]
    };
    const { output } = await run({ result, webId: ALICE });
    expect(output.url[0].href).toBe(proxied('https://audio.example/listen/1.mp3', BOB));
  });

  test('media given only by id is proxied (or removed if refused) like url and href', async () => {
    const result = {
      type: 'Note',
      attributedTo: BOB,
      attachment: [{ type: 'Image', id: REMOTE_IMG }],
      icon: REMOTE_AVATAR
    };
    const { output } = await run({ result, webId: ALICE });
    expect(output.attachment[0]).toEqual({ type: 'Image', id: proxied(REMOTE_IMG, BOB) });
    expect(output.icon).toBe(proxied(REMOTE_AVATAR, BOB));
    const refused = await run({ result, webId: ALICE, links: fakeLinks({ fail: true }) });
    expect(refused.output.attachment).toEqual([]);
    expect(refused.output.icon).toBeUndefined();
  });

  test('very deeply nested JSON is handled without a stack overflow', async () => {
    let nested: object = { type: 'Note', attachment: [{ type: 'Image', url: REMOTE_IMG }] };
    for (let index = 0; index < 20000; index += 1) nested = { wrapper: nested };
    const { output } = await run({ result: nested, webId: ALICE });
    expect(() => JSON.stringify(output)).not.toThrow();
    expect(JSON.stringify(output)).not.toContain('mastodon.example');
  });
});

describe('RemoteMediaProxyMiddleware: pipeline unavailable', () => {
  test('when the pipeline cannot answer, media is passed through unchanged', async () => {
    const result = note();
    const { output } = await run({ result, webId: ALICE, links: fakeLinks({ unavailable: true }) });
    expect(output).toEqual(note());
  });

  test('a pipeline without the links endpoint (404) leaves responses unchanged, and is not asked on every read', async () => {
    const fetchImpl = jest.fn(async () => ({ ok: false, status: 404 }));
    const links = new RemoteMediaLinks({
      pipelineOrigin: 'http://pipeline:8090',
      token: 't',
      fetchImpl,
      logger: { warn: () => {} }
    });
    for (let index = 0; index < 3; index += 1) {
      const { output } = await run({ result: note(), webId: ALICE, links });
      expect(output).toEqual(note());
    }
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });

  test("our own media origins default to the pipeline's public and private bases", () => {
    const settings = readRemoteMediaSettings({
      MEDIA_PIPELINE_INGRESS_URL: 'http://pipeline:8090/internal/media/ingest',
      MEDIA_PIPELINE_TOKEN: 't',
      MEDIA_OBJECT_PUBLIC_BASE_URL: 'https://cdn.example/media',
      MEDIA_PRIVATE_BASE_URL: 'https://private.example/media'
    });
    expect(settings.localOrigins).toEqual(expect.arrayContaining(['https://cdn.example', 'https://private.example']));
  });

  test("the pod's own origin is never proxied, whatever the settings", async () => {
    const own = 'https://pod.example/bob/data/semapps/file/x.png';
    const links = fakeLinks();
    const mw = RemoteMediaProxyMiddleware({ baseUrl: BASE, settings: { ...settings, localOrigins: [] }, links });
    const handler = mw.localAction(async () => ({ type: 'Note', attachment: [{ type: 'Image', url: own }] }), {
      name: 'ldp.api.get'
    });
    const output = await handler({ meta: { webId: ALICE }, service: { logger: { warn: () => {} } } });
    expect(output.attachment[0].url).toBe(own);
    expect(links.calls).toHaveLength(0);
  });
});

describe('RemoteMediaLinks', () => {
  test('asks the pipeline once per URL and account, and caches the answer', async () => {
    const fetchImpl = jest.fn(async (_url, init) => ({
      ok: true,
      json: async () => ({
        items: JSON.parse(init.body).items.map((item: LinkEntry) => ({
          ...item,
          link: proxied(item.url, item.account)
        }))
      })
    }));
    const links = new RemoteMediaLinks({
      pipelineOrigin: 'http://pipeline:8090',
      token: 't',
      fetchImpl,
      logger: { warn: () => {} }
    });
    const first = await links.linksFor([{ url: REMOTE_IMG, account: BOB }]);
    expect(first.get(linkKey(REMOTE_IMG, BOB))).toBe(proxied(REMOTE_IMG, BOB));
    await links.linksFor([{ url: REMOTE_IMG, account: BOB }]);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(fetchImpl.mock.calls[0]![0]).toBe('http://pipeline:8090/internal/remote-media/links');
    expect(fetchImpl.mock.calls[0]![1].headers.authorization).toBe('Bearer t');
  });

  test('a pipeline error or outage is reported as unavailable and remembered for a while', async () => {
    for (const fetchImpl of [
      jest.fn(async () => ({ ok: false, status: 503 })),
      jest.fn(async () => {
        throw new Error('ECONNREFUSED');
      })
    ]) {
      const links = new RemoteMediaLinks({
        pipelineOrigin: 'http://pipeline:8090',
        token: 't',
        fetchImpl,
        failureTtlMs: 30000,
        logger: { warn: () => {} }
      });
      await expect(links.linksFor([{ url: REMOTE_IMG }])).rejects.toBeInstanceOf(LinksUnavailableError);
      await expect(links.linksFor([{ url: REMOTE_AVATAR }])).rejects.toBeInstanceOf(LinksUnavailableError);
      expect(fetchImpl).toHaveBeenCalledTimes(1);
      links.unavailableUntil = 0; // the failure window has passed
      await expect(links.linksFor([{ url: REMOTE_IMG }])).rejects.toBeInstanceOf(LinksUnavailableError);
      expect(fetchImpl).toHaveBeenCalledTimes(2);
    }
  });

  test('a URL the pipeline answered for without a link is refused, not unavailable', async () => {
    const links = new RemoteMediaLinks({
      pipelineOrigin: 'http://pipeline:8090',
      token: 't',
      fetchImpl: async () => ({ ok: true, json: async () => ({ items: [] }) }),
      logger: { warn: () => {} }
    });
    expect((await links.linksFor([{ url: REMOTE_IMG }])).size).toBe(0);
  });
});
