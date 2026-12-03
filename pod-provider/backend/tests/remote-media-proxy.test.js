/**
 * Apps reading straight from a pod get other servers' media as the media
 * pipeline's processed copy; anonymous readers and other servers get objects
 * unchanged. Links carry the posting account, so suspending it stops them.
 */

const RemoteMediaProxyMiddleware = require('../middlewares/remote-media-proxy');
const { RemoteMediaLinks, readRemoteMediaSettings, linkKey } = require('../utils/remote-media-links');

const BASE = 'https://pod.example/';
const ALICE = 'https://pod.example/alice';
const BOB = 'https://mastodon.example/users/bob';
const REMOTE_IMG = 'https://mastodon.example/system/media/a.jpg';
const REMOTE_AVATAR = 'https://mastodon.example/system/avatars/b.png';
const ATPROTO_BLOB = 'https://pds.remote.example/xrpc/com.atproto.sync.getBlob?did=did%3Aplc%3Abob&cid=bafkreiabc';
const OWN_FILE = 'https://pod.example/alice/data/semapps/file/photo.png';
const CDN_FILE = 'https://cdn.example/abc.webp';

const proxied = (url, account) =>
  `https://media.example/media/proxy/sig/${Buffer.from(url).toString('base64url')}${
    account ? `/${Buffer.from(account).toString('base64url')}` : ''
  }`;

const fakeLinks = ({ fail = false } = {}) => ({
  calls: [],
  async linksFor(entries) {
    this.calls.push(entries);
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

const run = async ({ result, webId, links = fakeLinks(), action = 'ldp.api.get', headers } = {}) => {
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

  test('when the pipeline cannot make links, remote media is removed, never handed out', async () => {
    const { output } = await run({ result: note(), webId: ALICE, links: fakeLinks({ fail: true }) });
    expect(output.attachment.map(item => item.url)).toEqual([OWN_FILE, CDN_FILE]);
    expect(output.attributedTo.icon).toBeUndefined();
    expect(output.tag[0].icon).toBeUndefined();
    expect(JSON.stringify(output)).not.toContain('mastodon.example/system');
    expect(JSON.stringify(output)).not.toContain('pds.remote.example');
  });

  test('past the depth limit, media is removed rather than passed through', async () => {
    let nested = { type: 'Note', attachment: [{ url: REMOTE_IMG }] };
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
    expect(ctx.meta.$responseHeaders['content-length']).toBeUndefined();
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

describe('RemoteMediaLinks', () => {
  test('asks the pipeline once per URL and account, and caches the answer', async () => {
    const fetchImpl = jest.fn(async (_url, init) => ({
      ok: true,
      json: async () => ({
        items: JSON.parse(init.body).items.map(item => ({ ...item, link: proxied(item.url, item.account) }))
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
    expect(fetchImpl.mock.calls[0][0]).toBe('http://pipeline:8090/internal/remote-media/links');
    expect(fetchImpl.mock.calls[0][1].headers.authorization).toBe('Bearer t');
  });

  test('a pipeline error gives no links', async () => {
    const links = new RemoteMediaLinks({
      pipelineOrigin: 'http://pipeline:8090',
      token: 't',
      fetchImpl: async () => ({ ok: false, status: 503 }),
      logger: { warn: () => {} }
    });
    expect((await links.linksFor([{ url: REMOTE_IMG }])).size).toBe(0);
  });
});
