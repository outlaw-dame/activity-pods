/**
 * Link-card images of our own posts are our pinned copy: the card names the
 * media pipeline's link, the image is pinned under the post's id once the post
 * is stored, and deleting the post releases it. Before: the card named the
 * linked site's image, so every reader (and every other server) loaded it
 * from that site, and it could be swapped after the post was made.
 */
import type { CardImagePins as CardImagePinsInstance } from '../utils/card-image-pins.mts';

interface PipelineRequestBody {
  url?: string;
  holder?: string;
}

interface PipelineCall {
  action: string | undefined;
  body: PipelineRequestBody;
  auth: string | undefined;
}

interface PipelineRequestInit {
  body: string;
  headers: Record<string, string>;
}

/** The parts of a Moleculer Context the middleware's handlers read; params are the action's JSON-LD activity. */
interface HandlerContext {
  params: any;
  meta?: Record<string, unknown>;
}

jest.mock('@semapps/ldp', () => ({
  hasType: (value: { type?: unknown; '@type'?: unknown } | null | undefined, type: string) => {
    const types = value && (value.type ?? value['@type']);
    return Array.isArray(types) ? types.includes(type) : types === type;
  }
}));
jest.mock('../utils/opengraph.mts', () => ({
  fetchOpenGraph: jest.fn(async () => ({
    uri: 'https://news.example/story',
    title: 'Story',
    thumbUrl: 'https://news.example/og.jpg'
  }))
}));

const { CardImagePins } = require('../utils/card-image-pins.mts');
const { LinkPreviewMiddleware } = require('../middlewares/link-preview.mts');

const LINK = 'https://media.example/media/proxy/sig/aHR0cHM6Ly9uZXdzLmV4YW1wbGUvb2cuanBn';
const settings = { enabled: true, pipelineOrigin: 'http://pipeline:8090', token: 't' };

const fakePipeline = ({ fail = false, failPinFor }: { fail?: boolean; failPinFor?: string } = {}) => {
  const calls: PipelineCall[] = [];
  const fetchImpl = async (url: string, init: PipelineRequestInit) => {
    const body: PipelineRequestBody = JSON.parse(init.body);
    calls.push({ action: url.split('/').pop(), body, auth: init.headers.authorization });
    if (fail || (failPinFor && body.holder === failPinFor)) return { ok: false, status: 503, json: async () => ({}) };
    if (url.endsWith('/pin')) return { ok: true, json: async () => ({ link: LINK, fetching: true }) };
    return { ok: true, json: async () => ({ released: 1 }) };
  };
  return { calls, pins: new CardImagePins({ settings, fetchImpl, logger: { warn: () => {} } }) };
};

const run = async (
  pins: CardImagePinsInstance,
  activity: Record<string, unknown>,
  result?: unknown,
  { fails = false } = {}
) => {
  const middleware = LinkPreviewMiddleware({ pins });
  // The stored activity, as JSON-LD.
  let seen: any;
  const handler = middleware.localAction(
    async (ctx: HandlerContext) => {
      seen = ctx.params;
      if (fails) throw new Error('storage failed');
      return result ?? ctx.params;
    },
    { name: 'activitypub.outbox.post' }
  );
  if (fails) await expect(handler({ params: activity })).rejects.toThrow('storage failed');
  else await handler({ params: activity });
  await new Promise(resolve => setImmediate(resolve));
  await new Promise(resolve => setImmediate(resolve));
  return seen;
};

const create = {
  type: 'Create',
  actor: 'https://pod.example/alice',
  object: { type: 'Note', content: '<p>Read <a href="https://news.example/story">this</a></p>' }
};

test('a new post names our copy of the card image, pinned under its id once stored', async () => {
  const { calls, pins } = fakePipeline();
  const stored = await run(pins, create, { ...create, object: 'https://pod.example/alice/data/notes/1' });
  const card = stored.object.attachment;
  expect(card.href).toBe('https://news.example/story');
  expect(card.preview.image.url).toBe(LINK);
  expect(card.icon.url).toBe(LINK);
  expect(JSON.stringify(stored)).not.toContain('news.example/og.jpg');

  expect(calls.map(call => call.action)).toEqual(['pin', 'pin', 'unpin']);
  const [first, second, release] = calls;
  expect(first!.body.url).toBe('https://news.example/og.jpg');
  expect(first!.body.holder).toMatch(/^https:\/\/pod\.example\/alice\?card-pending=/);
  expect(second!.body).toEqual({
    url: 'https://news.example/og.jpg',
    holder: 'https://pod.example/alice/data/notes/1'
  });
  expect(release!.body).toEqual({ holder: first!.body.holder });
  expect(first!.auth).toBe('Bearer t');
});

test('an edit pins under the post id directly', async () => {
  const { calls, pins } = fakePipeline();
  const update = {
    ...create,
    type: 'Update',
    object: { ...create.object, id: 'https://pod.example/alice/data/notes/2' }
  };
  await run(pins, update);
  expect(calls).toEqual([
    expect.objectContaining({
      action: 'pin',
      body: { url: 'https://news.example/og.jpg', holder: 'https://pod.example/alice/data/notes/2' }
    })
  ]);
});

test('when the pipeline cannot answer, the card keeps the page image and the post goes out', async () => {
  const { pins } = fakePipeline({ fail: true });
  const stored = await run(pins, create, { ...create, object: 'https://pod.example/alice/data/notes/3' });
  expect(stored.object.attachment.preview.image.url).toBe('https://news.example/og.jpg');
});

test('deleting a post releases its card images', async () => {
  const { calls, pins } = fakePipeline();
  await run(pins, {
    type: 'Delete',
    actor: 'https://pod.example/alice',
    object: 'https://pod.example/alice/data/notes/1'
  });
  expect(calls).toEqual([
    expect.objectContaining({ action: 'unpin', body: { holder: 'https://pod.example/alice/data/notes/1' } })
  ]);
});

test('with the proxy off nothing is pinned', async () => {
  const calls: number[] = [];
  const pins = new CardImagePins({
    settings: { ...settings, enabled: false },
    fetchImpl: async () => calls.push(1)
  });
  const stored = await run(pins, create, { ...create, object: 'https://pod.example/alice/data/notes/4' });
  expect(stored.object.attachment.preview.image.url).toBe('https://news.example/og.jpg');
  expect(calls).toHaveLength(0);
});

test('the placeholder is kept when the post id could not take over the pin', async () => {
  const { calls, pins } = fakePipeline({ failPinFor: 'https://pod.example/alice/data/notes/5' });
  await run(pins, create, { ...create, object: 'https://pod.example/alice/data/notes/5' });
  expect(calls.map(call => call.action)).toEqual(['pin', 'pin', 'pin']);
});

test('a post that fails to be made releases its placeholder pin', async () => {
  const { calls, pins } = fakePipeline();
  await run(pins, create, undefined, { fails: true });
  expect(calls.map(call => call.action)).toEqual(['pin', 'unpin']);
  expect(calls[1]!.body.holder).toBe(calls[0]!.body.holder);
});

test('a Create without an actor pins under the outbox address', async () => {
  const { calls, pins } = fakePipeline();
  const { actor, ...withoutActor } = create;
  expect(actor).toBeDefined();
  await run(
    pins,
    { collectionUri: 'https://pod.example/alice/outbox', ...withoutActor },
    {
      ...withoutActor,
      object: 'https://pod.example/alice/data/notes/6'
    }
  );
  expect(calls[0]!.body.holder).toMatch(/^https:\/\/pod\.example\/alice\/outbox\?card-pending=/);
});

test('a post whose side effects fail after its object was stored moves the pin onto that object', async () => {
  const { calls, pins } = fakePipeline();
  const middleware = LinkPreviewMiddleware({ pins });
  const objectId = 'https://pod.example/alice/data/notes/7';
  const processObject = middleware.localAction(
    async (ctx: HandlerContext) => ({ ...ctx.params.activity, object: objectId }),
    {
      name: 'activitypub.object.process'
    }
  );
  const outbox = middleware.localAction(
    async (ctx: HandlerContext) => {
      // As SemApps does: a child call sees a shallow copy of the parent's meta.
      await processObject({ params: { activity: ctx.params }, meta: { ...ctx.meta } });
      throw new Error('side effects failed');
    },
    { name: 'activitypub.outbox.post' }
  );
  await expect(outbox({ params: create })).rejects.toThrow('side effects failed');
  await new Promise(resolve => setImmediate(resolve));
  await new Promise(resolve => setImmediate(resolve));
  expect(calls.map(call => call.action)).toEqual(['pin', 'pin', 'unpin']);
  expect(calls[1]!.body.holder).toBe(objectId);
  expect(calls[2]!.body.holder).toBe(calls[0]!.body.holder);
});

test('a post that fails while its object is being stored keeps the placeholder pin', async () => {
  const { calls, pins } = fakePipeline();
  const middleware = LinkPreviewMiddleware({ pins });
  const processObject = middleware.localAction(
    async () => {
      throw new Error('store failed midway');
    },
    { name: 'activitypub.object.process' }
  );
  const outbox = middleware.localAction(
    async (ctx: HandlerContext) => processObject({ params: { activity: ctx.params }, meta: { ...ctx.meta } }),
    { name: 'activitypub.outbox.post' }
  );
  await expect(outbox({ params: create })).rejects.toThrow('store failed midway');
  await new Promise(resolve => setImmediate(resolve));
  expect(calls.map(call => call.action)).toEqual(['pin']);
});

test('object processing outside a post with a card passes straight through', async () => {
  const { calls, pins } = fakePipeline();
  const processObject = LinkPreviewMiddleware({ pins }).localAction(
    async (ctx: HandlerContext) => ({ done: ctx.params }),
    {
      name: 'activitypub.object.process'
    }
  );
  expect(await processObject({ params: 1 })).toEqual({ done: 1 });
  expect(calls).toHaveLength(0);
});
