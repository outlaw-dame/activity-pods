/**
 * Animated GIFs without transparency come back from the media pipeline as a
 * short silent MP4 (CanonicalAsset mimeType video/mp4, presentation "gif").
 * The file's URL then sends readers to that MP4, so every post attaching it
 * has to say so: a Video, video/mp4, presentation "gif", with the poster and
 * the size, duration and blurhash the pipeline found. An attachment left as
 * an image/gif Image while its URL serves an MP4 is the bug these tests pin.
 *
 * The path, end to end on the pod:
 *   pipeline callback (internal-media-pipeline-api mergeMediaAsset) stores the
 *   result on the file -> a post attaching the file is described from it
 *   (MediaAudienceMiddleware) -> FEP-1311 normalisation
 *   (MediaAttachmentsMiddleware, utils/media-attachments.mts) keeps it.
 */

/** A JSON-LD document: a file, an activity or an attachment, as the pod stores and posts it. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any -- JSON-LD documents of any shape.
type JsonLdDocument = Record<string, any>;
/** The params of a broker call that the fake handlers below answer. */
interface HandlerParams {
  resourceUri?: string;
  [key: string]: unknown;
}
type Handlers = Record<string, (params: HandlerParams) => unknown>;
/** The pipeline callback's merge, bound to the service methods it calls. */
interface PipelineMethods {
  mergeMediaAsset(
    existing: JsonLdDocument,
    asset: JsonLdDocument,
    binding: JsonLdDocument | null,
    signals: unknown[],
    moderation: null
  ): JsonLdDocument;
}

jest.mock('../config/config', () => ({
  SHAPE_REPOSITORY_URL: 'https://shapes.example'
}));

// Only the plain-object parts of @semapps/ldp are used here; mocking it keeps
// these unit tests independent of Sharp's native build.
jest.mock('@semapps/ldp', () => ({
  ControlledContainerMixin: {},
  MimeTypesMixin: {},
  getDatasetFromUri: () => 'alice',
  hasType: (object: { type?: unknown; '@type'?: unknown } | null | undefined, type: string) =>
    ([] as unknown[]).concat(object?.type ?? object?.['@type'] ?? []).includes(type)
}));

const { MediaAudienceMiddleware } = require('../middlewares/media-audience.mts');
const { MediaAttachmentsMiddleware } = require('../middlewares/media-attachments.mts');
const { readMediaPrivacySettings } = require('../utils/media-privacy-settings.mts');
const { normalizeMediaAttachment } = require('../utils/media-attachments.mts');

const BASE = 'https://pod.example/';
const ALICE = 'https://pod.example/alice';
const FILE = 'https://pod.example/alice/data/semapps/file/dance.gif';
const PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';
const FILE_TYPE = 'http://semapps.org/ns/core#File';
const MEDIA_SECRET = 'test-signing-secret-0123456789abcdef';
const BINDING_SECRET = 'binding-secret-0123456789abcdefghij';
const SHA = '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08';
const PRIVATE_NAME = 'ee3e621648401cc15923558b3b1c6e444b9d8d7ab1ed3ce0d37fb08459d75e55';
const ORIGINS = {
  publicOrigins: new Set(['https://media.example']),
  privateOrigins: new Set(['https://media.example'])
};
const BLURHASH = 'LEHV6nWB2yk8pyo0adR*.7kCMdnj';

const PUBLIC_MP4 = `https://media.example/media/${SHA}/original.mp4`;
const PUBLIC_POSTER = `https://media.example/media/${SHA}/preview.webp`;
const PRIVATE_MP4 = `https://media.example/media/private/${PRIVATE_NAME}/original.mp4`;
const PRIVATE_POSTER = `https://media.example/media/private/${PRIVATE_NAME}/preview.webp`;

/** The CanonicalAsset the pipeline sends for a GIF published as a silent MP4. */
const gifAsset = (overrides: JsonLdDocument = {}) => ({
  assetId: SHA,
  ownerId: ALICE,
  sha256: SHA,
  mimeType: 'video/mp4',
  presentation: 'gif',
  canonicalUrl: PUBLIC_MP4,
  visibility: 'public',
  sourceUrls: [FILE],
  width: 480,
  height: 270,
  duration: 2.4,
  blurhash: BLURHASH,
  variants: {
    original: PUBLIC_MP4,
    preview: PUBLIC_POSTER,
    thumbnail: `https://media.example/media/${SHA}/thumbnail.webp`,
    playback: [
      { label: 'mp4', url: PUBLIC_MP4, mimeType: 'video/mp4' },
      { label: 'av1', url: `https://media.example/media/${SHA}/av1.webm`, mimeType: 'video/webm; codecs="av01"' }
    ]
  },
  createdAt: '2026-12-05T00:00:00.000Z',
  ...overrides
});

/** The file as SemApps stores an uploaded GIF, before the pipeline has run. */
const uploadedGif = () => ({
  id: FILE,
  type: 'semapps:File',
  'semapps:mimeType': 'image/gif',
  'semapps:localPath': '/uploads/alice/dance.gif'
});

const pipeline = (() => {
  const { InternalMediaPipelineApiService: service } = require('../services/internal-media-pipeline-api.service.mts');
  const methods: Record<string, unknown> = {};
  for (const [name, fn] of Object.entries<(...args: unknown[]) => unknown>(service.methods)) {
    methods[name] = fn.bind(methods);
  }
  return methods as unknown as PipelineMethods;
})();

/** mergeMediaAsset with the pod's binding key set, as the callback runs it. */
const applyResult = (existing: JsonLdDocument, asset: JsonLdDocument, binding: JsonLdDocument | null = null) => {
  const previous = process.env.POD_MEDIA_BINDING_SECRET;
  process.env.POD_MEDIA_BINDING_SECRET = BINDING_SECRET;
  try {
    return pipeline.mergeMediaAsset(existing, asset, binding, [], null);
  } finally {
    if (previous === undefined) delete process.env.POD_MEDIA_BINDING_SECRET;
    else process.env.POD_MEDIA_BINDING_SECRET = previous;
  }
};

const publicResult = () =>
  applyResult(uploadedGif(), gifAsset(), { url: PUBLIC_MP4, mediaType: 'video/mp4', deliveryKind: 'playback' });

const privateResult = () =>
  applyResult(
    uploadedGif(),
    gifAsset({
      canonicalUrl: PRIVATE_MP4,
      visibility: 'private',
      variants: { original: PRIVATE_MP4, preview: PRIVATE_POSTER, playback: [] }
    }),
    { url: PRIVATE_MP4, mediaType: 'video/mp4' }
  );

describe('pipeline callback: a GIF published as a silent MP4', () => {
  test('the file serves video/mp4 with presentation "gif", the poster and what the pipeline measured', () => {
    const file = publicResult();
    expect(file).toMatchObject({
      url: PUBLIC_MP4,
      mediaType: 'video/mp4',
      presentation: 'gif',
      icon: { type: 'Image', url: PUBLIC_POSTER, mediaType: 'image/webp' },
      width: 480,
      height: 270,
      duration: 'PT2.4S',
      blurhash: BLURHASH,
      'apods:mediaPipelineVisibility': 'public',
      // The upload itself is unchanged: the pod still serves the GIF to its owner.
      'semapps:mimeType': 'image/gif'
    });
    // The term is in the context the file is written with, so it is stored.
    const context = file['@context'].find((entry: unknown) => entry && typeof entry === 'object');
    expect(context.presentation).toEqual({ '@id': 'http://activitypods.org/ns/core#presentation' });
  });

  test('a private-tier result keeps no poster: its URL only opens with a short-lived signature', () => {
    const file = privateResult();
    expect(file).toMatchObject({ url: PRIVATE_MP4, mediaType: 'video/mp4', presentation: 'gif' });
    expect(file.icon).toBeUndefined();

    // Promotion to the public tier brings the public poster.
    const promoted = applyResult(file, gifAsset(), { url: PUBLIC_MP4, mediaType: 'video/mp4' });
    expect(promoted.icon).toEqual({ type: 'Image', url: PUBLIC_POSTER, mediaType: 'image/webp' });
    // And a late private result changes neither the delivery nor how it is shown.
    const late = applyResult(promoted, gifAsset({ canonicalUrl: PRIVATE_MP4, visibility: 'private' }), {
      url: PRIVATE_MP4,
      mediaType: 'video/mp4'
    });
    expect(late).toMatchObject({ url: PUBLIC_MP4, presentation: 'gif', icon: promoted.icon });
  });

  test('only presentation "gif" on an MP4 is taken; anything else is ignored', () => {
    for (const presentation of ['GIF', 'gifv', 'loop', true, ['gif'], { gif: true }]) {
      const file = applyResult(uploadedGif(), gifAsset({ presentation }), { url: PUBLIC_MP4, mediaType: 'video/mp4' });
      expect(file.presentation).toBeUndefined();
      expect(file.icon).toBeUndefined();
    }
    // A GIF with transparency stays an animated WebP, and is no video.
    const webp = applyResult(
      uploadedGif(),
      gifAsset({ mimeType: 'image/webp', canonicalUrl: `https://media.example/media/${SHA}/original.webp` })
    );
    expect(webp.mediaType).toBe('image/webp');
    expect(webp.presentation).toBeUndefined();
    // Federation is handed an MP4 or nothing: never the AV1 WebM, never a stream.
    const webm = applyResult(uploadedGif(), gifAsset(), {
      url: `https://media.example/x.webm`,
      mediaType: 'video/webm'
    });
    expect(webm.presentation).toBeUndefined();
  });

  test('a later result that is not a GIF video takes presentation and poster off again', () => {
    const file = { ...publicResult(), 'apods:presentation': 'gif' };
    const next = applyResult(file, gifAsset({ presentation: undefined, mimeType: 'video/mp4' }), {
      url: PUBLIC_MP4,
      mediaType: 'video/mp4'
    });
    expect(next.presentation).toBeUndefined();
    expect(next['apods:presentation']).toBeUndefined();
    expect(next.icon).toBeUndefined();
  });

  test('when the pipeline leaves the file on the pod, its type stays the GIF the pod serves', () => {
    // No private store: the pipeline reports the pod URL itself as the
    // canonical URL, with the type of what it processed.
    const file = applyResult(uploadedGif(), gifAsset({ canonicalUrl: FILE, visibility: 'private' }), null);
    expect(file.url).toBe(FILE);
    expect(file.mediaType).toBe('image/gif');
    expect(file.presentation).toBeUndefined();
  });
});

describe('posts attaching the file', () => {
  const settings = (overrides = {}) => ({
    ...readMediaPrivacySettings({}),
    mediaUrlSigningSecret: MEDIA_SECRET,
    ...overrides
  });

  /**
   * Posts through MediaAudienceMiddleware and then MediaAttachmentsMiddleware,
   * in the order moleculer.config.js gives them, and returns what the outbox
   * would store and deliver.
   */
  const post = async (
    activity: JsonLdDocument,
    {
      file,
      filePublic = false,
      privacy = settings(),
      bindingSecret = BINDING_SECRET,
      extraHandlers = {}
    }: {
      file: JsonLdDocument | (() => JsonLdDocument);
      filePublic?: boolean;
      privacy?: ReturnType<typeof settings>;
      bindingSecret?: string;
      extraHandlers?: Handlers;
    }
  ) => {
    const calls: string[] = [];
    const handlers: Handlers = {
      'ldp.resource.getTypes': ({ resourceUri }) => (resourceUri === FILE ? [FILE_TYPE] : []),
      'ldp.resource.get': ({ resourceUri }) => {
        const current = typeof file === 'function' ? file() : file;
        if (resourceUri !== FILE || !current) throw Object.assign(new Error('not found'), { code: 404 });
        return current;
      },
      'webacl.resource.isPublic': () => filePublic,
      'webacl.resource.addRights': () => {},
      'webacl.resource.removeRights': () => {},
      'media-pipeline-emitter.promote': () => ({ queued: true }),
      'activitypub.activity.getRecipients': () => [],
      ...extraHandlers
    };
    const ctx = {
      params: { collectionUri: `${ALICE}/outbox`, ...activity },
      meta: {},
      service: { logger: { warn: () => {}, error: () => {}, info: () => {} } },
      call: async (action: string, params: HandlerParams) => {
        calls.push(action);
        if (!handlers[action]) throw new Error(`unexpected call ${action}`);
        return handlers[action](params);
      }
    };
    let stored: JsonLdDocument | undefined;
    const outbox = async (c: { params: JsonLdDocument }) => {
      calls.push('outbox.deliver');
      stored = c.params;
      return c.params;
    };
    const normalize = MediaAttachmentsMiddleware().localAction(outbox, { name: 'activitypub.outbox.post' });
    const audience = MediaAudienceMiddleware({
      baseUrl: BASE,
      settings: privacy,
      origins: ORIGINS,
      bindingSecret
    }).localAction(normalize, { name: 'activitypub.outbox.post' });
    await audience(ctx);
    const object = stored!.object || stored!;
    return { attachment: ([] as JsonLdDocument[]).concat(object.attachment)[0]!, calls };
  };

  const create = (
    to: string[],
    attachment: JsonLdDocument = { type: 'Image', url: FILE, mediaType: 'image/gif', name: 'dancing cat' }
  ) => ({
    type: 'Create',
    actor: ALICE,
    to,
    object: { type: 'Note', attributedTo: ALICE, content: 'look', attachment: [attachment] }
  });

  const asVideo = {
    type: 'Video',
    url: FILE,
    mediaType: 'video/mp4',
    presentation: 'gif',
    icon: { type: 'Image', url: PUBLIC_POSTER, mediaType: 'image/webp' },
    width: 480,
    height: 270,
    duration: 'PT2.4S',
    blurhash: BLURHASH,
    name: 'dancing cat'
  };

  test('a public post made after the pipeline finished goes out as a GIF-presented Video', async () => {
    const { attachment } = await post(create([PUBLIC]), { file: publicResult() });
    expect(attachment).toEqual(asVideo);
  });

  test('whatever the client called it: a Document, or no type at all', async () => {
    for (const written of [
      { type: 'Document', url: FILE, mediaType: 'image/gif' },
      { url: FILE },
      { type: 'Image', url: FILE, mediaType: 'image/gif', presentation: 'loop' }
    ]) {
      const { attachment } = await post(create([PUBLIC], written), { file: publicResult() });
      expect(attachment).toMatchObject({ type: 'Video', mediaType: 'video/mp4', presentation: 'gif' });
    }
  });

  test('an attachment written with href keeps the poster when it is rebuilt with url', async () => {
    const { attachment } = await post(
      create([PUBLIC], { type: 'Image', href: FILE, mediaType: 'image/gif', name: 'dancing cat' }),
      {
        file: publicResult()
      }
    );
    expect(attachment).toMatchObject({ ...asVideo });
    expect(attachment.href).toBeUndefined();
  });

  test('a public post made while the file is still in the private tier (before promotion) is a Video too', async () => {
    // holdPublic makes the file public before the post is delivered, and its
    // readers are sent to the private-tier MP4 through a signed link until
    // the promotion lands, so they get video either way. No poster yet.
    const { attachment } = await post(create([PUBLIC]), { file: privateResult() });
    // eslint-disable-next-line @typescript-eslint/no-unused-vars -- icon is taken out of the expected attachment.
    const { icon, ...rest } = asVideo;
    expect(attachment).toEqual(rest);
  });

  test('a followers-only post whose readers are sent to the private-tier MP4 says so', async () => {
    const { attachment, calls } = await post(create([`${ALICE}/followers`]), { file: privateResult() });
    expect(attachment).toMatchObject({ type: 'Video', mediaType: 'video/mp4', presentation: 'gif' });
    expect(calls).toContain('webacl.resource.isPublic');
  });

  test('a followers-only post of a file already public (an earlier public post) is a Video', async () => {
    const { attachment } = await post(create([`${ALICE}/followers`]), { file: publicResult(), filePublic: true });
    expect(attachment).toEqual(asVideo);
  });

  test('while the pod still serves the GIF itself, the attachment stays the GIF it is', async () => {
    const written = { type: 'Image', url: FILE, mediaType: 'image/gif', name: 'dancing cat' };
    // Without the signing key the pod cannot send readers to the private tier.
    const unsigned = await post(create([`${ALICE}/followers`]), {
      file: privateResult(),
      privacy: settings({ mediaUrlSigningSecret: '' })
    });
    expect(unsigned.attachment).toMatchObject(written);
    expect(unsigned.attachment.presentation).toBeUndefined();

    // A public-tier URL the pod cannot verify (owner-written, or the binding
    // key changed): the pod serves the original, so nothing changes.
    const unbound = await post(create([PUBLIC]), {
      file: publicResult(),
      bindingSecret: 'another-binding-secret-0123456789'
    });
    expect(unbound.attachment.type).toBe('Image');
    expect(unbound.attachment.presentation).toBeUndefined();

    // Not processed yet: the GIF is what readers get.
    const pending = await post(create([PUBLIC]), { file: uploadedGif() });
    expect(pending.attachment).toEqual(written);
  });

  test('a client\'s own presentation "gif" is kept on a Video only', async () => {
    const plainVideo = { ...publicResult() };
    delete plainVideo.presentation;
    delete plainVideo.icon;
    const { attachment } = await post(
      create([PUBLIC], { type: 'Video', url: FILE, mediaType: 'video/mp4', presentation: 'gif' }),
      { file: plainVideo }
    );
    // The client's own "gif" on its own Video is its to make; on an Image it is not.
    expect(attachment.presentation).toBe('gif');
    const onImage = await post(
      create([PUBLIC], { type: 'Image', url: FILE, mediaType: 'image/png', presentation: 'gif' }),
      {
        file: uploadedGif()
      }
    );
    expect(onImage.attachment.presentation).toBeUndefined();
  });
});

describe('FEP-1311 normalisation keeps the GIF presentation', () => {
  test('presentation "gif" survives on a Video, under either spelling, when the item is rebuilt', () => {
    expect(
      normalizeMediaAttachment({ type: 'Video', href: 'https://remote.example/a.mp4', presentation: 'gif' })
    ).toEqual({ type: 'Video', url: 'https://remote.example/a.mp4', mediaType: 'video/mp4', presentation: 'gif' });
    expect(
      normalizeMediaAttachment({ type: 'Document', url: 'https://remote.example/a.mp4', 'apods:presentation': 'gif' })
    ).toEqual({
      type: 'Video',
      url: 'https://remote.example/a.mp4',
      mediaType: 'video/mp4',
      'apods:presentation': 'gif'
    });
  });

  test('a poster is kept only as one https image', () => {
    const base = { type: 'Video', href: 'https://pod.example/alice/files/a', mediaType: 'video/mp4' };
    const poster = (icon: unknown) => normalizeMediaAttachment({ ...base, icon }).icon;
    expect(poster({ type: 'Image', url: 'https://media.example/p.webp', mediaType: 'image/webp' })).toEqual({
      type: 'Image',
      url: 'https://media.example/p.webp',
      mediaType: 'image/webp'
    });
    expect(poster('https://media.example/p.webp')).toBe('https://media.example/p.webp');
    expect(poster('http://media.example/p.webp')).toBeUndefined();
    expect(poster({ type: 'Link', url: 'https://media.example/p.webp' })).toBeUndefined();
    expect(poster({ type: 'Image', url: 'javascript:alert(1)' })).toBeUndefined();
    expect(poster({ type: 'Image', url: 'https://media.example/p.webp', mediaType: 'text/html' })).toEqual({
      type: 'Image',
      url: 'https://media.example/p.webp'
    });
  });

  test('any other value, or "gif" on anything but a Video, is dropped', () => {
    const video = { type: 'Video', url: 'https://remote.example/a.mp4', mediaType: 'video/mp4' };
    for (const presentation of ['GIF', 'loop', '', 1, ['gif'], { '@value': 'gif' }]) {
      expect(normalizeMediaAttachment({ ...video, presentation })).toEqual(video);
    }
    const image = { type: 'Image', url: 'https://remote.example/a.png', mediaType: 'image/png' };
    expect(normalizeMediaAttachment({ ...image, presentation: 'gif' })).toEqual(image);
    const audio = { type: 'Audio', url: 'https://remote.example/a.mp3', mediaType: 'audio/mpeg' };
    expect(normalizeMediaAttachment({ ...audio, 'apods:presentation': 'gif' })).toEqual(audio);
  });

  test('an Image whose mediaType names video is a Video (and the other way round); Audio is left alone', () => {
    expect(
      normalizeMediaAttachment({
        type: 'Image',
        url: 'https://pod.example/alice/data/semapps/file/dance.gif',
        mediaType: 'video/mp4',
        presentation: 'gif'
      })
    ).toEqual({
      type: 'Video',
      url: 'https://pod.example/alice/data/semapps/file/dance.gif',
      mediaType: 'video/mp4',
      presentation: 'gif'
    });
    expect(
      normalizeMediaAttachment({ type: 'Video', url: 'https://remote.example/a.gif', mediaType: 'image/gif' }).type
    ).toBe('Image');
    const audio = { type: 'Audio', url: 'https://remote.example/a.m4a', mediaType: 'video/mp4' };
    expect(normalizeMediaAttachment(audio)).toBe(audio);
  });
});

describe('a post waits for its GIF to be processed', () => {
  const holding = (overrides = {}) => ({
    ...readMediaPrivacySettings({}),
    mediaUrlSigningSecret: MEDIA_SECRET,
    gifHoldMs: 2000,
    gifHoldPollMs: 10,
    ...overrides
  });
  const create = (to: string[], attachment: JsonLdDocument = { type: 'Image', url: FILE, mediaType: 'image/gif' }) => ({
    type: 'Create',
    actor: ALICE,
    to,
    object: { type: 'Note', attributedTo: ALICE, content: 'look', attachment: [attachment] }
  });

  // The post helper of the block above, reached through a fresh describe.
  const postWith = async (
    activity: JsonLdDocument,
    options: {
      initial: JsonLdDocument;
      arrives?: () => JsonLdDocument;
      arriveAfterPolls?: number;
      active?: boolean;
      privacy?: ReturnType<typeof holding>;
    }
  ) => {
    const calls: string[] = [];
    let file = options.initial;
    let polls = 0;
    const handlers: Handlers = {
      'ldp.resource.getTypes': ({ resourceUri }) => (resourceUri === FILE ? [FILE_TYPE] : []),
      'ldp.resource.get': ({ resourceUri }) => {
        if (resourceUri !== FILE) throw Object.assign(new Error('not found'), { code: 404 });
        polls += 1;
        if (options.arriveAfterPolls != null && polls > options.arriveAfterPolls && options.arrives) {
          file = options.arrives();
        }
        return file;
      },
      'webacl.resource.isPublic': () => false,
      'webacl.resource.addRights': () => {},
      'webacl.resource.removeRights': () => {},
      'media-pipeline-emitter.isActive': () => options.active !== false,
      'media-pipeline-emitter.promote': () => ({ queued: true }),
      'activitypub.activity.getRecipients': () => [],
      'jsonld.context.get': () => 'https://pod.example/.well-known/context.jsonld'
    };
    const warnings: string[] = [];
    const ctx = {
      params: { collectionUri: `${ALICE}/outbox`, ...activity },
      meta: {},
      service: { logger: { warn: (message: string) => warnings.push(message), error: () => {}, info: () => {} } },
      call: async (action: string, params: HandlerParams) => {
        calls.push(action);
        if (!handlers[action]) throw new Error(`unexpected call ${action}`);
        return handlers[action](params);
      }
    };
    let stored: JsonLdDocument | undefined;
    const outbox = async (c: { params: JsonLdDocument }) => {
      calls.push('outbox.deliver');
      stored = c.params;
      return c.params;
    };
    const normalize = MediaAttachmentsMiddleware().localAction(outbox, { name: 'activitypub.outbox.post' });
    const audience = MediaAudienceMiddleware({
      baseUrl: BASE,
      settings: options.privacy || holding(),
      origins: ORIGINS,
      bindingSecret: BINDING_SECRET
    }).localAction(normalize, { name: 'activitypub.outbox.post' });
    const started = Date.now();
    await audience(ctx);
    const object = stored!.object || stored!;
    return {
      attachment: ([] as JsonLdDocument[]).concat(object.attachment)[0]!,
      object,
      context: stored!['@context'],
      calls,
      warnings,
      elapsed: Date.now() - started
    };
  };

  test('a public post is promoted first and goes out once the MP4 is ready, already a GIF-presented Video', async () => {
    const { attachment, calls } = await postWith(create([PUBLIC]), {
      initial: uploadedGif(),
      arrives: publicResult,
      arriveAfterPolls: 3
    });
    expect(attachment).toMatchObject({ type: 'Video', mediaType: 'video/mp4', presentation: 'gif' });
    const promotes = calls.filter(call => call === 'media-pipeline-emitter.promote');
    expect(promotes).toHaveLength(1);
    expect(calls.indexOf('media-pipeline-emitter.promote')).toBeLessThan(calls.indexOf('outbox.deliver'));
  });

  test('a followers-only post waits for the upload-time result, without promoting', async () => {
    const { attachment, calls } = await postWith(create([`${ALICE}/followers`]), {
      initial: uploadedGif(),
      arrives: privateResult,
      arriveAfterPolls: 3
    });
    expect(attachment).toMatchObject({ type: 'Video', mediaType: 'video/mp4', presentation: 'gif' });
    expect(calls).not.toContain('media-pipeline-emitter.promote');
  });

  test('a GIF already processed for this audience is not held or promoted again', async () => {
    const { calls } = await postWith(create([PUBLIC]), { initial: publicResult() });
    expect(calls.filter(call => call === 'media-pipeline-emitter.promote')).toHaveLength(1); // after delivery, as before
    expect(calls.indexOf('media-pipeline-emitter.promote')).toBeGreaterThan(calls.indexOf('outbox.deliver'));
    expect(calls).not.toContain('media-pipeline-emitter.isActive');
  });

  test('without a media pipeline the post goes out at once, as written', async () => {
    const { attachment, elapsed } = await postWith(create([`${ALICE}/followers`]), {
      initial: uploadedGif(),
      active: false
    });
    expect(attachment).toMatchObject({ type: 'Image', mediaType: 'image/gif' });
    expect(attachment.presentation).toBeUndefined();
    expect(elapsed).toBeLessThan(500);
  });

  test('past the limit the post goes out as written, with a warning', async () => {
    const { attachment, warnings, elapsed } = await postWith(create([`${ALICE}/followers`]), {
      initial: uploadedGif(),
      privacy: holding({ gifHoldMs: 100 })
    });
    expect(attachment).toMatchObject({ type: 'Image', mediaType: 'image/gif' });
    expect(elapsed).toBeGreaterThanOrEqual(100);
    expect(warnings.some(message => /before the media pipeline finished 1 file/.test(message))).toBe(true);
  });

  test('other uploads are never held', async () => {
    const png = { ...uploadedGif(), 'semapps:mimeType': 'image/png' };
    const { calls } = await postWith(
      create([`${ALICE}/followers`], { type: 'Image', url: FILE, mediaType: 'image/png' }),
      {
        initial: png
      }
    );
    expect(calls).not.toContain('media-pipeline-emitter.isActive');
  });

  describe('and a new public post for its pictures to be looked at', () => {
    const png = { ...uploadedGif(), 'semapps:mimeType': 'image/png' };
    const picture = { type: 'Image', url: FILE, mediaType: 'image/png' };
    const looked = (found: JsonLdDocument = {}) => ({
      ...png,
      'apods:mediaPipelineVisibility': 'public',
      ...found
    });
    const nude = () =>
      looked({
        sensitive: true,
        'as:sensitive': true,
        'apods:mediaPipelineModerationAction': 'label',
        'apods:mediaPipelineModerationLabel': ['nudity']
      });
    const MARKED = { sensitive: 'as:sensitive' };

    test('one that may show nudity makes the post sensitive before it goes out', async () => {
      const { object, context, attachment, calls } = await postWith(create([PUBLIC], picture), {
        initial: png,
        arrives: nude,
        arriveAfterPolls: 3
      });
      expect(object.sensitive).toBe(true);
      expect(context).toEqual(['https://pod.example/.well-known/context.jsonld', MARKED]);
      expect(attachment).toEqual(picture);
      expect(object.summary).toBeUndefined();
      expect(calls.filter(call => call === 'media-pipeline-emitter.promote')).toHaveLength(1);
      expect(calls.indexOf('media-pipeline-emitter.promote')).toBeLessThan(calls.indexOf('outbox.deliver'));
    });

    test("the post's own context is kept, also for a Note posted on its own", async () => {
      const own = ['https://www.w3.org/ns/activitystreams', { toot: 'http://joinmastodon.org/ns#' }];
      const note = { '@context': own, type: 'Note', attributedTo: ALICE, to: [PUBLIC], attachment: [picture] };
      const { object, context } = await postWith(note, { initial: nude() });
      expect(object).toMatchObject({ type: 'Note', sensitive: true });
      expect(context).toEqual([...own, MARKED]);
    });

    test('one that shows nothing of the kind, or that the author marked on the file, leaves the post as written', async () => {
      for (const file of [looked(), looked({ sensitive: true })]) {
        const { object, context } = await postWith(create([PUBLIC], picture), {
          initial: png,
          arrives: () => file,
          arriveAfterPolls: 2
        });
        expect(object).not.toHaveProperty('sensitive');
        expect(context).toBeUndefined();
      }
    });

    test('an edit keeps what the author says of it, without waiting', async () => {
      const edit = { ...create([PUBLIC], picture), type: 'Update' };
      (edit.object as JsonLdDocument).sensitive = false;
      const { object, calls } = await postWith(edit, { initial: nude() });
      expect(object.sensitive).toBe(false);
      expect(calls).not.toContain('media-pipeline-emitter.isActive');
    });

    test('a picture that takes longer, and a pipeline that is off, never stop the post', async () => {
      const slow = await postWith(create([PUBLIC], picture), { initial: png, privacy: holding({ reviewHoldMs: 100 }) });
      expect(slow.object).not.toHaveProperty('sensitive');
      expect(slow.elapsed).toBeLessThan(1500);
      expect(slow.warnings.some(message => /before the media pipeline finished 1 file/.test(message))).toBe(true);
      const off = await postWith(create([PUBLIC], picture), { initial: png, active: false });
      expect(off.elapsed).toBeLessThan(500);
    });

    test('the wait is 5 s by default, and POD_MEDIA_REVIEW_HOLD_MS=0 turns it off', async () => {
      expect(readMediaPrivacySettings({}).reviewHoldMs).toBe(5000);
      expect(readMediaPrivacySettings({ POD_MEDIA_REVIEW_HOLD_MS: '0' }).reviewHoldMs).toBe(0);
      const { calls } = await postWith(create([PUBLIC], picture), {
        initial: png,
        privacy: holding({ reviewHoldMs: 0 })
      });
      expect(calls).not.toContain('media-pipeline-emitter.isActive');
    });
  });

  test('the hold is on by default, 20 s at most, and POD_MEDIA_GIF_HOLD_MS=0 turns it off', () => {
    expect(readMediaPrivacySettings({}).gifHoldMs).toBe(20_000);
    expect(readMediaPrivacySettings({ POD_MEDIA_GIF_HOLD_MS: '0' }).gifHoldMs).toBe(0);
    expect(readMediaPrivacySettings({ POD_MEDIA_GIF_HOLD_MS: '999999' }).gifHoldMs).toBe(120_000);
  });
});
