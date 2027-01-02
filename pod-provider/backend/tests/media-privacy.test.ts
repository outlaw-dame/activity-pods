/**
 * Non-public media: uploads private by default, audience grants from posts,
 * capability links for servers that fetch media unsigned, signed redirects to
 * the private CDN tier, and cache headers for non-public files.
 *
 * The first two tests describe the exposure on the code before this change:
 * every upload got anonymous read (files.mts newResourcesPermissions) and was
 * served with `Cache-Control: public, max-age=31536000` whatever the post's
 * audience. Both fail on that code.
 */

jest.mock('../config/config', () => ({
  SHAPE_REPOSITORY_URL: 'https://shapes.example'
}));

// Only the plain-object parts of @semapps/ldp are used here; mocking it keeps
// these unit tests independent of Sharp's native build.
jest.mock('@semapps/ldp', () => ({
  ControlledContainerMixin: {},
  MimeTypesMixin: {},
  getDatasetFromUri: () => 'alice'
}));

const { mkdtempSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const path = require('node:path');
const { MediaAudienceMiddleware } = require('../middlewares/media-audience.mts');
const { MediaFileAccessMiddleware } = require('../middlewares/media-file-access.mts');
const signing = require('../utils/media-signing.mts');
const { readMediaPrivacySettings } = require('../utils/media-privacy-settings.mts');
const { signDeliveryBinding, verifyDeliveryBinding, bindingOf } = require('../utils/media-delivery-binding.mts');

const BASE = 'https://pod.example/';
const ALICE = 'https://pod.example/alice';
const FILE = 'https://pod.example/alice/data/semapps/file/photo.png';
const OTHER_FILE = 'https://pod.example/bob/data/semapps/file/b.png';
const NOTE = 'https://pod.example/alice/data/as/note/n1';
const PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';
const MEDIA_SECRET = 'test-signing-secret-0123456789abcdef';
const CAP_SECRET = 'capability-secret-0123456789abcdefgh';
const FILE_TYPE = 'http://semapps.org/ns/core#File';
const PRIVATE_NAME = 'ee3e621648401cc15923558b3b1c6e444b9d8d7ab1ed3ce0d37fb08459d75e55';
const VICTIM_NAME = '0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0';
const BINDING_SECRET = 'binding-secret-0123456789abcdefghij';
const CDN_URL = 'https://media.example/media/9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08.webp';
const MEDIA_ORIGINS = {
  publicOrigins: new Set(['https://media.example']),
  privateOrigins: new Set(['https://media.example'])
};

/** A file resource (a JSON-LD document) with the fields these tests read. */
type FileResource = { url: string } & Record<string, unknown>;

/** A file resource as the pipeline callback leaves it: url plus the pod's binding for it. */
const bound = <F extends FileResource>(file: F, resourceUri = FILE) => ({
  ...file,
  'apods:mediaPipelineUrlBinding': signDeliveryBinding(resourceUri, file.url, BINDING_SECRET)
});

const settings = (overrides: Record<string, unknown> = {}) => ({
  ...readMediaPrivacySettings({}),
  mediaUrlSigningSecret: MEDIA_SECRET,
  capabilitySecret: CAP_SECRET,
  ...overrides
});

const loadFilesService = (env: string | undefined) => {
  const previous = process.env.POD_UPLOADS_PUBLIC_BY_DEFAULT;
  if (env === undefined) delete process.env.POD_UPLOADS_PUBLIC_BY_DEFAULT;
  else process.env.POD_UPLOADS_PUBLIC_BY_DEFAULT = env;
  let service: { settings: Record<string, unknown> } | undefined;
  jest.isolateModules(() => {
    ({ FilesService: service } = require('../services/files.mts'));
  });
  if (previous === undefined) delete process.env.POD_UPLOADS_PUBLIC_BY_DEFAULT;
  else process.env.POD_UPLOADS_PUBLIC_BY_DEFAULT = previous;
  // isolateModules runs its callback before returning, so the service is set.
  return service!;
};

/** A double for one action: it gets the Moleculer call params and options. */
type CallHandler = (params: any, opts?: any) => unknown;
interface Call {
  action: string;
  params?: any;
  opts?: unknown;
}
/** The ctx.meta fields the middlewares read and write. */
interface MediaMeta {
  webId?: string;
  originalHeaders?: Record<string, string>;
  $responseHeaders?: Record<string, string>;
  $statusCode?: number;
  $location?: string;
}

/** A ctx whose ctx.call answers from a table of handlers and records calls. params are a JSON-LD activity or LDP params. */
const makeCtx = (params: Record<string, any>, handlers: Record<string, CallHandler>, meta: MediaMeta = {}) => {
  const calls: Call[] = [];
  const ctx = {
    params,
    meta,
    service: { logger: { warn: () => {}, error: () => {}, info: () => {} } },
    call: async (action: string, callParams?: any, opts?: unknown) => {
      calls.push({ action, params: callParams, opts });
      const handler = handlers[action];
      if (!handler) throw Object.assign(new Error(`unexpected call ${action}`), { code: 500 });
      return handler(callParams, opts);
    }
  };
  return { ctx, calls };
};
type MediaCtx = ReturnType<typeof makeCtx>['ctx'];

describe('exposure on the previous code', () => {
  test('uploads are not world-readable by default', () => {
    const files = loadFilesService(undefined);
    expect(files.settings.newResourcesPermissions).toEqual({});
  });

  test('POD_UPLOADS_PUBLIC_BY_DEFAULT=true restores the old default', () => {
    const files = loadFilesService('true');
    expect(files.settings.newResourcesPermissions).toEqual({ anon: { read: true } });
  });

  test('non-public file bytes are not sent with a public, year-long cache header', async () => {
    // `next` reproduces what @semapps/ldp api.get does for a file.
    const next = async (ctx: MediaCtx) => {
      ctx.meta.$responseHeaders = { 'Cache-Control': 'public, max-age=31536000', Vary: 'Accept' };
      return Buffer.from('bytes');
    };
    const { ctx } = makeCtx(
      { username: 'alice', slugParts: ['data', 'semapps', 'file', 'photo.png'] },
      {
        'ldp.registry.getByUri': () => ({ acceptedTypes: ['semapps:File'] }),
        'ldp.resource.getTypes': () => [FILE_TYPE],
        'ldp.resource.get': () => ({ id: FILE, url: FILE }),
        'webacl.resource.isPublic': () => false
      },
      { webId: ALICE }
    );
    const handler = MediaFileAccessMiddleware({ baseUrl: BASE, settings: settings() }).localAction(next, {
      name: 'ldp.api.get'
    });
    await handler(ctx);
    expect(ctx.meta.$responseHeaders!['Cache-Control']).toMatch(/^private, max-age=\d+$/);
  });
});

describe('media signing', () => {
  test('capability links have a key wherever the pod has a binding secret, and it is not that secret', () => {
    const binding = 'b'.repeat(40);
    const keyOf = (env: Record<string, string>) => readMediaPrivacySettings(env).capabilitySecret;
    expect(keyOf({ POD_MEDIA_BINDING_SECRET: binding })).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(keyOf({ POD_MEDIA_BINDING_SECRET: binding })).not.toBe(keyOf({ POD_MEDIA_BINDING_SECRET: 'c'.repeat(40) }));
    expect(keyOf({ POD_MEDIA_BINDING_SECRET: binding, POD_MEDIA_CAPABILITY_SECRET: 'own' })).toBe('own');
    expect(keyOf({ POD_MEDIA_BINDING_SECRET: 'short' })).toBe('');
    expect(keyOf({})).toBe('');
  });

  test('private CDN links match the vector pinned in the media pipeline sidecar', () => {
    const url = `https://media.example/media/private/${PRIVATE_NAME}/original.webp`;
    expect(signing.isPrivateMediaUrl(url)).toBe(true);
    expect(signing.signPrivateMediaUrl(url, { secret: MEDIA_SECRET, exp: 1900000000 })).toBe(
      `https://media.example/media/_s/1900000000/4WkBw36SmIHDvsZTXDR9TvejTg5Z33RStRqJhcymCA8/private/${PRIVATE_NAME}/original.webp`
    );
    expect(signing.isPrivateMediaUrl(FILE)).toBe(false);
    expect(signing.isPrivateMediaUrl('https://media.example/media/private/not-a-name/original.webp')).toBe(false);
  });

  test('file capabilities verify only for the same file, unexpired, untampered', () => {
    const now = 1_800_000_000;
    const token = signing.signFileCapability(FILE, { secret: CAP_SECRET, exp: now + 60 });
    const opts = { secret: CAP_SECRET, nowSeconds: now, maxTtlSeconds: 3600 };
    expect(signing.verifyFileCapability(FILE, token, opts)).toEqual({ ok: true, exp: now + 60 });
    expect(signing.verifyFileCapability(OTHER_FILE, token, opts).ok).toBe(false);
    expect(signing.verifyFileCapability(FILE, token, { ...opts, nowSeconds: now + 61 }).reason).toBe('expired');
    expect(
      signing.verifyFileCapability(
        FILE,
        token.replace(/.$/, (c: string) => (c === 'A' ? 'B' : 'A')),
        opts
      ).ok
    ).toBe(false);
    const long = signing.signFileCapability(FILE, { secret: CAP_SECRET, exp: now + 7200 });
    expect(signing.verifyFileCapability(FILE, long, opts).reason).toBe('too-long');
    expect(signing.verifyFileCapability(FILE, token, { ...opts, secret: '' }).reason).toBe('disabled');
  });

  test('capability links round-trip through a URL', () => {
    const url = signing.withCapability(FILE, '123.abc');
    expect(signing.splitCapability(url)).toEqual({ uri: FILE, cap: '123.abc' });
    expect(signing.splitCapability(FILE)).toEqual({ uri: FILE, cap: null });
  });
});

describe('MediaAudienceMiddleware', () => {
  interface RunOptions {
    recipients?: string[];
    typesByUri?: Record<string, string[]>;
    failGrant?: boolean;
    failPost?: boolean;
    publicAlready?: string[];
    /** File resources as the pipeline left them, by URI. */
    processed?: Record<string, object>;
  }
  const run = async (
    activity: Record<string, any>,
    {
      recipients = [],
      typesByUri = {},
      failGrant = false,
      failPost = false,
      publicAlready = [],
      processed = {}
    }: RunOptions = {}
  ) => {
    const { ctx, calls } = makeCtx(
      { collectionUri: `${ALICE}/outbox`, ...activity },
      {
        'ldp.resource.getTypes': ({ resourceUri }) => {
          if (!(resourceUri in typesByUri)) throw Object.assign(new Error('not found'), { code: 404 });
          return typesByUri[resourceUri];
        },
        'webacl.resource.isPublic': ({ resourceUri }) => publicAlready.includes(resourceUri),
        'webacl.resource.addRights': () => {
          if (failGrant) throw new Error('triplestore down');
        },
        'webacl.resource.removeRights': () => {},
        'ldp.resource.get': ({ resourceUri }) => {
          if (!(resourceUri in processed)) throw Object.assign(new Error('not found'), { code: 404 });
          return processed[resourceUri];
        },
        'media-pipeline-emitter.promote': () => ({ queued: true }),
        'activitypub.activity.getRecipients': () => recipients
      }
    );
    // The activity the outbox was given, a JSON-LD document.
    let posted: any;
    const next = async (c: MediaCtx) => {
      posted = c.params;
      calls.push({ action: 'next' });
      if (failPost) throw new Error('outbox failed');
      return { ...c.params, id: 'https://pod.example/alice/data/as/activity/a1' };
    };
    const handler = MediaAudienceMiddleware({
      baseUrl: BASE,
      settings: settings(),
      origins: MEDIA_ORIGINS,
      bindingSecret: BINDING_SECRET
    }).localAction(next, {
      name: 'activitypub.outbox.post'
    });
    // What the outbox answered, a JSON-LD document.
    let result: any;
    let error: Error | undefined;
    try {
      result = await handler(ctx);
    } catch (thrown) {
      error = thrown as Error;
    }
    return { calls, posted, result, error };
  };

  test('a public post makes its own attached file readable by anyone and promotes it', async () => {
    const { calls, posted } = await run(
      {
        type: 'Create',
        actor: ALICE,
        to: [PUBLIC],
        object: {
          type: 'Note',
          id: NOTE,
          attachment: [
            { type: 'Image', url: FILE },
            { type: 'Image', url: OTHER_FILE }
          ]
        }
      },
      { typesByUri: { [FILE]: [FILE_TYPE], [OTHER_FILE]: [FILE_TYPE] } }
    );
    expect(posted.object.attachment[0].url).toBe(FILE);
    const grants = calls.filter(c => c.action === 'webacl.resource.addRights');
    expect(grants).toHaveLength(1);
    expect(grants[0]!.params).toEqual({
      resourceUri: FILE,
      additionalRights: { anon: { read: true } },
      webId: 'system'
    });
    expect(calls.filter(c => c.action === 'media-pipeline-emitter.promote').map(c => c.params.resourceUri)).toEqual([
      FILE
    ]);
    expect(calls.some(c => c.params?.resourceUri === OTHER_FILE && c.action !== 'ldp.resource.getTypes')).toBe(false);
  });

  test('a public post describes processed files with their digestMultibase and type', async () => {
    const cdn = 'https://media.example/media/9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08.webp';
    const digest = 'zQmYbWjGCcHg9fDBJrkn9ns5JuyhWt8Z6CzK2wT8dFYWfuP';
    const { posted } = await run(
      {
        type: 'Create',
        actor: ALICE,
        to: [PUBLIC],
        object: { type: 'Note', attachment: [{ type: 'Image', url: FILE, mediaType: 'image/png' }] }
      },
      {
        typesByUri: { [FILE]: [FILE_TYPE] },
        processed: {
          [FILE]: bound({
            id: FILE,
            url: cdn,
            mediaType: 'image/webp',
            digestMultibase: digest,
            'apods:mediaPipelineVisibility': 'public'
          })
        }
      }
    );
    expect(posted.object.attachment[0]).toEqual({
      type: 'Image',
      url: FILE,
      mediaType: 'image/webp',
      digestMultibase: digest
    });
  });

  test('every post carries the size, duration and blurhash the pipeline found; only a public one the digest', async () => {
    const processed = {
      [FILE]: bound({
        id: FILE,
        url: CDN_URL,
        mediaType: 'image/webp',
        digestMultibase: 'zQmYbWjGCcHg9fDBJrkn9ns5JuyhWt8Z6CzK2wT8dFYWfuP',
        width: 640,
        height: '480',
        blurhash: 'LEHV6nWB2yk8pyo0adR*.7kCMdnj',
        duration: 'PT2.5S',
        'apods:mediaPipelineVisibility': 'public'
      })
    };
    const facts = { width: 640, height: 480, blurhash: 'LEHV6nWB2yk8pyo0adR*.7kCMdnj', duration: 'PT2.5S' };

    const followersOnly = await run(
      {
        type: 'Create',
        actor: ALICE,
        to: [`${ALICE}/followers`],
        object: { type: 'Note', attachment: [{ type: 'Image', url: FILE, mediaType: 'image/png', name: 'alt' }] }
      },
      { typesByUri: { [FILE]: [FILE_TYPE] }, processed }
    );
    const shared = followersOnly.posted.object.attachment[0];
    expect(shared).toMatchObject({ type: 'Image', mediaType: 'image/png', name: 'alt', ...facts });
    expect(shared.digestMultibase).toBeUndefined();

    const publicPost = await run(
      {
        type: 'Create',
        actor: ALICE,
        to: [PUBLIC],
        object: { type: 'Note', attachment: [{ type: 'Image', url: FILE, mediaType: 'image/png', width: 100 }] }
      },
      { typesByUri: { [FILE]: [FILE_TYPE] }, processed }
    );
    expect(publicPost.posted.object.attachment[0]).toEqual({
      type: 'Image',
      url: FILE,
      mediaType: 'image/webp',
      digestMultibase: processed[FILE].digestMultibase,
      ...facts,
      width: 100 // what the poster wrote wins
    });
  });

  test('a public video served as its playback MP4 advertises that type even without a digest', async () => {
    const { posted } = await run(
      {
        type: 'Create',
        actor: ALICE,
        to: [PUBLIC],
        object: { type: 'Note', attachment: [{ type: 'Video', url: FILE, mediaType: 'video/quicktime' }] }
      },
      {
        typesByUri: { [FILE]: [FILE_TYPE] },
        processed: {
          [FILE]: bound({ id: FILE, url: CDN_URL, mediaType: 'video/mp4', 'apods:mediaPipelineVisibility': 'public' })
        }
      }
    );
    expect(posted.object.attachment[0]).toEqual({ type: 'Video', url: FILE, mediaType: 'video/mp4' });
  });

  test("a processed URL the pod won't send readers to describes nothing about the bytes", async () => {
    // Owner-written (no binding from the pipeline callback): the pod serves
    // the original, so the type the poster wrote stands.
    const { posted } = await run(
      {
        type: 'Create',
        actor: ALICE,
        to: [PUBLIC],
        object: { type: 'Note', attachment: [{ type: 'Image', url: FILE, mediaType: 'image/png' }] }
      },
      {
        typesByUri: { [FILE]: [FILE_TYPE] },
        processed: {
          [FILE]: {
            id: FILE,
            url: CDN_URL,
            mediaType: 'image/webp',
            digestMultibase: 'zQmYbWjGCcHg9fDBJrkn9ns5JuyhWt8Z6CzK2wT8dFYWfuP',
            'apods:mediaPipelineVisibility': 'public'
          }
        }
      }
    );
    expect(posted.object.attachment[0]).toEqual({ type: 'Image', url: FILE, mediaType: 'image/png' });
  });

  test('a malformed blurhash or duration on the file is not passed on', async () => {
    const { posted } = await run(
      { type: 'Create', actor: ALICE, to: [PUBLIC], object: { type: 'Note', attachment: [{ url: FILE }] } },
      {
        typesByUri: { [FILE]: [FILE_TYPE] },
        processed: { [FILE]: { id: FILE, url: FILE, blurhash: '<script>', duration: '12', width: -3 } }
      }
    );
    expect(posted.object.attachment[0]).toEqual({ url: FILE });
  });

  test('public read is in place before the post is delivered', async () => {
    const { calls } = await run(
      { type: 'Create', actor: ALICE, to: [PUBLIC], object: { type: 'Note', attachment: { url: FILE } } },
      { typesByUri: { [FILE]: [FILE_TYPE] } }
    );
    const order = calls.map(c => c.action);
    expect(order.indexOf('webacl.resource.addRights')).toBeLessThan(order.indexOf('next'));
  });

  test('if posting fails, public read granted for it is taken back, but not on files already public', async () => {
    const { calls, error } = await run(
      {
        type: 'Create',
        actor: ALICE,
        to: [PUBLIC],
        object: { type: 'Note', attachment: [{ url: FILE }, { url: `${ALICE}/data/semapps/file/old.png` }] }
      },
      {
        typesByUri: { [FILE]: [FILE_TYPE], [`${ALICE}/data/semapps/file/old.png`]: [FILE_TYPE] },
        publicAlready: [`${ALICE}/data/semapps/file/old.png`],
        failPost: true
      }
    );
    expect(error!.message).toBe('outbox failed');
    const revoked = calls.filter(c => c.action === 'webacl.resource.removeRights').map(c => c.params);
    expect(revoked).toEqual([{ resourceUri: FILE, rights: { anon: { read: true } }, webId: 'system' }]);
    expect(calls.some(c => c.action === 'media-pipeline-emitter.promote')).toBe(false);
  });

  test('a followers-only post shares the file with its recipients and links it with an expiring capability', async () => {
    const followers = ['https://remote.example/users/bea', 'https://pod.example/carl'];
    const { calls, posted } = await run(
      {
        type: 'Create',
        actor: ALICE,
        to: [`${ALICE}/followers`],
        object: { type: 'Note', id: NOTE, attachment: { type: 'Document', url: FILE } }
      },
      { recipients: [...followers, ALICE], typesByUri: { [FILE]: [FILE_TYPE] } }
    );

    const { uri, cap } = signing.splitCapability(posted.object.attachment.url);
    expect(uri).toBe(FILE);
    const verdict = signing.verifyFileCapability(FILE, cap, {
      secret: CAP_SECRET,
      nowSeconds: Math.floor(Date.now() / 1000),
      maxTtlSeconds: 90 * 24 * 3600
    });
    expect(verdict.ok).toBe(true);
    expect(verdict.exp - Date.now() / 1000).toBeGreaterThan(29 * 24 * 3600);

    const grants = calls.filter(c => c.action === 'webacl.resource.addRights');
    expect(grants).toHaveLength(1);
    expect(grants[0]!.params.additionalRights).toEqual({ user: { uri: followers, read: true } });
    expect(calls.some(c => c.action === 'media-pipeline-emitter.promote')).toBe(false);
  });

  test('a public bare Note (no Create around it) makes its attached file public', async () => {
    const { calls, posted } = await run(
      {
        type: 'Note',
        attributedTo: ALICE,
        to: [PUBLIC],
        attachment: [{ type: 'Image', url: FILE }]
      },
      { typesByUri: { [FILE]: [FILE_TYPE] } }
    );
    // The bare object is passed on as it came, for SemApps to wrap.
    expect(posted.type).toBe('Note');
    expect(posted.object).toBeUndefined();
    expect(posted.attachment[0].url).toBe(FILE);
    const order = calls.map(c => c.action);
    expect(order.indexOf('webacl.resource.addRights')).toBeGreaterThan(-1);
    expect(order.indexOf('webacl.resource.addRights')).toBeLessThan(order.indexOf('next'));
    expect(calls.find(c => c.action === 'webacl.resource.addRights')!.params).toEqual({
      resourceUri: FILE,
      additionalRights: { anon: { read: true } },
      webId: 'system'
    });
    expect(calls.filter(c => c.action === 'media-pipeline-emitter.promote').map(c => c.params.resourceUri)).toEqual([
      FILE
    ]);
  });

  test('a followers-only bare Note shares its file with its recipients and links it with a capability', async () => {
    const followers = ['https://remote.example/users/bea'];
    const { calls, posted } = await run(
      {
        type: 'Note',
        attributedTo: ALICE,
        to: [`${ALICE}/followers`],
        attachment: { type: 'Image', url: FILE }
      },
      { recipients: followers, typesByUri: { [FILE]: [FILE_TYPE] } }
    );
    expect(posted.type).toBe('Note');
    expect(posted.to).toEqual([`${ALICE}/followers`]);
    expect(posted.object).toBeUndefined();
    const { uri, cap } = signing.splitCapability(posted.attachment.url);
    expect(uri).toBe(FILE);
    expect(cap).toBeTruthy();
    const grants = calls.filter(c => c.action === 'webacl.resource.addRights');
    expect(grants.map(c => c.params.additionalRights)).toEqual([{ user: { uri: followers, read: true } }]);
  });

  test('blind (bto/bcc) recipients get read on the files of the post they receive, without being disclosed', async () => {
    const { createOutboxPostHandler } = require('../lib/activitypub-service-with-delivery-strategy.mts');
    const visible = 'https://remote.example/users/bea';
    const blindTo = 'https://remote.example/users/hidden-bto';
    const blindCc = 'https://pod.example/carl';
    const objectOnly = 'https://remote.example/users/object-bcc';
    const explicit = (activity: Record<string, string | string[]> | undefined) =>
      ['to', 'bto', 'cc', 'bcc']
        .flatMap(key => ([] as string[]).concat(activity?.[key] ?? []))
        .filter(uri => uri !== PUBLIC);
    const { ctx, calls } = makeCtx(
      {
        collectionUri: `${ALICE}/outbox`,
        type: 'Create',
        actor: ALICE,
        to: [visible],
        bto: [blindTo],
        bcc: blindCc,
        // Object-level blind addressing is stripped and not routed by the outbox.
        object: { id: NOTE, type: 'Note', bcc: [objectOnly], attachment: { type: 'Image', url: FILE } }
      },
      {
        'ldp.resource.getTypes': () => [FILE_TYPE],
        'webacl.resource.addRights': () => {},
        'activitypub.activity.getRecipients': ({ activity }) => explicit(activity)
      }
    );
    // The outbox handler as it runs in the pod: it posts the sanitized
    // activity, and routes the blind recipients only through its own context.
    let delivered: string[] | undefined;
    const nativePost = async (safeCtx: MediaCtx) => {
      // eslint-disable-next-line @typescript-eslint/no-unused-vars -- collectionUri is taken out of the posted activity
      const { collectionUri, ...activity } = safeCtx.params;
      // The getRecipients double above answers with the explicit recipients.
      delivered = (await safeCtx.call('activitypub.activity.getRecipients', { activity })) as string[];
      return { ...activity, id: 'https://pod.example/alice/data/as/activity/a1' };
    };
    const outboxPost = createOutboxPostHandler(nativePost);
    const next = (c: MediaCtx) => outboxPost.call({ settings: { remoteDeliveryMode: 'native' } }, c);
    const handler = MediaAudienceMiddleware({ baseUrl: BASE, settings: settings() }).localAction(next, {
      name: 'activitypub.outbox.post'
    });

    const result = await handler(ctx);

    expect(delivered!.sort()).toEqual([visible, blindTo, blindCc].sort());
    const grants = calls.filter(c => c.action === 'webacl.resource.addRights');
    expect(grants).toHaveLength(1);
    expect(grants[0]!.params.resourceUri).toBe(FILE);
    expect(grants[0]!.params.additionalRights.user.read).toBe(true);
    expect([...grants[0]!.params.additionalRights.user.uri].sort()).toEqual([visible, blindTo, blindCc].sort());
    // Nothing published carries the blind recipients.
    expect(JSON.stringify(result)).not.toMatch(/"bto"|"bcc"|hidden-bto|pod\.example\/carl|object-bcc/);
  });

  test('a bare activity of another type, or an object of an unknown type, passes straight through', async () => {
    for (const activity of [
      { type: 'Like', actor: ALICE, to: [PUBLIC], object: NOTE, attachment: { url: FILE } },
      { type: 'pair:Thing', attributedTo: ALICE, to: [PUBLIC], attachment: { url: FILE } }
    ]) {
      const { calls } = await run(activity, { typesByUri: { [FILE]: [FILE_TYPE] } });
      expect(calls.map(c => c.action)).toEqual(['next']);
    }
  });

  test('an id-only attachment of a followers-only post gets a url with the capability link, keeping its id', async () => {
    const { calls, posted } = await run(
      {
        type: 'Create',
        actor: ALICE,
        to: [`${ALICE}/followers`],
        object: { type: 'Note', id: NOTE, attachment: [{ type: 'Image', id: FILE, mediaType: 'image/png' }] }
      },
      { recipients: ['https://remote.example/users/bea'], typesByUri: { [FILE]: [FILE_TYPE] } }
    );
    const [attachment] = posted.object.attachment;
    expect(attachment.id).toBe(FILE);
    expect(attachment.type).toBe('Image');
    expect(attachment.mediaType).toBe('image/png');
    const { uri, cap } = signing.splitCapability(attachment.url);
    expect(uri).toBe(FILE);
    expect(
      signing.verifyFileCapability(FILE, cap, {
        secret: CAP_SECRET,
        nowSeconds: Math.floor(Date.now() / 1000),
        maxTtlSeconds: 90 * 24 * 3600
      }).ok
    ).toBe(true);
    expect(calls.filter(c => c.action === 'webacl.resource.addRights')).toHaveLength(1);
  });

  test('id-only attachments that are not files of the pod are left as they are', async () => {
    const { posted } = await run(
      {
        type: 'Create',
        actor: ALICE,
        to: [`${ALICE}/followers`],
        object: {
          type: 'Note',
          attachment: [
            { type: 'Image', id: FILE },
            { type: 'Image', id: OTHER_FILE }
          ]
        }
      },
      { typesByUri: { [FILE]: [FILE_TYPE], [OTHER_FILE]: [FILE_TYPE] } }
    );
    expect(posted.object.attachment[1]).toEqual({ type: 'Image', id: OTHER_FILE });
  });

  test('no capability rewrite when capabilities are off', async () => {
    const { ctx } = makeCtx(
      {
        collectionUri: `${ALICE}/outbox`,
        type: 'Create',
        actor: ALICE,
        to: [`${ALICE}/followers`],
        object: { type: 'Note', attachment: { type: 'Image', url: FILE } }
      },
      {
        'ldp.resource.getTypes': () => [FILE_TYPE],
        'webacl.resource.addRights': () => {},
        'activitypub.activity.getRecipients': () => []
      }
    );
    let posted: any;
    const handler = MediaAudienceMiddleware({
      baseUrl: BASE,
      settings: settings({ capabilitySecret: '' })
    }).localAction(
      async (c: MediaCtx) => {
        posted = c.params;
        return c.params;
      },
      { name: 'activitypub.outbox.post' }
    );
    await handler(ctx);
    expect(posted.object.attachment.url).toBe(FILE);
  });

  test('remote media, other pods and non-file resources are left alone', async () => {
    const remote = 'https://cdn.remote.example/x.png';
    const { calls, posted } = await run(
      {
        type: 'Create',
        actor: ALICE,
        to: [PUBLIC],
        object: { type: 'Note', attachment: [remote, { href: NOTE }, { url: OTHER_FILE }] }
      },
      { typesByUri: { [NOTE]: ['https://www.w3.org/ns/activitystreams#Note'], [OTHER_FILE]: [FILE_TYPE] } }
    );
    expect(posted.object.attachment).toEqual([remote, { href: NOTE }, { url: OTHER_FILE }]);
    expect(calls.some(c => c.action === 'webacl.resource.addRights')).toBe(false);
  });

  test('a failed grant is logged and does not fail the post', async () => {
    const { result } = await run(
      { type: 'Create', actor: ALICE, to: [PUBLIC], object: { type: 'Note', attachment: { url: FILE } } },
      { typesByUri: { [FILE]: [FILE_TYPE] }, failGrant: true }
    );
    expect(result.id).toBe('https://pod.example/alice/data/as/activity/a1');
  });

  test('other actions and activities without media pass straight through', () => {
    const next = () => 'next';
    const mw = MediaAudienceMiddleware({ baseUrl: BASE, settings: settings() });
    expect(mw.localAction(next, { name: 'ldp.resource.get' })).toBe(next);
  });
});

describe('MediaAudienceMiddleware: profile media and shared grants', () => {
  const AVATAR = `${ALICE}/data/semapps/file/avatar.png`;
  const BANNER = `${ALICE}/data/semapps/file/banner.png`;

  /** A pod whose ACLs and file types are kept in memory, shared by every call. */
  interface PodOptions {
    promote?: CallHandler;
    actor?: object;
    addRights?: (params: any, anonRead: Set<string>) => unknown;
    /** What webacl.resource.hasRights says yes to: "<webId> <right> <resourceUri>". */
    rights?: string[];
  }
  const makePod = ({ promote = () => ({ queued: true }), actor = {}, addRights, rights = [] }: PodOptions = {}) => {
    const anonRead = new Set<string>();
    const calls: Call[] = [];
    const handlers: Record<string, CallHandler> = {
      'ldp.resource.getTypes': ({ resourceUri }) => {
        if (resourceUri.includes('/data/semapps/file/')) return [FILE_TYPE];
        throw Object.assign(new Error('not found'), { code: 404 });
      },
      'webacl.resource.isPublic': ({ resourceUri }) => anonRead.has(resourceUri),
      'webacl.resource.addRights': addRights
        ? params => addRights(params, anonRead)
        : ({ resourceUri }) => anonRead.add(resourceUri),
      'webacl.resource.removeRights': ({ resourceUri }) => anonRead.delete(resourceUri),
      'webacl.resource.hasRights': ({ resourceUri, rights: asked, webId }) =>
        Object.fromEntries(
          Object.keys(asked).map(right => [right, rights.includes(`${webId} ${right} ${resourceUri}`)])
        ),
      'ldp.resource.get': ({ resourceUri }) => {
        if (resourceUri === ALICE) return actor;
        throw Object.assign(new Error('not found'), { code: 404 });
      },
      'media-pipeline-emitter.promote': promote,
      'activitypub.activity.getRecipients': () => []
    };
    const ctxFor = (params: Record<string, any>, meta: MediaMeta = {}) => makeCtx(params, handlers, meta);
    return { anonRead, calls, ctxFor };
  };

  test('an LDP PUT of the actor by its owner makes the new avatar and banner public before the write', async () => {
    const pod = makePod();
    const mw = MediaAudienceMiddleware({ baseUrl: BASE, settings: settings() });
    let publicAtWrite: string[] | undefined;
    const handler = mw.localAction(
      async () => {
        publicAtWrite = [...pod.anonRead];
        return { resourceUri: ALICE };
      },
      { name: 'ldp.resource.put' }
    );
    const { ctx, calls } = pod.ctxFor(
      {
        resource: {
          id: ALICE,
          type: 'Person',
          icon: { type: 'Image', mediaType: 'image/png', url: AVATAR },
          image: { type: 'Image', url: BANNER },
          attachment: [{ type: 'Image', url: `${ALICE}/data/semapps/file/other.png` }]
        },
        contentType: 'application/ld+json'
      },
      { webId: ALICE }
    );
    await handler(ctx);
    expect(publicAtWrite!.sort()).toEqual([AVATAR, BANNER].sort());
    expect(
      calls
        .filter(c => c.action === 'media-pipeline-emitter.promote')
        .map(c => c.params.resourceUri)
        .sort()
    ).toEqual([AVATAR, BANNER].sort());
  });

  test('profile media: only the actor writing itself, and only files in its own pod', async () => {
    const pod = makePod();
    const mw = MediaAudienceMiddleware({ baseUrl: BASE, settings: settings() });
    const handler = mw.localAction(async () => ({}), { name: 'ldp.resource.put' });
    // Someone else (or the system) writing the actor; and an avatar in another pod.
    for (const [webId, icon] of [
      ['https://pod.example/bob', AVATAR],
      ['system', AVATAR],
      [ALICE, OTHER_FILE],
      [ALICE, 'https://elsewhere.example/alice/data/semapps/file/x.png']
    ]) {
      const { ctx } = pod.ctxFor(
        { resource: { id: ALICE, icon: { url: icon } }, contentType: 'application/ld+json' },
        { webId }
      );
      await handler(ctx);
    }
    expect([...pod.anonRead]).toEqual([]);
  });

  describe('an application writing the actor', () => {
    const APP = 'https://memory.example/activitypods/app';
    const resource = {
      id: ALICE,
      type: 'Person',
      icon: { type: 'Image', url: AVATAR },
      image: { type: 'Image', url: BANNER }
    };
    const write = async (
      rights: string[],
      { fail = false, patch = false, params = {} as Record<string, any> } = {}
    ) => {
      const pod = makePod({ rights, actor: resource });
      const mw = MediaAudienceMiddleware({ baseUrl: BASE, settings: settings() });
      let publicAtWrite: string[] = [];
      const handler = mw.localAction(
        async () => {
          publicAtWrite = [...pod.anonRead];
          if (fail) throw new Error('403');
          return {};
        },
        { name: patch ? 'ldp.resource.patch' : 'ldp.resource.put' }
      );
      const { ctx } = pod.ctxFor(
        patch ? { resourceUri: ALICE, ...params } : { resource, contentType: 'application/ld+json', ...params },
        { webId: APP }
      );
      const outcome = await handler(ctx).then(
        () => 'written',
        () => 'refused'
      );
      return { outcome, publicAtWrite, publicAfter: [...pod.anonRead] };
    };
    const MAY_WRITE = `${APP} write ${ALICE}`;
    const MAY_READ_AVATAR = `${APP} read ${AVATAR}`;

    test('allowed to: the pictures it can read are public before the write, and no other file', async () => {
      expect(await write([MAY_WRITE, MAY_READ_AVATAR])).toEqual({
        outcome: 'written',
        publicAtWrite: [AVATAR],
        publicAfter: [AVATAR]
      });
      expect((await write([MAY_WRITE, MAY_READ_AVATAR], { patch: true })).publicAfter).toEqual([AVATAR]);
    });

    test('not allowed to: nothing is ever public, whatever it can read', async () => {
      expect(await write([MAY_READ_AVATAR], { fail: true })).toEqual({
        outcome: 'refused',
        publicAtWrite: [],
        publicAfter: []
      });
    });

    test('a write that fails takes the grant back', async () => {
      expect((await write([MAY_WRITE, MAY_READ_AVATAR], { fail: true })).publicAfter).toEqual([]);
    });

    test('writing something else in the pod publishes nothing', async () => {
      const note = `${ALICE}/data/note1`;
      const { publicAfter } = await write([`${APP} write ${note}`, MAY_READ_AVATAR], {
        params: { resource: { id: note, type: 'Note', image: { url: AVATAR } } }
      });
      expect(publicAfter).toEqual([]);
    });
  });

  test('a failed actor PUT takes the grant back', async () => {
    const pod = makePod();
    const mw = MediaAudienceMiddleware({ baseUrl: BASE, settings: settings() });
    const handler = mw.localAction(
      async () => {
        throw new Error('403');
      },
      { name: 'ldp.resource.put' }
    );
    const { ctx } = pod.ctxFor(
      { resource: { id: ALICE, icon: { url: AVATAR } }, contentType: 'application/ld+json' },
      { webId: ALICE }
    );
    await expect(handler(ctx)).rejects.toThrow('403');
    expect([...pod.anonRead]).toEqual([]);
  });

  test('an LDP PATCH of the actor is read back and its avatar made public', async () => {
    const pod = makePod({ actor: { id: ALICE, type: 'Person', icon: { type: 'Image', url: AVATAR } } });
    const mw = MediaAudienceMiddleware({ baseUrl: BASE, settings: settings() });
    const handler = mw.localAction(async () => undefined, { name: 'ldp.resource.patch' });
    const { ctx } = pod.ctxFor({ resourceUri: ALICE, triplesToAdd: [{}], webId: ALICE });
    await handler(ctx);
    expect([...pod.anonRead]).toEqual([AVATAR]);
  });

  test('an outbox Update of the actor makes its avatar public whatever the addressing, with no capability link', async () => {
    const pod = makePod();
    const mw = MediaAudienceMiddleware({ baseUrl: BASE, settings: settings() });
    let posted: any;
    const handler = mw.localAction(
      async (c: MediaCtx) => {
        posted = c.params;
        return c.params;
      },
      { name: 'activitypub.outbox.post' }
    );
    const { ctx } = pod.ctxFor({
      collectionUri: `${ALICE}/outbox`,
      type: 'Update',
      actor: ALICE,
      to: [`${ALICE}/followers`],
      object: { id: ALICE, type: 'Person', icon: { type: 'Image', url: AVATAR } }
    });
    await handler(ctx);
    expect([...pod.anonRead]).toEqual([AVATAR]);
    expect(posted.object.icon.url).toBe(AVATAR);
  });

  test("a failed post doesn't take back public read another post made use of meanwhile", async () => {
    const pod = makePod();
    const mw = MediaAudienceMiddleware({ baseUrl: BASE, settings: settings() });
    let releaseA: (() => void) | undefined;
    const aMayFinish = new Promise<void>(resolve => {
      releaseA = resolve;
    });
    const handler = mw.localAction(
      async (c: MediaCtx) => {
        if (c.params.object.id === 'a') {
          await aMayFinish;
          throw new Error('outbox failed');
        }
        return c.params;
      },
      { name: 'activitypub.outbox.post' }
    );
    const post = (id: string) =>
      pod.ctxFor({
        collectionUri: `${ALICE}/outbox`,
        type: 'Create',
        actor: ALICE,
        to: [PUBLIC],
        object: { id, type: 'Note', attachment: { type: 'Image', url: FILE } }
      }).ctx;

    const a = handler(post('a')); // grants FILE, then waits
    await new Promise(resolve => setImmediate(resolve));
    expect(pod.anonRead.has(FILE)).toBe(true);
    await handler(post('b')); // finds FILE public, delivered successfully
    releaseA!();
    await expect(a).rejects.toThrow('outbox failed');
    expect(pod.anonRead.has(FILE)).toBe(true);
  });

  test("a grant that completes after another post succeeded doesn't make that success revocable", async () => {
    // Grants of public read wait until the test lets each one through.
    const pendingGrants: (() => void)[] = [];
    const pod = makePod({
      addRights: ({ resourceUri }, anonRead) =>
        new Promise(resolve => pendingGrants.push(() => resolve(anonRead.add(resourceUri))))
    });
    const mw = MediaAudienceMiddleware({ baseUrl: BASE, settings: settings() });
    const handler = mw.localAction(
      async (c: MediaCtx) => {
        if (c.params.object.id === 'b') throw new Error('outbox failed');
        return c.params;
      },
      { name: 'activitypub.outbox.post' }
    );
    const post = (id: string) =>
      pod.ctxFor({
        collectionUri: `${ALICE}/outbox`,
        type: 'Create',
        actor: ALICE,
        to: [PUBLIC],
        object: { id, type: 'Note', attachment: { type: 'Image', url: FILE } }
      }).ctx;
    const flush = () => new Promise(resolve => setImmediate(resolve));

    // Both posts find the file private and ask for public read.
    const a = handler(post('a'));
    const b = handler(post('b'));
    await flush();
    expect(pendingGrants).toHaveLength(2);

    // A's grant lands and A is delivered while B's grant is still pending.
    pendingGrants[0]!();
    await a;
    expect(pod.anonRead.has(FILE)).toBe(true);

    // B's grant lands late, then B fails: A's media must stay public.
    pendingGrants[1]!();
    await expect(b).rejects.toThrow('outbox failed');
    expect(pod.anonRead.has(FILE)).toBe(true);
  });

  test('promotions run together and the post waits for them only briefly', async () => {
    const started: string[] = [];
    const pod = makePod({
      promote: ({ resourceUri }) => {
        started.push(resourceUri);
        return new Promise(() => {}); // a pipeline that never answers
      }
    });
    const mw = MediaAudienceMiddleware({ baseUrl: BASE, settings: settings({ promoteWaitMs: 50 }) });
    const handler = mw.localAction(async (c: MediaCtx) => c.params, { name: 'activitypub.outbox.post' });
    const files = ['a', 'b', 'c'].map(name => `${ALICE}/data/semapps/file/${name}.png`);
    const { ctx } = pod.ctxFor({
      collectionUri: `${ALICE}/outbox`,
      type: 'Create',
      actor: ALICE,
      to: [PUBLIC],
      object: { type: 'Note', attachment: files.map(url => ({ type: 'Image', url })) }
    });
    const startedAt = Date.now();
    await handler(ctx);
    expect(Date.now() - startedAt).toBeLessThan(1000);
    expect(started.sort()).toEqual(files.sort());
  });
});

describe('MediaFileAccessMiddleware', () => {
  const fileParams = (extra?: Record<string, unknown>) => ({
    username: 'alice',
    slugParts: ['data', 'semapps', 'file', 'photo.png'],
    ...extra
  });

  interface TakedownQuery {
    sourceUrl: string;
    deliveryUrl?: string;
  }
  interface FileRunOptions {
    params?: Record<string, unknown>;
    webId: string | undefined;
    file?: Record<string, unknown>;
    isPublic?: boolean;
    readable?: boolean;
    accept?: string;
    headers?: Record<string, string>;
    uploadsRoot?: string;
    takedowns?: { isTakenDown: (query: TakedownQuery) => Promise<boolean> } | null;
  }
  const run = async ({
    params = fileParams(),
    webId,
    file = { id: FILE, url: FILE },
    isPublic = false,
    readable = true,
    accept,
    headers = {},
    uploadsRoot,
    takedowns = null
  }: FileRunOptions) => {
    const seenWebIds: (string | undefined)[] = [];
    const { ctx, calls } = makeCtx(
      params,
      {
        'ldp.registry.getByUri': ({ containerUri }) =>
          containerUri.endsWith('/data/semapps/file')
            ? { acceptedTypes: ['semapps:File'] }
            : { acceptedTypes: ['as:Note'] },
        'ldp.resource.getTypes': () => [FILE_TYPE],
        'ldp.resource.get': ({ webId: asWebId }) => {
          if (!readable && asWebId !== 'system') throw Object.assign(new Error('Forbidden'), { code: 403 });
          return file;
        },
        'webacl.resource.isPublic': () => isPublic
      },
      { webId, originalHeaders: { ...headers, ...(accept ? { accept } : {}) } }
    );
    let nextCalled = false;
    const next = async (c: MediaCtx) => {
      nextCalled = true;
      seenWebIds.push(c.meta.webId);
      if (!readable && c.meta.webId !== 'system') {
        c.meta.$statusCode = 403;
        return undefined;
      }
      c.meta.$responseHeaders = { 'Cache-Control': 'public, max-age=31536000', Vary: 'Accept' };
      return Buffer.from('bytes');
    };
    const handler = MediaFileAccessMiddleware({
      baseUrl: BASE,
      settings: settings(),
      takedowns,
      origins: MEDIA_ORIGINS,
      bindingSecret: BINDING_SECRET,
      uploadsRoot
    }).localAction(next, {
      name: 'ldp.api.get'
    });
    const result = await handler(ctx);
    return { ctx, calls, result, nextCalled, seenWebIds };
  };

  describe('bytes on the pod', () => {
    const uploadsRoot = mkdtempSync(path.join(tmpdir(), 'uploads-'));
    const clip = path.join(uploadsRoot, 'clip.mp4');
    writeFileSync(clip, '0123456789');
    afterAll(() => rmSync(uploadsRoot, { recursive: true }));
    const file = { id: FILE, url: FILE, 'semapps:localPath': clip, 'semapps:mimeType': 'video/mp4' };
    const ask = async (options: Partial<FileRunOptions>) => {
      const answer = await run({ webId: ALICE, file, uploadsRoot, ...options });
      let body = '';
      for await (const chunk of answer.result as AsyncIterable<Buffer>) body += chunk.toString();
      return { ...answer, body, meta: answer.ctx.meta as Record<string, any> };
    };

    test('a player gets the part it asks for, which Safari needs to play anything', async () => {
      const { body, meta, nextCalled } = await ask({ headers: { range: 'bytes=2-5' } });
      expect(body).toBe('2345');
      expect(nextCalled).toBe(false);
      expect(meta.$statusCode).toBe(206);
      expect(meta.$responseType).toBe('video/mp4');
      expect(meta.$responseHeaders).toMatchObject({
        'Accept-Ranges': 'bytes',
        'Content-Range': 'bytes 2-5/10',
        'Content-Length': '4'
      });
      expect(meta.$responseHeaders['Cache-Control']).toMatch(/^private/);
    });

    test('all of it otherwise, also when the part depends on a version', async () => {
      for (const headers of [{}, { range: 'bytes=2-5', 'if-range': '"old"' }] as Record<string, string>[]) {
        const { body, meta } = await ask({ headers });
        expect(body).toBe('0123456789');
        expect(meta.$statusCode).toBeUndefined();
        expect(meta.$responseHeaders['Content-Length']).toBe('10');
      }
    });

    test('a part past the end is refused with how long the file is', async () => {
      const { body, meta } = await ask({ headers: { range: 'bytes=10-' } });
      expect(body).toBe('');
      expect(meta.$statusCode).toBe(416);
      expect(meta.$responseHeaders['Content-Range']).toBe('bytes */10');
    });

    test('nobody gets a part of what they may not read', async () => {
      const { ctx, result } = await run({
        webId: 'anon',
        file,
        uploadsRoot,
        readable: false,
        headers: { range: 'bytes=0-1' }
      });
      expect(result).toBeUndefined();
      expect(ctx.meta.$statusCode).toBe(403);
    });

    test('SemApps still answers a request for data or a page, and a file that is not among the uploads', async () => {
      const outside = { ...file, 'semapps:localPath': path.join(uploadsRoot, '..', 'elsewhere.mp4') };
      for (const options of [
        { accept: 'application/activity+json' },
        { accept: 'text/html,*/*;q=0.8' },
        { file: outside },
        { file: { ...file, 'semapps:localPath': `${clip}.gone` } }
      ]) {
        const { nextCalled, result } = await run({ webId: ALICE, file, uploadsRoot, ...options });
        expect(nextCalled).toBe(true);
        expect(String(result)).toBe('bytes');
      }
    });
  });

  test('public files served from the pod get a short public cache, never a year', async () => {
    // Not processed yet: everyone, the owner included, gets the original bytes.
    for (const webId of ['anon', ALICE]) {
      const { ctx, nextCalled } = await run({ webId, isPublic: true });
      expect(nextCalled).toBe(true);
      expect(ctx.meta.$responseHeaders!['Cache-Control']).toBe('public, max-age=300');
      expect(ctx.meta.$responseHeaders!.Vary).toMatch(/Authorization/);
      expect(ctx.meta.$responseHeaders!.Vary).toMatch(/Signature/);
    }
    // Processed, but the redirect can't be verified (e.g. no binding secret): original, short cache.
    const unverified = await run({
      webId: 'anon',
      isPublic: true,
      file: { id: FILE, url: CDN_URL, 'apods:mediaPipelineVisibility': 'public' }
    });
    expect(unverified.nextCalled).toBe(true);
    expect(unverified.ctx.meta.$responseHeaders!['Cache-Control']).toBe('public, max-age=300');
  });

  test("the pod never signs or redirects to a url the file's owner wrote", async () => {
    // Mallory copies another user's private object name onto her own file.
    const stolen = `https://media.example/media/private/${VICTIM_NAME}/original.webp`;
    const cases = [
      // no binding at all
      { id: FILE, url: stolen },
      // the victim file's binding, copied over
      {
        id: FILE,
        url: stolen,
        'apods:mediaPipelineUrlBinding': signDeliveryBinding(OTHER_FILE, stolen, BINDING_SECRET)
      },
      // her own old binding, url changed afterwards
      { ...bound({ id: FILE, url: `https://media.example/media/private/${PRIVATE_NAME}/original.webp` }), url: stolen }
    ];
    for (const file of cases) {
      const { ctx, nextCalled } = await run({ webId: ALICE, file });
      expect(ctx.meta.$location).toBeUndefined();
      expect(ctx.meta.$statusCode).toBeUndefined();
      expect(nextCalled).toBe(true);
    }

    // Open redirect: a public file whose url points elsewhere. Even a binding
    // made with the pod's key doesn't help off the configured media origins.
    for (const file of [
      { id: FILE, url: 'https://evil.example/phish', 'apods:mediaPipelineVisibility': 'public' },
      bound({ id: FILE, url: 'https://evil.example/phish', 'apods:mediaPipelineVisibility': 'public' }),
      { id: FILE, url: CDN_URL, 'apods:mediaPipelineVisibility': 'public' }
    ]) {
      const { ctx, nextCalled } = await run({ webId: 'anon', isPublic: true, file });
      expect(ctx.meta.$location).toBeUndefined();
      expect(nextCalled).toBe(true);
    }
  });

  test('a valid capability lets an anonymous fetcher read a followers-only file', async () => {
    const exp = Math.floor(Date.now() / 1000) + 600;
    const cap = signing.signFileCapability(FILE, { secret: CAP_SECRET, exp });
    const { ctx, result, seenWebIds } = await run({ params: fileParams({ cap }), webId: undefined, readable: false });
    expect(result.toString()).toBe('bytes');
    expect(seenWebIds).toEqual(['system']);
    expect(ctx.meta.webId).toBeUndefined();
    expect(ctx.meta.$responseHeaders!['Cache-Control']).toMatch(/^private, max-age=\d+$/);
    expect(Number(ctx.meta.$responseHeaders!['Cache-Control']!.split('=')[1])).toBeLessThanOrEqual(600);
  });

  test('an expired or forged capability falls back to the normal access check', async () => {
    const expired = signing.signFileCapability(FILE, { secret: CAP_SECRET, exp: Math.floor(Date.now() / 1000) - 1 });
    const forged = signing.signFileCapability(OTHER_FILE, {
      secret: CAP_SECRET,
      exp: Math.floor(Date.now() / 1000) + 600
    });
    for (const cap of [expired, forged, 'garbage']) {
      const { ctx, seenWebIds, nextCalled } = await run({
        params: fileParams({ cap }),
        webId: 'anon',
        readable: false
      });
      expect(nextCalled).toBe(true);
      expect(seenWebIds).toEqual(['anon']);
      expect(ctx.meta.$statusCode).toBe(403);
    }
  });

  test('an authorised reader of a private-tier file is redirected to a short-lived signed CDN link', async () => {
    const privateUrl = `https://media.example/media/private/${PRIVATE_NAME}/original.webp`;
    const { ctx, nextCalled } = await run({ webId: ALICE, file: bound({ id: FILE, url: privateUrl }) });
    expect(nextCalled).toBe(false);
    expect(ctx.meta.$statusCode).toBe(302);
    expect(ctx.meta.$location).toMatch(
      new RegExp(`^https://media\\.example/media/_s/\\d+/[A-Za-z0-9_-]{43}/private/${PRIVATE_NAME}/original\\.webp$`)
    );
    const exp = Number(ctx.meta.$location!.split('/')[5]);
    expect(exp - Date.now() / 1000).toBeLessThanOrEqual(600 + 300);
    expect(ctx.meta.$responseHeaders!['Cache-Control']).toBe('private, no-store');
    expect(ctx.meta.$responseHeaders!['Referrer-Policy']).toBe('no-referrer');
  });

  test('readers of a processed public file get the CDN copy; the owner gets the original', async () => {
    const cdn = CDN_URL;
    const processed = bound({ id: FILE, url: cdn, 'apods:mediaPipelineVisibility': 'public' });
    const reader = await run({ webId: 'anon', isPublic: true, file: processed });
    expect(reader.nextCalled).toBe(false);
    expect(reader.ctx.meta.$statusCode).toBe(302);
    expect(reader.ctx.meta.$location).toBe(cdn);

    const owner = await run({ webId: ALICE, isPublic: true, file: processed });
    expect(owner.nextCalled).toBe(true);
    expect(owner.ctx.meta.$location).toBeUndefined();

    // One URL, two answers: neither may be shared across callers by a cache,
    // or the owner's original (EXIF/GPS included) would be served to everyone.
    expect(owner.ctx.meta.$responseHeaders!['Cache-Control']).toMatch(/^private/);
    expect(owner.ctx.meta.$responseHeaders!.Vary).toMatch(/Authorization/);
    expect(owner.ctx.meta.$responseHeaders!.Vary).toMatch(/Signature/);
    expect(reader.ctx.meta.$responseHeaders!.Vary).toMatch(/Authorization/);
    expect(reader.ctx.meta.$responseHeaders!.Vary).toMatch(/Signature/);

    const unprocessed = await run({ webId: 'anon', isPublic: true, file: { id: FILE, url: FILE } });
    expect(unprocessed.nextCalled).toBe(true);
  });

  test('a taken-down file is refused to everyone, the owner included, before any redirect or bytes', async () => {
    const cdn = CDN_URL;
    const processed = bound({ id: FILE, url: cdn, 'apods:mediaPipelineVisibility': 'public' });
    const asked: TakedownQuery[] = [];
    const takedowns = { isTakenDown: async (query: TakedownQuery) => (asked.push(query), true) };
    for (const webId of ['anon', ALICE]) {
      const { ctx, nextCalled } = await run({ webId, isPublic: true, file: processed, takedowns });
      expect(ctx.meta.$statusCode).toBe(410);
      expect(ctx.meta.$location).toBeUndefined();
      expect(nextCalled).toBe(false);
      expect(ctx.meta.$responseHeaders!['Cache-Control']).toBe('no-store');
    }
    expect(asked[0]).toEqual({ sourceUrl: FILE, deliveryUrl: cdn });

    const served = await run({
      webId: 'anon',
      isPublic: true,
      file: processed,
      takedowns: { isTakenDown: async () => false }
    });
    expect(served.ctx.meta.$statusCode).toBe(302);
  });

  test('an unauthorised reader of a private-tier file gets no link', async () => {
    const privateUrl = `https://media.example/media/private/${PRIVATE_NAME}/original.webp`;
    const { ctx } = await run({ webId: 'anon', readable: false, file: bound({ id: FILE, url: privateUrl }) });
    expect(ctx.meta.$statusCode).toBe(403);
    expect(ctx.meta.$location).toBeUndefined();
  });

  test('RDF metadata requests and non-file resources pass straight through', async () => {
    const { calls } = await run({ webId: ALICE, accept: 'application/ld+json' });
    expect(calls).toHaveLength(0);

    const note = await run({ webId: ALICE, params: { username: 'alice', slugParts: ['data', 'as', 'note', 'n1'] } });
    expect(note.calls.map(c => c.action)).toEqual(['ldp.registry.getByUri']);
    expect(note.nextCalled).toBe(true);
  });
});

describe('media pipeline asset callback', () => {
  const { InternalMediaPipelineApiService: service } = require('../services/internal-media-pipeline-api.service.mts');
  // The service's methods, bound below to this object; the merged file resources are JSON-LD documents.
  type Method = (...args: any[]) => any;
  const methods = Object.fromEntries(Object.entries(service.methods).map(([name, fn]) => [name, fn])) as {
    mergeMediaAsset: Method;
    [name: string]: Method;
  };
  Object.keys(methods).forEach(name => {
    methods[name] = service.methods[name].bind(methods);
  });
  const mergeAsset = (existing: Record<string, unknown>, canonicalUrl: string, visibility: string) =>
    methods.mergeMediaAsset(
      existing,
      { assetId: 'abc', ownerId: ALICE, canonicalUrl, mimeType: 'image/webp', visibility },
      null,
      [],
      null
    );

  test('a late private result does not replace a public CDN URL', () => {
    const existing = {
      id: FILE,
      url: 'https://cdn.example/abc.webp',
      mediaType: 'image/webp',
      'apods:mediaPipelineVisibility': 'public'
    };
    const asset = {
      assetId: 'abc',
      ownerId: ALICE,
      canonicalUrl: `https://media.example/media/private/${PRIVATE_NAME}/original.webp`,
      mimeType: 'image/webp',
      visibility: 'private'
    };
    const next = methods.mergeMediaAsset(existing, asset, null, [], null);
    expect(next.url).toBe('https://cdn.example/abc.webp');
    expect(next['apods:mediaPipelineVisibility']).toBe('public');
  });

  test('the delivery URL the pipeline reports is bound to the file with a pod-only key', () => {
    const previous = process.env.POD_MEDIA_BINDING_SECRET;
    process.env.POD_MEDIA_BINDING_SECRET = BINDING_SECRET;
    try {
      const privateUrl = `https://media.example/media/private/${PRIVATE_NAME}/original.webp`;
      const next = mergeAsset({ id: FILE, url: FILE }, privateUrl, 'private');
      expect(verifyDeliveryBinding(FILE, privateUrl, bindingOf(next), BINDING_SECRET)).toBe(true);
      expect(verifyDeliveryBinding(OTHER_FILE, privateUrl, bindingOf(next), BINDING_SECRET)).toBe(false);

      // A stale (or forged) binding the owner left on the file is replaced.
      const replaced = mergeAsset(
        { id: FILE, url: FILE, mediaPipelineUrlBinding: 'v1.forged', 'apods:mediaPipelineUrlBinding': 'v1.forged' },
        CDN_URL,
        'public'
      );
      expect(replaced.mediaPipelineUrlBinding).toBeUndefined();
      expect(verifyDeliveryBinding(FILE, CDN_URL, bindingOf(replaced), BINDING_SECRET)).toBe(true);
    } finally {
      if (previous === undefined) delete process.env.POD_MEDIA_BINDING_SECRET;
      else process.env.POD_MEDIA_BINDING_SECRET = previous;
    }
  });

  test('the blurhash is stored as Mastodon spells it, and the digest only when the URL is the original', () => {
    const image = methods.mergeMediaAsset(
      { id: FILE, url: FILE, blurHash: 'old' },
      {
        assetId: 'abc',
        ownerId: ALICE,
        canonicalUrl: CDN_URL,
        mimeType: 'image/webp',
        visibility: 'public',
        blurhash: 'LEHV6nWB2yk8pyo0adR*.7kCMdnj',
        digestMultibase: 'zImage'
      },
      null,
      [],
      null
    );
    expect(image.blurhash).toBe('LEHV6nWB2yk8pyo0adR*.7kCMdnj');
    expect(image.blurHash).toBeUndefined();
    expect(image.digestMultibase).toBe('zImage');

    // Video: readers get the playback rendition, other bytes than the digest describes.
    const video = methods.mergeMediaAsset(
      { id: FILE, url: FILE, digestMultibase: 'zStale' },
      {
        assetId: 'def',
        ownerId: ALICE,
        canonicalUrl: 'https://cdn.example/def.mp4',
        mimeType: 'video/mp4',
        visibility: 'public',
        digestMultibase: 'zOriginal'
      },
      { url: 'https://cdn.example/def-720p.mp4', mediaType: 'video/mp4' },
      [],
      null
    );
    expect(video.url).toBe('https://cdn.example/def-720p.mp4');
    expect(video.digestMultibase).toBeUndefined();
  });

  test('a public result replaces a private one', () => {
    const existing = { id: FILE, url: FILE, 'apods:mediaPipelineVisibility': 'private' };
    const asset = {
      assetId: 'abc',
      ownerId: ALICE,
      canonicalUrl: 'https://cdn.example/abc.webp',
      mimeType: 'image/webp',
      visibility: 'public'
    };
    const next = methods.mergeMediaAsset(existing, asset, null, [], null);
    expect(next.url).toBe('https://cdn.example/abc.webp');
    expect(next['apods:mediaPipelineVisibility']).toBe('public');
  });
});

describe('MediaTakedownStatus', () => {
  const { MediaTakedownStatus, sha256FromUrl } = require('../utils/media-takedown-status.mts');
  const SHA = '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08';

  test('asks the pipeline by file URL and the content hash in the CDN URL, and caches the answer', async () => {
    const fetchImpl = jest.fn<
      Promise<{ ok: boolean; json: () => Promise<unknown> }>,
      [url: string, init: { headers: Record<string, string>; body: string }]
    >(async () => ({ ok: true, json: async () => ({ blocked: true }) }));
    const status = new MediaTakedownStatus({ pipelineOrigin: 'http://pipeline:8090', token: 't', fetchImpl });
    const query = { sourceUrl: FILE, deliveryUrl: `https://media.example/media/${SHA}.webp` };
    expect(await status.isTakenDown(query)).toBe(true);
    expect(await status.isTakenDown(query)).toBe(true);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    const [url, init] = fetchImpl.mock.calls[0]!;
    expect(url).toBe('http://pipeline:8090/internal/remote-media/status');
    expect(init.headers.authorization).toBe('Bearer t');
    expect(JSON.parse(init.body)).toEqual({ sourceUrl: FILE, sha256: SHA });
  });

  test('serves when the pipeline cannot be reached, without waiting on it again for a while', async () => {
    const fetchImpl = jest.fn(async () => {
      throw new Error('ECONNREFUSED');
    });
    const status = new MediaTakedownStatus({
      pipelineOrigin: 'http://pipeline:8090',
      token: 't',
      fetchImpl,
      failureTtlMs: 15000,
      logger: { warn: () => {} }
    });
    expect(await status.isTakenDown({ sourceUrl: FILE })).toBe(false);
    expect(await status.isTakenDown({ sourceUrl: FILE })).toBe(false);
    expect(await status.isTakenDown({ sourceUrl: OTHER_FILE })).toBe(false);
    expect(fetchImpl).toHaveBeenCalledTimes(1);

    status.unavailableUntil = 0; // the failure window has passed
    expect(await status.isTakenDown({ sourceUrl: FILE })).toBe(false);
    expect(fetchImpl).toHaveBeenCalledTimes(2);
  });

  test('finds the content hash in CDN URLs only where it names the object', () => {
    expect(sha256FromUrl(`https://cdn.example/${SHA}-thumb.webp`)).toBe(SHA);
    expect(sha256FromUrl(`https://cdn.example/${SHA}/hls/master.m3u8`)).toBe(SHA);
    expect(sha256FromUrl('https://pod.example/alice/data/file/photo.png')).toBeNull();
    expect(sha256FromUrl('not a url')).toBeNull();
  });
});
