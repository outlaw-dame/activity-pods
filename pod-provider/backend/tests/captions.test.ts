/**
 * A video's captions on the Pod: made on request for the account's own files (services/app-captions-api.service.mts),
 * then kept with the post, shared with the same readers as the video, and handed to the sidecar for Bluesky.
 */
const http = require('node:http');
import type { ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';

jest.mock('../config/config', () => ({
  AUTH_ACCOUNTS_DATASET: 'settings',
  SHAPE_REPOSITORY_URL: 'https://shapes.example/'
}));

const jsonld = require('jsonld');
const { AppCaptionsApiService: captions } = require('../services/app-captions-api.service.mts');
const { AppAtprotoRecordsApiService: records } = require('../services/app-atproto-records-api.service.mts');
const {
  InternalActivityPubBridgeApiService: bridge
} = require('../services/internal-activitypub-bridge-api.service.mts');
const { MediaPipelineEmitterService: emitter } = require('../services/media-pipeline-emitter.service.mts');
const { MediaAudienceMiddleware } = require('../middlewares/media-audience.mts');
const { ProviderOntologiesService: ontologies } = require('../services/core/ontologies.mts');

const BASE = 'https://pod.example';
const ALICE = `${BASE}/alice`;
const BOB = `${BASE}/bob`;
const APP = 'https://memory.example/activitypods/app';
const VIDEO = `${ALICE}/data/semapps/file/clip.mp4`;
const VTT = `${ALICE}/data/semapps/file/clip.vtt`;
const JOB = '5f0c2a52-6c1c-4d7e-9a43-0f6f3e1c2b7a';

const realFetch = global.fetch;
afterEach(() => {
  global.fetch = realFetch;
});

describe('asking for captions', () => {
  const self = () => {
    const service = {
      settings: {
        ...captions.settings,
        baseUrl: BASE,
        pipeline: 'http://pipeline.internal:8090',
        token: 'pipeline-token'
      },
      logger: { warn: jest.fn() }
    };
    for (const [name, fn] of Object.entries<(...args: any[]) => unknown>(captions.methods)) {
      (service as Record<string, unknown>)[name] = fn.bind(service);
    }
    return service;
  };
  const ctxFor = (params: Record<string, unknown>, { account = ALICE, readable = true, allowed = true } = {}) => ({
    params,
    meta: { webId: APP, impersonatedUser: account } as Record<string, any>,
    call: jest.fn(async (action: string) => {
      if (action === 'webacl.resource.hasRights') return { read: readable };
      if (action === 'app-registrations.isRegistered') return true;
      if (action === 'access-authorizations.getSpecialRights') return ['apods:PostOutbox'];
      if (action === 'rate-limiter.check') return { allowed };
      return undefined;
    })
  });
  const pipelineAnswers = (status: number, body: unknown) => {
    const calls: { url: string; init: any }[] = [];
    global.fetch = jest.fn(async (url, init) => {
      calls.push({ url: String(url), init });
      return new Response(JSON.stringify(body), { status });
    });
    return calls;
  };
  const job = { id: JOB, status: 'waiting', progress: 0, language: 'pt', vtt: null };
  const make = (ctx: unknown) => captions.actions.make.handler.call(self(), ctx);
  const get = (ctx: unknown) => captions.actions.get.handler.call(self(), ctx);

  test('hands the file to the pipeline, and only the account it was made for can fetch the words', async () => {
    let calls = pipelineAnswers(202, job);
    const ctx = ctxFor({ url: `${VIDEO}?x=1`, language: 'pt-BR' });
    const made = await make(ctx);
    expect(ctx.meta.$statusCode).toBe(202);
    expect(made).toMatchObject({ status: 'waiting', progress: 0, language: 'pt', vtt: null });
    expect(calls[0]).toMatchObject({
      url: 'http://pipeline.internal:8090/internal/captions',
      init: { headers: { authorization: 'Bearer pipeline-token' } }
    });
    expect(JSON.parse(calls[0]!.init.body)).toEqual({ sourceUrl: VIDEO, language: 'pt-BR' });

    calls = pipelineAnswers(200, { ...job, status: 'done', progress: 1, vtt: 'WEBVTT\n' });
    expect(await get(ctxFor({ id: made.id }))).toMatchObject({ id: made.id, status: 'done', vtt: 'WEBVTT\n' });
    expect(calls[0]!.url).toBe(`http://pipeline.internal:8090/internal/captions/${JOB}`);
    calls.length = 0;
    for (const [id, account] of [
      [made.id, BOB],
      [JOB, ALICE],
      [`${JOB}.${'A'.repeat(43)}`, ALICE],
      ['../blobs', ALICE]
    ]) {
      await expect(get(ctxFor({ id }, { account }))).rejects.toMatchObject({ code: 404 });
    }
    expect(calls).toEqual([]);
  });

  test('never for a file the app may not read, one of another account, or too often', async () => {
    const calls = pipelineAnswers(202, job);
    await expect(make(ctxFor({ url: VIDEO }, { readable: false }))).rejects.toMatchObject({ code: 403 });
    await expect(make(ctxFor({ url: `${BOB}/data/semapps/file/x.mp4` }))).rejects.toMatchObject({ code: 403 });
    await expect(make(ctxFor({ url: VIDEO }, { allowed: false }))).rejects.toMatchObject({ code: 429 });
    await expect(make(ctxFor({ url: VIDEO, language: '../en' }))).rejects.toMatchObject({ code: 400 });
    expect(calls).toEqual([]);
  });

  test('says why there are none', async () => {
    pipelineAnswers(422, { error: 'no-sound' });
    await expect(make(ctxFor({ url: VIDEO }))).rejects.toMatchObject({ code: 422, data: { reason: 'no-sound' } });
    pipelineAnswers(503, { error: 'busy' });
    await expect(make(ctxFor({ url: VIDEO }))).rejects.toMatchObject({ code: 503, data: { reason: 'busy' } });
    pipelineAnswers(501, { error: 'captions-off' });
    await expect(make(ctxFor({ url: VIDEO }))).rejects.toMatchObject({ code: 503, data: { reason: 'off' } });
    // Between the servers: an app would take a 401 for its own sign-in having ended.
    pipelineAnswers(401, { error: 'unauthorized' });
    await expect(make(ctxFor({ url: VIDEO }))).rejects.toMatchObject({ code: 503 });
    global.fetch = jest.fn(async () => {
      throw new Error('down');
    });
    await expect(make(ctxFor({ url: VIDEO }))).rejects.toMatchObject({ code: 503 });
  });
});

describe('a post with captions', () => {
  const subtitleLanguage = [
    {
      identifier: 'pt-BR',
      name: 'português',
      automaticallyGenerated: true,
      url: { type: 'Link', mediaType: 'text/vtt', href: VTT }
    }
  ];
  const post = (to: string) => ({
    collectionUri: `${ALICE}/outbox`,
    type: 'Create',
    actor: ALICE,
    to: [to],
    object: {
      type: 'Note',
      attributedTo: ALICE,
      to: [to],
      attachment: [{ type: 'Video', mediaType: 'video/mp4', url: VIDEO, subtitleLanguage }]
    }
  });
  const send = async (to: string, settings: Record<string, unknown> = {}) => {
    const granted: any[] = [];
    const ctx = {
      params: post(to) as Record<string, any>,
      meta: {},
      service: { logger: { warn: () => {}, error: () => {} } },
      call: async (action: string, params: any) => {
        if (action === 'ldp.resource.get') {
          return {
            id: params.resourceUri,
            type: 'semapps:File',
            'semapps:mimeType': params.resourceUri === VTT ? 'text/vtt' : 'video/mp4'
          };
        }
        if (action === 'ldp.resource.getTypes') return ['http://semapps.org/ns/core#File'];
        if (action === 'webacl.resource.addRights') granted.push(params);
        if (action === 'webacl.resource.isPublic') return false;
        if (action === 'activitypub.activity.getRecipients') return [BOB];
        if (action === 'media-pipeline-emitter.promote') return { queued: true };
        return undefined;
      }
    };
    const middleware = MediaAudienceMiddleware({
      baseUrl: BASE,
      settings: {
        capabilitySecret: 'c'.repeat(40),
        federationLinkTtlSeconds: 3600,
        gifHoldMs: 0,
        promoteWaitMs: 0,
        ...settings
      }
    });
    const posted = await new Promise<any>((resolve, reject) => {
      middleware
        .localAction(
          (c: any) => {
            resolve(c.params);
            return Promise.resolve({ id: `${ALICE}/activity/1` });
          },
          { name: 'activitypub.outbox.post' }
        )(ctx)
        .catch(reject);
    });
    await new Promise(resolve => setTimeout(resolve, 5));
    return { posted, granted };
  };

  test('makes the captions public with the video', async () => {
    const { posted, granted } = await send('https://www.w3.org/ns/activitystreams#Public');
    expect(
      granted
        .filter(entry => entry.additionalRights?.anon?.read)
        .map(entry => entry.resourceUri)
        .sort()
    ).toEqual([VIDEO, VTT]);
    expect(posted.object.attachment[0].subtitleLanguage).toEqual(subtitleLanguage);
  });

  test('gives a followers-only post an expiring link to them, as to the video', async () => {
    const { posted, granted } = await send(`${ALICE}/followers`);
    expect(granted.some(entry => entry.additionalRights?.anon)).toBe(false);
    const [attachment] = posted.object.attachment;
    expect(attachment.url).toMatch(/clip\.mp4\?cap=/);
    expect(attachment.subtitleLanguage[0].url.href).toMatch(/clip\.vtt\?cap=/);
    expect(attachment.subtitleLanguage[0].identifier).toBe('pt-BR');
  });

  test('keeps them when it is stored', async () => {
    const AS = 'https://www.w3.org/ns/activitystreams';
    const terms: Record<string, unknown> = {};
    for (const ontology of ontologies.settings.ontologies) {
      if (ontology.preserveContextUri) continue;
      terms[ontology.prefix] = ontology.namespace;
      Object.assign(terms, typeof ontology.jsonldContext === 'object' ? ontology.jsonldContext : {});
    }
    const context = [AS, terms];
    const documentLoader = async (url: string) => ({
      contextUrl: null,
      documentUrl: url,
      document: require('../config/context-as.json')
    });
    const quads = await jsonld.toRDF(
      { '@context': context, id: `${ALICE}/note/1`, ...post(ALICE).object },
      { format: 'application/n-quads', documentLoader }
    );
    expect(quads).toContain(
      '<https://joinpeertube.org/ns#automaticallyGenerated> "true"^^<http://www.w3.org/2001/XMLSchema#boolean>'
    );
    const back = await jsonld.frame(
      await jsonld.fromRDF(quads, { format: 'application/n-quads' }),
      { '@context': context, id: `${ALICE}/note/1` },
      { documentLoader }
    );
    expect(back.attachment.subtitleLanguage).toMatchObject({
      identifier: 'pt-BR',
      name: 'português',
      url: { type: 'Link', mediaType: 'text/vtt', href: VTT }
    });
    // A stored boolean is read back as text, as the Pod's other flags are; the sidecar takes both.
    expect(String(back.attachment.subtitleLanguage.automaticallyGenerated)).toBe('true');
  });
});

describe('captions for Bluesky', () => {
  const read = async (body: string | Buffer, type: string) => {
    const server = http.createServer((_request: unknown, response: ServerResponse) =>
      response.writeHead(200, { 'content-type': type }).end(body)
    );
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
    try {
      const ctx = {
        params: { mediaUrl: `http://localhost:${(server.address() as AddressInfo).port}/a.vtt` },
        meta: {} as Record<string, unknown>
      };
      const self = { ...bridge.methods, logger: { warn: jest.fn(), error: jest.fn(), info: jest.fn() } };
      const result = await bridge.actions.resolveMedia.handler.call(self, ctx);
      return [ctx.meta.$statusCode, result.mimeType];
    } finally {
      await new Promise(resolve => server.close(resolve));
    }
  };

  test('the sidecar can read a captions file, and no other text under that name', async () => {
    expect(await read('WEBVTT\n\n00:00.000 --> 00:01.000\nHi\n', 'text/vtt; charset=utf-8')).toEqual([200, 'text/vtt']);
    expect(await read('\ufeffWEBVTT\n', 'text/vtt')).toEqual([200, 'text/vtt']);
    expect(await read('<html></html>', 'text/vtt')).toEqual([415, undefined]);
    expect(await read('WEBVTT\n', 'text/html')).toEqual([415, undefined]);
  });

  test('an app gives the text itself for a post it writes on Bluesky', async () => {
    const calls: any[] = [];
    global.fetch = jest.fn(async (_url, init) => {
      calls.push(JSON.parse(init!.body as string));
      return new Response(JSON.stringify({ blob: { mimeType: 'text/vtt' } }), { status: 200 });
    });
    const self = {
      settings: { ...records.settings, upstream: 'http://sidecar.internal:8080', token: 'internal' },
      resolveWriter: async () => ALICE
    };
    const media = (params: Record<string, unknown>) =>
      records.actions.media.handler.call(self, { params, meta: { webId: ALICE }, call: jest.fn() });
    expect(await media({ vtt: 'WEBVTT\n' })).toEqual({ blob: { mimeType: 'text/vtt' } });
    expect(calls).toEqual([{ canonicalAccountId: ALICE, vtt: 'WEBVTT\n' }]);
    await expect(media({ vtt: 'WEBVTT\n', url: VIDEO })).rejects.toMatchObject({ code: 400 });
    await expect(media({ vtt: 7 })).rejects.toMatchObject({ code: 400 });
  });

  test('a captions file is not sent to the media pipeline', async () => {
    const sendIngest = jest.fn();
    const self = {
      ...emitter.methods,
      settings: { mediaPipelineToken: 't' },
      sendIngest,
      retryWithBackoff: (fn: () => unknown) => fn(),
      logger: { debug() {}, error() {}, warn() {} }
    };
    const publish = (mime: string, uri: string) =>
      emitter.methods.forwardIfEligible.call(self, {
        resourceUri: uri,
        resource: { id: uri, type: 'semapps:File', 'semapps:mimeType': mime },
        eventName: 'test'
      });
    await publish('text/vtt', VTT);
    expect(sendIngest).not.toHaveBeenCalled();
    await publish('video/mp4', VIDEO);
    expect(sendIngest).toHaveBeenCalledTimes(1);
  });
});
