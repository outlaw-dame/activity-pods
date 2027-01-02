/**
 * App ATProto record writes (/api/atproto/records): who may write, what may be written, and that the write goes to
 * the sidecar's own XRPC with a session minted for the account, never for an account the app names.
 */
const {
  AppAtprotoRecordsApiService: service,
  validateTarget,
  validateRecord,
  validateOwnFile,
  upstreamFromEnv
} = require('../services/app-atproto-records-api.service.mts');

interface WriterMethods {
  resolveWriter(ctx: unknown): Promise<string>;
}

interface CtxOptions {
  webId: string;
  impersonatedUser?: string;
  registered?: boolean;
  rights?: string[];
  /** Whether the app may read the file it names. */
  readable?: boolean;
  params?: Record<string, unknown>;
}

interface CtxMeta {
  webId: string;
  impersonatedUser?: string;
  $statusCode?: number;
}

interface FetchCall {
  url: string;
  init: { headers: Record<string, string> };
  body: unknown;
}

const BASE = 'https://pod.example';
const ALICE = `${BASE}/alice`;
const APP = 'https://memory.example/activitypods/app';

const instance = (overrides: Record<string, unknown> = {}) => {
  const self = {
    settings: {
      ...service.settings,
      baseUrl: BASE,
      upstream: 'http://sidecar.internal:8080',
      token: 'internal',
      ...overrides
    },
    logger: { warn: jest.fn() }
  };
  for (const [name, fn] of Object.entries<(...args: any[]) => unknown>(service.methods)) {
    (self as Record<string, unknown>)[name] = fn.bind(self);
  }
  // The loop above copies the service methods, resolveWriter among them, onto the instance.
  return self as typeof self & WriterMethods;
};

const ctxFor = ({
  webId,
  impersonatedUser,
  registered = true,
  rights = ['apods:PostOutbox'],
  readable = true,
  params = {}
}: CtxOptions) => ({
  params,
  meta: { webId, impersonatedUser } as CtxMeta,
  call: jest.fn(async (action: string, asked?: Record<string, unknown>) => {
    if (action === 'webacl.resource.hasRights') return { read: readable && asked?.webId === webId };
    if (action === 'app-registrations.isRegistered') return registered;
    if (action === 'access-authorizations.getSpecialRights') return rights;
    return undefined;
  })
});

describe('validateTarget and validateRecord', () => {
  test('accept a post, like or repost with a valid record key', () => {
    for (const collection of [
      'app.bsky.feed.post',
      'app.bsky.feed.like',
      'app.bsky.feed.repost',
      'app.bsky.graph.follow',
      'app.bsky.feed.generator',
      'social.coves.feed.vote',
      'social.coves.community.comment'
    ]) {
      expect(validateTarget({ collection, rkey: '3lbbbbbbbbbb2' })).toEqual({ collection, rkey: '3lbbbbbbbbbb2' });
    }
  });

  test('refuse other collections and bad record keys', () => {
    expect(() => validateTarget({ collection: 'app.bsky.actor.profile', rkey: 'self' })).toThrow('cannot be written');
    expect(() => validateTarget({ collection: 'app.bsky.graph.block', rkey: 'a' })).toThrow('cannot be written');
    for (const rkey of ['', '..', '.', 'a/b', 'a b', 'x'.repeat(513)]) {
      expect(() => validateTarget({ collection: 'app.bsky.feed.like', rkey })).toThrow('Invalid record key');
    }
  });

  test('require a record whose $type is the collection', () => {
    expect(() => validateRecord('app.bsky.feed.like', null)).toThrow('object');
    expect(() => validateRecord('app.bsky.feed.like', { $type: 'app.bsky.feed.post' })).toThrow('$type');
    expect(validateRecord('app.bsky.feed.like', { $type: 'app.bsky.feed.like' })).toEqual({
      $type: 'app.bsky.feed.like'
    });
  });

  test('a follow needs a DID subject and a date', () => {
    const at = '2026-12-23T04:40:00.000Z';
    const ok = { $type: 'app.bsky.graph.follow', subject: 'did:plc:abcdefghijklmnopqrstuvwx', createdAt: at };
    expect(validateRecord('app.bsky.graph.follow', ok)).toEqual(ok);
    expect(validateRecord('app.bsky.graph.follow', { ...ok, subject: 'did:web:alice.example' })).toBeTruthy();
    for (const subject of [
      undefined,
      '',
      'alice.bsky.social',
      'https://x.example/alice',
      'did:plc:short',
      'did:key:z6Mk'
    ]) {
      expect(() => validateRecord('app.bsky.graph.follow', { ...ok, subject })).toThrow('subject');
    }
    expect(() => validateRecord('app.bsky.graph.follow', { ...ok, createdAt: 'soon' })).toThrow('createdAt');
  });

  describe('in a community', () => {
    const at = '2027-01-02T11:20:00.000Z';
    const post = { uri: 'at://did:plc:bob/social.coves.community.postv2/3p', cid: 'bafyreipost' };
    const answer = { uri: 'at://did:web:carol.example/social.coves.community.comment/3c', cid: 'bafyreicomment' };
    const like = { $type: 'social.coves.feed.vote', subject: post, direction: 'up', createdAt: at };
    const comment = {
      $type: 'social.coves.community.comment',
      reply: { root: post, parent: answer },
      content: 'Same here',
      createdAt: at
    };

    test('a vote is up, for a post or comment there', () => {
      const check = (record: object) => () => validateRecord('social.coves.feed.vote', record);
      expect(validateTarget({ collection: 'social.coves.feed.vote', rkey: '3v' }).rkey).toBe('3v');
      expect(check(like)()).toEqual(like);
      expect(check({ ...like, subject: answer })()).toBeTruthy();
      expect(check({ ...like, direction: 'down' })).toThrow('only be up');
      expect(check({ ...like, createdAt: undefined })).toThrow('createdAt');
      for (const subject of [
        undefined,
        post.uri,
        { uri: post.uri },
        { ...post, uri: 'at://did:plc:bob/app.bsky.feed.post/3p' },
        { ...post, uri: 'https://coves.social/p/1' }
      ]) {
        expect(check({ ...like, subject })).toThrow('subject');
      }
    });

    test('a comment says what it answers, and something', () => {
      const check = (record: object) => () => validateRecord('social.coves.community.comment', record);
      expect(check(comment)()).toEqual(comment);
      expect(check({ ...comment, reply: { root: post, parent: post } })()).toBeTruthy();
      expect(check({ ...comment, content: '', embed: { $type: 'social.coves.embed.images' } })()).toBeTruthy();
      // A family emoji is one character to people, and eleven to a computer.
      expect(check({ ...comment, content: '👨‍👩‍👧‍👦'.repeat(10_000) })()).toBeTruthy();
      expect(check({ ...comment, content: 'a'.repeat(10_001) })).toThrow('at most');
      expect(check({ ...comment, content: '  ' })).toThrow('content');
      expect(check({ ...comment, createdAt: 'soon' })).toThrow('createdAt');
      for (const reply of [undefined, { root: post }, { parent: post }, { root: answer, parent: answer }]) {
        expect(check({ ...comment, reply })).toThrow('reply.root');
      }
    });
  });

  test('use the sidecar default upstream and refuse a non-http one', () => {
    expect(upstreamFromEnv({})).toBe('http://fedify-sidecar:8080');
    expect(() => upstreamFromEnv({ ATPROTO_XRPC_UPSTREAM_URL: 'ftp://x' })).toThrow();
  });
});

describe('resolveWriter', () => {
  test('lets the account write for itself', async () => {
    await expect(instance().resolveWriter(ctxFor({ webId: ALICE }))).resolves.toBe(ALICE);
  });

  test('lets a registered app with PostOutbox write for the user behind its token', async () => {
    const ctx = ctxFor({ webId: APP, impersonatedUser: ALICE });
    await expect(instance().resolveWriter(ctx)).resolves.toBe(ALICE);
    expect(ctx.call).toHaveBeenCalledWith('app-registrations.isRegistered', { appUri: APP, podOwner: ALICE });
  });

  test('refuses an unregistered app, an app without PostOutbox, anonymous and other providers’ accounts', async () => {
    await expect(
      instance().resolveWriter(ctxFor({ webId: APP, impersonatedUser: ALICE, registered: false }))
    ).rejects.toThrow('registered');
    await expect(instance().resolveWriter(ctxFor({ webId: APP, impersonatedUser: ALICE, rights: [] }))).rejects.toThrow(
      'PostOutbox'
    );
    await expect(instance().resolveWriter(ctxFor({ webId: 'anon' }))).rejects.toThrow('Authentication');
    await expect(instance().resolveWriter(ctxFor({ webId: 'https://elsewhere.example/bob' }))).rejects.toThrow(
      'provider'
    );
    await expect(instance().resolveWriter(ctxFor({ webId: `${BASE}x/alice` }))).rejects.toThrow('provider');
  });
});

describe('create', () => {
  const realFetch = global.fetch;
  afterEach(() => {
    global.fetch = realFetch;
  });

  test('mints a session for the token’s account and writes to its own repo through XRPC', async () => {
    const calls: FetchCall[] = [];
    global.fetch = jest.fn(async (url, init) => {
      // The service sends JSON string bodies with plain-object headers.
      calls.push({ url: String(url), init: init as FetchCall['init'], body: JSON.parse(init!.body as string) });
      if (String(url).endsWith('/api/internal/atproto/session')) {
        return new Response(JSON.stringify({ accessJwt: 'jwt', did: 'did:plc:alice' }), { status: 200 });
      }
      return new Response(JSON.stringify({ uri: 'at://did:plc:alice/app.bsky.feed.like/3lbbbbbbbbbb2', cid: 'bafy' }), {
        status: 200
      });
    });
    const self = instance();
    const record = { $type: 'app.bsky.feed.like', subject: { uri: 'at://did:plc:bob/app.bsky.feed.post/1', cid: 'c' } };
    const ctx = ctxFor({
      webId: APP,
      impersonatedUser: ALICE,
      params: { collection: 'app.bsky.feed.like', rkey: '3lbbbbbbbbbb2', record, repo: 'did:plc:someone-else' }
    });
    const result = await service.actions.create.handler.call(self, ctx);
    expect(result).toEqual({ uri: 'at://did:plc:alice/app.bsky.feed.like/3lbbbbbbbbbb2', cid: 'bafy' });
    expect(calls[0]).toMatchObject({
      url: 'http://sidecar.internal:8080/api/internal/atproto/session',
      body: { canonicalAccountId: ALICE }
    });
    expect(calls[0]!.init.headers.authorization).toBe('Bearer internal');
    expect(calls[1]).toMatchObject({
      url: 'http://sidecar.internal:8080/xrpc/com.atproto.repo.createRecord',
      body: { repo: 'did:plc:alice', collection: 'app.bsky.feed.like', rkey: '3lbbbbbbbbbb2', record }
    });
    expect(calls[1]!.init.headers.authorization).toBe('Bearer jwt');
  });

  test('refuses a follow of the account itself before writing', async () => {
    const calls: string[] = [];
    global.fetch = jest.fn(async url => {
      calls.push(String(url));
      return new Response(JSON.stringify({ accessJwt: 'jwt', did: 'did:plc:abcdefghijklmnopqrstuvwx' }), {
        status: 200
      });
    });
    const record = {
      $type: 'app.bsky.graph.follow',
      subject: 'did:plc:abcdefghijklmnopqrstuvwx',
      createdAt: '2026-12-23T04:40:00.000Z'
    };
    const ctx = ctxFor({
      webId: ALICE,
      params: { collection: 'app.bsky.graph.follow', rkey: '3lbbbbbbbbbb2', record }
    });
    await expect(service.actions.create.handler.call(instance(), ctx)).rejects.toThrow('itself');
    expect(calls.every(url => url.endsWith('/api/internal/atproto/session'))).toBe(true);
  });

  test('passes the sidecar’s refusal on with its status', async () => {
    global.fetch = jest.fn(async url =>
      String(url).endsWith('/session')
        ? new Response(JSON.stringify({ accessJwt: 'jwt', did: 'did:plc:alice' }), { status: 200 })
        : new Response(JSON.stringify({ error: 'WriteNotAllowed', message: 'no' }), { status: 400 })
    );
    const ctx = ctxFor({ webId: ALICE, params: { collection: 'app.bsky.feed.repost', rkey: 'r1' } });
    const result = await service.actions.remove.handler.call(instance(), ctx);
    expect(ctx.meta.$statusCode).toBe(400);
    expect(result).toEqual({ error: 'WriteNotAllowed', message: 'no' });
  });

  test('answers 404 for an account with no ATProto identity and 503 with no internal token', async () => {
    global.fetch = jest.fn(async () => new Response(JSON.stringify({ error: 'not found' }), { status: 404 }));
    const ctx = ctxFor({ webId: ALICE, params: { collection: 'app.bsky.feed.repost', rkey: 'r1' } });
    await expect(service.actions.remove.handler.call(instance(), ctx)).rejects.toMatchObject({ code: 404 });
    await expect(service.actions.remove.handler.call(instance({ token: '' }), ctx)).rejects.toMatchObject({
      code: 503
    });
  });
});

describe('update', () => {
  const realFetch = global.fetch;
  afterEach(() => {
    global.fetch = realFetch;
  });

  const post = { $type: 'app.bsky.feed.post', text: 'Edited', createdAt: '2026-12-26T05:00:00.000Z' };
  const update = (params: Record<string, unknown>, held: Response) => {
    const calls: string[] = [];
    const bodies: unknown[] = [];
    global.fetch = jest.fn(async (url, init) => {
      calls.push(String(url));
      if (init?.body) bodies.push(JSON.parse(init.body as string));
      if (String(url).endsWith('/session'))
        return new Response(JSON.stringify({ accessJwt: 'jwt', did: 'did:plc:alice' }), { status: 200 });
      if (String(url).includes('getRecord')) return held;
      return new Response(JSON.stringify({ uri: 'at://did:plc:alice/app.bsky.feed.post/p1', cid: 'new' }), {
        status: 200
      });
    });
    const ctx = ctxFor({ webId: APP, impersonatedUser: ALICE, params });
    return { calls, bodies, answer: service.actions.update.handler.call(instance(), ctx) };
  };

  test('puts the new text in place of the post in the account’s own repo', async () => {
    const { calls, bodies, answer } = update(
      { collection: 'app.bsky.feed.post', rkey: 'p1', record: post, repo: 'did:plc:someone-else' },
      new Response('{}', { status: 200 })
    );
    await expect(answer).resolves.toEqual({ uri: 'at://did:plc:alice/app.bsky.feed.post/p1', cid: 'new' });
    expect(calls[1]).toContain('getRecord?repo=did%3Aplc%3Aalice&collection=app.bsky.feed.post&rkey=p1');
    expect(calls[2]).toBe('http://sidecar.internal:8080/xrpc/com.atproto.repo.putRecord');
    expect(bodies[1]).toEqual({
      repo: 'did:plc:alice',
      collection: 'app.bsky.feed.post',
      rkey: 'p1',
      record: post
    });
  });

  test('never brings back a post that is gone, nor writes when the repo can’t be read', async () => {
    const params = { collection: 'app.bsky.feed.post', rkey: 'p1', record: post };
    const gone = update(params, new Response(JSON.stringify({ error: 'RecordNotFound' }), { status: 404 }));
    await expect(gone.answer).rejects.toMatchObject({ code: 404, type: 'RecordNotFound' });
    const down = update(params, new Response('', { status: 503 }));
    await expect(down.answer).rejects.toMatchObject({ code: 502 });
    expect([...gone.calls, ...down.calls].some(url => url.includes('putRecord'))).toBe(false);
  });

  test('changes a published feed too', async () => {
    const record = { $type: 'app.bsky.feed.generator', did: 'did:web:feeds.example', displayName: 'Games' };
    const params = { collection: 'app.bsky.feed.generator', rkey: 'f1', record };
    const { bodies, answer } = update(params, new Response('{}'));
    await answer;
    expect(bodies[1]).toEqual({ repo: 'did:plc:alice', ...params });
    const gone = update(params, new Response(JSON.stringify({ error: 'RecordNotFound' }), { status: 404 }));
    await expect(gone.answer).rejects.toThrow('no such feed');
  });

  test('changes a comment in a community too', async () => {
    const post = { uri: 'at://did:plc:bob/social.coves.community.postv2/3p', cid: 'bafyreipost' };
    const record = {
      $type: 'social.coves.community.comment',
      reply: { root: post, parent: post },
      content: 'Fixed',
      createdAt: '2027-01-02T11:20:00.000Z'
    };
    const params = { collection: 'social.coves.community.comment', rkey: 'c1', record };
    const { bodies, answer } = update(params, new Response('{}'));
    await answer;
    expect(bodies[1]).toEqual({ repo: 'did:plc:alice', ...params });
    const gone = update(params, new Response(JSON.stringify({ error: 'RecordNotFound' }), { status: 404 }));
    await expect(gone.answer).rejects.toThrow('no such comment');
  });

  test('changes nothing else', async () => {
    const { calls, answer } = update(
      { collection: 'app.bsky.feed.like', rkey: 'l1', record: { $type: 'app.bsky.feed.like' } },
      new Response('{}')
    );
    await expect(answer).rejects.toThrow('Only posts');
    expect(calls).toEqual([]);
  });
});

describe('media for a Bluesky post', () => {
  const realFetch = global.fetch;
  afterEach(() => {
    global.fetch = realFetch;
  });
  const file = `${ALICE}/data/semapps/file/1`;

  test('asks the sidecar for the blob of a file on the account’s own Pod', async () => {
    const calls: FetchCall[] = [];
    const answer = {
      blob: { $type: 'blob', ref: { $link: 'bafk' }, mimeType: 'image/webp', size: 9 },
      width: 4,
      height: 3
    };
    global.fetch = jest.fn(async (url, init) => {
      calls.push({ url: String(url), init: init as FetchCall['init'], body: JSON.parse(init!.body as string) });
      return new Response(JSON.stringify(answer), { status: 200 });
    });
    const ctx = ctxFor({
      webId: APP,
      impersonatedUser: ALICE,
      params: { url: file, canonicalAccountId: `${BASE}/bob` }
    });
    expect(await service.actions.media.handler.call(instance(), ctx)).toEqual(answer);
    expect(calls).toMatchObject([
      { url: 'http://sidecar.internal:8080/api/internal/atproto/media', body: { canonicalAccountId: ALICE, url: file } }
    ]);
    expect(calls[0]!.init.headers.authorization).toBe('Bearer internal');
  });

  test('never reads a file outside that Pod, and needs the right to publish', async () => {
    global.fetch = jest.fn();
    const ask = (url: unknown, options: Partial<CtxOptions> = {}) =>
      service.actions.media.handler.call(
        instance(),
        ctxFor({ webId: APP, impersonatedUser: ALICE, params: { url }, ...options })
      );
    for (const url of [
      `${BASE}/bob/data/semapps/file/1`,
      `${BASE}/alice-2/data/file`,
      `${ALICE}/../bob/data/file`,
      `${ALICE}/%2e%2e/bob/data/file`,
      `${ALICE}/..%2fbob/data/file`,
      'https://elsewhere.example/alice/data/file',
      'http://pod.example/alice/data/file'
    ]) {
      await expect(ask(url)).rejects.toMatchObject({ code: 403 });
    }
    for (const url of [undefined, '', 'data/file']) await expect(ask(url)).rejects.toMatchObject({ code: 400 });
    await expect(ask(file, { rights: [] })).rejects.toMatchObject({ code: 403 });
    // On the right Pod, but the owner's own or another app's: this app may not read it.
    await expect(ask(file, { readable: false })).rejects.toMatchObject({ code: 403 });
    expect(global.fetch).not.toHaveBeenCalled();
    expect(validateOwnFile(`${file}?x=1#y`, ALICE)).toBe(file);
  });

  test('passes on why a file can’t be used, but never the servers’ own 401', async () => {
    const ask = async (status: number, error: string) => {
      global.fetch = jest.fn(async () => new Response(JSON.stringify({ error, message: error }), { status }));
      const ctx = ctxFor({ webId: ALICE, params: { url: file } });
      const result = await service.actions.media.handler.call(instance(), ctx);
      return [ctx.meta.$statusCode, result.error];
    };
    expect(await ask(422, 'TooLarge')).toEqual([422, 'TooLarge']);
    expect(await ask(404, 'NotFound')).toEqual([404, 'NotFound']);
    expect(await ask(401, 'Unauthorized')).toEqual([502, 'Unauthorized']);
  });
});
