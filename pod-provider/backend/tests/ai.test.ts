/**
 * A person's own AI service (utils/ai-own.mts, services/ai-api.service.mts): what it takes, what it is sent and
 * answers, that the key stays sealed, and who may ask.
 */
const { createAiClient, openOwnAi, ownAiKey, readOwnAi, sealOwnAi, wordsAlone } = require('../utils/ai-own.mts');
const { ownTranslationKey } = require('../utils/translation-own.mts');
const { AiApiService } = require('../services/ai-api.service.mts');

const ALICE = 'https://pod.example/alice';
const BOB = { webId: 'https://pod.example/bob' };
const APP = 'https://app.example/app';
const OPENAI = { service: 'openai', key: 'sk-mine', url: null, model: null };
const SERVER = { service: 'server', key: null, url: 'https://ai.example/v1', model: 'gemma' };

interface Reply {
  status?: number;
  body?: unknown;
}
/** A fake service: answers in order (the last one again and again) and keeps what it was sent. */
const answering = (...replies: Reply[]) => {
  const sent: { url: string; init: any; body: any }[] = [];
  const fetchImpl = async (url: string, init: any) => {
    const { status = 200, body = {} } = replies[Math.min(sent.length, replies.length - 1)]!;
    sent.push({ url, init, body: init.body ? JSON.parse(init.body) : null });
    return new Response(typeof body === 'string' ? body : JSON.stringify(body), { status });
  };
  return { sent, fetchImpl };
};

const CATEGORIES = [
  'hate', 'hate/threatening', 'harassment', 'harassment/threatening', 'violence',
  'self-harm', 'self-harm/intent', 'self-harm/instructions'
];
const scores = (given: Record<string, number> = {}) => ({
  results: [{ category_scores: { ...Object.fromEntries(CATEGORIES.map(name => [name, 0.001])), ...given } }]
});
const says = (content: string) => ({ choices: [{ message: { content } }] });

describe('what an app may set', () => {
  test('an OpenAI key, and nothing else of it', () => {
    expect(readOwnAi({ service: 'openai', key: ' sk-mine ', url: 'https://x.example', model: 'gpt' })).toEqual(OPENAI);
  });

  test.each([
    ['https://ai.example', 'https://ai.example/v1'],
    ['https://ai.example/', 'https://ai.example/v1'],
    ['https://ai.example:8443/v1/', 'https://ai.example:8443/v1'],
    ['https://ai.example/v1/chat/completions?x=1#y', 'https://ai.example/v1'],
    ['https://ai.example/llm/v1/models', 'https://ai.example/llm/v1']
  ])('the server %s is asked at %s', (url, asked) => {
    expect(readOwnAi({ service: 'server', url, model: ' gemma ' })).toEqual({ ...SERVER, url: asked });
  });

  test.each([
    [{ service: 'constructor', key: 'x' }],
    [{ service: ['openai'], key: 'x' }],
    [{ service: 'openai' }],
    [{ service: 'openai', key: 'a\r\nb' }],
    [{ service: 'openai', key: 'x'.repeat(513) }],
    [{ service: 'server' }],
    [{ service: 'server', url: 'http://ai.example' }],
    [{ service: 'server', url: 'https://me:pw@ai.example' }],
    [{ service: 'server', url: `https://ai.example/${'x'.repeat(2048)}` }],
    [{ service: 'server', url: 'https://ai.example', model: 'a\nb' }]
  ])('%j is refused', input => {
    expect(() => readOwnAi(input)).toThrow(expect.objectContaining({ code: 400 }));
  });

  test.each([
    'https://api.openai.com/v1',
    'https://API.OpenAI.com./v1',
    'https://mine.openai.azure.com',
    'https://generativelanguage.googleapis.com/v1beta/openai',
    'https://api.mistral.ai',
    'https://openrouter.ai/api/v1',
    'https://bedrock-runtime.us-east-1.amazonaws.com'
  ])("%s is no server of one's own", url => {
    expect(() => readOwnAi({ service: 'server', url })).toThrow(expect.objectContaining({ type: 'AI_SERVICE_KEEPS' }));
  });

  test('a name that only looks like a company is taken', () => {
    expect(readOwnAi({ service: 'server', url: 'https://notopenai.com', model: 'm' }).url).toBe('https://notopenai.com/v1');
  });
});

describe('what a service is sent', () => {
  test('links, names and mail addresses are left out', () => {
    expect(wordsAlone('Hi @bob@pod.example, see https://x.example/a?b=c\nor write bob.b@mail.example (@ann.bsky.social) ok')).toBe(
      'Hi , see or write ( ) ok'
    );
    expect(wordsAlone('7 @ 8 and C# #Tag')).toBe('7 @ 8 and C# #Tag');
    expect(wordsAlone('a'.repeat(9000))).toHaveLength(5000);
  });

  test('a long text without a match is read quickly', () => {
    const before = Date.now();
    wordsAlone('a@'.repeat(2500));
    wordsAlone('a'.repeat(5000));
    wordsAlone('@'.repeat(5000));
    expect(Date.now() - before).toBeLessThan(500);
  });

  test("OpenAI: the moderation tool alone, with the server's lines", async () => {
    const { sent, fetchImpl } = answering(
      { body: scores() },
      { body: scores({ 'hate/threatening': 0.4 }) },
      { body: scores({ violence: 0.55, harassment: 0.9 }) },
      { body: scores({ 'self-harm': 0.12 }) },
      { body: scores({ harassment: 0.84, hate: 0.39, violence: 0.54, 'self-harm/intent': 0.11 }) }
    );
    const client = createAiClient(OPENAI, { fetchImpl });
    expect(await client.read('hello')).toEqual([]);
    expect(await client.read('a')).toEqual(['hate']);
    expect(await client.read('b')).toEqual(['threat', 'rude']);
    expect(await client.read('c')).toEqual(['self-harm']);
    expect(await client.read('d')).toEqual([]);
    expect(sent[0]).toMatchObject({
      url: 'https://api.openai.com/v1/moderations',
      body: { model: 'omni-moderation-latest', input: 'hello' },
      init: { method: 'POST', redirect: 'error', headers: { Authorization: 'Bearer sk-mine' } }
    });
    expect(await client.models()).toEqual([]);
  });

  test('a server: its models, and its verdict however it is wrapped', async () => {
    const { sent, fetchImpl } = answering(
      { body: { data: [{ id: 'gemma' }, { id: 7 }, null, { id: '' }] } },
      { body: says('{"rule": "B", "harm": 90}') },
      { body: says('<think>{"rule":"B"} maybe</think>\n```json\n{"rule": "e", "harm": "60"}\n```') },
      { body: says('{"rule": "C", "harm": 59}') },
      { body: says('{"rule": "A", "harm": 100}') }
    );
    const client = createAiClient(SERVER, { fetchImpl });
    expect(await client.models()).toEqual(['gemma']);
    expect(await client.read('x')).toEqual(['hate']);
    expect(await client.read('x')).toEqual(['rude']);
    expect(await client.read('x')).toEqual([]);
    expect(await client.read('x')).toEqual([]);
    expect(sent[0]!.url).toBe('https://ai.example/v1/models');
    expect(sent[1]).toMatchObject({ url: 'https://ai.example/v1/chat/completions', body: { model: 'gemma' } });
    expect(sent[1]!.body.messages[1]).toEqual({ role: 'user', content: 'Post: x' });
    expect(sent[1]!.init.headers.Authorization).toBeUndefined();
  });

  test.each(['', 'I think it is fine', '{"rule":"constructor","harm":90}', '{"rule":"B"}', '{"rule":"B","harm":900}', '{bad}'])(
    'an answer of %j does not count as a verdict',
    async content => {
      const { fetchImpl } = answering({ body: says(content) });
      await expect(createAiClient(SERVER, { fetchImpl }).read('x')).rejects.toMatchObject({ type: 'AI_MODEL_UNFIT' });
    }
  );

  test.each([
    [{ status: 401 }, 'AI_KEY_REFUSED', 'AI_KEY_REFUSED'],
    [{ status: 403 }, 'AI_KEY_REFUSED', 'AI_KEY_REFUSED'],
    [{ status: 429, body: { error: { code: 'insufficient_quota' } } }, 'AI_KEY_USED_UP', 'AI_KEY_USED_UP'],
    [{ status: 429 }, 'AI_BUSY', 'AI_BUSY'],
    [{ status: 500, body: 'secret words sk-mine' }, 'AI_FAILED', 'AI_SERVER_FAILED']
  ])('%j is told as %s, or %s for a server', async (reply, openai, server) => {
    const { fetchImpl } = answering(reply);
    await expect(createAiClient(OPENAI, { fetchImpl }).read('x')).rejects.toMatchObject({ type: openai });
    await expect(createAiClient(SERVER, { fetchImpl }).read('x')).rejects.toMatchObject({ type: server });
  });

  test('what went wrong is told without the text or the key', async () => {
    const fetchImpl = async () => {
      throw new Error('failed: sk-mine, my words');
    };
    const error = await createAiClient(OPENAI, { fetchImpl }).read('my words').catch((thrown: Error) => thrown);
    expect(error).toMatchObject({ type: 'AI_FAILED' });
    expect(JSON.stringify([(error as Error).message, (error as any).data, (error as any).cause])).not.toMatch(/sk-mine|my words/);
  });

  test('scores that are missing are a failure, not a clean post', async () => {
    const { fetchImpl } = answering({ body: { results: [{ category_scores: { hate: 0.1 } }] } }, { body: {} });
    const client = createAiClient(OPENAI, { fetchImpl });
    await expect(client.read('x')).rejects.toMatchObject({ type: 'AI_FAILED' });
    await expect(client.read('x')).rejects.toMatchObject({ type: 'AI_FAILED' });
  });

  test.each(['https://127.0.0.1/v1', 'https://169.254.169.254/v1', 'https://[::1]/v1'])('no request goes to %s', async url => {
    await expect(createAiClient({ ...SERVER, url }).read('x')).rejects.toMatchObject({ type: 'AI_SERVER_FAILED' });
  });
});

test("a sealed row opens for its own account only, and not with the translation keys' key", () => {
  const master = Buffer.alloc(32, 7);
  const key = ownAiKey(master);
  const sealed = sealOwnAi(key, ALICE, OPENAI);
  expect(sealed).not.toContain('sk-mine');
  expect(openOwnAi(key, ALICE, sealed)).toEqual(OPENAI);
  expect(openOwnAi(key, BOB.webId, sealed)).toBeNull();
  expect(openOwnAi(key, ALICE, sealed.replace(/.{4}$/u, 'AAAA'))).toBeNull();
  expect(openOwnAi(ownTranslationKey(master), ALICE, sealed)).toBeNull();
});

describe('the API', () => {
  const setUp = ({ on = true, allowed = true } = {}) => {
    const rows = new Map<string, { service: string; sealed: string }>();
    const made: any[] = [];
    const logged: string[] = [];
    const log = (message: string) => logged.push(message);
    const client = { models: jest.fn(async () => ['gemma']), read: jest.fn(async (): Promise<string[]> => ['rude']) };
    const self: any = {
      settings: { baseUrl: 'https://pod.example', routePath: '/api/ai', pgUrl: '', ownKeys: true },
      logger: { info: log, warn: log, error: log }
    };
    for (const [name, fn] of Object.entries(AiApiService.methods)) self[name] = (fn as any).bind(self);
    AiApiService.created.call(self);
    if (on) {
      self.own = {
        key: ownAiKey(Buffer.alloc(32, 7)),
        store: {
          get: async (account: string) => rows.get(account) ?? null,
          set: async (account: string, row: { service: string; sealed: string }) => void rows.set(account, row),
          remove: async (account: string) => void rows.delete(account)
        }
      };
    }
    self.createClient = (own: object) => {
      made.push({ ...own });
      return client;
    };
    const limits: string[] = [];
    const call = (action: string, params: object = {}, meta: object = { webId: ALICE }, registered = true) =>
      (AiApiService as any).actions[action].call(self, {
        params,
        meta,
        call: async (name: string, given: any) => {
          if (name === 'app-registrations.isRegistered') return registered;
          limits.push(JSON.stringify(given));
          return { allowed };
        }
      });
    return { self, rows, made, logged, client, call, limits };
  };

  test('nothing is set until a person sets it, and then nothing is sent for others', async () => {
    const { call, client } = setUp();
    expect(await call('status')).toEqual({
      own: null,
      services: [{ id: 'openai', name: 'OpenAI' }, { id: 'server', name: 'Own server' }],
      limits: { characters: 5000 }
    });
    await expect(call('check', { text: 'hello' })).rejects.toMatchObject({ code: 409, type: 'AI_OFF' });
    await call('setOwn', { service: 'openai', key: 'sk-mine' });
    client.read.mockClear();
    await expect(call('check', { text: 'hello' }, BOB)).rejects.toMatchObject({ type: 'AI_OFF' });
    expect(client.read).not.toHaveBeenCalled();
  });

  test('a key is tried, kept sealed, used, never answered or logged, and removed', async () => {
    const { call, client, rows, made, logged } = setUp();
    const status = await call('setOwn', { service: 'openai', key: ' sk-mine ' });
    expect(status.own).toEqual({ service: { id: 'openai', name: 'OpenAI' }, url: null, model: null, readable: true });
    expect(client.read).toHaveBeenCalledTimes(1);
    expect(await call('check', { text: 'you @bob fool https://x.example' })).toEqual({
      service: { id: 'openai', name: 'OpenAI' },
      kinds: ['rude']
    });
    expect(client.read).toHaveBeenLastCalledWith('you fool');
    expect(made.at(-1)).toEqual(OPENAI);
    expect(JSON.stringify([status, [...rows], logged])).not.toMatch(/sk-mine|fool/);
    expect((await call('removeOwn')).own).toBeNull();
    expect(rows.size).toBe(0);
  });

  test('a service that does not work replaces nothing', async () => {
    const { call, client, rows } = setUp();
    await call('setOwn', { service: 'openai', key: 'sk-mine' });
    const before = rows.get(ALICE);
    client.read.mockRejectedValueOnce(new Error('no'));
    await expect(call('setOwn', { service: 'openai', key: 'sk-bad' })).rejects.toThrow();
    expect(rows.get(ALICE)).toBe(before);
  });

  test("a server's only model is taken; of several, one has to be chosen", async () => {
    const { call, client, rows } = setUp();
    const server = { service: 'server', url: 'https://ai.example' };
    expect((await call('setOwn', server)).own).toMatchObject({ url: 'https://ai.example/v1', model: 'gemma' });
    rows.clear();
    client.models.mockResolvedValue(['gemma', 'qwen']);
    await expect(call('setOwn', server)).rejects.toMatchObject({ type: 'AI_MODEL_NEEDED', data: { models: ['gemma', 'qwen'] } });
    expect(rows.size).toBe(0);
    expect((await call('setOwn', { ...server, model: 'qwen' })).own.model).toBe('qwen');
  });

  test('a text without words is not sent', async () => {
    const { call, client } = setUp();
    await call('setOwn', { service: 'openai', key: 'sk-mine' });
    client.read.mockClear();
    expect((await call('check', { text: '🎉 https://x.example 123' })).kinds).toEqual([]);
    expect(client.read).not.toHaveBeenCalled();
    await expect(call('check', { text: ['x'] })).rejects.toMatchObject({ code: 400 });
  });

  test('a key sealed under another secret has to be entered again', async () => {
    const { self, call } = setUp();
    await call('setOwn', { service: 'openai', key: 'sk-mine' });
    self.own.key = ownAiKey(Buffer.alloc(32, 8));
    expect((await call('status')).own).toMatchObject({ readable: false });
    await expect(call('check', { text: 'x' })).rejects.toMatchObject({ type: 'AI_KEY_LOST' });
  });

  test('the limits hold before anything is sent', async () => {
    const { call, client } = setUp({ allowed: false });
    await expect(call('setOwn', { service: 'openai', key: 'sk-mine' })).rejects.toMatchObject({ code: 429 });
    expect(client.read).not.toHaveBeenCalled();
  });

  test('only accounts of this provider, and the apps they registered', async () => {
    const { call } = setUp();
    for (const meta of [{}, { webId: 'anon' }, { webId: 'system' }]) {
      await expect(call('status', {}, meta)).rejects.toMatchObject({ code: 401 });
    }
    await expect(call('status', {}, { webId: 'https://pod.example.evil/x' })).rejects.toMatchObject({ code: 403 });
    const app = { webId: APP, impersonatedUser: ALICE };
    for (const action of ['status', 'setOwn', 'removeOwn', 'check']) {
      await expect(call(action, { service: 'openai', key: 'x', text: 'x' }, app, false)).rejects.toMatchObject({ code: 403 });
    }
    expect(await call('status', {}, app)).toMatchObject({ own: null });
  });

  test('off on this provider, or while the database is away', async () => {
    const off = setUp({ on: false });
    expect(await off.call('status')).toMatchObject({ own: null, services: [] });
    await expect(off.call('setOwn', { service: 'openai', key: 'x' })).rejects.toMatchObject({ type: 'AI_OWN_OFF' });
    await expect(off.call('check', { text: 'x' })).rejects.toMatchObject({ type: 'AI_OFF' });
    const away = setUp();
    away.self.own.store.get = async () => Promise.reject(new Error('down'));
    await expect(away.call('status')).rejects.toMatchObject({ code: 503 });
  });

  test('a deleted account leaves no key behind', async () => {
    const { self } = setUp();
    self.store = { remove: jest.fn(async () => undefined) };
    await (AiApiService as any).actions.forgetAccount.handler.call(self, { params: BOB });
    expect(self.store.remove).toHaveBeenCalledWith(BOB.webId);
  });
});
