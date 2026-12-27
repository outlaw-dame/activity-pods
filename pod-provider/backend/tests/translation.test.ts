/**
 * Translation (utils/translation.mts, utils/translation-usage.mts, services/translation-api.service.mts): the
 * settings, what each service is sent and answers, the languages, the limits, and who may ask.
 */
const {
  readTranslationSettings,
  createTranslationClient,
  matchLanguage,
  translationError,
  wordsOf
} = require('../utils/translation.mts');
const {
  fetchPublic,
  openOwnTranslation,
  ownTranslationKey,
  readOwnTranslation,
  sealOwnTranslation
} = require('../utils/translation-own.mts');
const { TranslationApiService } = require('../services/translation-api.service.mts');

const ALICE = 'https://pod.example/alice';
const APP = 'https://app.example/app';

interface Reply {
  status?: number;
  body?: unknown;
}
/** A fake service: answers in order (the last one again and again) and keeps what it was sent. */
const answering = (...replies: Reply[]) => {
  const sent: { url: string; init: RequestInit; body: any }[] = [];
  const fetchImpl = async (url: string, init: RequestInit) => {
    sent.push({ url, init, body: init.body ? JSON.parse(init.body as string) : undefined });
    const { status = 200, body = {} } = replies[Math.min(sent.length, replies.length) - 1]!;
    return new Response(JSON.stringify(body), { status });
  };
  return { sent, fetchImpl };
};
const settingsFor = (env: Record<string, string>) => readTranslationSettings(env).settings;
const LIBRE = { TRANSLATION_SERVICE: 'libretranslate', LIBRETRANSLATE_URL: 'http://translate.internal:5000/' };
const DEEPL = { TRANSLATION_SERVICE: 'deepl', DEEPL_API_KEY: 'secret-key' };
const PROTON = { TRANSLATION_SERVICE: 'proton', PROTON_TRANSLATE_API_KEY: 'secret-key' };

describe('settings', () => {
  test('off, without a complaint, until a service is chosen', () => {
    expect(readTranslationSettings({})).toEqual({ settings: null, problem: null });
    expect(readTranslationSettings({ TRANSLATION_SERVICE: ' ' })).toEqual({ settings: null, problem: null });
  });

  test('each service with its own address, key and the default limits', () => {
    const limits = { timeoutMs: 30_000, dailyCharacters: 1_000_000, dailyCharactersPerAccount: 50_000 };
    expect(settingsFor(LIBRE)).toEqual({
      service: 'libretranslate',
      baseUrl: 'http://translate.internal:5000',
      apiKey: null,
      ...limits
    });
    expect(settingsFor(DEEPL)).toMatchObject({ baseUrl: 'https://api.deepl.com', apiKey: 'secret-key' });
    expect(settingsFor(PROTON)).toMatchObject({ baseUrl: 'https://translate-api.proton.me', ...limits });
  });

  test("a key for DeepL's free API needs a yes, and then uses its own address", () => {
    const free = { ...DEEPL, DEEPL_API_KEY: 'secret-key:fx' };
    expect(readTranslationSettings(free).settings).toBeNull();
    expect(readTranslationSettings(free).problem).toMatch(/forbid personal data/);
    expect(settingsFor({ ...free, DEEPL_ALLOW_FREE_API: 'true' })).toMatchObject({
      baseUrl: 'https://api-free.deepl.com'
    });
  });

  test.each([
    [{ TRANSLATION_SERVICE: 'constructor' }, /TRANSLATION_SERVICE/],
    [{ TRANSLATION_SERVICE: 'libretranslate' }, /LIBRETRANSLATE_URL/],
    [{ ...LIBRE, LIBRETRANSLATE_URL: 'file:///etc/passwd' }, /LIBRETRANSLATE_URL/],
    [{ ...LIBRE, LIBRETRANSLATE_URL: 'https://me:pw@translate.example' }, /LIBRETRANSLATE_URL/],
    [{ TRANSLATION_SERVICE: 'deepl' }, /DEEPL_API_KEY/],
    [{ TRANSLATION_SERVICE: 'proton' }, /PROTON_TRANSLATE_API_KEY/],
    [{ ...DEEPL, TRANSLATION_DAILY_CHARACTERS: '1,000' }, /TRANSLATION_DAILY_CHARACTERS /],
    [{ ...DEEPL, TRANSLATION_DAILY_CHARACTERS_PER_ACCOUNT: '-1' }, /PER_ACCOUNT/],
    [{ ...DEEPL, TRANSLATION_TIMEOUT_MS: '0' }, /TIMEOUT/]
  ])('%j turns translation off and says why, without the key', (env, problem) => {
    const result = readTranslationSettings(env);
    expect(result.settings).toBeNull();
    expect(result.problem).toMatch(problem);
    expect(result.problem).not.toContain('secret-key');
  });
});

describe('language tags', () => {
  const deepl = ['en-US', 'en-GB', 'pt-BR', 'pt-PT', 'zh-Hans', 'zh-Hant', 'nb', 'fr'];
  test.each([
    ['fr-CA', deepl, 'fr'],
    ['en', deepl, 'en-US'],
    ['EN_gb', deepl, 'en-GB'],
    ['en-AU', deepl, 'en-US'],
    ['pt', deepl, 'pt-PT'],
    ['pt-BR', ['pt'], 'pt'],
    ['no', deepl, 'nb'],
    ['nb', ['no'], 'no'],
    ['fil', ['tl'], 'tl'],
    ['zh', deepl, 'zh-Hans'],
    ['zh-TW', deepl, 'zh-Hant'],
    ['zh-CN', ['zh', 'zt'], 'zh'],
    ['zh-HK', ['zh', 'zt'], 'zt'],
    // Never the other script, and never another language.
    ['zh-TW', ['zh'], null],
    ['sw', deepl, null],
    ['not a tag', deepl, null],
    [42, deepl, null]
  ])('%j among %j is %j', (tag, codes, expected) => {
    expect(matchLanguage(tag, codes)).toBe(expected);
  });
});

describe('the services', () => {
  const texts = ['<p>Hallo</p>', 'Welt'];
  const client = (env: Record<string, string>, fetchImpl: unknown) =>
    createTranslationClient(settingsFor(env), { fetchImpl, retryDelayMs: 1 });

  test('LibreTranslate: each text in its own language, told by its words', async () => {
    const said: Record<string, string> = { Hallo: 'de', Welt: 'de', Bonjour: 'fr', Hello: 'en' };
    const sent: { url: string; init: RequestInit; body: any }[] = [];
    const fetchImpl = async (url: string, init: RequestInit) => {
      const body = JSON.parse(init.body as string);
      sent.push({ url, init, body });
      const language = said[body.q];
      return Response.json(
        url.endsWith('/detect')
          ? [{ confidence: language ? 90 : 0, language: language ?? 'en' }]
          : { translatedText: body.q.map((q: string) => `${body.source}:${q}`) }
      );
    };
    const mention = '<p><a href="https://m.example/@ana">@<span>ana</span></a> Bonjour <a href="/tags/x">#Paris</a></p>';
    const result = await client({ ...LIBRE, LIBRETRANSLATE_API_KEY: 'secret-key' }, fetchImpl).translate({
      texts: ['Hallo', mention, '<b>Welt</b>', 'Hello', 'hmm', 'https://example.com'], source: null, target: 'en', format: 'html'
    });
    expect(result).toEqual([
      { text: 'de:Hallo', source: 'de' },
      { text: `fr:${mention}`, source: 'fr' },
      { text: 'de:<b>Welt</b>', source: 'de' },
      { text: 'Hello', source: 'en' },
      { text: 'hmm', source: null },
      { text: 'https://example.com', source: null }
    ]);
    const translated = sent.filter(({ url }) => url === 'http://translate.internal:5000/translate');
    expect(translated.map(({ body }) => body)).toEqual([
      { q: ['Hallo', '<b>Welt</b>'], source: 'de', target: 'en', format: 'html', api_key: 'secret-key' },
      { q: [mention], source: 'fr', target: 'en', format: 'html', api_key: 'secret-key' }
    ]);
    // A redirect would carry the key and the texts to another address.
    expect(sent.every(({ init }) => init.redirect === 'error')).toBe(true);
  });

  test('LibreTranslate with the language given does not ask for it', async () => {
    const { sent, fetchImpl } = answering({ body: { translatedText: ['a', 'b'] } });
    await client(LIBRE, fetchImpl).translate({ texts, source: 'de', target: 'en', format: 'text' });
    expect(sent.map(({ body }) => body)).toEqual([{ q: texts, source: 'de', target: 'en', format: 'text' }]);
  });

  test('the words of a text of nothing but "<" are found quickly', () => {
    const start = Date.now();
    expect(wordsOf('<'.repeat(20_000), 'html')).toBe('');
    expect(Date.now() - start).toBeLessThan(200);
  });

  test('DeepL', async () => {
    const { sent, fetchImpl } = answering({
      body: { translations: [{ text: 'a', detected_source_language: 'DE' }, { text: 'b', detected_source_language: 'PT-BR' }] }
    });
    const result = await client(DEEPL, fetchImpl).translate({ texts, source: 'de', target: 'zh-Hant', format: 'html' });
    expect(result).toEqual([{ text: 'a', source: 'de' }, { text: 'b', source: 'pt-BR' }]);
    expect(sent[0]!.url).toBe('https://api.deepl.com/v2/translate');
    expect(sent[0]!.init.headers).toMatchObject({ authorization: 'DeepL-Auth-Key secret-key' });
    expect(sent[0]!.body).toEqual({ text: texts, target_lang: 'ZH-HANT', source_lang: 'DE', tag_handling: 'html' });
  });

  test('Proton Translate', async () => {
    const { sent, fetchImpl } = answering({
      body: { translations: [{ text: 'a', source: 'de' }, { text: 'b', source: null }], usage: {} }
    });
    const result = await client(PROTON, fetchImpl).translate({ texts, source: null, target: 'en-GB', format: 'text' });
    expect(result).toEqual([{ text: 'a', source: 'de' }, { text: 'b', source: null }]);
    expect(sent[0]!.url).toBe('https://translate-api.proton.me/v1/translate');
    expect(sent[0]!.init.headers).toMatchObject({ authorization: 'Bearer secret-key' });
    expect(sent[0]!.body).toEqual({ texts, target: 'en-GB', format: 'text', related: false });
  });

  test('the languages of each', async () => {
    const libre = answering({
      body: [{ code: 'en', name: 'English', targets: ['en', 'fr'] }, { code: 'fr', name: 'French', targets: ['fr'] }]
    });
    expect(await client(LIBRE, libre.fetchImpl).languages()).toEqual([
      { code: 'en', name: 'English', source: true, target: true, targets: ['en', 'fr'] },
      { code: 'fr', name: 'French', source: true, target: true, targets: ['fr'] }
    ]);
    const deepl = answering({
      body: [{ lang: 'en', name: 'English', usable_as_source: true, usable_as_target: false, status: 'stable' }]
    });
    expect(await client(DEEPL, deepl.fetchImpl).languages()).toEqual([
      { code: 'en', name: 'English', source: true, target: false }
    ]);
    expect(deepl.sent[0]!.url).toBe('https://api.deepl.com/v3/languages?resource=translate_text');
    const proton = answering({ body: { languages: [{ code: 'zh-Hans', name: 'Chinese' }] } });
    expect(await client(PROTON, proton.fetchImpl).languages()).toEqual([
      { code: 'zh-Hans', name: 'Chinese', source: true, target: true }
    ]);
  });

  const one = { texts: ['x'], source: null, target: 'en', format: 'text' };

  test('a busy service is asked again, a refusal is not', async () => {
    const busy = answering({ status: 429 }, { status: 503 }, { body: { translations: [{ text: 'y', source: 'fr' }] } });
    expect(await client(PROTON, busy.fetchImpl).translate(one)).toHaveLength(1);
    expect(busy.sent).toHaveLength(3);
    const refused = answering({ status: 401 });
    await expect(client(PROTON, refused.fetchImpl).translate(one)).rejects.toThrow();
    expect(refused.sent).toHaveLength(1);
  });

  test('a request that got no answer is not sent again: it may be charged', async () => {
    let calls = 0;
    const fetchImpl = (_url: string, init: RequestInit) => {
      calls += 1;
      return new Promise((_resolve, reject) => {
        init.signal!.addEventListener('abort', () => reject(init.signal!.reason));
      });
    };
    const error = await client({ ...PROTON, TRANSLATION_TIMEOUT_MS: '30' }, fetchImpl).translate(one).catch((e: unknown) => e);
    expect(calls).toBe(1);
    expect(translationError(error)).toMatchObject({ code: 504, type: 'TRANSLATION_TIMEOUT', data: { billed: true } });
  });

  test.each([
    [401, 503, 'TRANSLATION_REFUSED'],
    [402, 503, 'TRANSLATION_CREDIT_USED_UP'],
    [456, 503, 'TRANSLATION_CREDIT_USED_UP'],
    [413, 413, 'TRANSLATION_TOO_LONG'],
    [429, 503, 'TRANSLATION_BUSY'],
    [400, 502, 'TRANSLATION_FAILED']
  ])('%i from the service is a %i %s, not charged', async (status, code, type) => {
    const { fetchImpl } = answering({ status, body: { message: 'secret-key x' } });
    const error = await client(DEEPL, fetchImpl).translate(one).catch((e: unknown) => e);
    const answer = translationError(error);
    expect(answer).toMatchObject({ code, type, data: { billed: false } });
    expect(answer.message).not.toContain('secret-key');
  });

  test('an answer with too few texts is refused', async () => {
    for (const env of [LIBRE, DEEPL, PROTON]) {
      const { fetchImpl } = answering({ body: { translations: [], translatedText: [] } });
      const error = await client(env, fetchImpl).translate({ ...one, source: 'fr' }).catch((e: unknown) => e);
      expect(translationError(error)).toMatchObject({ type: 'TRANSLATION_FAILED', data: { billed: true } });
    }
  });
});

describe('the API', () => {
  const LANGUAGES = [
    { code: 'fr', name: 'French', source: true, target: true },
    { code: 'en-US', name: 'English (American)', source: false, target: true },
    { code: 'en', name: 'English', source: true, target: false }
  ];

  /** The service with a fake translator and an in-memory stand-in for the two counters. */
  const setUp = (env: Record<string, string> = PROTON) => {
    const counters = new Map<string, number>();
    const redis = {
      eval: async (script: string, _keys: number, all: string, own: string, n: number, ...limits: number[]) => {
        const add = (by: number) => [all, own].forEach(key => counters.set(key, (counters.get(key) ?? 0) + by));
        if (!script.includes('INCRBY')) return add(-n);
        if (limits[1]! > 0 && (counters.get(own) ?? 0) + n > limits[1]!) return -1;
        if (limits[0]! > 0 && (counters.get(all) ?? 0) + n > limits[0]!) return -2;
        add(n);
        return 1;
      }
    };
    const client = {
      languages: jest.fn(async () => LANGUAGES),
      translate: jest.fn(async ({ texts }: { texts: string[] }) =>
        texts.map(text => ({ text: text.toUpperCase(), source: 'fr' }))
      )
    };
    const logged: string[] = [];
    const log = (message: string) => logged.push(message);
    const self: any = { settings: { baseUrl: 'https://pod.example' }, logger: { info: log, warn: log, error: log } };
    for (const [name, fn] of Object.entries(TranslationApiService.methods)) self[name] = (fn as any).bind(self);
    const before = { ...process.env };
    Object.assign(process.env, env);
    TranslationApiService.created.call(self);
    process.env = before;
    if (self.provider) self.provider.client = client;
    self.usageRedis = async () => redis;
    const call = (action: string, params: object = {}, meta: object = { webId: ALICE }, registered = true) =>
      TranslationApiService.actions[action].call(self, {
        params,
        meta,
        call: async (name: string) => (name === 'app-registrations.isRegistered' ? registered : { allowed: true })
      });
    const used = () => [...counters.values()];
    return { self, client, call, used, logged };
  };

  test('translates, and names the service', async () => {
    const { call, client } = setUp();
    expect(await call('translate', { texts: ['bonjour', ' ', 'salut'], target: 'en-GB', source: 'fr' })).toEqual({
      service: { id: 'proton', name: 'Proton Translate', url: 'https://translate.proton.me' },
      target: 'en-US',
      translations: [{ text: 'BONJOUR', source: 'fr' }, { text: ' ', source: 'fr' }, { text: 'SALUT', source: 'fr' }]
    });
    expect(client.translate).toHaveBeenCalledWith({
      texts: ['bonjour', 'salut'], source: 'fr', target: 'en-US', format: 'text'
    });
  });

  test('a text translated before is not sent or counted again, for anyone', async () => {
    const { call, client, used } = setUp();
    await call('translate', { texts: ['bonjour', 'bonjour'], target: 'en' });
    expect(used()).toEqual([7, 7]);
    const again = await call('translate', { texts: ['bonjour', 'oui'], target: 'en' }, { webId: 'https://pod.example/bob' });
    expect(again.translations.map((t: { text: string }) => t.text)).toEqual(['BONJOUR', 'OUI']);
    expect(client.translate.mock.calls.map(([request]) => request.texts)).toEqual([['bonjour'], ['oui']]);
    // Another format is another translation.
    await call('translate', { texts: ['bonjour'], target: 'en', format: 'html' });
    expect(client.translate).toHaveBeenCalledTimes(3);
  });

  test('kept translations leave when they grow too many, the longest unused first', () => {
    const { self } = setUp();
    const big = 'x'.repeat(1_500_000);
    for (const key of ['a', 'b', 'c']) self.keep(key, big, { text: '', source: null });
    self.recall('a');
    self.keep('d', big, { text: '', source: null });
    expect([...self.kept.keys()]).toEqual(['c', 'a', 'd']);
    expect(self.keptCharacters).toBe(4_500_000);
  });

  test("a post's unknown language is detected; an unknown target is refused", async () => {
    const { call, client } = setUp();
    await call('translate', { texts: ['x'], target: 'en', source: 'tlh' });
    expect(client.translate.mock.calls[0]![0]).toMatchObject({ source: null });
    await expect(call('translate', { texts: ['x'], target: 'tlh' })).rejects.toMatchObject({
      code: 422, type: 'TRANSLATION_LANGUAGE_UNSUPPORTED'
    });
  });

  test('a text already in the language is answered as it is', async () => {
    const { call, client, used } = setUp();
    const { translations } = await call('translate', { texts: ['oui'], target: 'fr', source: 'fr' });
    expect(translations).toEqual([{ text: 'oui', source: 'fr' }]);
    expect(client.translate).not.toHaveBeenCalled();
    expect(used()).toEqual([]);
  });

  test("the account's and the provider's limits for the day", async () => {
    const own = setUp({ ...PROTON, TRANSLATION_DAILY_CHARACTERS_PER_ACCOUNT: '5' });
    await own.call('translate', { texts: ['abcd'], target: 'en' });
    await expect(own.call('translate', { texts: ['ef'], target: 'en' })).rejects.toMatchObject({
      code: 429, type: 'TRANSLATION_ACCOUNT_LIMIT'
    });
    const all = setUp({ ...PROTON, TRANSLATION_DAILY_CHARACTERS: '5' });
    await all.call('translate', { texts: ['abcd'], target: 'en' });
    await expect(
      all.call('translate', { texts: ['ef'], target: 'en' }, { webId: 'https://pod.example/bob' })
    ).rejects.toMatchObject({ code: 503, type: 'TRANSLATION_PROVIDER_LIMIT' });
    expect(all.client.translate).toHaveBeenCalledTimes(1);
  });

  test('without Redis nothing is sent', async () => {
    const { self, call, client } = setUp();
    self.usageRedis = async () => { throw new Error('down'); };
    await expect(call('translate', { texts: ['x'], target: 'en' })).rejects.toMatchObject({ code: 503 });
    expect(client.translate).not.toHaveBeenCalled();
  });

  test('a refused request gives its characters back, and the log has no text in it', async () => {
    const { self, call, used, logged } = setUp();
    self.provider.client = createTranslationClient(self.provider.settings, { fetchImpl: answering({ status: 402 }).fetchImpl });
    self.provider.client.languages = async () => LANGUAGES;
    await expect(call('translate', { texts: ['private words'], target: 'en' })).rejects.toMatchObject({
      type: 'TRANSLATION_CREDIT_USED_UP'
    });
    expect(used()).toEqual([0, 0]);
    expect(logged.join('\n')).toContain('TRANSLATION_CREDIT_USED_UP');
    expect(logged.join('\n')).not.toMatch(/private words|secret-key/);
  });

  test.each([
    [{ target: 'en' }, 400],
    [{ texts: [], target: 'en' }, 400],
    [{ texts: Array(51).fill('x'), target: 'en' }, 400],
    [{ texts: [1], target: 'en' }, 400],
    [{ texts: ['x'.repeat(20_001)], target: 'en' }, 413],
    [{ texts: ['x'] }, 400],
    [{ texts: ['x'], target: 'en', source: '../x' }, 400],
    [{ texts: ['x'], target: 'en', format: 'xml' }, 400]
  ])('refuses a wrong request (%#)', async (params, code) => {
    const { call, client } = setUp();
    await expect(call('translate', params)).rejects.toMatchObject({ code });
    expect(client.translate).not.toHaveBeenCalled();
  });

  test('only accounts of this provider, and the apps they registered', async () => {
    const { call } = setUp();
    for (const action of ['status', 'languages', 'translate']) {
      await expect(call(action, {}, { webId: 'anon' })).rejects.toMatchObject({ code: 401 });
      await expect(call(action, {}, {})).rejects.toMatchObject({ code: 401 });
      await expect(call(action, {}, { webId: 'https://pod.example.evil/a' })).rejects.toMatchObject({ code: 403 });
      await expect(call(action, {}, { webId: APP, impersonatedUser: ALICE }, false)).rejects.toMatchObject({ code: 403 });
    }
    expect(await call('status', {}, { webId: APP, impersonatedUser: ALICE })).toMatchObject({ available: true });
  });

  test('when off, the status says so and nothing else works', async () => {
    const { call } = setUp({ TRANSLATION_SERVICE: '' });
    expect(await call('status')).toEqual({
      available: false, service: null, providerService: null, own: null, ownServices: [],
      limits: { texts: 50, characters: 20_000 }
    });
    await expect(call('translate', { texts: ['x'], target: 'en' })).rejects.toMatchObject({ type: 'TRANSLATION_OFF' });
  });

  test('the languages, as tags', async () => {
    const { call } = setUp();
    expect((await call('languages')).languages).toContainEqual({
      tag: 'en-US', name: 'English (American)', source: false, target: true
    });
  });

  describe("an account's own service", () => {
    const BOB = { webId: 'https://pod.example/bob' };
    const setUpOwn = (env: Record<string, string> = PROTON) => {
      const base = setUp(env);
      const rows = new Map<string, { service: string; sealed: string }>();
      const made: { settings: any; options: any }[] = [];
      const own = {
        languages: jest.fn(async (): Promise<object[]> => LANGUAGES),
        translate: jest.fn(async ({ texts }: { texts: string[] }) => texts.map(text => ({ text: `own ${text}`, source: 'fr' })))
      };
      base.self.ownTranslations = {
        key: ownTranslationKey(Buffer.alloc(32, 7)),
        store: {
          get: async (account: string) => rows.get(account) ?? null,
          set: async (account: string, row: { service: string; sealed: string }) => void rows.set(account, row),
          remove: async (account: string) => void rows.delete(account)
        }
      };
      base.self.createClient = (settings: object, options: object) => {
        made.push({ settings, options });
        return own;
      };
      return { ...base, rows, made, own };
    };
    const refusal = (status: number) => Object.assign(new Error('no'), { name: 'ServiceError', status });

    test('is used for that account only, outside the daily limits, and the key is never answered', async () => {
      const { call, client, own, rows, used, made } = setUpOwn();
      const status = await call('setOwn', { service: 'deepl', key: ' my-key ' });
      expect(status).toMatchObject({
        available: true,
        service: { id: 'deepl' },
        providerService: { id: 'proton' },
        own: { service: { id: 'deepl' }, free: false, readable: true, url: null }
      });
      expect(JSON.stringify([status, [...rows]])).not.toContain('my-key');
      expect(made[0]!.settings).toMatchObject({ apiKey: 'my-key', baseUrl: 'https://api.deepl.com' });

      const mine = await call('translate', { texts: ['oui'], target: 'en' });
      expect(mine).toMatchObject({ service: { id: 'deepl' }, translations: [{ text: 'own oui' }] });
      expect(used()).toEqual([]);
      const bobs = await call('translate', { texts: ['oui'], target: 'en' }, BOB);
      expect(bobs).toMatchObject({ service: { id: 'proton' }, translations: [{ text: 'OUI' }] });
      expect(own.translate).toHaveBeenCalledTimes(1);
      expect(client.translate).toHaveBeenCalledTimes(1);

      expect(await call('removeOwn')).toMatchObject({ service: { id: 'proton' }, own: null });
      expect(await call('translate', { texts: ['oui'], target: 'en' })).toMatchObject({ service: { id: 'proton' } });
    });

    test('works where the provider has none', async () => {
      const { call } = setUpOwn({});
      expect(await call('status')).toMatchObject({ available: false, own: null });
      expect((await call('status')).ownServices).toHaveLength(3);
      await call('setOwn', { service: 'proton', key: 'k' });
      expect(await call('translate', { texts: ['oui'], target: 'en' })).toMatchObject({ service: { id: 'proton' } });
      await expect(call('translate', { texts: ['oui'], target: 'en' }, BOB)).rejects.toMatchObject({ type: 'TRANSLATION_OFF' });
    });

    test('a key replaced elsewhere counts at once', async () => {
      const { self, call, rows, made } = setUpOwn();
      await call('setOwn', { service: 'deepl', key: 'one' });
      await call('translate', { texts: ['oui'], target: 'en' });
      const details = { service: 'deepl', key: 'two', url: null };
      rows.set(ALICE, { service: 'deepl', sealed: sealOwnTranslation(self.ownTranslations.key, ALICE, details) });
      await call('translate', { texts: ['oui'], target: 'en' });
      expect(made.at(-1)!.settings.apiKey).toBe('two');
    });

    test('a service that does not work is not saved', async () => {
      const { call, own, rows } = setUpOwn();
      own.languages.mockRejectedValueOnce(new TypeError('fetch failed'));
      const server = { service: 'libretranslate', url: 'https://lt.example' };
      await expect(call('setOwn', server)).rejects.toMatchObject({ code: 422, type: 'TRANSLATION_SERVER_FAILED' });
      // A list of languages with nothing to translate to.
      await expect(call('setOwn', server)).rejects.toMatchObject({ type: 'TRANSLATION_SERVER_FAILED' });
      own.languages.mockResolvedValue([{ code: 'en', name: 'English', source: true, target: true, targets: ['en', 'fr'] }]);
      own.translate.mockRejectedValueOnce(refusal(403));
      await expect(call('setOwn', server)).rejects.toMatchObject({ code: 422 });
      expect(rows.size).toBe(0);
      expect(await call('setOwn', server)).toMatchObject({ own: { url: 'https://lt.example' } });
    });

    test('a refused key is told apart from the provider being refused', async () => {
      const { self, call } = setUpOwn();
      const { fetchImpl } = answering({ status: 403 });
      self.createClient = (settings: object) => createTranslationClient(settings, { fetchImpl });
      await expect(call('setOwn', { service: 'deepl', key: 'x' })).rejects.toMatchObject({
        code: 422,
        type: 'TRANSLATION_KEY_REFUSED'
      });
    });

    test("when it can't be read, the provider's service does not step in", async () => {
      const { self, call, client } = setUpOwn();
      await call('setOwn', { service: 'deepl', key: 'x' });
      const { key, store } = self.ownTranslations;
      self.ownEngines.clear();
      self.ownTranslations = { store, key: ownTranslationKey(Buffer.alloc(32, 8)) };
      expect(await call('status')).toMatchObject({ own: { readable: false } });
      await expect(call('translate', { texts: ['oui'], target: 'en' })).rejects.toMatchObject({ type: 'TRANSLATION_KEY_LOST' });
      self.ownTranslations = { key, store: { get: async () => Promise.reject(new Error('down')) } };
      await expect(call('translate', { texts: ['oui'], target: 'en' })).rejects.toMatchObject({ code: 503 });
      expect(client.translate).not.toHaveBeenCalled();
    });

    test('off on this provider', async () => {
      const { call } = setUp();
      expect(await call('status')).toMatchObject({ own: null, ownServices: [] });
      await expect(call('setOwn', { service: 'deepl', key: 'x' })).rejects.toMatchObject({ code: 409 });
    });

    test('an app has to be registered to set it', async () => {
      const { call, rows } = setUpOwn();
      const app = { webId: APP, impersonatedUser: ALICE };
      await expect(call('setOwn', { service: 'deepl', key: 'x' }, app, false)).rejects.toMatchObject({ code: 403 });
      expect(rows.size).toBe(0);
    });

    test('a deleted account leaves no key behind, also while own keys are turned off', async () => {
      const { self } = setUp();
      Object.assign(self, {
        ownTranslations: null,
        ownStore: null,
        settings: { ...self.settings, pgUrl: 'postgres://db.example/pods', ownKeys: false },
        broker: { call: jest.fn(async () => undefined) }
      });
      await (TranslationApiService as any).started.call(self);
      expect(self.ownTranslations).toBeNull();
      const remove = jest.spyOn(self.ownStore, 'remove').mockResolvedValue(undefined);
      await (TranslationApiService as any).actions.forgetAccount.handler.call(self, { params: BOB });
      expect(remove).toHaveBeenCalledWith(BOB.webId);
      await self.closeStore();
    });

    test.each([
      [{ service: 'constructor', key: 'x' }],
      [{ service: 'deepl' }],
      [{ service: 'deepl', key: 'a\r\nb' }],
      [{ service: 'proton', key: 'x'.repeat(513) }],
      [{ service: 'libretranslate' }],
      [{ service: 'libretranslate', url: 'http://lt.example' }],
      [{ service: 'libretranslate', url: 'https://me:pw@lt.example' }]
    ])('%j is refused', input => {
      expect(() => readOwnTranslation(input)).toThrow(expect.objectContaining({ code: 400 }));
    });

    test('a sealed row opens for its own account only', () => {
      const key = ownTranslationKey(Buffer.alloc(32, 7));
      const details = { service: 'deepl', key: 'x', url: null };
      const sealed = sealOwnTranslation(key, ALICE, details);
      expect(openOwnTranslation(key, ALICE, sealed)).toEqual(details);
      expect(openOwnTranslation(key, BOB.webId, sealed)).toBeNull();
      expect(openOwnTranslation(key, ALICE, `${sealed}x`)).toBeNull();
    });

    test.each(['https://127.0.0.1/languages', 'https://[::1]/', 'https://169.254.169.254/latest', 'http://1.1.1.1/'])(
      'no request goes to %s',
      async url => {
        await expect(fetchPublic(url, { signal: AbortSignal.timeout(1000) })).rejects.toThrow();
      }
    );
  });
});
