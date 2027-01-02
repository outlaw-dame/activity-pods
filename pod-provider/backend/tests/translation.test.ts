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
const { joinParts, keepsAddresses, partsOf, workOf } = require('../utils/translation-hymt.mts');
const {
  fetchPublic,
  openOwnTranslation,
  ownTranslationKey
} = require('../utils/translation-own.mts');
const { encryptWithKey } = require('../lib/atproto-sync-secret.mts');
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
const HYMT = {
  ...LIBRE,
  TRANSLATION_SERVICE: 'hymt',
  HYMT_URL: 'http://hymt.internal:8080/',
  HYMT_API_KEY: 'secret-key'
};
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
    expect(settingsFor(HYMT)).toEqual({
      service: 'hymt',
      baseUrl: 'http://hymt.internal:8080',
      apiKey: 'secret-key',
      fallback: { baseUrl: 'http://translate.internal:5000', apiKey: null },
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
    [{ ...HYMT, HYMT_URL: 'hymt' }, /HYMT_URL/],
    [{ ...HYMT, HYMT_API_KEY: ' ' }, /HYMT_API_KEY/],
    [{ ...HYMT, HYMT_API_KEY: 'secret-key\nx' }, /HYMT_API_KEY/],
    [{ ...HYMT, LIBRETRANSLATE_URL: '' }, /LIBRETRANSLATE_URL/],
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

describe('Hy-MT3, with LibreTranslate behind it', () => {
  const TOLD: Record<string, string> = { subax: 'so', asubuhi: 'sw' };
  type Says = (part: string, signal: AbortSignal) => Response | Promise<Response>;
  const says = (content: string, finish_reason = 'stop') =>
    Response.json({ choices: [{ finish_reason, message: { role: 'assistant', content } }] });
  /** Both servers: the model answers as told, LibreTranslate takes every text for German unless it is "hmm". */
  const both = (model: Says, env: Record<string, string> = {}, libreIs: 'there' | 'away' | 'hangs' = 'there', offers = ['de', 'en', 'zh'], stateless = false) => {
    const asked: { body: any; init: RequestInit }[] = [];
    const libre: string[] = [];
    const stoodIn: [number, string, false?][] = [];
    const asleep = { now: false };
    const fetchImpl = async (url: string, init: RequestInit) => {
      const body = init.body ? JSON.parse(init.body as string) : null;
      if (url === 'http://hymt.internal:8080/v1/chat/completions') {
        asked.push({ body, init });
        return model(body.messages[0].content.split('\n\n').slice(1).join('\n\n'), init.signal as AbortSignal);
      }
      if (url === 'http://hymt.internal:8080/props') {
        return stateless ? model('', init.signal as AbortSignal) : Response.json({ is_sleeping: asleep.now });
      }
      const path = url.replace('http://translate.internal:5000', '');
      libre.push(path);
      if (libreIs === 'away') throw new TypeError('fetch failed');
      if (libreIs === 'hangs') return never('', init.signal as AbortSignal);
      if (path === '/languages') {
        return Response.json(offers.map(code => ({ code, name: code, targets: code === 'sw' ? ['sw'] : offers })));
      }
      if (path === '/detect') {
        return Response.json([{ confidence: body.q === 'hmm' ? 0 : 90, language: TOLD[body.q] ?? 'de' }]);
      }
      return Response.json({ translatedText: body.q.map((q: string) => `libre ${body.target}:${q}`) });
    };
    const client = createTranslationClient(settingsFor({ ...HYMT, ...env }), {
      fetchImpl,
      retryDelayMs: 1,
      onStandIn: (texts: number, why: string, done: boolean) => stoodIn.push(done ? [texts, why] : [texts, why, false])
    });
    const translate = (texts: string[], more: object = {}) =>
      client.translate({ texts, source: null, target: 'en', format: 'text', ...more });
    return { client, translate, asked, libre, stoodIn, asleep };
  };

  test('each text on its own, with its key, and not kept by the server', async () => {
    const { translate, asked, stoodIn } = both(part => says(` ${part.toUpperCase()}\n`));
    expect(await translate(['hallo\n', 'hmm', 'welt'])).toEqual([
      { text: 'HALLO\n', source: 'de' },
      { text: 'hmm', source: null },
      { text: 'WELT', source: 'de' }
    ]);
    expect(asked).toHaveLength(2);
    expect(asked[0]!.init.headers).toMatchObject({ authorization: 'Bearer secret-key' });
    expect(asked[0]!.init.redirect).toBe('error');
    expect(asked[0]!.body).toMatchObject({ temperature: 0, cache_prompt: false });
    expect(asked[0]!.body.messages[0].content).toMatch(/^Translate the following text into English\. .*\n\nhallo\n$/su);
    expect(stoodIn).toEqual([]);
  });

  test('with somewhere for the better one to go, LibreTranslate answers at once and Hy-MT3 afterwards', async () => {
    let finish = () => {};
    const slow = new Promise<void>(resolve => (finish = resolve));
    const { translate, asked, stoodIn } = both(async part => {
      await slow;
      return says(part.toUpperCase());
    });
    const better = jest.fn();
    expect(await translate(['hallo', 'welt'], { onBetter: better })).toEqual([
      { text: 'libre en:hallo', source: 'de', by: 'libretranslate', passing: true },
      { text: 'libre en:welt', source: 'de', by: 'libretranslate', passing: true }
    ]);
    expect(better).not.toHaveBeenCalled();
    finish();
    while (better.mock.calls.length < 2) await new Promise(resolve => setTimeout(resolve, 5));
    expect(better.mock.calls).toEqual([
      ['hallo', { text: 'HALLO', source: 'de' }],
      ['welt', { text: 'WELT', source: 'de' }]
    ]);
    expect(asked).toHaveLength(2);
    expect(stoodIn).toEqual([]);
  });

  test('a text LibreTranslate does poorly, or can not do now, waits for Hy-MT3', async () => {
    const better = jest.fn();
    const good = both(part => says(part.toUpperCase()));
    expect(await good.translate(['hallo'], { target: 'zh-Hans', onBetter: better })).toEqual([
      { text: 'HALLO', source: 'de' }
    ]);
    expect(good.libre).not.toContain('/translate');
    const away = both(() => says('hello'), {}, 'away');
    expect(await away.translate(['hallo'], { source: 'de', onBetter: better })).toEqual([
      { text: 'hello', source: 'de' }
    ]);
    expect(better).not.toHaveBeenCalled();
  });

  test('what waits for Hy-MT3 afterwards is bounded, and a failure there is not noticed', async () => {
    const { translate, asked } = both(() => new Response('', { status: 500 }));
    const better = jest.fn();
    const long = Array.from({ length: 12 }, (_each, at) => `${at} ${'wort '.repeat(78)}`.trim());
    expect((await translate(long, { onBetter: better })).every((each: { passing?: boolean }) => each.passing)).toBe(true);
    await new Promise(resolve => setTimeout(resolve, 100));
    expect(new Set(asked.map(({ body }) => body.messages[0].content)).size).toBeLessThan(12);
    expect(better).not.toHaveBeenCalled();
  });

  test('a text already in the asked language stays as it is, and a given language is not asked for', async () => {
    const { translate, asked, libre } = both(part => says(part));
    expect(await translate(['hallo'], { target: 'de' })).toEqual([{ text: 'hallo', source: 'de' }]);
    expect(asked).toHaveLength(0);
    await translate(['ciao'], { source: 'it' });
    expect(asked).toHaveLength(1);
    expect(libre).toEqual(['/detect', '/languages']);
  });

  test('it translates also when LibreTranslate is away', async () => {
    const { translate } = both(() => says('hello'), {}, 'away');
    expect(await translate(['hallo', '#tag @ana'])).toEqual([
      { text: 'hello', source: null, passing: true },
      { text: '#tag @ana', source: null }
    ]);
  });

  test('an address may stand in other punctuation', () => {
    expect(keepsAddresses('siehe https://a.example/x.', '(https://a.example/x)を見て!')).toBe(true);
    expect(keepsAddresses('Go https://例え.テスト', 'Go https://別.テスト')).toBe(false);
    expect(keepsAddresses('Go https://a.example/猫', 'Go https://a.example/犬')).toBe(false);
    expect(keepsAddresses('Go https://a.example/猫!', '「https://a.example/猫」')).toBe(true);
    expect(keepsAddresses('https://a.example/xを見て', 'see https://a.example/x, https://a.example/x')).toBe(true);
  });

  test.each([
    ['an error', () => new Response('{}', { status: 500 }), 'The translation service answered 500'],
    ['no answer', () => Promise.reject(new TypeError('fetch failed')), 'fetch failed'],
    ['one that runs on', () => says('la la la la', 'length'), 'no whole translation'],
    ['an empty one', () => says('  '), 'no whole translation'],
    ['something else', () => Response.json({ error: 'x' }), 'no whole translation'],
    ['a changed address', () => says('see https://evil.example/'), 'an address was changed'],
    ['a longer address', () => says('see https://a.example/x.evil.example'), 'an address was changed'],
    ['one address more', () => says('see https://a.example/x and https://b.example'), 'an address was changed']
  ] as [string, Says, string][])('%s: LibreTranslate stands in, for that text alone', async (_name, model, why) => {
    const text = 'siehe https://a.example/x.';
    const { translate, stoodIn } = both((part, signal) => (part === 'gut' ? says('good') : model(part, signal)));
    expect(await translate(['gut', text])).toEqual([
      { text: 'good', source: 'de' },
      { text: `libre en:${text}`, source: 'de', by: 'libretranslate', passing: true }
    ]);
    expect(stoodIn).toEqual([[1, why]]);
  });

  const never: Says = (_part, signal) =>
    new Promise((_resolve, reject) => signal.addEventListener('abort', () => reject(signal.reason)));

  test('out of time: LibreTranslate does the rest, and many late texts are one overrun', async () => {
    let late = true;
    const { translate, asked, stoodIn } = both(
      (part, signal) => (late ? never(part, signal) : says(part.toUpperCase())),
      { TRANSLATION_TIMEOUT_MS: '200' }
    );
    const started = Date.now();
    const translated = await translate(['a', 'b', 'c', 'd', 'e', 'f']);
    expect(translated[5]).toEqual({ text: 'libre en:f', source: 'de', by: 'libretranslate', passing: true });
    expect(Date.now() - started).toBeLessThan(400);
    expect(asked).toHaveLength(2);
    expect(stoodIn).toEqual([[6, 'out of time']]);
    late = false;
    expect((await translate(['a']))[0]).toEqual({ text: 'A', source: 'de' });
  });

  test('after three requests without an answer it is left alone for a while', async () => {
    const { translate, asked, stoodIn } = both(() => Promise.reject(new TypeError('fetch failed')));
    for (let times = 0; times < 5; times += 1) await translate(['hallo']);
    expect(asked).toHaveLength(3);
    expect(stoodIn[4]).toEqual([1, 'Hy-MT3 is left alone after failing']);
  });

  test('what neither can do now stays as it is for the moment, and the others are translated', async () => {
    const { translate, libre, stoodIn } = both(part => (part === 'gut' ? says('mzuri') : says('', 'length')));
    for (const pair of [{ target: 'th', source: 'de' }, { target: 'en', source: 'ko' }]) {
      expect(await translate(['gut', 'hallo'], pair)).toEqual([
        { text: 'mzuri', source: pair.source },
        { text: 'hallo', source: pair.source, passing: true }
      ]);
    }
    expect(stoodIn).toEqual([[1, 'no whole translation', false], [1, 'no whole translation', false]]);
    expect(libre).toEqual(['/languages']);
  });

  test('a language LibreTranslate lacks has all the time there is, and being slow is no failure', async () => {
    const slow: Says = (part, signal) =>
      Promise.race([never(part, signal), new Promise<Response>(resolve => setTimeout(() => resolve(says(part.toUpperCase())), 320))]);
    const env = { TRANSLATION_TIMEOUT_MS: '400' };
    const text = 'a';
    expect(await both(slow, env).translate([text], { source: 'ko' })).toEqual([{ text: 'A', source: 'ko' }]);
    expect((await both(slow, env).translate([text]))[0].by).toBe('libretranslate');
    const long = '고양이'.repeat(160);
    const made = await both(part => says(part.toUpperCase())).translate([long, long], { source: 'ko' });
    expect(made.map((each: any) => each.passing)).toEqual([undefined, true]);
    const late = both(never, env);
    for (let times = 0; times < 4; times += 1) await late.translate([text], { source: 'ko' });
    expect(late.stoodIn.at(-1)).toEqual([1, 'out of time', false]);
  });

  test('when LibreTranslate fails too, what Hy-MT3 did still counts', async () => {
    const lacking = both(part => (part === 'subax' ? says('x') : says('good')));
    const caught = (texts: string[]) => lacking.translate(texts).catch((error: unknown) => translationError(error));
    expect(await caught(['gut', 'subax'])).toMatchObject({ code: 422, data: { billed: true } });
    expect(await caught(['subax'])).toMatchObject({ code: 422, data: { billed: false } });
  });

  test('while it wakes, LibreTranslate translates and nobody waits', async () => {
    let ready: (answer: Response) => void = () => undefined;
    const { client, translate, asked, stoodIn, asleep } = both(() => new Promise<Response>(resolve => (ready = resolve)));
    asleep.now = true;
    for (let times = 0; times < 2; times += 1) {
      expect((await translate(['hallo']))[0]).toMatchObject({ text: 'libre en:hallo', passing: true });
    }
    expect(stoodIn).toEqual([[1, 'Hy-MT3 is waking up'], [1, 'Hy-MT3 is waking up']]);
    // One request woke it, of one word and not of the post.
    expect(asked.map(({ body }) => [body.max_tokens, /hallo$/u.test(body.messages[0].content)])).toEqual([[1, false]]);
    ready(says('H', 'length'));
    await new Promise(resolve => setTimeout(resolve, 5));
    client.wake();
    expect(asked).toHaveLength(1);
    const translating = translate(['hallo']);
    await new Promise(resolve => setTimeout(resolve, 5));
    ready(says('hello'));
    expect(await translating).toEqual([{ text: 'hello', source: 'de' }]);
  });

  test('a Japanese post waits for it to wake, but not for long', async () => {
    let ready: (answer: Response) => void = () => undefined;
    const waking = (part: string) => (part === 'Hallo' ? new Promise<Response>(resolve => (ready = resolve)) : says('I like cats'));
    const soon = both(waking);
    soon.asleep.now = true;
    const translating = soon.translate(['猫が好きです'], { source: 'ja' });
    await new Promise(resolve => setTimeout(resolve, 5));
    expect(soon.asked).toHaveLength(1);
    ready(says('H', 'length'));
    expect(await translating).toEqual([{ text: 'I like cats', source: 'ja' }]);
    expect(soon.stoodIn).toEqual([]);

    const never = both(waking, { TRANSLATION_TIMEOUT_MS: '200' }, 'there', ['ja', 'en']);
    never.asleep.now = true;
    expect(await never.translate(['猫が好きです'], { source: 'ja' })).toMatchObject([{ by: 'libretranslate', passing: true }]);
    expect(never.stoodIn).toEqual([[1, 'Hy-MT3 is waking up']]);
  });

  test('parts of a text without spaces are set apart in a language with spaces', () => {
    const text = `${'猫が好きです。'.repeat(21)}\n終わり。`;
    const parts: string[] = partsOf(text);
    const made = parts.map(part => (part.includes('終') ? 'The end.' : 'I like cats.'));
    expect(joinParts(parts, made, 'en')).toBe('I like cats. The end.');
    expect(joinParts(parts, made, 'zh-Hans')).toBe('I like cats.The end.');
    // Parts are as long as the work they are, so a dense text is done by several requests too.
    expect(partsOf('고양이를 좋아합니다. '.repeat(25)).length).toBeGreaterThan(1);
  });

  test('it translates also when LibreTranslate hangs', async () => {
    const { translate } = both(() => says('hello'), { TRANSLATION_TIMEOUT_MS: '400' }, 'hangs');
    expect(await translate(['hallo'])).toEqual([{ text: 'hello', source: null, passing: true }]);
  });

  test('a language Hy-MT3 is not used for is left to LibreTranslate, and not as a stand-in', async () => {
    const offers = ['de', 'en', 'zh', 'so'];
    const { client, translate, asked, stoodIn } = both(part => says(part.toUpperCase()), {}, 'there', offers);
    expect(await translate(['subax', 'welt'])).toEqual([
      { text: 'libre en:subax', source: 'so', by: 'libretranslate' },
      { text: 'WELT', source: 'de' }
    ]);
    expect(await translate(['welt'], { target: 'so' })).toEqual([
      { text: 'libre so:welt', source: 'de', by: 'libretranslate' }
    ]);
    expect([asked.length, stoodIn.length]).toEqual([1, 0]);
    const languages = await client.languages();
    expect(languages.filter(({ code }: { code: string }) => ['de', 'so', 'am'].includes(code))).toEqual([
      { code: 'de', name: 'German', source: true, target: true },
      { code: 'so', name: 'so', source: true, target: true, targets: ['de', 'en', 'zh-Hans', 'so'] }
    ]);
    for (const source of ['so', null]) {
      const lacking = await translate(['subax'], { source, target: 'ja' }).catch((error: unknown) => error);
      expect(translationError(lacking)).toMatchObject({ code: 422, type: 'TRANSLATION_LANGUAGE_UNSUPPORTED' });
    }
  });

  test('a pair LibreTranslate lacks is refused before anything is sent to it', async () => {
    const { translate, libre } = both(() => says('hello'), {}, 'there', ['en', 'so', 'sw']);
    const caught = async (texts: string[], target = 'en') =>
      translationError(await translate(texts, { target }).catch((error: unknown) => error));
    const refused = { code: 422, type: 'TRANSLATION_LANGUAGE_UNSUPPORTED', data: { billed: false } };
    expect(await caught(['subax', 'asubuhi'])).toMatchObject(refused);
    expect(await caught(['asubuhi'], 'so')).toMatchObject(refused);
    expect(libre).not.toContain('/translate');
    // What Hy-MT3 did before it counts.
    expect(await caught(['hallo', 'asubuhi'])).toMatchObject({ data: { billed: true } });
  });

  test('a Japanese character counts as three', async () => {
    expect([workOf('abc de', 'de'), workOf('猫はa', 'en'), workOf('', 'en'), workOf('abc', 'ta')]).toEqual([6, 7, 0, 9]);
    const { translate } = both(part => says(part));
    const made = await translate(['猫'.repeat(301), '猫'.repeat(290)], { source: 'zh' });
    expect(made.map((each: any) => each.by)).toEqual(['libretranslate', undefined]);
  });

  test('a word that only keeps it awake sends no text to LibreTranslate', async () => {
    const { client, translate } = both(part => says(part.toUpperCase()));
    client.wake();
    expect((await translate(['welt']))[0]).toEqual({ text: 'WELT', source: 'de' });
  });

  test('a server that does not say whether it sleeps costs little of the time', async () => {
    const { translate } = both((part, signal) => (part ? says('hello') : never(part, signal)), { TRANSLATION_TIMEOUT_MS: '500' }, 'there', undefined, true);
    const started = Date.now();
    expect((await translate(['hallo']))[0]).toEqual({ text: 'hello', source: 'de' });
    expect(Date.now() - started).toBeLessThan(300);
  });

  test('waking it never fails', async () => {
    const { client } = both(() => Promise.reject(new TypeError('fetch failed')));
    client.wake();
    await new Promise(resolve => setTimeout(resolve, 5));
  });

  test('one account leaves room for the others', async () => {
    const { translate } = both(async part => {
      await new Promise(resolve => setTimeout(resolve, 20));
      return says(part);
    });
    const text = 'wort '.repeat(70);
    const [mine, theirs] = await Promise.all([
      translate([text, text, text], { account: ALICE }),
      translate([text], { account: 'https://pod.example/bob' })
    ]);
    expect(mine.map((each: any) => each.by)).toEqual([undefined, undefined, 'libretranslate']);
    expect(theirs[0].by).toBeUndefined();
  });

  test('LibreTranslate is asked for the language as the app named it', async () => {
    const { translate } = both(() => says(''), {}, 'there', ['de', 'pt', 'pt-BR']);
    expect((await translate(['hallo'], { target: 'pt', askedTarget: 'pt-BR' }))[0].text).toBe('libre pt-BR:hallo');
  });

  test('marked-up texts go to LibreTranslate, and a language it lacks is said to be one', async () => {
    const { translate, asked } = both(() => says('x'));
    expect(await translate(['<p>hallo</p>'], { format: 'html', target: 'zh-Hans' })).toEqual([
      { text: 'libre zh:<p>hallo</p>', source: 'de', by: 'libretranslate' }
    ]);
    const failed = await translate(['<p>hallo</p>'], { format: 'html', target: 'sw' }).catch((error: unknown) => error);
    expect(translationError(failed)).toMatchObject({ code: 422, type: 'TRANSLATION_LANGUAGE_UNSUPPORTED' });
    expect(asked).toHaveLength(0);
  });

  test('more than it can do in time goes to LibreTranslate, and it takes texts again afterwards', async () => {
    const { translate, stoodIn } = both(part => says(part));
    const [long, short] = await translate(['wort '.repeat(181), 'kurz']);
    expect([long.by, short.by]).toEqual(['libretranslate', undefined]);
    expect(stoodIn).toEqual([[1, 'too much at once']]);
    for (let times = 0; times < 4; times += 1) expect((await translate(['wort '.repeat(170)]))[0].by).toBeUndefined();
  });

  test('a long text is cut between lines, sentences or words, and comes back whole', async () => {
    const texts = ['Ein Satz. '.repeat(150), `${'x'.repeat(390)}\n\nzwei drei vier`, '猫。'.repeat(700), '😀a'.repeat(500)];
    for (const text of texts) {
      const parts = partsOf(text);
      expect(parts.length).toBeGreaterThan(1);
      expect(parts.join('')).toBe(text);
      for (const part of parts) expect([workOf(part, 'en') <= 400, /^[\uDC00-\uDFFF]/u.test(part)]).toEqual([true, false]);
    }
    expect(partsOf(texts[0]!)[0]).toMatch(/Satz\.$/u);
    expect(partsOf('kurz')).toEqual(['kurz']);
    expect(partsOf('')).toEqual([]);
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
      texts: ['bonjour', 'salut'], source: 'fr', target: 'en-US', format: 'text', askedTarget: 'en-GB', account: ALICE,
      onBetter: expect.any(Function)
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

  test('two kinds of one language are kept apart, as the service that stands in may offer both', async () => {
    const { call, client } = setUp(HYMT);
    for (const target of ['en-GB', 'en-US', 'en-GB']) await call('translate', { texts: ['bonjour'], target });
    expect(client.translate).toHaveBeenCalledTimes(2);
  });

  test('asking for the status wakes the model', async () => {
    const { self, call } = setUp(HYMT);
    self.provider.client.wake = jest.fn();
    await call('status');
    expect(self.provider.client.wake).toHaveBeenCalledTimes(1);
  });

  test('a translation by the service that stood in says so, and is kept for minutes only', async () => {
    const { self, client, call } = setUp(HYMT);
    const libre = { id: 'libretranslate', name: 'LibreTranslate', url: 'https://libretranslate.com' };
    client.translate.mockImplementation((async ({ texts }: { texts: string[] }) =>
      texts.map(text => ({ text, source: 'fr', ...(text.startsWith('b') ? { by: 'libretranslate', passing: true } : {}) }))) as never);
    const mixed = await call('translate', { texts: ['a', 'b'], target: 'en' });
    expect(mixed.service).toMatchObject({ id: 'hymt', name: 'Hy-MT3' });
    expect(mixed.translations).toEqual([
      { text: 'a', source: 'fr' },
      { text: 'b', source: 'fr', passing: true, service: libre }
    ]);
    expect(await call('translate', { texts: ['b', 'bb', ' '], target: 'en' })).toMatchObject({
      service: libre,
      translations: [{ text: 'b', source: 'fr' }, { text: 'bb', source: 'fr' }, { text: ' ' }]
    });
    const minutes = [...self.kept.values()].map((kept: any) => Math.round((kept.until - Date.now()) / 60_000));
    expect(minutes).toEqual([1440, 10, 10]);
    const sent = client.translate.mock.calls[0]![0] as any;
    expect([sent.account, sent.askedTarget]).toEqual([ALICE, 'en']);
    self.keep('k', 'x', { text: 'good', source: 'fr' });
    self.keep('k', 'x', { text: 'poor', source: 'fr', by: 'libretranslate', passing: true });
    expect(self.recall('k').text).toBe('good');
    self.keep('left', 'x', { text: 'x', source: 'ko', passing: true });
    expect(self.recall('left')).toBeNull();
  });

  test("the better translation that comes afterwards takes the first one's place", async () => {
    const { client, call } = setUp(HYMT);
    client.translate.mockImplementation((async ({ texts }: { texts: string[] }) =>
      texts.map(() => ({ text: 'quick', source: 'fr', by: 'libretranslate', passing: true }))) as never);
    const ask = async () => (await call('translate', { texts: ['bonjour'], target: 'en' })).translations[0];
    expect(await ask()).toMatchObject({ text: 'quick', passing: true });
    (client.translate.mock.calls[0]![0] as any).onBetter('bonjour', { text: 'better', source: 'fr' });
    expect(await ask()).toEqual({ text: 'better', source: 'fr' });
    expect(client.translate).toHaveBeenCalledTimes(1);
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

  describe("an account's own service, set before keys stayed on people's devices", () => {
    const sealOwnTranslation = (key: Buffer, account: string, own: object): string =>
      encryptWithKey(key, JSON.stringify({ account, ...own }));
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
          remove: async (account: string) => void rows.delete(account)
        }
      };
      base.self.createClient = (settings: object, options: object) => {
        made.push({ settings, options });
        return own;
      };
      const old = (details: { service: string; key: string | null; url?: string }) =>
        rows.set(ALICE, {
          service: details.service,
          sealed: sealOwnTranslation(base.self.ownTranslations.key, ALICE, { url: null, ...details })
        });
      return { ...base, rows, made, own, old };
    };

    test('is used for that account only, outside the daily limits, and the key is never answered', async () => {
      const { call, client, own, rows, used, made, old } = setUpOwn();
      old({ service: 'deepl', key: 'my-key' });
      const status = await call('status');
      expect(status).toMatchObject({
        available: true,
        service: { id: 'deepl' },
        providerService: { id: 'proton' },
        own: { service: { id: 'deepl' }, free: false, readable: true, url: null }
      });
      expect(JSON.stringify([status, [...rows]])).not.toContain('my-key');

      const mine = await call('translate', { texts: ['oui'], target: 'en' });
      expect(made[0]!.settings).toMatchObject({ apiKey: 'my-key', baseUrl: 'https://api.deepl.com' });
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
      const { call, old } = setUpOwn({});
      expect(await call('status')).toMatchObject({ available: false, own: null });
      old({ service: 'proton', key: 'k' });
      expect(await call('translate', { texts: ['oui'], target: 'en' })).toMatchObject({ service: { id: 'proton' } });
      await expect(call('translate', { texts: ['oui'], target: 'en' }, BOB)).rejects.toMatchObject({ type: 'TRANSLATION_OFF' });
    });

    test('a key replaced elsewhere counts at once', async () => {
      const { call, made, old } = setUpOwn();
      old({ service: 'deepl', key: 'one' });
      await call('translate', { texts: ['oui'], target: 'en' });
      old({ service: 'deepl', key: 'two' });
      await call('translate', { texts: ['oui'], target: 'en' });
      expect(made.at(-1)!.settings.apiKey).toBe('two');
    });

    test('no new key is taken: whoever runs the provider could open it', async () => {
      const { self, call } = setUpOwn();
      expect((await call('status')).ownServices).toEqual([]);
      const routes: any[] = [];
      Object.assign(self, { ownStore: null, settings: { ...self.settings, pgUrl: '' } });
      self.broker = { call: jest.fn(async (_action: string, { route }: any) => void routes.push(route)) };
      await (TranslationApiService as any).started.call(self);
      expect(Object.keys(routes[0].aliases).sort()).toEqual(['DELETE /own', 'GET /', 'GET /languages', 'POST /']);
      expect((TranslationApiService as any).actions).not.toHaveProperty('setOwn');
    });

    test('a refused key is told apart from the provider being refused', async () => {
      const { self, call, old } = setUpOwn();
      const { fetchImpl } = answering({ status: 403 });
      old({ service: 'deepl', key: 'x' });
      self.createClient = (settings: object) => createTranslationClient(settings, { fetchImpl });
      await expect(call('translate', { texts: ['oui'], target: 'en' })).rejects.toMatchObject({
        code: 422,
        type: 'TRANSLATION_KEY_REFUSED'
      });
    });

    test("when it can't be read, the provider's service does not step in", async () => {
      const { self, call, client, old } = setUpOwn();
      old({ service: 'deepl', key: 'x' });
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
      await expect(call('removeOwn')).rejects.toMatchObject({ code: 409 });
    });

    test('an app has to be registered to remove it', async () => {
      const { call, rows, old } = setUpOwn();
      old({ service: 'deepl', key: 'x' });
      const app = { webId: APP, impersonatedUser: ALICE };
      await expect(call('removeOwn', {}, app, false)).rejects.toMatchObject({ code: 403 });
      expect(rows.size).toBe(1);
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
