/**
 * Link-preview fetches from the pod reach public addresses only, on every
 * redirect hop, and card text is cleaned. Before: the guard checked only the
 * literal host name, and node-fetch followed redirects without checking them
 * (measured: 0.0.0.0 -> 302 -> 127.0.0.1 returned the loopback page).
 */
const http: typeof import('http') = require('http');

jest.mock('dns', () => {
  interface LookupOptions {
    all?: boolean;
    family?: number;
  }
  type LookupCallback = (error: Error | null, address: unknown, family?: number) => void;
  const actual = jest.requireActual('dns');
  // Names under .example resolve to loopback here: a "public-looking" name
  // pointing inside, which only a connect-time check can catch.
  const lookup = (hostname: string, options: LookupOptions | LookupCallback, callback?: LookupCallback) => {
    // dns.lookup is always given a callback, as its second or third argument.
    const cb = (typeof options === 'function' ? options : callback) as LookupCallback;
    const opts: LookupOptions = typeof options === 'object' && options ? options : {};
    if (/\.example$/.test(hostname)) {
      const rows = [{ address: '127.0.0.1', family: 4 }];
      return opts.all ? cb(null, rows) : cb(null, '127.0.0.1', 4);
    }
    return actual.lookup(hostname, options, callback);
  };
  return {
    ...actual,
    lookup,
    promises: {
      ...actual.promises,
      lookup: async (hostname: string, options?: unknown) =>
        /\.example$/.test(hostname) ? [{ address: '127.0.0.1', family: 4 }] : actual.promises.lookup(hostname, options)
    }
  };
});
jest.mock('node:dns', () => jest.requireMock('dns'));

const { fetchOpenGraph, isPreviewTargetAllowed, isPublicUrl } = require('../utils/opengraph.mts');
const { cleanText, decodeHtmlEntities } = require('../utils/text-sanitize.mts');

let server: import('http').Server;
let port: number;
let hits = 0;
const closed: (string | undefined)[] = [];

beforeAll(async () => {
  server = http.createServer((request, response) => {
    hits += 1;
    if (request.url === '/stall-pdf' || request.url === '/stall-500') {
      // Rejected by content type or status, and the body never ends.
      response.writeHead(request.url === '/stall-500' ? 500 : 200, { 'content-type': 'application/pdf' });
      response.write('%PDF-1.7');
      request.socket.once('close', () => closed.push(request.url));
      return;
    }
    if (request.url === '/redirect') {
      response.writeHead(302, { location: `http://127.0.0.1:${port}/page` }).end();
      return;
    }
    response.writeHead(200, { 'content-type': 'text/html' }).end(`
      <head>
        <meta property="og:title" content="Pay at ‮moc.knab‬&#x2014;now\u0007" />
        <meta property="og:description" content="a&#10;&#10;&#10;&#10;b &#99999999;" />
        <meta property="og:url" content="https://bank.example/login" />
        <meta property="og:image" content="http://169.254.169.254/latest/meta-data/iam" />
      </head>`);
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  // Listening on a TCP port, so the address is an AddressInfo.
  port = (server.address() as import('net').AddressInfo).port;
});

afterAll(async () => {
  await new Promise(resolve => server.close(resolve));
});

afterEach(() => {
  delete process.env.ALLOW_PRIVATE_PREVIEW_FETCHES;
  hits = 0;
});

describe('pod link-preview fetches', () => {
  test('refuses internal literal addresses and names before any request', async () => {
    for (const url of [
      `http://0.0.0.0:${port}/page`,
      `http://127.0.0.1:${port}/page`,
      `http://[::ffff:127.0.0.1]:${port}/page`,
      'http://169.254.169.254/latest/meta-data/',
      'http://localhost/',
      'http://printer.local/',
      'http://intranet/'
    ]) {
      expect(isPreviewTargetAllowed(new URL(url))).toBe(false);
      await expect(fetchOpenGraph(url)).resolves.toBeNull();
    }
    expect(hits).toBe(0);
  });

  test('a public-looking name that resolves inside is refused at connect time, redirects included', async () => {
    await expect(fetchOpenGraph(`http://news.example:${port}/page`)).resolves.toBeNull();
    await expect(fetchOpenGraph(`http://news.example:${port}/redirect`)).resolves.toBeNull();
    expect(hits).toBe(0);
  });

  test('an image handed on to be fetched later must resolve to public addresses', async () => {
    await expect(isPublicUrl('http://169.254.169.254/x.png')).resolves.toBe(false);
    await expect(isPublicUrl('https://cdn.example/x.png')).resolves.toBe(false);
    await expect(isPublicUrl('javascript:alert(1)')).resolves.toBe(false);
  });

  test('with private fetches allowed (tests only): follows the redirect, cleans text, keeps og:url on its own site', async () => {
    process.env.ALLOW_PRIVATE_PREVIEW_FETCHES = '1';
    const card = await fetchOpenGraph(`http://127.0.0.1:${port}/redirect`);
    expect(card).toMatchObject({
      uri: `http://127.0.0.1:${port}/page`,
      title: 'Pay at moc.knab—now',
      description: 'a\n\nb �'
    });
  });
});

describe('pod link-preview connections', () => {
  test('a rejected response whose body never ends does not keep its connection', async () => {
    process.env.ALLOW_PRIVATE_PREVIEW_FETCHES = '1';
    await expect(fetchOpenGraph(`http://127.0.0.1:${port}/stall-pdf`)).resolves.toBeNull();
    await expect(fetchOpenGraph(`http://127.0.0.1:${port}/stall-500`)).resolves.toBeNull();
    for (let i = 0; i < 50 && closed.length < 2; i += 1) await new Promise(resolve => setTimeout(resolve, 20));
    expect(closed.sort()).toEqual(['/stall-500', '/stall-pdf']);
  });
});

describe('preview image check and agents', () => {
  test('a stalled DNS answer for the card image drops the image instead of holding up the post', async () => {
    const dns = require('dns');
    const spy = jest.spyOn(dns.promises, 'lookup').mockImplementation(() => new Promise(() => {}));
    const started = Date.now();
    await expect(isPublicUrl('https://slow-dns.org/x.png')).resolves.toBe(false);
    expect(Date.now() - started).toBeLessThan(5000);
    spy.mockRestore();
  });

  test('page and image fetches keep no idle connections and never share the OAuth pool', () => {
    const { guardedAgent, guardedWebAgent } = require('../utils/oauth-http.mts');
    const web = guardedWebAgent(new URL('https://news.example/a'));
    const plain = guardedWebAgent(new URL('http://news.example/a'));
    expect(web.keepAlive).toBe(false);
    expect(plain.keepAlive).toBe(false);
    expect(web).not.toBe(guardedAgent(new URL('https://news.example/a')));
  });
});

describe('text cleaner', () => {
  test('removes control and bidi characters and cuts on grapheme boundaries', () => {
    expect(cleanText('a‮b\u0007 \n c', 100)).toBe('ab c');
    expect(cleanText('\u{1F468}‍\u{1F469}‍\u{1F467}xyz', 1)).toBe('\u{1F468}‍\u{1F469}‍\u{1F467}');
    expect(decodeHtmlEntities('&#xD800;&amp;&#39;')).toBe("�&'");
  });
});
