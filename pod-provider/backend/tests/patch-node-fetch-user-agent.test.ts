'use strict';

const http = require('http');
const path = require('path');
const { spawn } = require('child_process');
const {
  DEFAULT_LINE,
  PATCHED_LINE,
  MARKER,
  patchSource,
  locateCopies
} = require('../scripts/patch-node-fetch-user-agent.ts');
const { installOutboundUserAgent, VALUE_KEY } = require('../utils/outbound-user-agent.mts');

// Fetches the URL with node-fetch imported the way SemApps 1.3.6 imports it (an ES module beside
// @semapps/crypto), in a fresh process, after the Pod provider's startup has run with the given env.
function fetchLikeSemapps(url: string, env: Record<string, string>) {
  const cryptoDir = path.dirname(require.resolve('@semapps/crypto/package.json'));
  const fetchUrl = require('url').pathToFileURL(require.resolve('node-fetch', { paths: [cryptoDir] })).href;
  const helper = require.resolve('../utils/outbound-user-agent.mts');
  const script = `
    require(${JSON.stringify(helper)}).installOutboundUserAgent();
    import(${JSON.stringify(fetchUrl)}).then(async ({ default: fetch }) => {
      await fetch(${JSON.stringify(url)}, { headers: { Accept: 'application/activity+json' } });
    }).catch(error => { console.error(error); process.exit(1); });
  `;
  return new Promise<void>((resolve, reject) => {
    const child = spawn(process.execPath, ['-e', script], {
      env: { PATH: process.env.PATH, ...env },
      stdio: 'inherit'
    });
    child.on('exit', (code: number | null) => (code === 0 ? resolve() : reject(new Error(`exit ${code}`))));
  });
}

describe('node-fetch names the Pod provider', () => {
  let server: import('node:http').Server;
  let origin: string;
  let seen: (string | undefined)[];

  beforeAll(async () => {
    server = http.createServer((req: import('node:http').IncomingMessage, res: import('node:http').ServerResponse) => {
      seen.push(req.headers['user-agent']);
      res.end('{}');
    });
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
    // Listening on a TCP port, so the address is an AddressInfo.
    origin = `http://127.0.0.1:${(server.address() as import('node:net').AddressInfo).port}`;
  });
  afterAll(() => new Promise(resolve => server.close(resolve)));
  beforeEach(() => {
    seen = [];
  });

  test('the installed node-fetch that SemApps uses is patched', () => {
    const fs = require('fs');
    const copies = locateCopies();
    expect(copies.length).toBeGreaterThan(0);
    for (const root of copies) {
      expect(fs.readFileSync(path.join(root, 'lib/index.js'), 'utf8')).toContain(PATCHED_LINE);
    }
  });

  test('a SemApps fetch names the provider, the way Mastodon names itself', async () => {
    await fetchLikeSemapps(`${origin}/actor`, { SEMAPPS_HOME_URL: 'https://pods.example/' });
    expect(seen).toEqual([expect.stringMatching(/^ActivityPods\/[\w.-]+ \(\+https:\/\/pods\.example\/\)$/u)]);
  });

  test("turned off, a SemApps fetch keeps node-fetch's own name", async () => {
    await fetchLikeSemapps(`${origin}/actor`, { ACTIVITYPODS_OUTBOUND_USER_AGENT: 'off' });
    expect(seen).toEqual(['node-fetch/1.0 (+https://github.com/bitinn/node-fetch)']);
  });

  test('startup publishes the name for node-fetch even where there is no global fetch', () => {
    const target: Record<string, unknown> = {};
    installOutboundUserAgent({ SEMAPPS_HOME_URL: 'https://pods.example/' }, target);
    expect(target[VALUE_KEY]).toMatch(/^ActivityPods\//u);
    const off: Record<string, unknown> = {};
    installOutboundUserAgent({ ACTIVITYPODS_OUTBOUND_USER_AGENT: 'off' }, off);
    expect(off[VALUE_KEY]).toBeUndefined();
  });

  test('patching is exact, repeatable, and refuses a node-fetch it does not know', () => {
    const source = `a\n\t\t${DEFAULT_LINE}\nb`;
    const once = patchSource(source);
    expect(once.changed).toBe(true);
    expect(once.source).toContain(PATCHED_LINE);
    expect(patchSource(once.source)).toEqual({ source: once.source, changed: false });
    expect(() => patchSource('no default name here')).toThrow(/refusing to patch/u);
    expect(() => patchSource(`${once.source}\n// ${MARKER}`)).toThrow(/drifted/u);
  });
});
