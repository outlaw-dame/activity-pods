import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';

const http = require('node:http');

const { fetchPublicJson } = require('../utils/opengraph.mts');
const { ServerBlocks, setServerBlocks } = require('../utils/server-blocks.mts');
const UserSettings = require('../services/dashboard/user-settings-api.service.mts');

/** GET /settings/preview reads whatever address a signed-in person gives. */
describe('the settings preview', () => {
  let server: Server;
  let asked = 0;
  beforeAll(async () => {
    server = http.createServer((request: { url?: string }, response: import('node:http').ServerResponse) => {
      asked += 1;
      if (request.url === '/moved') response.writeHead(302, { location: 'https://blocked.social/list' });
      else response.setHeader('content-type', 'application/json');
      response.end('{"name":"internal"}');
    });
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  });
  afterAll(() => {
    server.close();
    setServerBlocks(null);
  });

  it('reads nothing from this server or its private network', async () => {
    const { port } = server.address() as AddressInfo;
    for (const url of [
      `http://127.0.0.1:${port}/`,
      `http://localhost:${port}/`,
      `http://[::ffff:127.0.0.1]:${port}/`,
      `http://0x7f000001:${port}/`,
      'http://fedify-sidecar.railway.internal/',
      'http://user:pass@example.com/',
      'file:///etc/passwd'
    ]) {
      await expect(fetchPublicJson(url, 'application/json', async () => false)).rejects.toThrow('not a public address');
    }
    expect(asked).toBe(0);
  });

  it('checks again where an address leads to', async () => {
    const { port } = server.address() as AddressInfo;
    process.env.ALLOW_PRIVATE_PREVIEW_FETCHES = '1';
    const refuses = jest.fn(async (url: string) => url.startsWith('https://blocked.social/'));
    await expect(fetchPublicJson(`http://127.0.0.1:${port}/moved`, 'application/json', refuses)).rejects.toThrow('this provider blocks that server');
    expect(await fetchPublicJson(`http://127.0.0.1:${port}/`, 'application/json', refuses)).toEqual({ name: 'internal' });
    delete process.env.ALLOW_PRIVATE_PREVIEW_FETCHES;
  });

  it('reads nothing from a server this provider blocks', async () => {
    const lists = { domains: ['blocked.social'] };
    const fetchImpl = jest.fn(async () => new Response(JSON.stringify(lists)));
    setServerBlocks(new ServerBlocks({ baseUrl: 'http://sidecar', token: 'token', fetchImpl }));
    const preview = (UserSettings.default ?? UserSettings).actions.preview;
    const ctx = { params: { url: 'https://blocked.social/list' }, meta: { webId: 'https://pod.example/alice' } };
    await expect((preview.handler ?? preview).call({ requireWebId: () => ctx.meta.webId }, ctx)).rejects.toMatchObject({
      message: expect.stringContaining('this provider blocks that server')
    });
  });
});
