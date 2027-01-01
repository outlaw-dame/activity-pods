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
    server = http.createServer((_: unknown, response: import('node:http').ServerResponse) => {
      asked += 1;
      response.setHeader('content-type', 'application/json');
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
      await expect(fetchPublicJson(url, 'application/json')).rejects.toThrow('not a public address');
    }
    expect(asked).toBe(0);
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
