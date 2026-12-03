/**
 * The pod's remote reads go through the sidecar per POD_REMOTE_FETCH:
 * direct (unchanged), shadow (direct result served, sidecar compared),
 * sidecar (sidecar only, fail closed).
 */

const RemoteFetchRouterMiddleware = require('../middlewares/remote-fetch-router');
const { SidecarRemoteFetch, readRemoteFetchSettings } = require('../utils/sidecar-remote-fetch');

const BASE = 'https://pod.example/';
const ALICE = 'https://pod.example/alice';
const REMOTE = 'https://mastodon.example/users/bob';
const quiet = { warn: jest.fn(), error: jest.fn() };

const fakeClient = result => ({
  calls: [],
  async fetch(request) {
    this.calls.push(request);
    return typeof result === 'function' ? result(request) : result;
  }
});
const settings = mode => ({ mode, endpoint: 'http://sidecar:8080/internal/ap/fetch', token: 't', timeoutMs: 1000 });
const okResult = {
  ok: true,
  status: 200,
  statusText: 'OK',
  body: { id: REMOTE, type: 'Person' },
  headers: { 'content-type': 'application/activity+json' }
};

const wrap = (mode, client, actionName, next) =>
  RemoteFetchRouterMiddleware({ baseUrl: BASE, settings: settings(mode), client, logger: quiet }).localAction(next, {
    name: actionName
  });

describe('signature.proxy.query', () => {
  const direct = jest.fn(async () => ({ ok: true, status: 200, body: { id: REMOTE, type: 'Person', via: 'direct' } }));
  beforeEach(() => direct.mockClear());

  test('direct: unchanged, the sidecar is never called', async () => {
    const client = fakeClient(okResult);
    const handler = wrap('direct', client, 'signature.proxy.query', direct);
    expect(handler).toBe(direct);
  });

  test('sidecar: a remote GET goes to the sidecar, signed as the pod user', async () => {
    const client = fakeClient(okResult);
    const handler = wrap('sidecar', client, 'signature.proxy.query', direct);
    const result = await handler({
      params: { url: REMOTE, method: 'GET', headers: { accept: 'application/activity+json' }, actorUri: ALICE }
    });
    expect(result).toEqual(okResult);
    expect(direct).not.toHaveBeenCalled();
    expect(client.calls).toEqual([{ url: REMOTE, signAs: ALICE, accept: 'application/activity+json' }]);
  });

  test('sidecar: a signer from another origin is never passed on', async () => {
    const client = fakeClient(okResult);
    const handler = wrap('sidecar', client, 'signature.proxy.query', direct);
    await handler({ params: { url: REMOTE, actorUri: 'https://elsewhere.example/eve' } });
    expect(client.calls[0].signAs).toBeNull();
  });

  test('sidecar: when the sidecar is unreachable the read fails; no direct fetch', async () => {
    const client = fakeClient({ ok: false, status: 502, statusText: 'remote-fetch-unavailable', unavailable: true });
    const handler = wrap('sidecar', client, 'signature.proxy.query', direct);
    const result = await handler({ params: { url: REMOTE, actorUri: ALICE } });
    expect(result).toMatchObject({ ok: false, status: 502 });
    expect(direct).not.toHaveBeenCalled();
  });

  test('sidecar: refusals (blocked domain, policy) reach the caller as the sidecar gave them', async () => {
    const client = fakeClient({ ok: false, status: 403, statusText: 'domain-blocked' });
    const handler = wrap('sidecar', client, 'signature.proxy.query', direct);
    expect(await handler({ params: { url: REMOTE, actorUri: ALICE } })).toMatchObject({
      ok: false,
      status: 403,
      statusText: 'domain-blocked'
    });
  });

  test('writes and reads of our own URLs are left alone', async () => {
    const client = fakeClient(okResult);
    const handler = wrap('sidecar', client, 'signature.proxy.query', direct);
    await handler({ params: { url: REMOTE, method: 'POST', actorUri: ALICE } });
    await handler({ params: { url: `${ALICE}/proxy`, method: 'GET', actorUri: ALICE } });
    expect(direct).toHaveBeenCalledTimes(2);
    expect(client.calls).toHaveLength(0);
  });

  test('shadow: the direct result is served and the sidecar is compared in the background', async () => {
    const client = fakeClient({ ok: false, status: 403, statusText: 'policy' });
    const log = { warn: jest.fn(), error: jest.fn() };
    const handler = RemoteFetchRouterMiddleware({
      baseUrl: BASE,
      settings: settings('shadow'),
      client,
      logger: log
    }).localAction(direct, {
      name: 'signature.proxy.query'
    });
    const result = await handler({ params: { url: REMOTE, actorUri: ALICE } });
    expect(result.body.via).toBe('direct');
    await new Promise(resolve => setImmediate(resolve));
    expect(client.calls).toHaveLength(1);
    expect(log.warn).toHaveBeenCalledWith(expect.stringContaining('direct 200 / sidecar 403'));
  });
});

describe('ldp.remote.getNetwork (unsigned reads)', () => {
  const direct = jest.fn(async () => ({ id: REMOTE, via: 'direct' }));
  beforeEach(() => direct.mockClear());

  test('sidecar: system and anonymous reads go through the sidecar, unsigned by the pod user', async () => {
    const client = fakeClient(okResult);
    const handler = wrap('sidecar', client, 'ldp.remote.getNetwork', direct);
    expect(
      await handler({ params: { resourceUri: REMOTE, accept: 'application/ld+json', webId: 'system' }, meta: {} })
    ).toEqual(okResult.body);
    expect(client.calls).toEqual([{ url: REMOTE, signAs: null, accept: 'application/ld+json' }]);
    expect(direct).not.toHaveBeenCalled();
  });

  test('sidecar: a refused read throws with the sidecar status', async () => {
    const client = fakeClient({ ok: false, status: 403, statusText: 'domain-blocked' });
    const handler = wrap('sidecar', client, 'ldp.remote.getNetwork', direct);
    await expect(handler({ params: { resourceUri: REMOTE, webId: 'anon' }, meta: {} })).rejects.toMatchObject({
      code: 403
    });
  });

  test('reads as a pod user are left to signature.proxy.query', async () => {
    const client = fakeClient(okResult);
    const handler = wrap('sidecar', client, 'ldp.remote.getNetwork', direct);
    await handler({ params: { resourceUri: REMOTE, webId: ALICE }, meta: {} });
    expect(direct).toHaveBeenCalled();
    expect(client.calls).toHaveLength(0);
  });
});

describe('SidecarRemoteFetch', () => {
  test('posts to the sidecar with its token and maps the answer to the proxy shape', async () => {
    const fetchImpl = jest.fn(async () => ({
      ok: true,
      status: 200,
      json: async () => ({ contentType: 'application/activity+json', body: { id: REMOTE } })
    }));
    const client = new SidecarRemoteFetch({
      endpoint: 'http://sidecar:8080/internal/ap/fetch',
      token: 'tok',
      fetchImpl
    });
    expect(await client.fetch({ url: REMOTE, signAs: ALICE })).toMatchObject({
      ok: true,
      status: 200,
      body: { id: REMOTE }
    });
    const [url, init] = fetchImpl.mock.calls[0];
    expect(url).toBe('http://sidecar:8080/internal/ap/fetch');
    expect(init.headers.authorization).toBe('Bearer tok');
    expect(JSON.parse(init.body)).toEqual({ url: REMOTE, signAs: ALICE });
  });

  test('an unreachable sidecar or a rejected token is an outage, not a remote answer', async () => {
    const down = new SidecarRemoteFetch({
      endpoint: 'http://sidecar',
      token: 't',
      fetchImpl: async () => {
        throw new Error('ECONNREFUSED');
      }
    });
    expect(await down.fetch({ url: REMOTE })).toMatchObject({ ok: false, status: 502, unavailable: true });
    const wrongToken = new SidecarRemoteFetch({
      endpoint: 'http://sidecar',
      token: 't',
      fetchImpl: async () => ({ ok: false, status: 401, json: async () => ({ error: 'unauthorized' }) })
    });
    expect(await wrongToken.fetch({ url: REMOTE })).toMatchObject({ ok: false, status: 502, unavailable: true });
  });

  test('settings: direct by default; the endpoint follows the delivery hand-off sidecar', () => {
    expect(readRemoteFetchSettings({}).mode).toBe('direct');
    expect(readRemoteFetchSettings({ POD_REMOTE_FETCH: 'bogus' }).mode).toBe('direct');
    expect(
      readRemoteFetchSettings({
        POD_REMOTE_FETCH: 'sidecar',
        SIDECAR_DELIVERY_HANDOFF_URL: 'http://side:9000/webhook/outbox'
      }).endpoint
    ).toBe('http://side:9000/internal/ap/fetch');
  });
});
