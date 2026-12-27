/**
 * The pod's remote reads go through the sidecar per POD_REMOTE_FETCH:
 * direct (unchanged), shadow (direct result served, sidecar compared),
 * sidecar (sidecar only, fail closed).
 */

const { RemoteFetchRouterMiddleware } = require('../middlewares/remote-fetch-router.mts');
const { SidecarRemoteFetch, readRemoteFetchSettings } = require('../utils/sidecar-remote-fetch.mts');

const BASE = 'https://pod.example/';
const ALICE = 'https://pod.example/alice';
const REMOTE = 'https://mastodon.example/users/bob';
const quiet = { warn: jest.fn(), error: jest.fn() };

// What the router asks the sidecar client for, and what the client answers.
interface FetchRequest {
  url: string;
  signAs?: string | null;
  accept?: string;
  [key: string]: unknown;
}
type FetchResult = Record<string, unknown>;
interface FakeClient {
  calls: FetchRequest[];
  fetch(request: FetchRequest): Promise<FetchResult>;
}
// The fetch() the sidecar client is given: the parts of a Response it reads.
type FetchImpl = (
  url: string,
  init: { headers: Record<string, string>; body: string }
) => Promise<{
  ok: boolean;
  status: number;
  json: () => Promise<unknown>;
}>;

const fakeClient = (result: FetchResult | ((request: FetchRequest) => FetchResult)): FakeClient => ({
  calls: [],
  async fetch(request) {
    this.calls.push(request);
    return typeof result === 'function' ? result(request) : result;
  }
});
const settings = (mode: string) => ({
  mode,
  endpoint: 'http://sidecar:8080/internal/ap/fetch',
  token: 't',
  timeoutMs: 1000
});
const okResult = {
  ok: true,
  status: 200,
  statusText: 'OK',
  body: { id: REMOTE, type: 'Person' },
  headers: { 'content-type': 'application/activity+json' }
};

const wrap = (mode: string, client: FakeClient, actionName: string, next: (ctx: unknown) => unknown) =>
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
    expect(client.calls[0]!.signAs).toBeNull();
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

describe('signature.proxy.query: what SemApps sends', () => {
  const direct = jest.fn(async () => ({ ok: true, status: 200, body: 'direct' }));

  test('the accept and JsonLdContext headers reach the sidecar, from a Headers object or a plain one', async () => {
    const client = fakeClient(okResult);
    const handler = wrap('sidecar', client, 'signature.proxy.query', direct);
    const context = JSON.stringify(['https://www.w3.org/ns/activitystreams']);
    // ldp.remote.getNetwork passes node-fetch Headers; apps pass a plain object in any case.
    await handler({
      params: { url: REMOTE, headers: new Headers({ accept: 'text/turtle', JsonLdContext: context }), actorUri: ALICE }
    });
    await handler({
      params: { url: REMOTE, headers: { ACCEPT: 'application/ld+json', jsonldcontext: context }, actorUri: ALICE }
    });
    expect(client.calls).toEqual([
      { url: REMOTE, signAs: ALICE, accept: 'text/turtle', jsonLdContext: context },
      { url: REMOTE, signAs: ALICE, accept: 'application/ld+json', jsonLdContext: context }
    ]);
  });

  test('an RDF text answer is returned as text, like SemApps does, without internal flags', async () => {
    const client = fakeClient({
      ...okResult,
      body: '<#me> a <#Person> .',
      isText: true,
      headers: { 'content-type': 'text/turtle' }
    });
    const handler = wrap('sidecar', client, 'signature.proxy.query', direct);
    const result = await handler({ params: { url: REMOTE, headers: { accept: 'text/turtle' }, actorUri: ALICE } });
    expect(result).toEqual({
      ok: true,
      status: 200,
      statusText: 'OK',
      body: '<#me> a <#Person> .',
      headers: { 'content-type': 'text/turtle' }
    });
  });

  test('shadow: a direct read that failed is still compared', async () => {
    const failing = jest.fn(async () => {
      const error = new Error('Not Found');
      (error as Error & { code?: number }).code = 404;
      throw error;
    });
    const client = fakeClient(okResult);
    const log = { warn: jest.fn(), error: jest.fn() };
    const handler = RemoteFetchRouterMiddleware({
      baseUrl: BASE,
      settings: settings('shadow'),
      client,
      logger: log
    }).localAction(failing, { name: 'signature.proxy.query' });
    await expect(handler({ params: { url: REMOTE, actorUri: ALICE } })).rejects.toThrow('Not Found');
    await new Promise(resolve => setImmediate(resolve));
    expect(log.warn).toHaveBeenCalledWith(expect.stringContaining('direct 404 / sidecar 200'));
  });
});

describe('incomplete settings', () => {
  const direct = jest.fn(async () => ({ ok: true, status: 200, body: 'direct' }));

  test('sidecar mode without a token or endpoint refuses remote reads instead of going direct', async () => {
    const log = { warn: jest.fn(), error: jest.fn() };
    for (const missing of [{ token: '' }, { endpoint: '' }]) {
      const middleware = RemoteFetchRouterMiddleware({
        baseUrl: BASE,
        settings: { ...settings('sidecar'), ...missing },
        logger: log
      });
      const proxy = middleware.localAction(direct, { name: 'signature.proxy.query' });
      expect(await proxy({ params: { url: REMOTE, actorUri: ALICE } })).toMatchObject({
        ok: false,
        status: 502,
        statusText: 'remote-fetch-misconfigured'
      });
      const network = middleware.localAction(direct, { name: 'ldp.remote.getNetwork' });
      await expect(network({ params: { resourceUri: REMOTE, webId: 'anon' }, meta: {} })).rejects.toMatchObject({
        code: 502
      });
    }
    expect(direct).not.toHaveBeenCalled();
    expect(log.error).toHaveBeenCalledWith(expect.stringContaining('remote reads will be refused'));
  });

  test('shadow mode without them serves direct reads and says the comparison is off', () => {
    const log = { warn: jest.fn(), error: jest.fn() };
    const handler = RemoteFetchRouterMiddleware({
      baseUrl: BASE,
      settings: { ...settings('shadow'), token: '' },
      logger: log
    }).localAction(direct, { name: 'signature.proxy.query' });
    expect(handler).toBe(direct);
    expect(log.error).toHaveBeenCalledWith(expect.stringContaining('shadow comparison is off'));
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

  test('sidecar: answers match SemApps: JSON for its JSON-LD type, text otherwise, and the JSON-LD context is passed', async () => {
    const client = fakeClient(okResult);
    const handler = wrap('sidecar', client, 'ldp.remote.getNetwork', direct);
    const jsonContext = { as: 'https://www.w3.org/ns/activitystreams#' };
    expect(await handler({ params: { resourceUri: REMOTE, jsonContext, webId: 'anon' }, meta: {} })).toEqual(
      okResult.body
    );
    expect(client.calls[0]).toEqual({
      url: REMOTE,
      signAs: null,
      accept: undefined,
      jsonLdContext: JSON.stringify(jsonContext)
    });
    expect(
      await handler({ params: { resourceUri: REMOTE, accept: 'application/activity+json', webId: 'anon' }, meta: {} })
    ).toBe(JSON.stringify(okResult.body));

    const turtle = fakeClient({ ...okResult, body: '<#me> a <#Person> .', isText: true });
    const turtleHandler = wrap('sidecar', turtle, 'ldp.remote.getNetwork', direct);
    expect(
      await turtleHandler({ params: { resourceUri: REMOTE, accept: 'text/turtle', webId: 'system' }, meta: {} })
    ).toBe('<#me> a <#Person> .');
    expect(direct).not.toHaveBeenCalled();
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
    const fetchImpl = jest.fn<ReturnType<FetchImpl>, Parameters<FetchImpl>>(async () => ({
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
    const [url, init] = fetchImpl.mock.calls[0]!;
    expect(url).toBe('http://sidecar:8080/internal/ap/fetch');
    expect(init.headers.authorization).toBe('Bearer tok');
    expect(JSON.parse(init.body)).toEqual({ url: REMOTE, signAs: ALICE });
  });

  test('passes the JSON-LD context and returns RDF text as the body', async () => {
    const fetchImpl = jest.fn<ReturnType<FetchImpl>, Parameters<FetchImpl>>(async () => ({
      ok: true,
      status: 200,
      json: async () => ({ contentType: 'text/turtle', text: '<#me> a <#Person> .' })
    }));
    const client = new SidecarRemoteFetch({ endpoint: 'http://sidecar/internal/ap/fetch', token: 'tok', fetchImpl });
    expect(await client.fetch({ url: REMOTE, accept: 'text/turtle', jsonLdContext: '{}' })).toMatchObject({
      ok: true,
      body: '<#me> a <#Person> .',
      isText: true,
      headers: { 'content-type': 'text/turtle' }
    });
    expect(JSON.parse(fetchImpl.mock.calls[0]![1].body)).toEqual({
      url: REMOTE,
      accept: 'text/turtle',
      jsonLdContext: '{}'
    });
  });

  test('a 200 whose body breaks off or is not our JSON is an outage, not an empty success', async () => {
    const broken = new SidecarRemoteFetch({
      endpoint: 'http://sidecar',
      token: 't',
      fetchImpl: async () => ({
        ok: true,
        status: 200,
        json: async () => {
          throw new Error('terminated');
        }
      })
    });
    expect(await broken.fetch({ url: REMOTE })).toMatchObject({ ok: false, status: 502, unavailable: true });
    const odd = new SidecarRemoteFetch({
      endpoint: 'http://sidecar',
      token: 't',
      fetchImpl: async () => ({ ok: true, status: 200, json: async () => ({ hello: 'world' }) })
    });
    expect(await odd.fetch({ url: REMOTE })).toMatchObject({ ok: false, status: 502, unavailable: true });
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
