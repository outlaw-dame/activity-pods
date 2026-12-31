/**
 * Inactive client contract fixture. HTTP response fixtures here do not
 * establish the actual sidecar route, network freshness or JCS authorization.
 */
import { SidecarRemoteFetch, type ManagedAssertionRead } from '../utils/sidecar-remote-fetch.mts';

const actor = 'https://remote.example/users/peer';
const key = 'https://remote.example/keys/k#assertion';
const endpoint = 'http://sidecar:8080/internal/ap/fetch';
const token = 'fixture-token';
const selector = (verificationMethodUri: string | null = null) => ({ actorUri: actor, verificationMethodUri });
const envelope = (verificationMethodUri: string | null = null) => ({
  body: { id: verificationMethodUri ?? actor, type: verificationMethodUri ? 'Multikey' : 'Person' },
  contentType: 'application/activity+json',
  finalUrl: verificationMethodUri ? verificationMethodUri.split('#')[0] : actor,
  cached: false,
  managedAssertionRead: selector(verificationMethodUri)
});
const response = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
function client(res: Response | Error) {
  const request = jest.fn(async (url: string, init?: RequestInit) => {
    void url; void init;
    if (res instanceof Error) throw res;
    return res;
  });
  return { request, service: new SidecarRemoteFetch({ endpoint, token, fetchImpl: request }) };
}

describe('inactive exact fresh managed actor/key read', () => {
  test('derives an actor document from authority, authenticates existing sidecar, requests exact narrow mode', async () => {
    const { request, service } = client(response(envelope()));
    expect(await service.fetchManagedAssertionDocument({ actorUri: actor })).toEqual({
      body: envelope().body, finalUrl: actor, cached: false
    });
    expect(request).toHaveBeenCalledTimes(1);
    const [url, init] = request.mock.calls[0]!;
    expect(url).toBe(endpoint);
    expect(init).toMatchObject({ method: 'POST', redirect: 'error', headers: { authorization: `Bearer ${token}` } });
    expect(JSON.parse(String(init?.body))).toEqual({
      url: actor, accept: 'application/activity+json', managedAssertionRead: selector()
    });
  });
  test('derives a separate same-origin key document, preserving exact verification method identity', async () => {
    const { request, service } = client(response(envelope(key)));
    expect(await service.fetchManagedAssertionDocument({ actorUri: actor, verificationMethodUri: key })).toEqual({
      body: envelope(key).body, finalUrl: key.split('#')[0], cached: false
    });
    expect(JSON.parse(String(request.mock.calls[0]?.[1]?.body))).toEqual({
      url: key.split('#')[0], accept: 'application/activity+json', managedAssertionRead: selector(key)
    });
  });
  test.each([
    { actorUri: 'http://remote.example/users/peer' }, { actorUri: `${actor}#key` },
    { actorUri: `${actor}?x=1` }, { actorUri: 'https://remote.example@evil.example/users/peer' },
    { actorUri: actor, verificationMethodUri: 'https://evil.example/key' },
    { actorUri: actor, verificationMethodUri: 'https://remote.example/keys/k?bad#assertion' },
    { actorUri: actor, url: 'https://elsewhere.example/' },
    { actorUri: actor, bypassCache: true }
  ])('rejects invalid authority or generic options before egress: %j', async input => {
    const { request, service } = client(response(envelope()));
    expect(await service.fetchManagedAssertionDocument(input as ManagedAssertionRead)).toBeNull();
    expect(request).not.toHaveBeenCalled();
  });
  test.each([
    { cached: true }, { cached: undefined }, { finalUrl: `${actor}/other` },
    { finalUrl: 'https://evil.example/users/peer' }, { managedAssertionRead: undefined },
    { managedAssertionRead: { ...selector(), verificationMethodUri: key } },
    { managedAssertionRead: { ...selector(), actorUri: 'https://evil.example/users/peer' } },
    { managedAssertionRead: { ...selector(), verified: true } }, { body: [] },
    { text: 'some RDF' }, { contentType: 'text/turtle' },
    { body: { tooLarge: 'x'.repeat(256 * 1024) } }
  ])('fails closed on stale, redirected, legacy or malformed response %#', async patch => {
    const { service } = client(response({ ...envelope(), ...patch }));
    expect(await service.fetchManagedAssertionDocument({ actorUri: actor })).toBeNull();
  });
  test('no retries, fallback, or success on authenticated route failure or network error', async () => {
    for (const received of [response({ error: 'unauthorized' }, 401), response({ error: 'rate-limited' }, 429), new Error('network unavailable')]) {
      const { service, request } = client(received);
      // eslint-disable-next-line no-await-in-loop -- verify each independent response fixture.
      expect(await service.fetchManagedAssertionDocument({ actorUri: actor })).toBeNull();
      expect(request).toHaveBeenCalledTimes(1);
    }
  });
});
