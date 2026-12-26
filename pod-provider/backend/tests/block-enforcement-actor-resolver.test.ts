// lib/actor-resolver.mts (subjects of blocks made in Settings) and the pure helpers of lib/block-enforcement.mts.
import type { ResolverFetch, ResolverResponse } from '../lib/actor-resolver.mts';

const { resolveActorUri } = require('../lib/actor-resolver.mts');
const {
  actorsToCheck,
  explicitAddressees,
  isAlwaysAllowed,
  objectToDereference,
  warnThrottled
} = require('../lib/block-enforcement.mts');

const MALLORY = 'https://evil.example/users/mallory';

function response(status: number, body: unknown, headers: Record<string, string> = {}): ResolverResponse {
  return {
    status,
    ok: status >= 200 && status < 300,
    headers: { get: (name: string) => headers[name.toLowerCase()] || null },
    json: async () => body
  };
}

type FetchInit = Parameters<ResolverFetch>[1];
type Route = ResolverResponse | ((url: string, options: FetchInit) => Promise<ResolverResponse>);

function fakeNetwork(routes: Record<string, Route>) {
  const requests: { url: string; options: FetchInit }[] = [];
  const fetchImpl = jest.fn(async (url: string, options: FetchInit): Promise<ResolverResponse> => {
    requests.push({ url, options });
    const route = routes[url];
    if (!route) return response(404, {});
    return typeof route === 'function' ? route(url, options) : route;
  });
  const assertTarget = jest.fn(async (url: string) => {
    if (new URL(url).hostname.endsWith('.internal')) throw new Error('target resolves to private network address');
  });
  return { fetchImpl, assertTarget, requests };
}

const WEBFINGER = 'https://evil.example/.well-known/webfinger?resource=acct%3Amallory%40evil.example';
const ACTOR = { id: MALLORY, type: 'Person', inbox: `${MALLORY}/inbox` };
const JRD = {
  subject: 'acct:mallory@evil.example',
  links: [
    { rel: 'http://webfinger.net/rel/profile-page', type: 'text/html', href: 'https://evil.example/@mallory' },
    { rel: 'self', type: 'application/activity+json', href: MALLORY }
  ]
};

describe('resolveActorUri', () => {
  test('a handle goes through WebFinger over https, then the actor document gives its id', async () => {
    const net = fakeNetwork({ [WEBFINGER]: response(200, JRD), [MALLORY]: response(200, ACTOR) });
    await expect(resolveActorUri('@mallory@evil.example', net)).resolves.toEqual({
      actorUri: MALLORY,
      verified: true
    });
    expect(net.requests.map(r => r.url)).toEqual([WEBFINGER, MALLORY]);
    for (const { options } of net.requests) {
      expect(options).toMatchObject({ method: 'GET', redirect: 'manual' });
      expect(options.signal).toBeDefined();
    }
    expect(net.assertTarget).toHaveBeenCalledWith(WEBFINGER, false);
    expect(net.assertTarget).toHaveBeenCalledWith(MALLORY, false);
  });

  test('a URI as typed (a profile page) resolves to the actor id', async () => {
    const typed = 'https://EVIL.example/@mallory';
    const net = fakeNetwork({
      'https://evil.example/@mallory': response(301, {}, { location: '/users/mallory' }),
      [MALLORY]: response(200, ACTOR)
    });
    await expect(resolveActorUri(typed, net)).resolves.toEqual({ actorUri: MALLORY, verified: true });
    // The redirect target is checked like the first request.
    expect(net.assertTarget).toHaveBeenCalledWith(MALLORY, false);
  });

  test('a redirect to a private address is refused', async () => {
    const net = fakeNetwork({
      [WEBFINGER]: response(302, {}, { location: 'https://metadata.internal/latest' })
    });
    await expect(resolveActorUri('mallory@evil.example', net)).rejects.toThrow('private network');
    expect(net.requests).toHaveLength(1);
  });

  test('an http (not https) actor link is not followed', async () => {
    const net = fakeNetwork({
      [WEBFINGER]: response(200, {
        links: [{ rel: 'self', type: 'application/activity+json', href: 'http://evil.example/users/mallory' }]
      })
    });
    await expect(resolveActorUri('mallory@evil.example', net)).rejects.toThrow('https');
  });

  test('an actor document naming an id on another server is refused', async () => {
    const net = fakeNetwork({
      [WEBFINGER]: response(200, JRD),
      [MALLORY]: response(200, { ...ACTOR, id: 'https://victim.example/users/carol' })
    });
    await expect(resolveActorUri('mallory@evil.example', net)).rejects.toThrow('another server');
  });

  test('one deadline covers the whole resolution', async () => {
    const net = fakeNetwork({ [WEBFINGER]: () => new Promise(() => {}) });
    const started = Date.now();
    await expect(resolveActorUri('mallory@evil.example', { ...net, timeoutMs: 50 })).rejects.toThrow('timed out');
    expect(Date.now() - started).toBeLessThan(2000);
  });

  test('a URI whose document cannot be read is kept as typed (normalised), unverified', async () => {
    const net = fakeNetwork({});
    const result = await resolveActorUri('https://EVIL.example/users/mallory', net);
    expect(result).toMatchObject({ actorUri: MALLORY, verified: false });
  });

  test('a local account is not fetched', async () => {
    const net = fakeNetwork({});
    await expect(
      resolveActorUri('alice@pod.example', { ...net, localOrigin: 'https://pod.example' })
    ).resolves.toMatchObject({ actorUri: 'https://pod.example/alice', verified: true });
    await expect(
      resolveActorUri('https://pod.example/bob', { ...net, localOrigin: 'https://pod.example' })
    ).resolves.toMatchObject({ actorUri: 'https://pod.example/bob', verified: true });
    expect(net.fetchImpl).not.toHaveBeenCalled();
  });

  test('anything else is not a subject', async () => {
    await expect(resolveActorUri('not a handle', fakeNetwork({}))).resolves.toBeNull();
    await expect(resolveActorUri('did:plc:abc', fakeNetwork({}))).resolves.toBeNull();
  });
});

describe('lib/block-enforcement helpers', () => {
  test('isAlwaysAllowed needs every type to be exempt', () => {
    expect(isAlwaysAllowed({ type: 'Delete', actor: MALLORY, object: `${MALLORY}/n` })).toBe(true);
    expect(isAlwaysAllowed({ type: ['Follow', 'Undo'], actor: MALLORY, object: `${MALLORY}/f` })).toBe(false);
    expect(isAlwaysAllowed({ type: ['Update', 'Create'], actor: MALLORY, object: MALLORY })).toBe(false);
    expect(isAlwaysAllowed({ type: 'Update', actor: MALLORY, object: { id: MALLORY } })).toBe(true);
    expect(isAlwaysAllowed({ type: 'Undo', actor: MALLORY, object: { type: 'Like', actor: MALLORY } })).toBe(true);
    expect(
      isAlwaysAllowed({ type: 'Undo', actor: MALLORY, object: { type: 'Follow', actor: 'https://x.example/u' } })
    ).toBe(false);
    expect(isAlwaysAllowed({ type: 'Undo', actor: MALLORY, object: 'https://x.example/follows/1' })).toBe(false);
  });

  test('actorsToCheck adds the authors of what the activity carries', () => {
    expect(
      actorsToCheck({
        type: 'Announce',
        actor: 'https://relay.example/actor',
        object: { type: 'Create', actor: 'https://g.example/g', object: { type: 'Note', attributedTo: [MALLORY] } }
      })
    ).toEqual(['https://relay.example/actor', 'https://g.example/g', MALLORY]);
    expect(actorsToCheck({ type: 'Delete', actor: MALLORY, object: 'x' })).toEqual([]);
    expect(objectToDereference({ type: 'Announce', actor: MALLORY, object: `${MALLORY}/n` })).toBe(`${MALLORY}/n`);
    // An embedded Create / Update whose own object is a reference: that reference.
    for (const inner of [`${MALLORY}/n`, { id: `${MALLORY}/n`, type: 'Note' }, [{ id: `${MALLORY}/n` }]]) {
      expect(
        objectToDereference({
          type: 'Announce',
          actor: 'https://relay.example/actor',
          object: { type: 'Create', actor: 'https://good.example/u', object: inner }
        })
      ).toBe(`${MALLORY}/n`);
    }
    expect(
      objectToDereference({
        type: 'Announce',
        actor: 'https://relay.example/actor',
        object: {
          type: 'Create',
          actor: 'https://good.example/u',
          object: { id: `${MALLORY}/n`, attributedTo: MALLORY }
        }
      })
    ).toBeNull();
    expect(objectToDereference({ type: 'Like', actor: MALLORY, object: `${MALLORY}/n` })).toBeNull();
    expect(objectToDereference({ type: 'Announce', actor: MALLORY, object: { id: `${MALLORY}/n` } })).toBe(
      `${MALLORY}/n`
    );
    expect(
      objectToDereference({ type: 'Announce', actor: MALLORY, object: [{ id: `${MALLORY}/n`, type: 'Note' }] })
    ).toBe(`${MALLORY}/n`);
    // An embedded object that names its author is checked as it is, without a fetch.
    expect(
      objectToDereference({ type: 'Announce', actor: MALLORY, object: { id: `${MALLORY}/n`, attributedTo: MALLORY } })
    ).toBeNull();
  });

  test('explicitAddressees leaves out the public address', () => {
    expect(
      explicitAddressees({
        to: ['https://www.w3.org/ns/activitystreams#Public', MALLORY],
        cc: [{ id: 'https://pod.example/alice/followers' }],
        bcc: 'as:Public'
      })
    ).toEqual([MALLORY, 'https://pod.example/alice/followers']);
  });

  test('warnThrottled logs once per window and counts what it held back', () => {
    const logger = { warn: jest.fn() };
    warnThrottled(logger, 'k', 'm', { a: 1 }, { now: 0 });
    warnThrottled(logger, 'k', 'm', { a: 2 }, { now: 1000 });
    warnThrottled(logger, 'k', 'm', { a: 3 }, { now: 2000 });
    warnThrottled(logger, 'k', 'm', { a: 4 }, { now: 61000 });
    expect(logger.warn.mock.calls).toEqual([
      ['m', { a: 1 }],
      ['m', { a: 4, suppressedSinceLastWarning: 2 }]
    ]);
  });
});
