'use strict';

const http: typeof import('node:http') = require('node:http');
const {
  presentProfileFields,
  presentProfileUrl,
  profileDocumentOf,
  withoutPresentedProfile
} = require('../utils/actor-profile-fields.mts');
const { ActorMainKeyMiddleware } = require('../middlewares/actor-main-key.mts');
const { presentActivityStreamsActor } = require('../utils/activitypub-main-key.mts');
const { normalizeActorMetadataAttachments } = require('../utils/actor-metadata.mts');
const { applyContentIsolationHeaders } = require('../utils/app-shell.mts');
const { createProfilePage, profilePageUsername, renderProfilePage } = require('../utils/profile-page.mts');
import type { AddressInfo } from 'node:net';
import type { IncomingMessage, ServerResponse } from 'node:http';

const MASTODON = 'https://mastodon.example/@alice';
const actor = () => ({
  '@context': ['https://www.w3.org/ns/activitystreams', 'https://pods.example/.well-known/context.jsonld'],
  id: 'https://pods.example/alice',
  type: ['Person', 'foaf:Person'],
  preferredUsername: 'alice',
  name: 'Alice <script>alert(1)</script>',
  summary: '<p>Photos &amp; films &amp;lt;b&amp;gt;</p><p onclick="x()">Paris</p>',
  icon: { type: 'Image', url: 'https://pods.example/alice/avatar.png' },
  attachment: [
    { type: 'Link', name: 'Mastodon', href: MASTODON, rel: ['me'] },
    { type: 'Link', href: 'https://alice.example/?a=1&b="2"' },
    { type: 'Note', name: 'Pronouns', content: 'they/them' },
    { type: 'Link', name: 'Bad', href: 'javascript:alert(1)' }
  ]
});

const unescape = (value: string) =>
  value
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, '&');

/** Mastodon's rule for a remote field: one <a> element whose text is exactly its href, over https. */
function mastodonVerifiableLink(value: string): string | null {
  const [, attributes = '', shown = ''] = /^<a ([^>]*)>([^<]*)<\/a>$/u.exec(value) ?? [];
  const href = /href="([^"]*)"/u.exec(attributes)?.[1];
  return href && href === shown && href.startsWith('https://') ? unescape(href) : null;
}

/** Mastodon's VerifyLinkService: an <a> or <link> with rel containing "me" whose href is the account's address. */
function mastodonFindsLinkBack(html: string, accountUrl: string): boolean {
  return [...html.matchAll(/<(?:a|link)\b([^>]*)>/giu)].some(([, attributes = '']) => {
    const rel = /\brel="([^"]*)"/iu.exec(attributes)?.[1]?.toLowerCase().split(/\s+/u) ?? [];
    const href = /\bhref="([^"]*)"/iu.exec(attributes)?.[1] ?? '';
    return rel.includes('me') && unescape(href).toLowerCase() === accountUrl.toLowerCase();
  });
}

describe('profile fields other servers read', () => {
  test('each link and fact also comes as a PropertyValue Mastodon can show and verify', () => {
    const input = actor();
    const before = JSON.stringify(input);
    const shown = presentActivityStreamsActor(input);
    const fields = shown.attachment.filter((item: any) => item.type === 'PropertyValue');
    expect(fields.map((field: any) => field.name)).toEqual(['Mastodon', 'alice.example', 'Pronouns']);
    expect(mastodonVerifiableLink(fields[0].value)).toBe(MASTODON);
    expect(mastodonVerifiableLink(fields[1].value)).toBe('https://alice.example/?a=1&b=%222%22');
    expect(fields[2].value).toBe('they/them');
    // The originals stay, and the stored profile is not edited.
    expect(shown.attachment.slice(0, 4)).toEqual(input.attachment);
    // The terms alone, without a prefix that would change what the rest of the profile means.
    expect(shown['@context'].at(-1)).toEqual({
      PropertyValue: 'http://schema.org#PropertyValue',
      value: 'http://schema.org#value'
    });
    expect(JSON.stringify(input)).toBe(before);
  });

  test("the profile's address is its web page, not the profile document only data lives at", () => {
    const stored = { ...actor(), url: 'https://pods.example/alice/data/9f16' };
    expect(presentActivityStreamsActor(stored).url).toBe('https://pods.example/alice');
    expect(stored.url).toBe('https://pods.example/alice/data/9f16');
    // A page of their own elsewhere stays, and so does everything when there is no web page.
    const elsewhere = { ...actor(), url: 'https://alice.example/' };
    expect(presentProfileUrl(elsewhere)).toBe(elsewhere);
    expect(presentProfileUrl(stored, { APDM_PROFILE_PAGE: 'false' })).toBe(stored);
  });

  test('a single attachment works, and nothing is added twice or to a profile without fields', () => {
    const one = presentProfileFields({ ...actor(), attachment: actor().attachment[0] });
    expect(one.attachment).toHaveLength(2);
    expect(presentProfileFields(one)).toBe(one);
    const none = { id: 'https://pods.example/bob', type: 'Person' };
    expect(presentProfileFields(none)).toBe(none);
  });

  test('a profile saved back with the copies loses them again', () => {
    const titled = { ...actor(), attachment: [actor().attachment[0], actor().attachment[2]] };
    const saved = normalizeActorMetadataAttachments(presentProfileFields(titled));
    expect(saved.attachment.map((item: any) => item.type)).toEqual(['Link', 'Note']);
  });
});

describe('a profile read back from its public form', () => {
  const DOCUMENT = 'https://pods.example/alice/data/9f16';
  const stored = () => ({ ...actor(), url: DOCUMENT });

  test('a link without a title is not shown twice on another ActivityPods server', () => {
    const untitled = { ...actor(), attachment: [actor().attachment[1], actor().attachment[2]] };
    const read = normalizeActorMetadataAttachments(presentProfileFields(untitled));
    expect(read.attachment.map((item: any) => item.type)).toEqual(['Link', 'Note']);
    // A field that is someone's own, with an address no link has, stays.
    const own = { type: 'PropertyValue', name: 'Site', value: '<a href="https://other.example/">other</a>' };
    const mixed = normalizeActorMetadataAttachments({ ...untitled, attachment: [...untitled.attachment, own] });
    expect(mixed.attachment).toHaveLength(3);
  });

  test('fields already in that form are kept, and the others still get theirs', () => {
    const old = { type: 'schema:PropertyValue', name: 'Team', 'http://schema.org#value': 'Blue' };
    const shown = presentProfileFields({ ...actor(), attachment: [old, actor().attachment[2]] });
    const fields = shown.attachment.filter((item: any) => item.type === 'PropertyValue');
    expect(fields).toEqual([
      { type: 'PropertyValue', name: 'Team', value: 'Blue' },
      { type: 'PropertyValue', name: 'Pronouns', value: 'they/them' }
    ]);
    expect(presentProfileFields(shown)).toBe(shown);
  });

  test('the profile document stays reachable, on the same server only', () => {
    const shown = presentProfileUrl(stored());
    expect(profileDocumentOf(shown)).toBe(DOCUMENT);
    expect(profileDocumentOf({ id: shown.id, 'foaf:isPrimaryTopicOf': DOCUMENT })).toBe(DOCUMENT);
    expect(profileDocumentOf({ id: shown.id, 'foaf:isPrimaryTopicOf': 'https://evil.example/x' })).toBeNull();
    expect(profileDocumentOf(stored())).toBeNull();
    expect(profileDocumentOf(false)).toBeNull();
  });

  test('getProfile follows it, and leaves other actors to SemApps', async () => {
    const next = jest.fn(async () => 'semapps');
    const getProfile = ActorMainKeyMiddleware().localAction(next, { name: 'activitypub.actor.getProfile' });
    const context = (read: unknown) => ({
      params: { actorUri: 'https://pods.example/alice', webId: 'https://pods.example/bob' },
      call: jest.fn(async (name: string) => (name === 'activitypub.actor.get' ? read : { 'vcard:given-name': 'Alice' }))
    });
    const ctx = context(presentProfileUrl(stored()));
    expect(await getProfile(ctx)).toEqual({ 'vcard:given-name': 'Alice' });
    expect(ctx.call).toHaveBeenLastCalledWith('ldp.resource.get', {
      resourceUri: DOCUMENT,
      accept: 'application/ld+json',
      webId: 'https://pods.example/bob'
    });
    expect(await getProfile(context(stored()))).toBe('semapps');
  });

  test.each(['resource', 'body'])('saving it back as a %s stores only what was there', async kind => {
    const next = jest.fn();
    const put = ActorMainKeyMiddleware().localAction(next, { name: 'ldp.resource.put' });
    const own = { type: 'PropertyValue', name: 'Team', value: 'Blue' };
    const read = presentActivityStreamsActor({ ...stored(), attachment: [...actor().attachment, own] });
    const params = kind === 'body' ? { body: JSON.stringify(read) } : { resource: read };
    const ctx: any = { params, call: jest.fn(async () => stored()) };
    await put(ctx);
    const saved = kind === 'body' ? JSON.parse(ctx.params.body) : ctx.params.resource;
    expect(saved.url).toBe(DOCUMENT);
    expect(profileDocumentOf(saved)).toBeNull();
    expect(saved.attachment.map((item: any) => item.type)).toEqual(['Link', 'Link', 'Note', 'Link', 'PropertyValue']);
    expect(withoutPresentedProfile(saved)).toBe(saved);
  });
});

describe('the page at a profile address', () => {
  const base = 'https://pods.example';
  const request = (url: string, headers: Record<string, string> = {}, method = 'GET') => ({
    method,
    url,
    headers: { host: 'pods.example', accept: 'text/html', ...headers }
  });

  test('is only for a request that asks for a web page and does not say who it is', () => {
    expect(profilePageUsername(request('/alice'), base)).toBe('alice');
    expect(profilePageUsername(request('/alice', {}, 'HEAD'), base)).toBe('alice');
    expect(
      profilePageUsername(
        request('/alice', { accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8' }),
        base
      )
    ).toBe('alice');
    for (const accept of [
      '*/*',
      '',
      'application/activity+json',
      'application/activity+json, text/html;q=0.1',
      'application/ld+json; profile="https://www.w3.org/ns/activitystreams", text/html',
      'text/turtle, text/html'
    ]) {
      expect(profilePageUsername(request('/alice', { accept }), base)).toBeNull();
    }
    expect(profilePageUsername(request('/alice', { authorization: 'Bearer x' }), base)).toBeNull();
    expect(profilePageUsername(request('/alice', { signature: 'keyId="x"' }), base)).toBeNull();
    expect(profilePageUsername(request('/alice', { host: 'other.example' }), base)).toBeNull();
    expect(profilePageUsername(request('/alice', {}, 'POST'), base)).toBeNull();
    for (const url of ['/', '/alice/data', '/.well-known', '/alice?page=1', '/%2e%2e', '//evil.example', '/alice%0d']) {
      expect(profilePageUsername(request(url), base)).toBeNull();
    }
  });

  test("links back the way Mastodon's check wants, and carries nothing a person wrote as markup", () => {
    const html = renderProfilePage(actor(), 'https://pods.example/alice');
    expect(mastodonFindsLinkBack(html, MASTODON)).toBe(true);
    expect(mastodonFindsLinkBack(html, 'https://mastodon.example/@mallory')).toBe(false);
    expect(html).toContain('@alice@pods.example');
    expect(html).toContain('Photos &amp; films &amp;lt;b&amp;gt; Paris');
    expect(html).not.toMatch(/<script|onclick|javascript:/iu);
    expect(html.length).toBeLessThan(1024 * 1024);
  });

  test('a bio made of unclosed tags is read quickly', () => {
    const started = Date.now();
    renderProfilePage(
      { type: 'Person', preferredUsername: 'alice', summary: '<br'.repeat(60_000) },
      'https://pods.example/alice'
    );
    expect(Date.now() - started).toBeLessThan(1_500);
  });

  async function serve(
    read: (username: string, actorUri: string) => Promise<unknown>,
    headers = {},
    method = 'GET',
    env = {}
  ) {
    const server = http.createServer();
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', () => resolve()));
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const page = createProfilePage({ baseUrl: origin, env, read });
    server.on('request', async (req: IncomingMessage, res: ServerResponse) => {
      applyContentIsolationHeaders(req, res);
      if (!page || !(await page(req, res))) {
        res.statusCode = 404;
        res.end('gateway');
      }
    });
    try {
      const response = await fetch(`${origin}/alice`, { method, headers: { accept: 'text/html', ...headers } });
      return { status: response.status, headers: response.headers, body: await response.text(), origin };
    } finally {
      await new Promise(resolve => server.close(resolve));
    }
  }
  const alice = async (_username: string, id: string) => ({ ...actor(), id });

  test('is served without scripts, caching between people, or a search listing', async () => {
    const { status, headers, body } = await serve(alice);
    expect(status).toBe(200);
    expect(headers.get('content-type')).toBe('text/html; charset=utf-8');
    expect(headers.get('content-security-policy')).toContain("default-src 'none'");
    expect(headers.get('vary')).toBe('Accept');
    expect(headers.get('cache-control')).toContain('private');
    expect(headers.get('x-robots-tag')).toBe('noindex');
    expect(mastodonFindsLinkBack(body, MASTODON)).toBe(true);
    const head = await serve(alice, {}, 'HEAD');
    expect([head.status, head.body]).toEqual([200, '']);
  });

  test('leaves unknown, private, deleted and unreadable accounts, and data requests, to the gateway', async () => {
    for (const read of [
      async () => null,
      async (_: string, id: string) => ({ id, type: 'Tombstone' }),
      async () => ({ ...actor(), id: 'https://pods.example/someone-else' }),
      async () => {
        throw new Error('forbidden');
      }
    ]) {
      expect((await serve(read)).body).toBe('gateway');
    }
    expect((await serve(alice, { accept: 'application/activity+json' })).body).toBe('gateway');
    expect((await serve(alice, {}, 'GET', { APDM_PROFILE_PAGE: 'false' })).body).toBe('gateway');
  });
});
