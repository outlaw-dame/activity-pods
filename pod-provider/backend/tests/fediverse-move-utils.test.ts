const {
  MOVE_COOLDOWN_MS,
  normalizeHttpIri,
  isActorDocument,
  extractAliases,
  extractMovedTo,
  parseAccountHandle,
  extractActivityPubHref,
  validateInboundMove,
  verifyTargetAliases,
  evaluateMoveCooldown,
  blockedCollectionOf,
  isTransientError,
  isTransientLocalError,
  isRequestTimeout,
  PENDING_FOLLOW_MAX_AGE_MS,
  buildMoveLookupQuery,
  buildFollowLookupQuery
}: typeof import('../utils/fediverse-move.mts') = require('../utils/fediverse-move.mts');
import type { InboundMoveCheck, TargetAliasCheck } from '../utils/fediverse-move.mts';

const OLD = 'https://old.example/users/alice';
const NEW = 'https://new.example/users/alice';

/** The reason a check refused, or undefined when it passed. */
const reasonOf = (check: InboundMoveCheck | TargetAliasCheck) => (check.ok ? undefined : check.reason);

const actor = (id: string, extra: Record<string, unknown> = {}) => ({
  id,
  type: 'Person',
  inbox: `${id}/inbox`,
  outbox: `${id}/outbox`,
  ...extra
});

describe('fediverse-move utils', () => {
  test('normalizeHttpIri accepts https actor URIs and rejects unsafe ones', () => {
    expect(normalizeHttpIri(OLD)).toBe(OLD);
    expect(normalizeHttpIri({ id: OLD })).toBe(OLD);
    expect(normalizeHttpIri('http://old.example/users/alice')).toBeNull();
    expect(normalizeHttpIri('http://localhost:3000/alice', { allowHttp: true })).toBe('http://localhost:3000/alice');
    expect(normalizeHttpIri('https://user:pass@old.example/a')).toBeNull();
    expect(normalizeHttpIri('https://old.example/a> . } DROP')).toBeNull();
    expect(normalizeHttpIri('javascript:alert(1)')).toBeNull();
    expect(normalizeHttpIri('')).toBeNull();
    expect(normalizeHttpIri(`https://old.example/${'a'.repeat(3000)}`)).toBeNull();
  });

  test('extractAliases reads compact, prefixed, full-IRI and node-reference forms', () => {
    expect(extractAliases({ alsoKnownAs: OLD })).toEqual([OLD]);
    expect(extractAliases({ alsoKnownAs: [OLD, { id: NEW }, OLD] })).toEqual([OLD, NEW]);
    expect(extractAliases({ 'as:alsoKnownAs': { '@id': OLD } })).toEqual([OLD]);
    expect(extractAliases({ 'https://www.w3.org/ns/activitystreams#alsoKnownAs': [OLD] })).toEqual([OLD]);
    expect(extractAliases(null)).toEqual([]);
  });

  test('extractMovedTo reads movedTo in its compact and expanded forms', () => {
    expect(extractMovedTo({ movedTo: NEW })).toBe(NEW);
    expect(extractMovedTo({ 'as:movedTo': { id: NEW } })).toBe(NEW);
    expect(extractMovedTo({ 'https://w3id.org/fep/7628#movedTo': NEW })).toBe(NEW);
    expect(extractMovedTo({})).toBeNull();
  });

  test('parseAccountHandle accepts Mastodon address forms', () => {
    expect(parseAccountHandle('@alice@Old.Example')).toEqual({
      username: 'alice',
      domain: 'old.example',
      acct: 'alice@old.example'
    });
    expect(parseAccountHandle('alice@old.example')!.acct).toBe('alice@old.example');
    expect(parseAccountHandle('acct:alice@old.example')!.acct).toBe('alice@old.example');
    expect(parseAccountHandle('alice')).toBeNull();
    expect(parseAccountHandle('alice@')).toBeNull();
    expect(parseAccountHandle('a l@old.example')).toBeNull();
    expect(parseAccountHandle('alice@-bad-.example')).toBeNull();
    expect(parseAccountHandle('https://old.example/users/alice')).toBeNull();
  });

  test('extractActivityPubHref picks the ActivityPub self link only', () => {
    expect(
      extractActivityPubHref({
        links: [
          { rel: 'http://webfinger.net/rel/profile-page', type: 'text/html', href: 'https://old.example/@alice' },
          { rel: 'self', type: 'application/activity+json', href: OLD }
        ]
      })
    ).toBe(OLD);
    expect(
      extractActivityPubHref({
        links: [
          { rel: 'self', type: 'application/ld+json; profile="https://www.w3.org/ns/activitystreams"', href: OLD }
        ]
      })
    ).toBe(OLD);
    expect(extractActivityPubHref({ links: [{ rel: 'self', type: 'text/html', href: OLD }] })).toBeNull();
    expect(extractActivityPubHref(null)).toBeNull();
  });

  test('isActorDocument requires an actor type, an id and an inbox', () => {
    expect(isActorDocument(actor(NEW))).toBe(true);
    expect(isActorDocument({ ...actor(NEW), type: 'Note' })).toBe(false);
    expect(isActorDocument({ id: NEW, type: 'Person' })).toBe(false);
    expect(isActorDocument({ ...actor(NEW), type: ['as:Service'] })).toBe(true);
  });

  test('validateInboundMove requires actor === object and a distinct target', () => {
    expect(validateInboundMove({ type: 'Move', actor: OLD, object: OLD, target: NEW })).toEqual({
      ok: true,
      actorUri: OLD,
      objectUri: OLD,
      targetUri: NEW
    });
    expect(validateInboundMove({ type: 'Move', actor: OLD, object: { id: OLD }, target: { id: NEW } }).ok).toBe(true);
    expect(reasonOf(validateInboundMove({ type: 'Move', actor: NEW, object: OLD, target: NEW }))).toBe(
      'actor_is_not_object'
    );
    expect(reasonOf(validateInboundMove({ type: 'Move', actor: OLD, object: OLD, target: OLD }))).toBe(
      'target_is_object'
    );
    expect(reasonOf(validateInboundMove({ type: 'Move', actor: OLD, object: OLD }))).toBe('missing_fields');
    expect(reasonOf(validateInboundMove({ type: 'Follow', actor: OLD, object: OLD, target: NEW }))).toBe('not_move');
  });

  test('verifyTargetAliases requires the target to alias the moved actor', () => {
    expect(verifyTargetAliases(actor(NEW, { alsoKnownAs: [OLD] }), NEW, OLD)).toEqual({ ok: true });
    expect(reasonOf(verifyTargetAliases(actor(NEW, { alsoKnownAs: [] }), NEW, OLD))).toBe('target_missing_alias');
    expect(reasonOf(verifyTargetAliases(actor(NEW), NEW, OLD))).toBe('target_missing_alias');
    expect(reasonOf(verifyTargetAliases(actor('https://evil.example/x', { alsoKnownAs: [OLD] }), NEW, OLD))).toBe(
      'target_id_mismatch'
    );
    expect(reasonOf(verifyTargetAliases({ id: NEW, type: 'Note', alsoKnownAs: [OLD] }, NEW, OLD))).toBe(
      'target_not_actor'
    );
  });

  test('evaluateMoveCooldown enforces 30 days between moves', () => {
    const now = Date.parse('2026-12-04T00:00:00.000Z');
    expect(evaluateMoveCooldown(null, now)).toEqual({ allowed: true, retryAt: null });
    expect(evaluateMoveCooldown('not a date', now).allowed).toBe(true);

    const recent = new Date(now - 5 * 24 * 60 * 60 * 1000).toISOString();
    const result = evaluateMoveCooldown(recent, now);
    expect(result.allowed).toBe(false);
    expect(result.retryAt).toBe(new Date(Date.parse(recent) + MOVE_COOLDOWN_MS).toISOString());

    const old = new Date(now - MOVE_COOLDOWN_MS - 1).toISOString();
    expect(evaluateMoveCooldown(old, now).allowed).toBe(true);
  });

  test('SPARQL builders refuse IRIs that would break out of an IRI reference', () => {
    expect(() => buildFollowLookupQuery('https://a.example/outbox', 'https://b.example/x> . }')).toThrow();
    expect(buildFollowLookupQuery('https://a.example/outbox', OLD, { pendingOnly: true })).toContain(
      'FILTER NOT EXISTS'
    );
  });

  test('a pending Follow is recent, not undone, and has no Accept or Reject stored', () => {
    const now = Date.parse('2026-12-04T12:00:00.000Z');
    const query = buildFollowLookupQuery('https://a.example/outbox', OLD, { pendingOnly: true, now });
    expect(query).toContain(
      `FILTER(?published >= "${new Date(now - PENDING_FOLLOW_MAX_AGE_MS).toISOString()}"^^xsd:dateTime)`
    );
    expect(query).toContain('?undo a as:Undo');
    expect(query).toContain('VALUES ?answerType { as:Accept as:Reject }');
    expect(PENDING_FOLLOW_MAX_AGE_MS).toBe(24 * 60 * 60 * 1000);
    // The plain lookup (the Follow an Undo refers to) is unchanged.
    expect(buildFollowLookupQuery('https://a.example/outbox', OLD)).not.toContain('xsd:dateTime');
  });

  test('blockedCollectionOf uses the same fallbacks as the blocked collection service', () => {
    expect(blockedCollectionOf({ blocked: 'https://p.example/a/blocked' })).toBe('https://p.example/a/blocked');
    expect(blockedCollectionOf({ 'bl:blocked': { id: 'https://p.example/a/blocked' } })).toBe(
      'https://p.example/a/blocked'
    );
    expect(
      blockedCollectionOf({ 'https://purl.archive.org/socialweb/blocked#blocked': 'https://p.example/a/blocked' })
    ).toBe('https://p.example/a/blocked');
    expect(blockedCollectionOf({})).toBeNull();
  });

  test('isTransientError separates retryable failures from refusals', () => {
    expect(isTransientError({ status: 503 })).toBe(true);
    expect(isTransientError({ status: 429 })).toBe(true);
    expect(isTransientError({ status: 404 })).toBe(false);
    expect(isTransientError({ code: 'EAI_AGAIN', message: 'getaddrinfo EAI_AGAIN x' })).toBe(true);
    expect(isTransientError({ code: 'ENOTFOUND', message: 'getaddrinfo ENOTFOUND x' })).toBe(false);
    expect(isTransientError({ type: 'request-timeout', message: 'network timeout at: https://x' })).toBe(true);
    // "private network address" must not read as a network error.
    expect(isTransientError({ code: 'UNSAFE_TARGET', message: 'target resolves to private network address' })).toBe(
      false
    );
    const moleculerTimeout = { name: 'RequestTimeoutError', code: 504, type: 'REQUEST_TIMEOUT' };
    expect(isRequestTimeout(moleculerTimeout)).toBe(true);
    expect(isRequestTimeout({ status: 504 })).toBe(false);
  });

  test('isTransientLocalError retries broker and triplestore outages, not refusals', () => {
    const { Errors } = require('moleculer');
    expect(isTransientLocalError(new Errors.RequestTimeoutError('outbox.post', 'node-1'))).toBe(true);
    expect(isTransientLocalError(new Errors.ServiceNotAvailableError({ action: 'triplestore.query' }))).toBe(true);
    expect(isTransientLocalError(new Errors.ServiceNotFoundError({ action: 'triplestore.query' }))).toBe(true);
    expect(isTransientLocalError(new Errors.MoleculerError('Problem with SPARQL-request', 500))).toBe(true);
    const unreachable = Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNREFUSED' } });
    expect(isTransientLocalError(unreachable)).toBe(true);
    expect(isTransientLocalError(new Errors.MoleculerError('No local account', 404, 'ACCOUNT_NOT_FOUND'))).toBe(false);
    expect(isTransientLocalError(new Errors.MoleculerError('SPARQL injection', 400, 'SPARQL_INJECTION'))).toBe(false);
    expect(isTransientLocalError(new Errors.ValidationError('bad params'))).toBe(false);
    expect(isTransientLocalError(new Error('something broke'))).toBe(false);
  });

  test('buildMoveLookupQuery selects Moves of one actor to one target', () => {
    const query = buildMoveLookupQuery('https://a.example/outbox', OLD, NEW);
    expect(query).toContain(`as:target <${NEW}>`);
    expect(query).toContain(`as:actor <${OLD}>`);
  });
});
