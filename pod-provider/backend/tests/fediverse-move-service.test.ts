jest.mock('@semapps/activitypub', () => ({
  ActivitiesHandlerMixin: {}
}));
// The trust evaluator only needs the dataset name (first path segment).
jest.mock('@semapps/ldp', () => ({
  getDatasetFromUri: (uri: string) => new URL(uri).pathname.split('/')[1]
}));

const { FediverseMoveService: serviceDefinition } = require('../services/fediverse-move.service.mts');
const { PENDING_FOLLOW_MAX_AGE_MS } = require('../utils/fediverse-move.mts');
const { answerPendingFollowQuery } = require('./support/pending-follow-query');

const BASE = 'https://pod.example';
const ALICE = `${BASE}/alice`;
const BOB = `${BASE}/bob`;
const OLD = 'https://old.example/users/carol';
const NEW = 'https://new.example/users/carol';
const AS = 'https://www.w3.org/ns/activitystreams#';

/** Moleculer call parameters and the JSON-LD activities and actors the fakes pass around. */
type Doc = Record<string, any>;

/** An RDF triple of an ldp.resource.patch call. */
interface PatchTriple {
  subject: { value: string };
  predicate: { value: string };
  object: { value: string };
}

/** What the fake triplestore and outbox of createCtx answer. */
interface FakeQueries {
  failPost?: (params: Doc) => unknown;
  storedMoves?: unknown[];
  lastMove?: unknown[];
  pendingFollow?: unknown;
  outboxFollows?: unknown[];
  follow?: unknown[];
  block?: unknown[] | Error;
  trustSources?: Doc[];
  unreadableSources?: string[];
}

interface CtxOptions {
  webId?: string;
  actors?: Record<string, Doc>;
  following?: Record<string, string[]>;
  queries?: FakeQueries;
  rateLimit?: Record<string, boolean>;
}

const remoteActor = (id: string, extra: Doc = {}) => ({
  id,
  type: 'Person',
  inbox: `${id}/inbox`,
  outbox: `${id}/outbox`,
  ...extra
});

const localActor = (id: string, extra: Doc = {}) => ({
  id,
  type: 'Person',
  inbox: `${id}/inbox`,
  outbox: `${id}/outbox`,
  followers: `${id}/followers`,
  following: `${id}/following`,
  blocked: `${id}/blocked`,
  ...extra
});

function createService({ settings = {}, remoteDocs = {} }: { settings?: Doc; remoteDocs?: Record<string, any> } = {}) {
  const service = {
    name: 'fediverse-move',
    settings: { ...serviceDefinition.settings, baseUrl: BASE, ...settings },
    logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn(), debug: jest.fn() },
    broker: { call: jest.fn() },
    ...serviceDefinition.methods
  };
  serviceDefinition.created.call(service);
  // Network is never touched: remote documents come from this map; a value
  // that is an Error is thrown instead.
  service.safeFetchJson = jest.fn(async (ctx, url) => {
    if (!(url in remoteDocs)) throw Object.assign(new Error('not found'), { status: 404 });
    const doc = typeof remoteDocs[url] === 'function' ? remoteDocs[url]() : remoteDocs[url];
    if (doc instanceof Error) throw doc;
    return doc;
  });
  return service;
}

const unavailable = () => Object.assign(new Error('remote server answered 503'), { status: 503 });

/**
 * Fake broker for one pod provider: local actors, follows, outbox records and
 * patched actor triples. Returns { ctx, calls, posted, patches }.
 */
function createCtx({ webId = ALICE, actors = {}, following = {}, queries = {}, rateLimit = {} }: CtxOptions = {}) {
  const posted: Doc[] = [];
  const patches: Doc[] = [];
  const removed: Doc[] = [];
  const call = jest.fn(async (action: string, params: Doc = {}) => {
    switch (action) {
      case 'auth.account.findByWebId': {
        const actor = actors[params.webId];
        return actor ? { username: new URL(params.webId).pathname.slice(1), webId: params.webId } : null;
      }
      case 'activitypub.actor.get':
        return actors[params.actorUri] || false;
      case 'ldp.resource.patch':
        patches.push(params);
        return undefined;
      case 'activitypub.outbox.post': {
        const failure = queries.failPost && queries.failPost(params);
        if (failure) throw failure instanceof Error ? failure : new Error('outbox unavailable');
        const activity = { ...params, id: `${params.actor}/activities/${posted.length + 1}` };
        posted.push(activity);
        return activity;
      }
      case 'activitypub.follow.isFollowing':
        return Boolean(following[params.follower]?.includes(params.following));
      case 'triplestore.query':
        if (params.query.includes('as:target')) return queries.storedMoves || [];
        if (params.query.includes('as:Move')) return queries.lastMove || [];
        if (params.query.includes('as:Follow') && params.query.includes('FILTER NOT EXISTS')) {
          // Pending Follow lookup: earlier outbox Follows plus the ones posted here (just now).
          if (queries.pendingFollow instanceof Error) throw queries.pendingFollow;
          const sent = posted
            .filter(a => a.type === 'Follow')
            .map(a => ({ id: a.id, outbox: a.collectionUri, object: a.object }));
          return answerPendingFollowQuery(params.query, [...(queries.outboxFollows || []), ...sent]);
        }
        if (params.query.includes('as:Follow')) return queries.follow || [];
        if (params.query.includes('?block')) {
          if (queries.block instanceof Error) throw queries.block;
          return queries.block || [];
        }
        if (params.query.includes('TrustSource'))
          return (queries.trustSources || []).map(ts => ({ resource: { value: ts['@id'] } }));
        return [];
      case 'ldp.resource.get':
        if ((queries.unreadableSources || []).includes(params.resourceUri)) throw new Error('resource read failed');
        return (queries.trustSources || []).find(ts => ts['@id'] === params.resourceUri) || null;
      case 'activitypub.collection.remove':
      case 'ldp.resource.delete':
        removed.push({ action, ...params });
        return undefined;
      case 'rate-limiter.check':
        return { allowed: !rateLimit[params.bucket], remaining: 0, resetAt: Date.now() + 60000 };
      case 'signature.generateSignatureHeaders':
        return {};
      default:
        throw new Error(`unexpected call ${action}`);
    }
  });
  return { ctx: { meta: { webId }, params: {}, call }, posted, patches, removed, call };
}

const patchedValues = (patches: Doc[], kind: string, predicate: string) =>
  patches.flatMap(patch =>
    ((patch[kind] || []) as PatchTriple[])
      .filter(t => t.predicate.value === predicate)
      .map(t => ({ subject: t.subject.value, object: t.object.value }))
  );

const runAction = (service: object, name: string, ctx: ReturnType<typeof createCtx>['ctx'], params: Doc) =>
  serviceDefinition.actions[name].handler.call(service, { ...ctx, params });

describe('fediverse-move: alias setting', () => {
  test('adds a resolved https ActivityPub actor to alsoKnownAs and announces an Update', async () => {
    const service = createService({ remoteDocs: { [OLD]: remoteActor(OLD) } });
    const { ctx, patches, posted } = createCtx({ actors: { [ALICE]: localActor(ALICE) } });

    const result = await runAction(service, 'addAlias', ctx, { alias: OLD });

    expect(result).toEqual({ aliases: [OLD], added: true });
    expect(patchedValues(patches, 'triplesToAdd', `${AS}alsoKnownAs`)).toEqual([{ subject: ALICE, object: OLD }]);
    expect(posted).toHaveLength(1);
    expect(posted[0]).toMatchObject({ type: 'Update', actor: ALICE, object: ALICE });
  });

  test('resolves an @user@host handle through WebFinger', async () => {
    const webfingerUrl = `https://old.example/.well-known/webfinger?resource=${encodeURIComponent(
      'acct:carol@old.example'
    )}`;
    const service = createService({
      remoteDocs: {
        [webfingerUrl]: { links: [{ rel: 'self', type: 'application/activity+json', href: OLD }] },
        [OLD]: remoteActor(OLD)
      }
    });
    const { ctx, patches } = createCtx({ actors: { [ALICE]: localActor(ALICE) } });

    await runAction(service, 'addAlias', ctx, { alias: '@carol@old.example' });

    expect(service.safeFetchJson.mock.calls.map((c: unknown[]) => c[1])).toEqual([webfingerUrl, OLD]);
    expect(patchedValues(patches, 'triplesToAdd', `${AS}alsoKnownAs`)).toEqual([{ subject: ALICE, object: OLD }]);
  });

  test.each([
    ['a plain-http URI', 'http://old.example/users/carol', {}],
    ['a document that is not an actor', OLD, { [OLD]: { id: OLD, type: 'Note' } }],
    ['an actor whose id differs from its URI', OLD, { [OLD]: remoteActor('https://elsewhere.example/x') }],
    ['an unreachable account', OLD, {}],
    ['an unknown handle', '@nobody@old.example', {}]
  ])('rejects %s', async (_label, alias, remoteDocs) => {
    const service = createService({ remoteDocs });
    const { ctx, patches } = createCtx({ actors: { [ALICE]: localActor(ALICE) } });

    await expect(runAction(service, 'addAlias', ctx, { alias })).rejects.toMatchObject({
      code: 422,
      type: 'ALIAS_NOT_RESOLVABLE'
    });
    expect(patches).toHaveLength(0);
  });

  test('rejects the account itself, is idempotent, and caps the number of aliases', async () => {
    const service = createService({ remoteDocs: { [OLD]: remoteActor(OLD) } });

    const self = createCtx({ actors: { [ALICE]: localActor(ALICE) } });
    await expect(runAction(service, 'addAlias', self.ctx, { alias: ALICE })).rejects.toMatchObject({
      type: 'ALIAS_IS_SELF'
    });

    const existing = createCtx({ actors: { [ALICE]: localActor(ALICE, { alsoKnownAs: [OLD] }) } });
    await expect(runAction(service, 'addAlias', existing.ctx, { alias: OLD })).resolves.toEqual({
      aliases: [OLD],
      added: false
    });
    expect(existing.patches).toHaveLength(0);

    const many = Array.from({ length: 10 }, (_, i) => `https://x${i}.example/u`);
    const full = createCtx({ actors: { [ALICE]: localActor(ALICE, { alsoKnownAs: many }) } });
    await expect(runAction(service, 'addAlias', full.ctx, { alias: OLD })).rejects.toMatchObject({
      type: 'TOO_MANY_ALIASES'
    });
  });

  test('requires an authenticated pod owner', async () => {
    const service = createService();
    const { ctx } = createCtx({ webId: 'anon', actors: {} });
    await expect(runAction(service, 'addAlias', ctx, { alias: OLD })).rejects.toMatchObject({ code: 401 });
  });

  test('removes an alias', async () => {
    const service = createService();
    const { ctx, patches } = createCtx({ actors: { [ALICE]: localActor(ALICE, { alsoKnownAs: [OLD] }) } });

    await expect(runAction(service, 'removeAlias', ctx, { alias: OLD })).resolves.toEqual({
      aliases: [],
      removed: true
    });
    expect(patchedValues(patches, 'triplesToRemove', `${AS}alsoKnownAs`)).toEqual([{ subject: ALICE, object: OLD }]);
  });
});

describe('fediverse-move: inbound Move', () => {
  const move = { id: `${OLD}#moves/1`, type: 'Move', actor: OLD, object: OLD, target: NEW };

  const setup = ({
    targetAliases = [OLD],
    following = { [BOB]: [OLD] },
    followRows
  }: { targetAliases?: string[]; following?: Record<string, string[]>; followRows?: unknown[] } = {}) => {
    const service = createService({ remoteDocs: { [NEW]: remoteActor(NEW, { alsoKnownAs: targetAliases }) } });
    const broker = createCtx({
      webId: 'system',
      actors: { [BOB]: localActor(BOB) },
      following,
      queries: { follow: followRows || [{ follow: { value: `${BOB}/activities/follow-old` } }] }
    });
    return { service, ...broker };
  };

  test('follows the target and undoes the old follow when the target aliases the moved actor', async () => {
    const { service, ctx, posted } = setup();

    const result = await service.handleInboundMove(ctx, move, BOB);

    expect(result).toEqual({ status: 'migrated', followed: true });
    expect(service.safeFetchJson).toHaveBeenCalledWith(ctx, NEW, expect.objectContaining({ signAs: BOB }));
    expect(posted.map(a => a.type)).toEqual(['Follow', 'Undo']);
    expect(posted[0]).toMatchObject({ actor: BOB, object: NEW, to: NEW });
    expect(posted[1]).toMatchObject({
      actor: BOB,
      to: OLD,
      object: { id: `${BOB}/activities/follow-old`, type: 'Follow', actor: BOB, object: OLD }
    });
  });

  test('ignores a Move whose target does not list the moved actor in alsoKnownAs', async () => {
    const { service, ctx, posted } = setup({ targetAliases: ['https://someone-else.example/u'] });
    await expect(service.handleInboundMove(ctx, move, BOB)).resolves.toEqual({
      status: 'ignored',
      reason: 'target_missing_alias'
    });
    expect(posted).toHaveLength(0);
  });

  test('ignores a Move whose actor is not the moved object, without fetching anything', async () => {
    const { service, ctx, posted } = setup();
    const forged = { ...move, actor: 'https://attacker.example/u' };
    await expect(service.handleInboundMove(ctx, forged, BOB)).resolves.toMatchObject({
      status: 'ignored',
      reason: 'actor_is_not_object'
    });
    expect(service.safeFetchJson).not.toHaveBeenCalled();
    expect(posted).toHaveLength(0);
  });

  test('ignores a Move when the target cannot be fetched', async () => {
    const service = createService({ remoteDocs: {} });
    const { ctx, posted } = createCtx({
      webId: 'system',
      actors: { [BOB]: localActor(BOB) },
      following: { [BOB]: [OLD] }
    });
    await expect(service.handleInboundMove(ctx, move, BOB)).resolves.toEqual({
      status: 'ignored',
      reason: 'target_unreachable'
    });
    expect(posted).toHaveLength(0);
  });

  test('is idempotent when the same Move is delivered twice, including concurrently', async () => {
    const { service, ctx, posted } = setup();

    const [first, second] = await Promise.all([
      service.handleInboundMove(ctx, move, BOB),
      service.handleInboundMove(ctx, move, BOB)
    ]);
    const third = await service.handleInboundMove(ctx, move, BOB);

    expect(first).toEqual({ status: 'migrated', followed: true });
    expect(second).toEqual({ status: 'duplicate' });
    expect(third).toEqual({ status: 'duplicate' });
    expect(posted.map(a => a.type)).toEqual(['Follow', 'Undo']);
    expect(service.safeFetchJson).toHaveBeenCalledTimes(1);
  });

  test('does nothing for a recipient that does not follow the moved actor', async () => {
    const { service, ctx, posted } = setup({ following: {} });
    await expect(service.handleInboundMove(ctx, move, BOB)).resolves.toEqual({ status: 'not_following' });
    expect(posted).toHaveLength(0);
  });

  test('does not re-follow a target that is already followed, but still undoes the old follow', async () => {
    const { service, ctx, posted } = setup({ following: { [BOB]: [OLD, NEW] } });
    await expect(service.handleInboundMove(ctx, move, BOB)).resolves.toEqual({ status: 'migrated', followed: false });
    expect(posted.map(a => a.type)).toEqual(['Undo']);
  });

  test('keeps the old follow when the recipient blocks the target', async () => {
    const service = createService({ remoteDocs: { [NEW]: remoteActor(NEW, { alsoKnownAs: [OLD] }) } });
    const { ctx, posted } = createCtx({
      webId: 'system',
      actors: { [BOB]: localActor(BOB) },
      following: { [BOB]: [OLD] },
      queries: { block: [{ block: { value: `${BOB}/activities/block` } }] }
    });
    await expect(service.handleInboundMove(ctx, move, BOB)).resolves.toEqual({
      status: 'target_blocked',
      reason: 'blocked_actor'
    });
    expect(posted).toHaveLength(0);
  });

  test.each([
    ['bl:blocked', { 'bl:blocked': `${BOB}/blocked` }],
    ['the full blocked IRI', { 'https://purl.archive.org/socialweb/blocked#blocked': `${BOB}/blocked` }]
  ])('reads the blocked collection from %s', async (_label, extra) => {
    const service = createService({ remoteDocs: { [NEW]: remoteActor(NEW, { alsoKnownAs: [OLD] }) } });
    const recipient = { ...localActor(BOB), blocked: undefined, ...extra };
    const { ctx, posted, call } = createCtx({
      webId: 'system',
      actors: { [BOB]: recipient },
      following: { [BOB]: [OLD] },
      queries: { block: [{ block: { value: `${BOB}/activities/block` } }] }
    });
    await expect(service.handleInboundMove(ctx, move, BOB)).resolves.toMatchObject({ status: 'target_blocked' });
    expect(posted).toHaveLength(0);
    const blockQuery = call.mock.calls.find(
      ([action, params]) => action === 'triplestore.query' && params!.query.includes('?block')
    );
    expect(blockQuery![1]!.query).toContain(`<${BOB}/blocked>`);
  });

  test('fails closed when the blocked collection is unknown', async () => {
    const service = createService({ remoteDocs: { [NEW]: remoteActor(NEW, { alsoKnownAs: [OLD] }) } });
    const { ctx, posted } = createCtx({
      webId: 'system',
      actors: { [BOB]: { ...localActor(BOB), blocked: undefined } },
      following: { [BOB]: [OLD] }
    });
    await expect(service.handleInboundMove(ctx, move, BOB)).resolves.toEqual({ status: 'block_check_failed' });
    expect(posted).toHaveLength(0);
  });

  test('fails closed and retries later when the block lookup fails', async () => {
    jest.useFakeTimers();
    try {
      const service = createService({ remoteDocs: { [NEW]: remoteActor(NEW, { alsoKnownAs: [OLD] }) } });
      const { ctx, posted } = createCtx({
        webId: 'system',
        actors: { [BOB]: localActor(BOB) },
        following: { [BOB]: [OLD] },
        queries: { block: new Error('triplestore down') }
      });
      const result = await service.handleInboundMove(ctx, move, BOB);
      expect(result).toMatchObject({ status: 'block_check_failed', retryInMs: expect.any(Number) });
      expect(posted).toHaveLength(0);
      expect(service.pendingRetries.size).toBe(1);
      serviceDefinition.stopped.call(service);
    } finally {
      jest.useRealTimers();
    }
  });

  test('does not follow a target on a domain the recipient blocked', async () => {
    const service = createService({ remoteDocs: { [NEW]: remoteActor(NEW, { alsoKnownAs: [OLD] }) } });
    const { ctx, posted } = createCtx({
      webId: 'system',
      actors: { [BOB]: localActor(BOB) },
      following: { [BOB]: [OLD] },
      queries: {
        trustSources: [
          {
            '@id': `${BASE}/bob/data/ts1`,
            source: 'new.example',
            sourceType: 'domain-blocklist',
            enabled: true,
            weight: 1,
            scopes: ['label:actor', 'filter:actor']
          }
        ]
      }
    });
    await expect(service.handleInboundMove(ctx, move, BOB)).resolves.toEqual({
      status: 'target_blocked',
      reason: 'blocked_domain'
    });
    expect(posted).toHaveLength(0);
  });

  test('fails closed and retries later when a domain block cannot be read', async () => {
    jest.useFakeTimers();
    try {
      const service = createService({ remoteDocs: { [NEW]: remoteActor(NEW, { alsoKnownAs: [OLD] }) } });
      const unreadable = `${BASE}/bob/data/ts2`;
      const { ctx, posted } = createCtx({
        webId: 'system',
        actors: { [BOB]: localActor(BOB) },
        following: { [BOB]: [OLD] },
        queries: {
          trustSources: [
            {
              '@id': `${BASE}/bob/data/ts1`,
              source: 'elsewhere.example',
              sourceType: 'domain-blocklist',
              enabled: true,
              weight: 1,
              scopes: ['label:actor', 'filter:actor']
            },
            { '@id': unreadable }
          ],
          unreadableSources: [unreadable]
        }
      });
      const result = await service.handleInboundMove(ctx, move, BOB);
      expect(result).toMatchObject({ status: 'block_check_failed', retryInMs: expect.any(Number) });
      expect(posted).toHaveLength(0);
      expect(service.pendingRetries.size).toBe(1);
      expect(service.processedMoves.get(`${BOB}\n${OLD}`)).toBeUndefined();
      serviceDefinition.stopped.call(service);
    } finally {
      jest.useRealTimers();
    }
  });

  test('retries a migration whose Undo failed transiently, without sending a second Follow', async () => {
    jest.useFakeTimers();
    try {
      const service = createService({ remoteDocs: { [NEW]: remoteActor(NEW, { alsoKnownAs: [OLD] }) } });
      let undoFailures = 1;
      const { ctx, posted } = createCtx({
        webId: 'system',
        actors: { [BOB]: localActor(BOB) },
        following: { [BOB]: [OLD] },
        queries: {
          follow: [{ follow: { value: `${BOB}/activities/follow-old` } }],
          failPost: params => {
            if (params.type !== 'Undo' || undoFailures === 0) return null;
            undoFailures -= 1;
            return Object.assign(new Error('Service unavailable'), { code: 503 });
          }
        }
      });

      const first = await service.handleInboundMove(ctx, move, BOB);
      expect(first).toMatchObject({ status: 'error', reason: 'migration_failed', retryInMs: expect.any(Number) });
      expect(posted.map(a => a.type)).toEqual(['Follow']);
      expect(service.pendingRetries.size).toBe(1);
      expect(service.processedMoves.get(`${BOB}\n${OLD}`)).toBeUndefined();

      // The retry finds the pending Follow, sends only the Undo, and completes once.
      service.broker.call = ctx.call;
      jest.advanceTimersByTime(service.settings.inboundRetry.maxDelayMs + 1);
      for (let i = 0; i < 50 && posted.length < 2; i += 1) await Promise.resolve();
      expect(service.pendingRetries.size).toBe(0);
      expect(posted.map(a => a.type)).toEqual(['Follow', 'Undo']);
      expect(posted[1]).toMatchObject({ actor: BOB, to: OLD, object: { id: `${BOB}/activities/follow-old` } });
      for (let i = 0; i < 20; i += 1) await Promise.resolve();
      expect(service.processedMoves.get(`${BOB}\n${OLD}`)).toMatchObject({ targetUri: NEW, status: 'migrated' });
      await expect(service.handleInboundMove(ctx, move, BOB)).resolves.toEqual({ status: 'duplicate' });
      expect(posted.map(a => a.type)).toEqual(['Follow', 'Undo']);
    } finally {
      jest.useRealTimers();
    }
  });

  test('follows the target again when its earlier Follow was accepted and later dropped by reconciliation', async () => {
    // Bob followed NEW before; the follow was accepted, then removed from the
    // following collection by internal-followers-sync-api.unfollow (no Undo stored).
    const earlier = {
      outbox: `${BOB}/outbox`,
      object: NEW,
      published: new Date(Date.now() - 60 * 60 * 1000).toISOString()
    };
    for (const history of [
      [{ ...earlier, id: `${BOB}/activities/follow-new-accepted`, answered: 'Accept' }],
      [
        {
          ...earlier,
          id: `${BOB}/activities/follow-new-old`,
          published: new Date(Date.now() - PENDING_FOLLOW_MAX_AGE_MS - 60000).toISOString()
        }
      ]
    ]) {
      const service = createService({ remoteDocs: { [NEW]: remoteActor(NEW, { alsoKnownAs: [OLD] }) } });
      const { ctx, posted } = createCtx({
        webId: 'system',
        actors: { [BOB]: localActor(BOB) },
        following: { [BOB]: [OLD] },
        queries: { follow: [{ follow: { value: `${BOB}/activities/follow-old` } }], outboxFollows: history }
      });
      await expect(service.handleInboundMove(ctx, move, BOB)).resolves.toEqual({ status: 'migrated', followed: true });
      expect(posted.map(a => a.type)).toEqual(['Follow', 'Undo']);
      expect(posted[0]).toMatchObject({ actor: BOB, object: NEW });
    }
  });

  test('a recent unanswered Follow of the target is not sent again', async () => {
    const service = createService({ remoteDocs: { [NEW]: remoteActor(NEW, { alsoKnownAs: [OLD] }) } });
    const { ctx, posted } = createCtx({
      webId: 'system',
      actors: { [BOB]: localActor(BOB) },
      following: { [BOB]: [OLD] },
      queries: {
        follow: [{ follow: { value: `${BOB}/activities/follow-old` } }],
        outboxFollows: [
          {
            id: `${BOB}/activities/follow-new`,
            outbox: `${BOB}/outbox`,
            object: NEW,
            published: new Date(Date.now() - 60 * 60 * 1000).toISOString()
          }
        ]
      }
    });
    await expect(service.handleInboundMove(ctx, move, BOB)).resolves.toEqual({ status: 'migrated', followed: false });
    expect(posted.map(a => a.type)).toEqual(['Undo']);
  });

  test('the pending-Follow window covers the whole inbound Move retry schedule', () => {
    const service = createService();
    const { baseDelayMs, maxDelayMs, maxAttempts } = service.settings.inboundRetry;
    let longest = 0;
    for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
      longest += Math.min(maxDelayMs, baseDelayMs * 2 ** attempt);
    }
    expect(longest).toBeLessThan(PENDING_FOLLOW_MAX_AGE_MS);
  });

  test('retries when the relationship lookup fails transiently, and queues it when a job queue is configured', async () => {
    const service = createService({ remoteDocs: { [NEW]: remoteActor(NEW, { alsoKnownAs: [OLD] }) } });
    service.createJob = jest.fn(async () => ({}));
    const { ctx, posted, call } = createCtx({
      webId: 'system',
      actors: { [BOB]: localActor(BOB) },
      following: { [BOB]: [OLD] },
      queries: { pendingFollow: Object.assign(new Error('Problem with SPARQL-request'), { code: 500 }) }
    });
    const result = await service.handleInboundMove(ctx, move, BOB);
    expect(result).toMatchObject({ status: 'error', reason: 'migration_failed', retryInMs: expect.any(Number) });
    // A failed lookup is not read as "no Follow yet": nothing is sent.
    expect(posted).toHaveLength(0);
    expect(service.createJob).toHaveBeenCalledWith(
      'fediverseMoveRetry',
      'retry',
      expect.objectContaining({ recipientUri: BOB, attempt: 1, move: expect.objectContaining({ object: OLD }) }),
      expect.objectContaining({ delay: result.retryInMs })
    );
    expect(call).toHaveBeenCalledWith('triplestore.query', expect.objectContaining({ dataset: 'bob' }));
  });

  test('logs a permanent migration failure without retrying', async () => {
    const service = createService({ remoteDocs: { [NEW]: remoteActor(NEW, { alsoKnownAs: [OLD] }) } });
    const { ctx, posted } = createCtx({
      webId: 'system',
      actors: { [BOB]: localActor(BOB) },
      following: { [BOB]: [OLD] },
      queries: {
        failPost: params =>
          params.type === 'Follow' ? Object.assign(new Error('invalid activity'), { code: 400 }) : null
      }
    });
    const result = await service.handleInboundMove(ctx, move, BOB);
    expect(result).toEqual({ status: 'error', reason: 'migration_failed' });
    expect(posted).toHaveLength(0);
    expect(service.pendingRetries.size).toBe(0);
    expect(service.logger.warn).toHaveBeenCalledWith(
      '[fediverse-move] could not migrate a follow',
      expect.objectContaining({ recipientUri: BOB, transient: false })
    );
  });

  test('applies only one Move per moved account, even to different targets', async () => {
    const OTHER = 'https://other.example/users/carol';
    const service = createService({
      remoteDocs: {
        [NEW]: remoteActor(NEW, { alsoKnownAs: [OLD] }),
        [OTHER]: remoteActor(OTHER, { alsoKnownAs: [OLD] })
      }
    });
    const { ctx, posted } = createCtx({
      webId: 'system',
      actors: { [BOB]: localActor(BOB) },
      following: { [BOB]: [OLD] },
      queries: { follow: [{ follow: { value: `${BOB}/activities/follow-old` } }] }
    });

    const [first, second] = await Promise.all([
      service.handleInboundMove(ctx, move, BOB),
      service.handleInboundMove(ctx, { ...move, id: `${OLD}#moves/2`, target: OTHER }, BOB)
    ]);

    expect(first).toEqual({ status: 'migrated', followed: true });
    expect(second).toEqual({ status: 'ignored', reason: 'already_moved' });
    expect(posted.filter(a => a.type === 'Follow').map(a => a.object)).toEqual([NEW]);
  });

  test('rate-limits definitive verification fetches per (moved actor, target)', async () => {
    const service = createService({
      settings: { inboundRateLimit: { windowMs: 60000, max: 2 }, failedVerificationTtlMs: 0 },
      remoteDocs: { [NEW]: remoteActor(NEW, { alsoKnownAs: [] }) }
    });
    const { ctx } = createCtx({ webId: 'system', actors: { [BOB]: localActor(BOB) }, following: { [BOB]: [OLD] } });

    await service.handleInboundMove(ctx, move, BOB);
    await service.handleInboundMove(ctx, move, BOB);
    const third = await service.handleInboundMove(ctx, move, BOB);

    expect(third).toMatchObject({ status: 'ignored', reason: 'rate_limited' });
    expect(service.safeFetchJson).toHaveBeenCalledTimes(2);
    serviceDefinition.stopped.call(service);

    // Another target of the same moved actor has its own budget.
    const OTHER = 'https://other.example/users/carol';
    service.safeFetchJson.mockResolvedValueOnce(remoteActor(OTHER, { alsoKnownAs: [OLD] }));
    const elsewhere = await service.handleInboundMove(ctx, { ...move, target: OTHER }, BOB);
    expect(elsewhere).toEqual({ status: 'migrated', followed: true });
  });

  test('reuses a failed verification for other recipients and does not count transient failures', async () => {
    jest.useFakeTimers();
    try {
      const CAROL = `${BASE}/carol`;
      let calls = 0;
      const service = createService({
        settings: { inboundRateLimit: { windowMs: 60000, max: 1 } },
        remoteDocs: {
          [NEW]: () => {
            calls += 1;
            return calls === 1 ? unavailable() : remoteActor(NEW, { alsoKnownAs: [OLD] });
          }
        }
      });
      const { ctx, posted } = createCtx({
        webId: 'system',
        actors: { [BOB]: localActor(BOB), [CAROL]: localActor(CAROL) },
        following: { [BOB]: [OLD], [CAROL]: [OLD] }
      });

      const forBob = await service.handleInboundMove(ctx, move, BOB);
      const forCarol = await service.handleInboundMove(ctx, move, CAROL);
      expect(forBob).toMatchObject({ status: 'ignored', reason: 'target_unreachable', retryInMs: expect.any(Number) });
      expect(forCarol).toMatchObject({
        status: 'ignored',
        reason: 'target_unreachable',
        retryInMs: expect.any(Number)
      });
      // One fetch for both recipients, and it did not use up the limit of 1.
      expect(service.safeFetchJson).toHaveBeenCalledTimes(1);
      expect(service.pendingRetries.size).toBe(2);
      expect(posted).toHaveLength(0);

      // The cached failure expires, the delayed retries run and both recipients migrate.
      service.broker.call = ctx.call;
      jest.advanceTimersByTime(service.settings.inboundRetry.maxDelayMs + 1);
      await jest.runAllTimersAsync?.();
      for (let i = 0; i < 20 && posted.length < 4; i += 1) await Promise.resolve();
      expect(service.pendingRetries.size).toBe(0);
      expect(service.safeFetchJson).toHaveBeenCalledTimes(2);
      expect(
        posted
          .filter(a => a.type === 'Follow')
          .map(a => a.actor)
          .sort()
      ).toEqual([BOB, CAROL].sort());
    } finally {
      jest.useRealTimers();
    }
  });

  test('queues retries when a job queue is configured, and gives up after the last attempt', async () => {
    const service = createService({ remoteDocs: { [NEW]: unavailable() } });
    service.createJob = jest.fn(async () => ({}));
    const { ctx } = createCtx({ webId: 'system', actors: { [BOB]: localActor(BOB) }, following: { [BOB]: [OLD] } });

    const result = await service.handleInboundMove(ctx, move, BOB);
    expect(result).toMatchObject({ status: 'ignored', reason: 'target_unreachable', retryInMs: expect.any(Number) });
    expect(service.createJob).toHaveBeenCalledWith(
      'fediverseMoveRetry',
      'retry',
      expect.objectContaining({
        recipientUri: BOB,
        attempt: 1,
        move: expect.objectContaining({ object: OLD, target: NEW })
      }),
      expect.objectContaining({ delay: result.retryInMs, jobId: expect.stringMatching(/^fediverse-move:[0-9a-f]+:1$/) })
    );

    const last = service.settings.inboundRetry.maxAttempts;
    service.verifiedTargets.delete(`${OLD}\n${NEW}`);
    const final = await service.handleInboundMove(ctx, move, BOB, { attempt: last });
    expect(final).toEqual({ status: 'ignored', reason: 'target_unreachable' });
    expect(service.createJob).toHaveBeenCalledTimes(1);
  });

  test('retry delays grow exponentially with jitter and are capped', () => {
    const service = createService();
    const { baseDelayMs, maxDelayMs } = service.settings.inboundRetry;
    for (let attempt = 0; attempt < 10; attempt += 1) {
      const ceiling = Math.min(maxDelayMs, baseDelayMs * 2 ** attempt);
      const delay = service.retryDelayMs(attempt);
      expect(delay).toBeGreaterThanOrEqual(ceiling / 2);
      expect(delay).toBeLessThanOrEqual(ceiling);
    }
  });

  test('the activity handler matches Move and never throws', async () => {
    const { service } = setup();
    await expect(serviceDefinition.activities.move.match.call(service, move)).resolves.toEqual({
      match: true,
      dereferencedActivity: move
    });
    await expect(
      serviceDefinition.activities.move.match.call(service, { ...move, type: 'Follow' })
    ).resolves.toMatchObject({ match: false });

    const failing = { call: jest.fn(async () => Promise.reject(new Error('down'))), meta: {} };
    await expect(serviceDefinition.activities.move.onReceive.call(service, failing, move, BOB)).resolves.toMatchObject({
      status: 'error'
    });
  });
});

describe('fediverse-move: outbound Move', () => {
  const setup = ({
    actor = localActor(ALICE),
    lastMove,
    targetAliases = [ALICE],
    failPost
  }: { actor?: Doc; lastMove?: string; targetAliases?: string[]; failPost?: FakeQueries['failPost'] } = {}) => {
    const service = createService({ remoteDocs: { [NEW]: remoteActor(NEW, { alsoKnownAs: targetAliases }) } });
    const broker = createCtx({
      actors: { [ALICE]: actor },
      queries: { lastMove: lastMove ? [{ published: { value: lastMove } }] : [], failPost }
    });
    return { service, ...broker };
  };

  test('sets movedTo, sends Move to followers and an actor Update', async () => {
    const { service, ctx, posted, patches } = setup();

    const result = await runAction(service, 'moveTo', ctx, { target: NEW });

    expect(result).toEqual({ movedTo: NEW, moveActivity: `${ALICE}/activities/1` });
    expect(patchedValues(patches, 'triplesToAdd', `${AS}movedTo`)).toEqual([{ subject: ALICE, object: NEW }]);
    expect(posted[0]).toMatchObject({
      type: 'Move',
      actor: ALICE,
      object: ALICE,
      target: NEW,
      to: `${ALICE}/followers`
    });
    expect(posted[1]).toMatchObject({ type: 'Update', actor: ALICE, object: ALICE });
  });

  test('refuses when the target does not list this account in alsoKnownAs', async () => {
    const { service, ctx, posted, patches } = setup({ targetAliases: [] });
    await expect(runAction(service, 'moveTo', ctx, { target: NEW })).rejects.toMatchObject({
      code: 422,
      type: 'TARGET_MISSING_ALIAS'
    });
    expect(posted).toHaveLength(0);
    expect(patches).toHaveLength(0);
  });

  test('enforces the 30-day cooldown since the last Move', async () => {
    const lastMove = new Date(Date.now() - 2 * 24 * 60 * 60 * 1000).toISOString();
    const { service, ctx, posted } = setup({ lastMove });
    await expect(runAction(service, 'moveTo', ctx, { target: NEW })).rejects.toMatchObject({
      code: 429,
      type: 'MOVE_COOLDOWN'
    });
    expect(service.safeFetchJson).not.toHaveBeenCalled();
    expect(posted).toHaveLength(0);
  });

  test('allows a new move once the cooldown has passed', async () => {
    const lastMove = new Date(Date.now() - 31 * 24 * 60 * 60 * 1000).toISOString();
    const { service, ctx } = setup({ lastMove });
    await expect(runAction(service, 'moveTo', ctx, { target: NEW })).resolves.toMatchObject({ movedTo: NEW });
  });

  test('refuses while movedTo is set, until the move is cancelled', async () => {
    const moved = localActor(ALICE, { movedTo: NEW });
    const { service, ctx, patches } = setup({ actor: moved });

    await expect(runAction(service, 'moveTo', ctx, { target: NEW })).rejects.toMatchObject({
      code: 409,
      type: 'ALREADY_MOVED'
    });

    await expect(runAction(service, 'cancelMove', ctx, {})).resolves.toEqual({ movedTo: null, cancelled: true });
    expect(patchedValues(patches, 'triplesToRemove', `${AS}movedTo`)).toEqual([{ subject: ALICE, object: NEW }]);
  });

  test('refuses to move to itself', async () => {
    const { service, ctx } = setup();
    await expect(runAction(service, 'moveTo', ctx, { target: ALICE })).rejects.toMatchObject({
      type: 'TARGET_IS_SELF'
    });
  });

  test('rolls movedTo back and removes a stored Move when the Move cannot be posted', async () => {
    const storedMove = `${ALICE}/activities/move-1`;
    const service = createService({ remoteDocs: { [NEW]: remoteActor(NEW, { alsoKnownAs: [ALICE] }) } });
    const { ctx, patches, removed } = createCtx({
      actors: { [ALICE]: localActor(ALICE) },
      queries: {
        failPost: params => params.type === 'Move',
        storedMoves: [{ move: { value: storedMove }, published: { value: new Date().toISOString() } }]
      }
    });
    await expect(runAction(service, 'moveTo', ctx, { target: NEW })).rejects.toMatchObject({
      code: 502,
      type: 'MOVE_FAILED',
      message: expect.not.stringContaining('outbox unavailable')
    });
    expect(patchedValues(patches, 'triplesToAdd', `${AS}movedTo`)).toEqual([{ subject: ALICE, object: NEW }]);
    expect(patchedValues(patches, 'triplesToRemove', `${AS}movedTo`)).toEqual([{ subject: ALICE, object: NEW }]);
    expect(removed).toEqual([
      expect.objectContaining({
        action: 'activitypub.collection.remove',
        collectionUri: `${ALICE}/outbox`,
        itemUri: storedMove
      }),
      expect.objectContaining({ action: 'ldp.resource.delete', resourceUri: storedMove })
    ]);
  });

  test('keeps movedTo when the Move post times out, since it may still go out', async () => {
    const timeout = Object.assign(new Error('Request timed out'), {
      name: 'RequestTimeoutError',
      code: 504,
      type: 'REQUEST_TIMEOUT'
    });
    const { service, ctx, patches } = setup({ failPost: params => (params.type === 'Move' ? timeout : null) });
    await expect(runAction(service, 'moveTo', ctx, { target: NEW })).rejects.toMatchObject({
      code: 504,
      type: 'MOVE_PENDING'
    });
    expect(patchedValues(patches, 'triplesToRemove', `${AS}movedTo`)).toEqual([]);
  });

  test('refuses a second, different move while one is in flight, and shares an identical one', async () => {
    const { service, ctx } = setup();
    const first = runAction(service, 'moveTo', ctx, { target: NEW });
    const same = runAction(service, 'moveTo', ctx, { target: NEW });
    await expect(runAction(service, 'moveTo', ctx, { target: 'https://other.example/users/x' })).rejects.toMatchObject({
      code: 409,
      type: 'MOVE_IN_PROGRESS'
    });
    await expect(runAction(service, 'cancelMove', ctx, {})).rejects.toMatchObject({ code: 409 });
    await expect(first).resolves.toMatchObject({ movedTo: NEW });
    await expect(same).resolves.toMatchObject({ movedTo: NEW });
  });

  test('is rate limited per user', async () => {
    const service = createService({ remoteDocs: { [NEW]: remoteActor(NEW, { alsoKnownAs: [ALICE] }) } });
    const { ctx, posted } = createCtx({ actors: { [ALICE]: localActor(ALICE) }, rateLimit: { fediverse_move: true } });
    await expect(runAction(service, 'moveTo', ctx, { target: NEW })).rejects.toMatchObject({
      code: 429,
      type: 'RATE_LIMITED'
    });
    expect(posted).toHaveLength(0);
    expect(service.safeFetchJson).not.toHaveBeenCalled();
  });

  test('status reports aliases, movedTo and the next allowed move', async () => {
    // A move a day ago is still inside the 30-day cooldown, whatever today's date is.
    const lastMove = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
    const { service, ctx } = setup({ actor: localActor(ALICE, { alsoKnownAs: OLD }), lastMove });
    await expect(runAction(service, 'getStatus', ctx, {})).resolves.toEqual({
      actorUri: ALICE,
      aliases: [OLD],
      movedTo: null,
      lastMoveAt: lastMove,
      nextMoveAllowedAt: expect.any(String)
    });
  });
});

describe('fediverse-move: safe fetch guard', () => {
  test('refuses non-https and IP-literal targets before any request', async () => {
    const service = createService();
    await expect(service.assertFetchable('http://old.example/users/carol')).rejects.toThrow(/https/);
    for (const url of [
      'https://127.0.0.1/users/carol',
      'https://10.1.2.3/users/carol',
      'https://8.8.8.8/users/carol',
      'https://[::1]/users/carol',
      'https://[::ffff:127.0.0.1]/users/carol'
    ]) {
      await expect(service.assertFetchable(url)).rejects.toMatchObject({ code: 'UNSAFE_TARGET', reason: 'ip_literal' });
    }
  });
});

describe('fediverse-move: client errors', () => {
  test.each([
    ['an unreachable account', OLD, {}, 'target_unreachable'],
    ['a plain-http URI', 'http://old.example/users/carol', {}, 'invalid_target'],
    ['an IP address', 'https://10.0.0.1/users/carol', {}, 'invalid_target'],
    ['garbage', 'not an account', {}, 'invalid_target'],
    ['a document that is not an actor', OLD, { [OLD]: { id: OLD, type: 'Note' } }, 'not_an_actor']
  ])('maps %s to a generic reason without upstream text', async (_label, alias, remoteDocs, reason) => {
    const service = createService({ remoteDocs });
    if (alias.includes('10.0.0.1')) {
      service.safeFetchJson.mockImplementation((ctx: unknown, url: string) => service.assertFetchable(url));
    }
    const { ctx } = createCtx({ actors: { [ALICE]: localActor(ALICE) } });
    const error = await runAction(service, 'addAlias', ctx, { alias }).catch((e: unknown) => e);
    expect(error).toMatchObject({ code: 422, type: 'ALIAS_NOT_RESOLVABLE', data: { reason } });
    expect(error.message).not.toMatch(/not found|answered|10\.0\.0\.1|old\.example/);
  });

  test('a host resolving to a private address reads as unreachable, not as invalid', async () => {
    const service = createService();
    service.safeFetchJson.mockRejectedValue(
      Object.assign(new Error('target resolves to private network address'), {
        code: 'UNSAFE_TARGET',
        reason: 'private_address'
      })
    );
    const { ctx } = createCtx({ actors: { [ALICE]: localActor(ALICE) } });
    await expect(runAction(service, 'addAlias', ctx, { alias: OLD })).rejects.toMatchObject({
      data: { reason: 'target_unreachable' }
    });
  });

  test('alias changes are rate limited per user', async () => {
    const service = createService({ remoteDocs: { [OLD]: remoteActor(OLD) } });
    const { ctx, patches } = createCtx({
      actors: { [ALICE]: localActor(ALICE) },
      rateLimit: { fediverse_move_alias: true }
    });
    await expect(runAction(service, 'addAlias', ctx, { alias: OLD })).rejects.toMatchObject({ code: 429 });
    await expect(runAction(service, 'removeAlias', ctx, { alias: OLD })).rejects.toMatchObject({ code: 429 });
    expect(patches).toHaveLength(0);
  });
});
