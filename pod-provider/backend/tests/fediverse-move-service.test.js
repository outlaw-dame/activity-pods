jest.mock('@semapps/activitypub', () => ({
  ActivitiesHandlerMixin: {}
}));

const serviceDefinition = require('../services/fediverse-move.service');

const BASE = 'https://pod.example';
const ALICE = `${BASE}/alice`;
const BOB = `${BASE}/bob`;
const OLD = 'https://old.example/users/carol';
const NEW = 'https://new.example/users/carol';
const AS = 'https://www.w3.org/ns/activitystreams#';

const remoteActor = (id, extra = {}) => ({
  id,
  type: 'Person',
  inbox: `${id}/inbox`,
  outbox: `${id}/outbox`,
  ...extra
});

const localActor = (id, extra = {}) => ({
  id,
  type: 'Person',
  inbox: `${id}/inbox`,
  outbox: `${id}/outbox`,
  followers: `${id}/followers`,
  following: `${id}/following`,
  blocked: `${id}/blocked`,
  ...extra
});

function createService({ settings = {}, remoteDocs = {} } = {}) {
  const service = {
    name: 'fediverse-move',
    settings: { ...serviceDefinition.settings, baseUrl: BASE, ...settings },
    logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn(), debug: jest.fn() },
    broker: { call: jest.fn() },
    ...serviceDefinition.methods
  };
  serviceDefinition.created.call(service);
  // Network is never touched: remote documents come from this map.
  service.safeFetchJson = jest.fn(async (ctx, url) => {
    if (!(url in remoteDocs)) throw Object.assign(new Error('not found'), { status: 404 });
    return remoteDocs[url];
  });
  return service;
}

/**
 * Fake broker for one pod provider: local actors, follows, outbox records and
 * patched actor triples. Returns { ctx, calls, posted, patches }.
 */
function createCtx({ webId = ALICE, actors = {}, following = {}, queries = {} } = {}) {
  const posted = [];
  const patches = [];
  const call = jest.fn(async (action, params = {}) => {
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
        if (queries.failPost && queries.failPost(params)) throw new Error('outbox unavailable');
        const activity = { ...params, id: `${params.actor}/activities/${posted.length + 1}` };
        posted.push(activity);
        return activity;
      }
      case 'activitypub.follow.isFollowing':
        return Boolean(following[params.follower]?.includes(params.following));
      case 'triplestore.query':
        if (params.query.includes('as:Move')) return queries.lastMove || [];
        if (params.query.includes('as:Follow')) return queries.follow || [];
        if (params.query.includes('?block')) return queries.block || [];
        return [];
      case 'signature.generateSignatureHeaders':
        return {};
      default:
        throw new Error(`unexpected call ${action}`);
    }
  });
  return { ctx: { meta: { webId }, params: {}, call }, posted, patches };
}

const patchedValues = (patches, kind, predicate) =>
  patches.flatMap(patch =>
    (patch[kind] || [])
      .filter(t => t.predicate.value === predicate)
      .map(t => ({ subject: t.subject.value, object: t.object.value }))
  );

const runAction = (service, name, ctx, params) =>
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

    expect(service.safeFetchJson.mock.calls.map(c => c[1])).toEqual([webfingerUrl, OLD]);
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

  const setup = ({ targetAliases = [OLD], following = { [BOB]: [OLD] }, followRows } = {}) => {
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
    expect(second).toEqual(first);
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
    await expect(service.handleInboundMove(ctx, move, BOB)).resolves.toEqual({ status: 'target_blocked' });
    expect(posted).toHaveLength(0);
  });

  test('rate-limits verification attempts per moved actor', async () => {
    const service = createService({
      settings: { inboundRateLimit: { windowMs: 60000, max: 2 } },
      remoteDocs: { [NEW]: remoteActor(NEW, { alsoKnownAs: [] }) }
    });
    const { ctx } = createCtx({ webId: 'system', actors: { [BOB]: localActor(BOB) }, following: { [BOB]: [OLD] } });

    await service.handleInboundMove(ctx, move, BOB);
    await service.handleInboundMove(ctx, move, BOB);
    const third = await service.handleInboundMove(ctx, move, BOB);

    expect(third).toEqual({ status: 'ignored', reason: 'rate_limited' });
    expect(service.safeFetchJson).toHaveBeenCalledTimes(2);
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
    await expect(serviceDefinition.activities.move.onReceive.call(service, failing, move, BOB)).resolves.toEqual({
      status: 'error'
    });
  });
});

describe('fediverse-move: outbound Move', () => {
  const setup = ({ actor = localActor(ALICE), lastMove, targetAliases = [ALICE], failPost } = {}) => {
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

  test('rolls movedTo back when the Move cannot be posted', async () => {
    const { service, ctx, patches } = setup({ failPost: params => params.type === 'Move' });
    await expect(runAction(service, 'moveTo', ctx, { target: NEW })).rejects.toThrow('outbox unavailable');
    expect(patchedValues(patches, 'triplesToAdd', `${AS}movedTo`)).toEqual([{ subject: ALICE, object: NEW }]);
    expect(patchedValues(patches, 'triplesToRemove', `${AS}movedTo`)).toEqual([{ subject: ALICE, object: NEW }]);
  });

  test('status reports aliases, movedTo and the next allowed move', async () => {
    const lastMove = '2026-12-01T00:00:00.000Z';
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
  test('refuses non-https and private-network targets before any request', async () => {
    const service = createService();
    await expect(service.assertFetchable('http://old.example/users/carol')).rejects.toThrow(/https/);
    await expect(service.assertFetchable('https://127.0.0.1/users/carol')).rejects.toThrow(/private/);
    await expect(service.assertFetchable('https://10.1.2.3/users/carol')).rejects.toThrow(/private/);
  });
});
