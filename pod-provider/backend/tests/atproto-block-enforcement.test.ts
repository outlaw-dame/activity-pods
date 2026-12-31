// ATProto blocks at the Pod: the mutual block check (sidecar + Settings), records for Settings entries, the
// sidecar's notices, and the strictly mutual link check between an ActivityPub actor and an ATProto account.
jest.mock('@semapps/ldp', () => ({
  getDatasetFromUri: (uri: string) => new URL(uri).pathname.split('/')[1],
  getWebIdFromUri: (uri: string) => {
    const url = new URL(uri);
    return `${url.origin}/${url.pathname.split('/')[1]}`;
  }
}));

const {
  AtprotoBlockEnforcementService: serviceDefinition
} = require('../services/atproto-block-enforcement.service.mts');
const { INVALIDATE_EVENT, splitAtprotoRecipients } = require('../lib/atproto-block-enforcement.mts');

interface Relationship {
  blocking: boolean;
  blockedBy: boolean;
}

interface SidecarState {
  relationships?: Record<string, Record<string, Relationship>>;
  identities?: Record<string, unknown>;
}

interface SidecarRequestInit {
  method: string;
  headers: Record<string, string>;
  body?: string;
}

interface SidecarRequest {
  method: string;
  path: string;
  // Parsed JSON request bodies.
  body: any;
  query: Record<string, string>;
}

type FakeResponse = ReturnType<typeof jsonResponse>;

interface Sidecar {
  relationships: Record<string, Record<string, Relationship>>;
  identities: Record<string, unknown>;
  down: boolean;
  requests: SidecarRequest[];
  fetch: jest.Mock<Promise<FakeResponse>, [url: string, init: SidecarRequestInit]>;
}

interface CtxOptions {
  settings?: Record<string, Set<string>>;
  actors?: Record<string, unknown>;
  queryError?: Error | null;
}

type BroadcastArgs = [event: string, payload: { ownerUri: string }];

const ALICE = 'https://pod.example/alice';
const BOB = 'https://pod.example/bob';
const MALLORY_DID = 'did:plc:mallory';
const ZED_DID = 'did:plc:zed';
const MALLORY_ACTOR = 'https://social.example/users/mallory';

function jsonResponse(status: number, body: unknown) {
  return {
    ok: status >= 200 && status < 300,
    status,
    text: async () => JSON.stringify(body)
  };
}

/**
 * A model of the sidecar: relationships per owner, records written, identities (DID -> alsoKnownAs).
 */
function createSidecar(state: SidecarState = {}) {
  // fetch is attached just below.
  const sidecar = {
    relationships: state.relationships || {},
    identities: state.identities || {},
    down: false,
    requests: []
  } as unknown as Sidecar;
  sidecar.fetch = jest.fn(async (url, init) => {
    const { pathname, searchParams } = new URL(url);
    const body = init.body ? JSON.parse(init.body) : null;
    sidecar.requests.push({ method: init.method, path: pathname, body, query: Object.fromEntries(searchParams) });
    if (sidecar.down) throw new Error('connect ECONNREFUSED');
    if (init.headers.Authorization !== 'Bearer internal-token') return jsonResponse(401, {});
    switch (pathname) {
      case '/api/internal/atproto/blocks/relationships': {
        const forOwner = sidecar.relationships[body.canonicalAccountId];
        if (!forOwner) return jsonResponse(404, { error: 'AccountNotFound', message: 'no binding' });
        const relationships: Record<string, Relationship> = {};
        for (const did of body.dids) relationships[did] = forOwner[did] || { blocking: false, blockedBy: false };
        return jsonResponse(200, { did: 'did:plc:alice', relationships });
      }
      case '/api/internal/atproto/blocks':
        if (init.method === 'GET') return jsonResponse(200, { did: 'did:plc:alice', blocks: [], removed: [] });
        return jsonResponse(200, { created: true, subjectDid: body.subject, uri: `at://did:plc:alice/x/1`, rkey: '1' });
      case '/api/internal/atproto/blocks/remove':
        return jsonResponse(200, { deleted: 1, subjectDid: body.subject });
      case '/api/internal/atproto/identity/describe': {
        const identity = sidecar.identities[body.subject];
        if (!identity) return jsonResponse(404, { error: 'SubjectNotFound', message: 'unknown' });
        return jsonResponse(200, identity);
      }
      default:
        return jsonResponse(404, { error: 'NotFound' });
    }
  });
  return sidecar;
}

function createService(sidecar: Sidecar, overrides: Record<string, unknown> = {}) {
  const service = {
    name: serviceDefinition.name,
    settings: {
      ...serviceDefinition.settings,
      sidecarBaseUrl: 'http://fedify-sidecar:8080',
      token: 'internal-token',
      cacheTtlMs: 60000
    },
    logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn(), debug: jest.fn() },
    broker: { call: jest.fn(), broadcast: jest.fn() },
    ...serviceDefinition.methods,
    ...overrides
  };
  serviceDefinition.created.call(service);
  service.fetchImpl = sidecar.fetch;
  return service;
}

/** settings: ownerUri -> Set of DIDs listed as ATProto blocks in Settings. actors: URI -> actor document. */
function createCtx({ settings = {}, actors = {}, queryError = null }: CtxOptions = {}) {
  const ctx = {
    meta: {} as Record<string, unknown>,
    asks: 0,
    broadcast: jest.fn<Promise<undefined>, BroadcastArgs>(async () => undefined),
    call: jest.fn(async (action, params) => {
      if (action === 'blocked-list-members.among') return { lists: 0, blocked: [], settled: true };
      if (action === 'triplestore.query') {
        if (queryError) throw queryError;
        ctx.asks += 1;
        const [, ownerBase] = /STRSTARTS\(STR\(\?entry\), "([^"]+)data\/"\)/u.exec(params.query)!;
        const owner = ownerBase!.replace(/\/$/u, '');
        const did = /STR\(\?subject\) = "([^"]+)"/u.exec(params.query)![1]!;
        return (settings[owner] || new Set()).has(did);
      }
      if (action === 'activitypub.actor.get') return actors[params.actorUri] || false;
      // The resolver block enforcement uses for Settings subjects (https only, SSRF-checked).
      if (action === 'activitypub.block-enforcement.resolveSubject') {
        if (params.subject === 'mallory@social.example') return { actorUri: MALLORY_ACTOR, verified: true };
        return /^https:\/\//u.test(params.subject) ? { actorUri: params.subject, verified: true } : null;
      }
      if (action === 'user-settings-api.applyRepoBlockChange') return { created: 1, deleted: 0 };
      throw new Error(`unexpected call ${action}`);
    })
  };
  return ctx;
}

describe('ATProto block relationships', () => {
  const ORIGINAL = process.env.POD_BLOCK_ENFORCEMENT;
  afterEach(() => {
    if (ORIGINAL === undefined) delete process.env.POD_BLOCK_ENFORCEMENT;
    else process.env.POD_BLOCK_ENFORCEMENT = ORIGINAL;
  });

  test('mutual: a DID the owner blocks and a DID that blocks the owner are both filtered out', async () => {
    const sidecar = createSidecar({
      relationships: {
        [ALICE]: { [MALLORY_DID]: { blocking: false, blockedBy: true } },
        [BOB]: { [MALLORY_DID]: { blocking: true, blockedBy: false } }
      }
    });
    const service = createService(sidecar);
    const ctx = createCtx();

    expect(await service.relationshipOf(ctx, ALICE, MALLORY_DID)).toEqual({ blocking: false, blockedBy: true });
    expect(await service.relationshipOf(ctx, BOB, MALLORY_DID)).toEqual({ blocking: true, blockedBy: false });

    const result = await serviceDefinition.actions.filterRecipients.handler.call(service, {
      ...ctx,
      params: { did: MALLORY_DID, recipients: [ALICE, BOB, 'https://pod.example/carol'] }
    });
    expect(result).toEqual({ blocked: [ALICE, BOB], unknown: [] });
  });

  test('many accounts are checked a few at a time, never more than the sidecar can read', async () => {
    const dids = Array.from(
      { length: 40 },
      (_, index) => `did:plc:${'a'.repeat(22)}${String.fromCharCode(97 + (index % 26))}${index < 26 ? 'b' : 'c'}`
    );
    const service = createService(createSidecar({ relationships: { [ALICE]: {} } }));
    let running = 0;
    let most = 0;
    service.relationshipOf = async (_ctx: unknown, _owner: string, did: string) => {
      running += 1;
      most = Math.max(most, running);
      await new Promise(resolve => {
        setTimeout(resolve, 2);
      });
      running -= 1;
      return { blocking: did === dids[39], blockedBy: did === dids[0] };
    };
    const answers = await serviceDefinition.actions.relationships.handler.call(service, {
      ...createCtx(),
      params: { ownerUri: ALICE, dids: [...dids, dids[0]] }
    });
    expect(Object.keys(answers).sort()).toEqual([...dids].sort());
    expect(answers[dids[0]!]).toEqual({ blocking: false, blockedBy: true });
    expect(answers[dids[39]!]).toEqual({ blocking: true, blockedBy: false });
    expect(most).toBe(10);

    service.relationshipOf = async () => {
      throw new Error('not read');
    };
    await expect(
      serviceDefinition.actions.relationships.handler.call(service, {
        ...createCtx(),
        params: { ownerUri: ALICE, dids, complete: true }
      })
    ).rejects.toThrow('not read');
  });

  test('an ATProto entry in Settings blocks even when the sidecar knows no record', async () => {
    const sidecar = createSidecar({ relationships: { [ALICE]: {} } });
    const service = createService(sidecar);
    const ctx = createCtx({ settings: { [ALICE]: new Set([ZED_DID]) } });
    expect(await service.relationshipOf(ctx, ALICE, ZED_DID)).toEqual({ blocking: true, blockedBy: false });
  });

  test('an owner with no ATProto account is checked against Settings only', async () => {
    const service = createService(createSidecar());
    const ctx = createCtx();
    expect(await service.relationshipOf(ctx, ALICE, MALLORY_DID)).toEqual({ blocking: false, blockedBy: false });
    expect(service.logger.warn).not.toHaveBeenCalled();
  });

  test('answers are cached and dropped on every node when the owner changes', async () => {
    const sidecar = createSidecar({
      relationships: { [ALICE]: { [MALLORY_DID]: { blocking: false, blockedBy: true } } }
    });
    const service = createService(sidecar);
    const ctx = createCtx();
    await service.relationshipOf(ctx, ALICE, MALLORY_DID);
    await service.relationshipOf(ctx, ALICE, MALLORY_DID);
    expect(sidecar.fetch).toHaveBeenCalledTimes(1);

    serviceDefinition.events[INVALIDATE_EVENT].call(service, { params: { ownerUri: ALICE } });
    await service.relationshipOf(ctx, ALICE, MALLORY_DID);
    expect(sidecar.fetch).toHaveBeenCalledTimes(2);
  });

  test('when nothing can be checked the recipient is unknown and a warning is logged', async () => {
    const sidecar = createSidecar();
    sidecar.down = true;
    const service = createService(sidecar);
    const ctx = createCtx({ queryError: new Error('fuseki down') });
    const result = await serviceDefinition.actions.filterRecipients.handler.call(service, {
      ...ctx,
      params: { did: MALLORY_DID, recipients: [ALICE] }
    });
    expect(result).toEqual({ blocked: [], unknown: [ALICE] });
    expect(service.logger.warn).toHaveBeenCalledWith(
      '[atproto-block-enforcement] block check failed',
      expect.objectContaining({ ownerUri: ALICE, did: MALLORY_DID })
    );
  });

  test('a partial answer (sidecar down) still applies Settings but is not cached', async () => {
    const sidecar = createSidecar();
    sidecar.down = true;
    const service = createService(sidecar);
    const ctx = createCtx({ settings: { [ALICE]: new Set([ZED_DID]) } });
    expect(await service.relationshipOf(ctx, ALICE, ZED_DID)).toEqual({ blocking: true, blockedBy: false });
    await service.relationshipOf(ctx, ALICE, ZED_DID);
    expect(ctx.asks).toBe(2);
  });

  test('with the sidecar down, a recipient whose Settings say nothing is unknown, not clear', async () => {
    const sidecar = createSidecar();
    sidecar.down = true;
    const service = createService(sidecar);
    const ctx = createCtx({ settings: { [ALICE]: new Set([ZED_DID]) } });
    const filter = (did: string) =>
      serviceDefinition.actions.filterRecipients.handler.call(service, {
        ...ctx,
        params: { did, recipients: [ALICE] }
      });
    expect(await filter(ZED_DID)).toEqual({ blocked: [ALICE], unknown: [] });
    expect(await filter(MALLORY_DID)).toEqual({ blocked: [], unknown: [ALICE] });
  });

  test('splitAtprotoRecipients reports who could not be checked, and honours the off switch', async () => {
    const logger = { warn: jest.fn() };
    const failing = { call: jest.fn().mockRejectedValue(new Error('no service')) };
    expect(await splitAtprotoRecipients(failing, logger, { did: MALLORY_DID, recipients: [ALICE] })).toEqual({
      allowed: [],
      blocked: [],
      unknown: [ALICE]
    });
    expect(logger.warn).toHaveBeenCalled();

    const blocking = { call: jest.fn().mockResolvedValue({ blocked: [ALICE] }) };
    expect(await splitAtprotoRecipients(blocking, logger, { did: MALLORY_DID, recipients: [ALICE, BOB] })).toEqual({
      allowed: [BOB],
      blocked: [ALICE],
      unknown: []
    });

    process.env.POD_BLOCK_ENFORCEMENT = 'false';
    expect(await splitAtprotoRecipients(blocking, logger, { did: MALLORY_DID, recipients: [ALICE] })).toEqual({
      allowed: [ALICE],
      blocked: [],
      unknown: []
    });
  });
});

describe('ATProto block records for Settings entries', () => {
  const ORIGINAL = process.env.POD_BLOCK_ENFORCEMENT;
  afterEach(() => {
    if (ORIGINAL === undefined) delete process.env.POD_BLOCK_ENFORCEMENT;
    else process.env.POD_BLOCK_ENFORCEMENT = ORIGINAL;
  });

  test('blocking writes the record through the sidecar and drops cached answers', async () => {
    const sidecar = createSidecar();
    const service = createService(sidecar);
    const ctx = createCtx();
    const result = await service.blockFromSettingsEntry(ctx, {
      ownerUri: ALICE,
      subjectCanonicalId: '@Mallory.Example.com',
      subjectProtocol: 'atproto'
    });
    expect(sidecar.requests).toEqual([
      {
        method: 'POST',
        path: '/api/internal/atproto/blocks',
        body: { canonicalAccountId: ALICE, subject: 'mallory.example.com' },
        query: {}
      }
    ]);
    expect(result).toMatchObject({ written: true, subjectDid: 'mallory.example.com' });
    expect(ctx.broadcast).toHaveBeenCalledWith(INVALIDATE_EVENT, { ownerUri: ALICE });
  });

  test.each(['blockFromSettingsEntry', 'unblockFromSettingsEntry'])(
    '%s drops cached answers even when the sidecar write fails',
    async method => {
      const sidecar = createSidecar();
      sidecar.down = true;
      const service = createService(sidecar);
      const ctx = createCtx();
      service.relationCache.set(ALICE, new Map([[MALLORY_DID, { value: { blocking: false }, expiresAt: Infinity }]]));
      await expect(
        service[method](ctx, { ownerUri: ALICE, subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto' })
      ).rejects.toThrow();
      expect(service.relationCache.has(ALICE)).toBe(false);
      expect(ctx.broadcast).toHaveBeenCalledWith(INVALIDATE_EVENT, { ownerUri: ALICE });
    }
  );

  test('unblocking deletes the records', async () => {
    const sidecar = createSidecar();
    const service = createService(sidecar);
    const result = await service.unblockFromSettingsEntry(createCtx(), {
      ownerUri: ALICE,
      subjectCanonicalId: MALLORY_DID,
      subjectProtocol: 'atproto'
    });
    expect(sidecar.requests[0]).toMatchObject({
      path: '/api/internal/atproto/blocks/remove',
      body: { canonicalAccountId: ALICE, subject: MALLORY_DID }
    });
    expect(result).toEqual({ deleted: 1, subjectDid: MALLORY_DID });
  });

  test('ActivityPub entries and the off switch write nothing', async () => {
    const sidecar = createSidecar();
    const service = createService(sidecar);
    expect(
      await service.blockFromSettingsEntry(createCtx(), {
        ownerUri: ALICE,
        subjectCanonicalId: MALLORY_ACTOR,
        subjectProtocol: 'ap'
      })
    ).toEqual({ written: false, reason: 'not-atproto' });
    process.env.POD_BLOCK_ENFORCEMENT = 'false';
    expect(
      await service.blockFromSettingsEntry(createCtx(), {
        ownerUri: ALICE,
        subjectCanonicalId: MALLORY_DID,
        subjectProtocol: 'atproto'
      })
    ).toEqual({ written: false, reason: 'disabled' });
    expect(sidecar.fetch).not.toHaveBeenCalled();
  });
});

describe('one block, both accounts: the link check', () => {
  const linkedActor = { id: MALLORY_ACTOR, type: 'Person', alsoKnownAs: [`at://${MALLORY_DID}`] };
  const linkedIdentity = {
    did: MALLORY_DID,
    handle: 'mallory.example.com',
    alsoKnownAs: ['at://mallory.example.com', MALLORY_ACTOR]
  };

  test('links an ActivityPub actor and an ATProto account that name each other, both ways', async () => {
    const sidecar = createSidecar({ identities: { [MALLORY_DID]: linkedIdentity } });
    const service = createService(sidecar);
    const ctx = createCtx({ actors: { [MALLORY_ACTOR]: linkedActor } });

    expect(
      await service.findLinkedSubject(ctx, { subjectCanonicalId: 'mallory@social.example', subjectProtocol: 'ap' })
    ).toEqual({ protocol: 'atproto', subjectCanonicalId: MALLORY_DID, did: MALLORY_DID, actorUri: MALLORY_ACTOR });
    expect(
      await service.findLinkedSubject(ctx, { subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto' })
    ).toEqual({ protocol: 'ap', subjectCanonicalId: MALLORY_ACTOR, did: MALLORY_DID, actorUri: MALLORY_ACTOR });
  });

  test('a one-sided claim never links', async () => {
    // The actor claims the DID, but the DID document does not name the actor (someone else's DID).
    const notBack = createService(
      createSidecar({
        identities: { [MALLORY_DID]: { did: MALLORY_DID, handle: null, alsoKnownAs: ['at://x.example'] } }
      })
    );
    const ctx = createCtx({ actors: { [MALLORY_ACTOR]: linkedActor } });
    expect(await notBack.findLinkedSubject(ctx, { subjectCanonicalId: MALLORY_ACTOR, subjectProtocol: 'ap' })).toBe(
      null
    );

    // The DID document names the actor, but the actor does not claim the DID.
    const claimOnly = createService(createSidecar({ identities: { [MALLORY_DID]: linkedIdentity } }));
    const unclaimed = createCtx({ actors: { [MALLORY_ACTOR]: { id: MALLORY_ACTOR, alsoKnownAs: [] } } });
    expect(
      await claimOnly.findLinkedSubject(unclaimed, { subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto' })
    ).toBe(null);

    // An actor document served at the URL but naming another id does not count.
    const spoofed = createCtx({ actors: { [MALLORY_ACTOR]: { ...linkedActor, id: 'https://other.example/u/eve' } } });
    expect(
      await createService(createSidecar({ identities: { [MALLORY_DID]: linkedIdentity } })).findLinkedSubject(spoofed, {
        subjectCanonicalId: MALLORY_DID,
        subjectProtocol: 'atproto'
      })
    ).toBe(null);
  });

  test('the result is cached; fresh checks again', async () => {
    const sidecar = createSidecar({ identities: { [MALLORY_DID]: linkedIdentity } });
    const service = createService(sidecar);
    const ctx = createCtx({ actors: { [MALLORY_ACTOR]: linkedActor } });
    const params = { subjectCanonicalId: MALLORY_DID, subjectProtocol: 'atproto' };
    await service.findLinkedSubject(ctx, params);
    await service.findLinkedSubject(ctx, params);
    expect(sidecar.fetch).toHaveBeenCalledTimes(1);
    await service.findLinkedSubject(ctx, { ...params, fresh: true });
    expect(sidecar.fetch).toHaveBeenCalledTimes(2);
  });

  test('an ActivityPub subject resolves through the block-enforcement resolver, never upstream WebFinger', async () => {
    const service = createService(createSidecar({ identities: { [MALLORY_DID]: linkedIdentity } }));
    const ctx = createCtx({ actors: { [MALLORY_ACTOR]: linkedActor } });
    await service.findLinkedSubject(ctx, { subjectCanonicalId: 'mallory@social.example', subjectProtocol: 'ap' });
    expect(ctx.call).toHaveBeenCalledWith('activitypub.block-enforcement.resolveSubject', {
      subject: 'mallory@social.example'
    });
    expect(ctx.call.mock.calls.map(([action]) => action)).not.toContain('webfinger.getRemoteUri');
  });

  test('an actor already resolved for the entry (subjectActorUri) is used as is', async () => {
    const service = createService(createSidecar({ identities: { [MALLORY_DID]: linkedIdentity } }));
    const ctx = createCtx({ actors: { [MALLORY_ACTOR]: linkedActor } });
    const link = await service.findLinkedSubject(ctx, {
      subjectCanonicalId: 'mallory@social.example',
      subjectProtocol: 'ap',
      subjectActorUri: MALLORY_ACTOR
    });
    expect(link).toEqual({
      protocol: 'atproto',
      subjectCanonicalId: MALLORY_DID,
      did: MALLORY_DID,
      actorUri: MALLORY_ACTOR
    });
    expect(ctx.call.mock.calls.map(([action]) => action)).not.toContain('activitypub.block-enforcement.resolveSubject');
  });

  test('a subject the resolver refuses (not https, private address, unreachable) links nothing', async () => {
    const service = createService(createSidecar({ identities: { [MALLORY_DID]: linkedIdentity } }));
    const ctx = createCtx({ actors: { [MALLORY_ACTOR]: linkedActor } });
    ctx.call.mockImplementationOnce(async () => {
      throw new Error('only https urls without credentials are fetched');
    });
    expect(
      await service.findLinkedSubject(ctx, { subjectCanonicalId: 'http://10.0.0.1/actor', subjectProtocol: 'ap' })
    ).toBe(null);
    expect(ctx.call.mock.calls.map(([action]) => action)).not.toContain('activitypub.actor.get');
  });
});

describe('ATProto Settings entries made by an app', () => {
  test('a settings-only entry does not count as a block at the Pod (as on ActivityPub)', async () => {
    const service = createService(createSidecar({ relationships: { [ALICE]: {} } }));
    const ctx = createCtx();
    await service.settingsListsDid(ctx, ALICE, MALLORY_DID);
    const [, params] = ctx.call.mock.calls.find(([action]) => action === 'triplestore.query')!;
    expect(params.query).toMatch(/FILTER NOT EXISTS \{\s*\?entry apods:enforcement \?enforcement/u);
    expect(params.query).toContain('"settings-only"');
  });
});

describe('notices from the sidecar', () => {
  test('a block by one of our users in their repo updates their Settings; both sides drop cached answers', async () => {
    const service = createService(createSidecar());
    const ctx = createCtx();
    const result = await service.receiveNotification(ctx, {
      event: 'block.created',
      blockerDid: 'did:plc:alice',
      subjectDid: MALLORY_DID,
      rkey: '3k',
      blockerCanonicalAccountId: ALICE,
      subjectCanonicalAccountId: null
    });
    expect(result).toEqual({ ok: true, settings: { created: 1, deleted: 0 } });
    // The record key goes along: it tells a late echo of the Pod's own write from a later record.
    expect(ctx.call).toHaveBeenCalledWith('user-settings-api.applyRepoBlockChange', {
      webId: ALICE,
      did: MALLORY_DID,
      change: 'created',
      rkey: '3k'
    });
    expect(ctx.broadcast).toHaveBeenCalledWith(INVALIDATE_EVENT, { ownerUri: ALICE });
  });

  test('a network block of one of our users only drops cached answers', async () => {
    const service = createService(createSidecar());
    const ctx = createCtx();
    await service.receiveNotification(ctx, {
      event: 'block.deleted',
      blockerDid: MALLORY_DID,
      subjectDid: 'did:plc:alice',
      blockerCanonicalAccountId: null,
      subjectCanonicalAccountId: ALICE
    });
    expect(ctx.broadcast).toHaveBeenCalledWith(INVALIDATE_EVENT, { ownerUri: ALICE });
    expect(ctx.call).not.toHaveBeenCalledWith('user-settings-api.applyRepoBlockChange', expect.anything());
    expect(ctx.meta.$statusCode).toBe(202);
  });

  test.each([
    [
      'block.created',
      { blockerDid: 'did:plc:alice', subjectDid: MALLORY_DID },
      'user-settings-api.applyRepoBlockChange'
    ],
    [
      'block.deleted',
      { blockerDid: 'did:plc:alice', subjectDid: MALLORY_DID },
      'user-settings-api.applyRepoBlockChange'
    ],
    [
      'listblock.created',
      { subscriberDid: 'did:plc:alice', listUri: 'at://did:plc:lister/app.bsky.graph.list/3k' },
      'user-settings-api.applyRepoListBlockChange'
    ],
    [
      'listblock.deleted',
      { subscriberDid: 'did:plc:alice', listUri: 'at://did:plc:lister/app.bsky.graph.list/3k' },
      'user-settings-api.applyRepoListBlockChange'
    ]
  ])('%s: cached answers are dropped before and again after Settings changes', async (event, ids, action) => {
    const service = createService(createSidecar());
    const ctx = createCtx();
    await service.receiveNotification(ctx, {
      event,
      ...ids,
      blockerCanonicalAccountId: ALICE,
      subscriberCanonicalAccountId: ALICE
    });
    const settingsCall = ctx.call.mock.calls.findIndex(([name]) => name === action);
    expect(settingsCall).toBeGreaterThanOrEqual(0);
    const settingsOrder = ctx.call.mock.invocationCallOrder[settingsCall]!;
    const drops = ctx.broadcast.mock.calls
      .map((call, index): [BroadcastArgs, number] => [call, ctx.broadcast.mock.invocationCallOrder[index]!])
      .filter(([[name, params]]) => name === INVALIDATE_EVENT && params.ownerUri === ALICE)
      .map(([, order]) => order);
    expect(drops.some(order => order < settingsOrder)).toBe(true);
    expect(drops.some(order => order > settingsOrder)).toBe(true);
  });

  test('block.deleted: a check between the first drop and the Settings change does not stay cached', async () => {
    // Alice unblocked Mallory in an ATProto app: the record is gone (the sidecar says so) and Settings follows.
    const sidecar = createSidecar({ relationships: { [ALICE]: {} } });
    const service = createService(sidecar);
    const settings = { [ALICE]: new Set([MALLORY_DID]) };
    const ctx = createCtx({ settings });
    const base = ctx.call.getMockImplementation()!;
    ctx.call.mockImplementation(async (action, params) => {
      if (action === 'user-settings-api.applyRepoBlockChange') {
        // A check runs after the first drop, before the entry goes: it reads the old entry.
        expect(await service.relationshipOf(ctx, ALICE, MALLORY_DID)).toEqual({ blocking: true, blockedBy: false });
        settings[ALICE].delete(MALLORY_DID);
        return { created: 0, deleted: 1 };
      }
      return base(action, params);
    });

    await service.receiveNotification(ctx, {
      event: 'block.deleted',
      blockerDid: 'did:plc:alice',
      subjectDid: MALLORY_DID,
      blockerCanonicalAccountId: ALICE
    });

    expect(await service.relationshipOf(ctx, ALICE, MALLORY_DID)).toEqual({ blocking: false, blockedBy: false });
  });

  test('block.deleted: a check in flight across the Settings change does not cache its answer', async () => {
    const sidecar = createSidecar({ relationships: { [ALICE]: {} } });
    const sidecarFetch = sidecar.fetch.getMockImplementation()!;
    let release!: (value?: unknown) => void;
    const gate = new Promise(resolve => {
      release = resolve;
    });
    let gated = true;
    sidecar.fetch.mockImplementation(async (url, init) => {
      if (gated) {
        gated = false;
        await gate;
      }
      return sidecarFetch(url, init);
    });
    const service = createService(sidecar);
    const settings = { [ALICE]: new Set([MALLORY_DID]) };
    const ctx = createCtx({ settings });
    const base = ctx.call.getMockImplementation()!;
    let inFlight;
    ctx.call.mockImplementation(async (action, params) => {
      if (action === 'user-settings-api.applyRepoBlockChange') {
        // A check starts before the entry goes (it reads the old entry), and answers only after the notice.
        inFlight = service.relationshipOf(ctx, ALICE, MALLORY_DID);
        await new Promise(resolve => setImmediate(resolve));
        settings[ALICE].delete(MALLORY_DID);
        return { created: 0, deleted: 1 };
      }
      return base(action, params);
    });

    await service.receiveNotification(ctx, {
      event: 'block.deleted',
      blockerDid: 'did:plc:alice',
      subjectDid: MALLORY_DID,
      blockerCanonicalAccountId: ALICE
    });
    release();
    await expect(inFlight).resolves.toEqual({ blocking: true, blockedBy: false });

    expect(await service.relationshipOf(ctx, ALICE, MALLORY_DID)).toEqual({ blocking: false, blockedBy: false });
  });

  test('an invalid notice is refused', async () => {
    const service = createService(createSidecar());
    const ctx = createCtx();
    expect(await service.receiveNotification(ctx, { event: 'block.created', blockerDid: 'nope' })).toMatchObject({
      error: 'invalid_request'
    });
    expect(ctx.meta.$statusCode).toBe(400);
  });

  test('the notice route checks the bearer token', () => {
    const service = createService(createSidecar());
    expect(service.safeTokenEquals('internal-token', service.parseBearerToken('Bearer internal-token'))).toBe(true);
    expect(service.safeTokenEquals('internal-token', service.parseBearerToken('Bearer other'))).toBe(false);
    expect(service.safeTokenEquals('', service.parseBearerToken('Bearer '))).toBe(false);
  });
});

describe('telling apps whose blocks changed', () => {
  const ORIGINAL = process.env.POD_BLOCK_ENFORCEMENT;
  const PATH = '/api/internal/atproto/blocks/changed';
  beforeEach(() => {
    delete process.env.POD_BLOCK_ENFORCEMENT;
    jest.useFakeTimers();
  });
  afterEach(() => {
    jest.useRealTimers();
    if (ORIGINAL !== undefined) process.env.POD_BLOCK_ENFORCEMENT = ORIGINAL;
  });
  function start(answers: number[] = []) {
    const service = createService(createSidecar());
    const told: [string, string[]][] = [];
    service.fetchImpl = jest.fn(async (url: string, init: { body: string }) => {
      told.push([new URL(url).pathname, JSON.parse(init.body).canonicalAccountIds]);
      return jsonResponse(answers.shift() || 200, {});
    });
    const changed = (event: string, ownerUri: string | null) =>
      serviceDefinition.events[event].call(service, { params: { ownerUri } });
    return { service, told, changed };
  }

  test('one notice for the changes of a moment, on either protocol, naming only the owners', async () => {
    const { service, told, changed } = start();
    changed(INVALIDATE_EVENT, ALICE);
    changed(INVALIDATE_EVENT, ALICE);
    changed('activitypub.block-enforcement.invalidate', BOB);
    changed(INVALIDATE_EVENT, null);
    expect(told).toEqual([]);
    await jest.advanceTimersByTimeAsync(1000);
    expect(told).toEqual([[PATH, [ALICE, BOB]]]);
    serviceDefinition.actions.noteChanged.handler.call(service, { params: { ownerUris: [BOB] } });
    await jest.advanceTimersByTimeAsync(1000);
    expect(told[1]).toEqual([PATH, [BOB]]);
    await jest.advanceTimersByTimeAsync(120000);
    expect(told).toHaveLength(2);
  });

  test('a notice that fails is tried again, a few times at most', async () => {
    const once = start([502]);
    once.changed(INVALIDATE_EVENT, ALICE);
    await jest.advanceTimersByTimeAsync(1000);
    once.changed(INVALIDATE_EVENT, BOB);
    await jest.advanceTimersByTimeAsync(5000);
    expect(
      once.told
        .slice(1)
        .flatMap(([, owners]) => owners)
        .sort()
    ).toEqual([ALICE, BOB]);

    const never = start(Array(20).fill(503));
    never.changed(INVALIDATE_EVENT, ALICE);
    await jest.advanceTimersByTimeAsync(300000);
    expect(never.told).toHaveLength(4);
    expect(never.service.logger.warn).toHaveBeenCalledTimes(1);
  });

  test('a sidecar that does not know the notice is not asked again', async () => {
    const { told, changed } = start([404]);
    changed(INVALIDATE_EVENT, ALICE);
    await jest.advanceTimersByTimeAsync(120000);
    expect(told).toHaveLength(1);
  });
});
