// The trust evaluator only needs the dataset name (first path segment).
jest.mock('@semapps/ldp', () => ({
  getDatasetFromUri: (uri: string) => new URL(uri).pathname.split('/')[1]
}));

const {
  TrustEvaluatorMiddleware,
  evaluateActivity,
  findActorDomainBlock,
  loadEnabledTrustSources,
  resolveTrustEvalMode
} = require('../middlewares/trust-evaluator.mts');
const { parseDomainPattern, hostOf, domainPatternMatchesHost } = require('../utils/domain-blocks.mts');

const ALICE = 'https://pod.example/alice';

const source = (id: string, extra?: Record<string, unknown>) => ({
  '@id': `${ALICE}/data/trust-sources/${id}`,
  enabled: true,
  weight: 1,
  scopes: ['label:actor', 'filter:actor'],
  ...extra
});

type TrustSource = ReturnType<typeof source>;

const brokerWith = (sources: TrustSource[]) => ({
  call: jest.fn(async (action, params) => {
    if (action === 'activitypub.collection.getOwner') return params.collectionUri === `${ALICE}/inbox` ? ALICE : null;
    if (action === 'triplestore.query') return sources.map(ts => ({ resource: { value: ts['@id'] } }));
    if (action === 'ldp.resource.get') return sources.find(ts => ts['@id'] === params.resourceUri) || null;
    throw new Error(`unexpected call ${action}`);
  }),
  emit: jest.fn(),
  logger: { info: jest.fn(), warn: jest.fn(), debug: jest.fn() }
});

const inboxCtx = (broker: ReturnType<typeof brokerWith>, actor: string) => ({
  meta: { webId: ALICE },
  params: {
    collectionUri: `${ALICE}/inbox`,
    id: `${actor}/activities/1`,
    type: 'Create',
    actor,
    object: { type: 'Note', content: 'hi' }
  },
  broker
});

describe('domain block patterns', () => {
  test('parses domains and wildcards, not URLs', () => {
    expect(parseDomainPattern('Example.org')).toEqual({ domain: 'example.org', subdomainsOnly: false });
    expect(parseDomainPattern('*.example.org')).toEqual({ domain: 'example.org', subdomainsOnly: true });
    expect(parseDomainPattern('https://example.org/blocklist.txt')).toBeNull();
    expect(parseDomainPattern('')).toBeNull();
  });

  test('a domain covers itself and its subdomains only', () => {
    expect(domainPatternMatchesHost('bad.example', 'bad.example')).toBe(true);
    expect(domainPatternMatchesHost('bad.example', 'social.bad.example')).toBe(true);
    expect(domainPatternMatchesHost('bad.example', 'BAD.EXAMPLE.')).toBe(true);
    expect(domainPatternMatchesHost('bad.example', 'notbad.example')).toBe(false);
    expect(domainPatternMatchesHost('bad.example', 'bad.example.org')).toBe(false);
    expect(domainPatternMatchesHost('bad.example', 'good.example')).toBe(false);
  });

  test('a wildcard covers subdomains but not the domain itself', () => {
    expect(domainPatternMatchesHost('*.bad.example', 'a.bad.example')).toBe(true);
    expect(domainPatternMatchesHost('*.bad.example', 'bad.example')).toBe(false);
  });

  test('reads the host of an actor URI', () => {
    expect(hostOf('https://Social.Bad.Example:8443/users/a')).toBe('social.bad.example');
    expect(hostOf('did:plc:abc')).toBeNull();
  });
});

describe('trust evaluator: domain-blocklist sources', () => {
  test("evaluates the inbox owner's sources, not the verified sender's", async () => {
    const broker = brokerWith([source('d1', { source: 'bad.example', sourceType: 'domain-blocklist' })]);
    const ctx = inboxCtx(broker, 'https://bad.example/users/x');
    ctx.meta.webId = 'https://bad.example/users/x';
    const result = await evaluateActivity(ctx, 0.9);
    expect(result).toMatchObject({ recipientWebId: ALICE, shouldBlock: true });
    const query = broker.call.mock.calls.find(([action]) => action === 'triplestore.query');
    expect(query![1].dataset).toBe('alice');
  });

  test('skips an inbox with no local owner', async () => {
    const broker = brokerWith([source('d1', { source: 'bad.example', sourceType: 'domain-blocklist' })]);
    const ctx = inboxCtx(broker, 'https://bad.example/users/x');
    ctx.params.collectionUri = 'https://pod.example/nobody/inbox';
    expect(await evaluateActivity(ctx, 0.9)).toBeNull();
  });

  test('a domain block applies only to actors on that domain', async () => {
    const broker = brokerWith([source('d1', { source: 'bad.example', sourceType: 'domain-blocklist' })]);

    const fromBlocked = await evaluateActivity(inboxCtx(broker, 'https://bad.example/users/x'), 0.9);
    expect(fromBlocked.shouldBlock).toBe(true);
    expect(fromBlocked.matches).toEqual([expect.objectContaining({ source: 'bad.example', evaluated: true })]);

    const fromSub = await evaluateActivity(inboxCtx(broker, 'https://m.bad.example/users/x'), 0.9);
    expect(fromSub.shouldBlock).toBe(true);

    const fromElsewhere = await evaluateActivity(inboxCtx(broker, 'https://good.example/users/y'), 0.9);
    expect(fromElsewhere.shouldBlock).toBe(false);
    expect(fromElsewhere.matches).toEqual([]);
  });

  test('a blocklist URL source is not evaluated here and never blocks', async () => {
    const broker = brokerWith([
      source('d2', { source: 'https://lists.example/blocklist.txt', sourceType: 'domain-blocklist' })
    ]);
    const result = await evaluateActivity(inboxCtx(broker, 'https://good.example/users/y'), 0.9);
    expect(result.shouldBlock).toBe(false);
    expect(result.matches).toEqual([]);
  });

  test('sources whose data is not read here are logged as scope matches but do not block everything', async () => {
    const broker = brokerWith([source('l1', { source: 'https://lists.example/moderation', sourceType: 'list' })]);
    const result = await evaluateActivity(inboxCtx(broker, 'https://good.example/users/y'), 0.9);
    expect(result.matches).toEqual([expect.objectContaining({ sourceType: 'list', evaluated: false })]);
    expect(result.shouldBlock).toBe(false);
  });

  test('in enforce mode, one imported domain block no longer rejects every inbound activity', async () => {
    const broker = brokerWith([source('d1', { source: 'bad.example', sourceType: 'domain-blocklist' })]);
    const middleware = TrustEvaluatorMiddleware({ mode: 'enforce', blockThreshold: 0.9 });
    const next = jest.fn(async () => 'stored');
    const handler = middleware.localAction(next, { name: 'activitypub.inbox.post' });

    await expect(handler(inboxCtx(broker, 'https://good.example/users/y'))).resolves.toBe('stored');
    await expect(handler(inboxCtx(broker, 'https://bad.example/users/x'))).rejects.toMatchObject({
      code: 403,
      type: 'TRUST_EVAL_BLOCK'
    });
    expect(next).toHaveBeenCalledTimes(1);
  });

  test('findActorDomainBlock returns the enabled filter:actor domain block covering an actor', async () => {
    const broker = brokerWith([
      source('d1', { source: 'bad.example', sourceType: 'domain-blocklist' }),
      source('d3', { source: 'label-only.example', sourceType: 'domain-blocklist', scopes: ['label:actor'] }),
      source('d4', { source: 'off.example', sourceType: 'domain-blocklist', enabled: false })
    ]);
    await expect(findActorDomainBlock(broker, ALICE, 'https://bad.example/users/x')).resolves.toMatchObject({
      source: 'bad.example'
    });
    await expect(findActorDomainBlock(broker, ALICE, 'https://label-only.example/users/x')).resolves.toBeNull();
    await expect(findActorDomainBlock(broker, ALICE, 'https://off.example/users/x')).resolves.toBeNull();
    await expect(findActorDomainBlock(broker, ALICE, 'https://good.example/users/x')).resolves.toBeNull();
  });

  test('an unreadable source is left out by default and throws in strict mode', async () => {
    const readable = source('d1', { source: 'good-list.example', sourceType: 'domain-blocklist' });
    const unreadable = source('d2', { source: 'bad.example', sourceType: 'domain-blocklist' });
    const broker = brokerWith([readable, unreadable]);
    const getSource = broker.call.getMockImplementation()!;
    broker.call.mockImplementation(async (action, params) => {
      if (action === 'ldp.resource.get' && params.resourceUri === unreadable['@id']) throw new Error('read failed');
      return getSource(action, params);
    });

    await expect(loadEnabledTrustSources(broker, ALICE)).resolves.toEqual([readable]);
    await expect(loadEnabledTrustSources(broker, ALICE, { strict: true })).rejects.toMatchObject({
      type: 'TRUST_SOURCE_UNREADABLE',
      data: { resourceUri: unreadable['@id'] }
    });
    // findActorDomainBlock is strict: the unreadable block does not read as "not blocked".
    await expect(findActorDomainBlock(broker, ALICE, 'https://bad.example/users/x')).rejects.toMatchObject({
      type: 'TRUST_SOURCE_UNREADABLE'
    });

    // The middleware keeps evaluating the sources it could read.
    const middleware = TrustEvaluatorMiddleware({ mode: 'enforce', blockThreshold: 0.9 });
    const next = jest.fn(async () => 'stored');
    const handler = middleware.localAction(next, { name: 'activitypub.inbox.post' });
    await expect(handler(inboxCtx(broker, 'https://bad.example/users/x'))).resolves.toBe('stored');
  });

  test('reads the evaluation mode the same way as the middleware', () => {
    expect(resolveTrustEvalMode('enforce')).toBe('enforce');
    expect(resolveTrustEvalMode(undefined)).toBe('observe');
    expect(resolveTrustEvalMode('something-else')).toBe('observe');
  });
});
