// The trust evaluator only needs the dataset name (first path segment).
jest.mock('@semapps/ldp', () => ({
  getDatasetFromUri: (uri: string) => new URL(uri).pathname.split('/')[1]
}));

const { MastodonImportService: serviceDefinition } = require('../services/mastodon-import.service.mts');
const { PENDING_FOLLOW_MAX_AGE_MS } = require('../utils/fediverse-move.mts');
const { answerPendingFollowQuery } = require('./support/pending-follow-query');

const ALICE = 'https://pod.example/alice';
const actorFor = (acct: string) => `https://${acct.split('@')[1]}/users/${acct.split('@')[0]}`;

const timeoutError = () =>
  Object.assign(new Error('Request is timed out'), { name: 'RequestTimeoutError', code: 504, type: 'REQUEST_TIMEOUT' });

// Moleculer call params, as the import service sends them.
type CallParams = Record<string, any>;
// A trust source the settings already hold.
interface TrustSource {
  '@id'?: string;
  source: string;
  sourceType: string;
  enabled?: boolean;
  weight?: number;
  scopes?: string[];
}
// An earlier Follow in the outbox.
interface OutboxFollow {
  id: string;
  object: string;
  published: string;
  answered?: string;
  undone?: string;
}
interface HarnessOptions {
  following?: string[];
  existingBlocks?: { subjectCanonicalId: string; subjectProtocol: string }[];
  existingSources?: TrustSource[];
  unresolvable?: string[];
  flaky?: Record<string, number>;
  timeouts?: Record<string, number>;
  blockedRows?: string[];
  pendingFollowAfterTimeout?: boolean;
  actor?: { id: string; outbox: string; blocked?: string; 'bl:blocked'?: string };
  rateLimited?: boolean;
  unreadableSources?: Record<string, number>;
  outboxFollows?: OutboxFollow[];
  resolved?: Record<string, string>;
}
// What importCsv answers, as far as the tests read it.
interface ImportResult {
  rows: { value: string; status: string; reason?: string }[];
  counts: Record<string, number>;
  [field: string]: unknown;
}

function createHarness({
  following = [],
  existingBlocks = [],
  existingSources = [],
  unresolvable = [],
  flaky = {},
  timeouts = {},
  blockedRows = [],
  pendingFollowAfterTimeout = false,
  actor = { id: ALICE, outbox: `${ALICE}/outbox`, blocked: `${ALICE}/blocked` },
  rateLimited = false,
  // Trust source id -> number of reads that fail before it can be read (Infinity: never).
  unreadableSources = {},
  // Earlier Follows in the outbox: { id, object, published, answered, undone }.
  outboxFollows = [],
  // Address -> actor URI, where it isn't actorFor(address).
  resolved = {}
}: HarnessOptions = {}) {
  const service = {
    name: 'mastodon-import',
    settings: { ...serviceDefinition.settings, retries: 2 },
    logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn(), debug: jest.fn() },
    ...serviceDefinition.methods
  };
  const posted: CallParams[] = [];
  const created: CallParams[] = [];
  const failures = { ...flaky };
  const timeoutsLeft = { ...timeouts };
  const postAttempts: CallParams[] = [];
  let followStored = false;
  const readFailuresLeft = { ...unreadableSources };

  const call = jest.fn<Promise<unknown>, [action: string, params: CallParams]>(async (action, params = {}) => {
    switch (action) {
      case 'auth.account.findByWebId':
        return { username: 'alice', webId: ALICE };
      case 'activitypub.actor.get':
        return actor;
      case 'rate-limiter.check':
        return { allowed: !rateLimited, remaining: 0, resetAt: Date.now() + 60000 };
      case 'user-settings-api.list':
        if (params.container === 'trust-sources') return { data: existingSources };
        return { data: params.container === 'blocks' ? existingBlocks : [] };
      case 'fediverse-move.resolveActor':
        if (unresolvable.includes(params.identifier)) {
          throw Object.assign(new Error('That address is not an ActivityPub account'), {
            code: 422,
            type: 'ACTOR_NOT_RESOLVABLE',
            data: { reason: 'not_an_actor' }
          });
        }
        return { actorUri: resolved[params.identifier] || actorFor(params.identifier), actor: {} };
      case 'activitypub.follow.isFollowing':
        return following.includes(params.following);
      case 'triplestore.query':
        if (params.query.includes('?block') && blockedRows.some(uri => params.query.includes(`<${uri}>`))) {
          return [{ block: { value: `${ALICE}/activities/block` } }];
        }
        if (params.query.includes('as:Follow') && followStored) return [{ follow: { value: `${ALICE}/f` } }];
        if (params.query.includes('as:Follow') && params.query.includes('FILTER NOT EXISTS')) {
          return answerPendingFollowQuery(
            params.query,
            outboxFollows.map(follow => ({ outbox: actor.outbox, ...follow }))
          );
        }
        if (params.query.includes('TrustSource')) {
          return existingSources.filter(item => item['@id']).map(item => ({ resource: { value: item['@id'] } }));
        }
        return [];
      case 'ldp.resource.get':
        if ((readFailuresLeft[params.resourceUri] ?? 0) > 0) {
          readFailuresLeft[params.resourceUri]! -= 1;
          throw Object.assign(new Error('resource read failed'), { code: 503 });
        }
        return existingSources.find(item => item['@id'] === params.resourceUri) || null;
      case 'user-settings-api.create':
        created.push(params);
        return { data: params.data };
      case 'activitypub.outbox.post':
        postAttempts.push(params);
        if ((timeoutsLeft[params.object] ?? 0) > 0) {
          timeoutsLeft[params.object]! -= 1;
          if (pendingFollowAfterTimeout) followStored = true;
          throw timeoutError();
        }
        if ((failures[params.object] ?? 0) > 0) {
          failures[params.object]! -= 1;
          throw Object.assign(new Error('upstream timeout'), { status: 503 });
        }
        posted.push(params);
        return { ...params, id: `${ALICE}/activities/${posted.length}` };
      default:
        throw new Error(`unexpected call ${action}`);
    }
  });

  const run = (params: { type: string; csv: string }): Promise<ImportResult> =>
    serviceDefinition.actions.importCsv.handler.call(service, { meta: { webId: ALICE }, params, call });
  return { run, posted, created, call, postAttempts };
}

describe('mastodon-import', () => {
  test('follows resolved accounts, skips ones already followed and reports invalid rows', async () => {
    const { run, posted } = createHarness({ following: [actorFor('bob@two.example')] });
    const csv = [
      'Account address,Show boosts,Notify on new posts,Languages',
      'carol@one.example,true,false,',
      'bob@two.example,true,false,',
      'bad row,true,false,',
      'dave@four.example,true,false,'
    ].join('\n');

    const result = await run({ type: 'following', csv });

    expect(posted.map(activity => activity.object)).toEqual([
      actorFor('carol@one.example'),
      actorFor('dave@four.example')
    ]);
    expect(result.rows).toEqual([
      expect.objectContaining({ line: 2, value: 'carol@one.example', status: 'followed' }),
      expect.objectContaining({ line: 3, value: 'bob@two.example', status: 'already_present' }),
      { line: 4, status: 'invalid', reason: 'invalid_account_address' },
      expect.objectContaining({ line: 5, value: 'dave@four.example', status: 'followed' })
    ]);
    expect(result.counts).toEqual({ followed: 2, already_present: 1, invalid: 1 });
  });

  test('reports accounts that cannot be resolved as failed without stopping the import', async () => {
    const { run, created } = createHarness({ unresolvable: ['ghost@gone.example'] });
    const result = await run({ type: 'blocks', csv: 'ghost@gone.example\nspam@bad.example\n' });

    expect(result.rows[0]).toEqual(
      expect.objectContaining({ value: 'ghost@gone.example', status: 'failed', reason: 'not_an_actor' })
    );
    expect(result.rows[1]).toMatchObject({ value: 'spam@bad.example', status: 'blocked' });
    expect(created).toEqual([
      { container: 'blocks', data: { subjectCanonicalId: actorFor('spam@bad.example'), subjectProtocol: 'ap' } }
    ]);
  });

  describe.each([
    // Block enforcement on (the default): the new Settings entry sends its own Block, so the import sends none.
    ['on', undefined, 0],
    // Off: Settings sends nothing, so the import sends the Block itself.
    ['off', 'false', 1]
  ])('with block enforcement %s', (_mode, value, blocksPosted) => {
    const original = process.env.POD_BLOCK_ENFORCEMENT;
    beforeEach(() => {
      if (value === undefined) delete process.env.POD_BLOCK_ENFORCEMENT;
      else process.env.POD_BLOCK_ENFORCEMENT = value;
    });
    afterEach(() => {
      if (original === undefined) delete process.env.POD_BLOCK_ENFORCEMENT;
      else process.env.POD_BLOCK_ENFORCEMENT = original;
    });

    test('blocks create a dashboard entry, skipping existing entries; exactly one Block goes out per new block', async () => {
      const { run, created, posted } = createHarness({
        existingBlocks: [{ subjectCanonicalId: '@old@one.example', subjectProtocol: 'ap' }],
        blockedRows: [actorFor('old@one.example')]
      });
      const result = await run({ type: 'blocks', csv: 'old@one.example\nnew@two.example\n' });

      expect(result.counts).toEqual({ already_present: 1, blocked: 1 });
      expect(created).toEqual([
        { container: 'blocks', data: { subjectCanonicalId: actorFor('new@two.example'), subjectProtocol: 'ap' } }
      ]);
      expect(posted.filter(p => p.type === 'Block')).toHaveLength(blocksPosted);
    });
  });

  test('a block whose dashboard entry exists but whose Block never went out is completed on reimport', async () => {
    const { run, created, posted } = createHarness({
      existingBlocks: [
        { subjectCanonicalId: '@half@one.example', subjectProtocol: 'ap' },
        { subjectCanonicalId: actorFor('other@two.example'), subjectProtocol: 'ap' }
      ]
    });
    const result = await run({ type: 'blocks', csv: 'half@one.example\nother@two.example\n' });

    expect(result.counts).toEqual({ blocked: 2 });
    expect(created).toEqual([]);
    expect(posted.map(p => [p.type, p.object])).toEqual([
      ['Block', actorFor('half@one.example')],
      ['Block', actorFor('other@two.example')]
    ]);
  });

  test('actors whose URIs differ only in path case are two accounts; existing entries match by host case only', async () => {
    const { run, created } = createHarness({
      resolved: {
        'first@one.example': 'https://one.example/users/Alice',
        'second@one.example': 'https://one.example/users/alice'
      },
      // Same actor as bob@one.example, host typed in upper case: already present.
      existingBlocks: [{ subjectCanonicalId: 'https://ONE.example/users/bob', subjectProtocol: 'ap' }],
      blockedRows: [actorFor('bob@one.example')]
    });
    const result = await run({ type: 'blocks', csv: 'first@one.example\nsecond@one.example\nbob@one.example\n' });
    expect(created.map(c => c.data.subjectCanonicalId)).toEqual([
      'https://one.example/users/Alice',
      'https://one.example/users/alice'
    ]);
    expect(result.counts).toEqual({ blocked: 2, already_present: 1 });
  });

  test('mutes create dashboard mute entries', async () => {
    const { run, created } = createHarness();
    const result = await run({ type: 'mutes', csv: 'Account address,Hide notifications\nloud@one.example,false\n' });
    expect(created).toEqual([
      { container: 'mutes', data: { subjectCanonicalId: actorFor('loud@one.example'), subjectProtocol: 'ap' } }
    ]);
    expect(result.rows[0]).toMatchObject({ status: 'muted', note: 'hide_notifications_not_supported' });
  });

  test('blocked domains become domain-blocklist trust sources, skipping existing ones', async () => {
    const { run, created, call } = createHarness({
      existingSources: [{ sourceType: 'domain-blocklist', source: 'old.example' }]
    });
    const result = await run({ type: 'domain_blocks', csv: 'old.example\nnew.example\n' });

    expect(result.counts).toEqual({ already_present: 1, domain_blocked: 1 });
    expect(created).toEqual([
      expect.objectContaining({
        container: 'trust-sources',
        data: expect.objectContaining({ source: 'new.example', sourceType: 'domain-blocklist' })
      })
    ]);
    expect(call.mock.calls.some(([action]) => action === 'fediverse-move.resolveActor')).toBe(false);
  });

  test('retries transient write failures with backoff', async () => {
    const { run, posted } = createHarness({ flaky: { [actorFor('carol@one.example')]: 1 } });
    const result = await run({ type: 'following', csv: 'carol@one.example\n' });
    expect(result.rows[0]).toMatchObject({ status: 'followed' });
    expect(posted).toHaveLength(1);
  });

  test('rejects malformed CSV and unauthenticated callers', async () => {
    const { run } = createHarness();
    await expect(run({ type: 'blocks', csv: '"unterminated\n' })).rejects.toMatchObject({ code: 400 });

    await expect(
      serviceDefinition.actions.importCsv.handler.call({}, { meta: { webId: 'anon' }, params: {}, call: jest.fn() })
    ).rejects.toMatchObject({ code: 401 });
  });

  test('does not retry a Follow whose post timed out, and reports it', async () => {
    const carol = actorFor('carol@one.example');
    const { run, postAttempts } = createHarness({ timeouts: { [carol]: 1 } });
    const result = await run({ type: 'following', csv: 'carol@one.example\n' });
    expect(postAttempts).toHaveLength(1);
    expect(result.rows[0]).toMatchObject({ status: 'failed', reason: 'timeout' });
  });

  test('counts a timed-out Follow as done when it was stored after all', async () => {
    const carol = actorFor('carol@one.example');
    const { run, postAttempts } = createHarness({ timeouts: { [carol]: 1 }, pendingFollowAfterTimeout: true });
    const result = await run({ type: 'following', csv: 'carol@one.example\n' });
    expect(postAttempts).toHaveLength(1);
    expect(result.rows[0]).toMatchObject({ status: 'followed' });
  });

  test('does not follow blocked accounts or accounts on blocked domains, and fails closed', async () => {
    const blocked = actorFor('spam@one.example');
    const { run, posted } = createHarness({
      blockedRows: [blocked],
      existingSources: [
        {
          '@id': `${ALICE}/data/ts1`,
          source: 'bad.example',
          sourceType: 'domain-blocklist',
          enabled: true,
          weight: 1,
          scopes: ['label:actor', 'filter:actor']
        }
      ]
    });
    const result = await run({
      type: 'following',
      csv: 'spam@one.example\ntroll@bad.example\nfriend@good.example\n'
    });
    expect(result.rows.map(row => [row.status, row.reason])).toEqual([
      ['skipped', 'blocked'],
      ['skipped', 'blocked'],
      ['followed', undefined]
    ]);
    expect(posted.map(activity => activity.object)).toEqual([actorFor('friend@good.example')]);

    const noCollection = createHarness({ actor: { id: ALICE, outbox: `${ALICE}/outbox` } });
    const closed = await noCollection.run({ type: 'following', csv: 'friend@good.example\n' });
    expect(closed.rows[0]).toMatchObject({ status: 'skipped', reason: 'block_check_failed' });
    expect(noCollection.posted).toHaveLength(0);
  });

  test('follows nobody when a domain block cannot be read, instead of ignoring that block', async () => {
    const domainBlock = (id: string, domain: string) => ({
      '@id': `${ALICE}/data/${id}`,
      source: domain,
      sourceType: 'domain-blocklist',
      enabled: true,
      weight: 1,
      scopes: ['label:actor', 'filter:actor']
    });
    const { run, posted, call } = createHarness({
      following: [actorFor('old@good.example')],
      existingSources: [domainBlock('ts1', 'other.example'), domainBlock('ts2', 'bad.example')],
      unreadableSources: { [`${ALICE}/data/ts2`]: Infinity }
    });
    const result = await run({
      type: 'following',
      csv: 'troll@bad.example\nfriend@good.example\nold@good.example\n'
    });
    expect(result.rows.map(row => [row.value, row.status, row.reason])).toEqual([
      ['troll@bad.example', 'skipped', 'block_check_failed'],
      ['friend@good.example', 'skipped', 'block_check_failed'],
      ['old@good.example', 'already_present', undefined]
    ]);
    expect(posted).toHaveLength(0);
    // The read was retried (settings.retries) before failing closed.
    const reads = call.mock.calls.filter(
      ([action, params]) => action === 'ldp.resource.get' && params.resourceUri === `${ALICE}/data/ts2`
    );
    expect(reads).toHaveLength(3);
  });

  test('a domain block that fails to read once is read again and still applies', async () => {
    const { run, posted } = createHarness({
      existingSources: [
        {
          '@id': `${ALICE}/data/ts1`,
          source: 'bad.example',
          sourceType: 'domain-blocklist',
          enabled: true,
          weight: 1,
          scopes: ['label:actor', 'filter:actor']
        }
      ],
      unreadableSources: { [`${ALICE}/data/ts1`]: 1 }
    });
    const result = await run({ type: 'following', csv: 'troll@bad.example\nfriend@good.example\n' });
    expect(result.rows.map(row => [row.status, row.reason])).toEqual([
      ['skipped', 'blocked'],
      ['followed', undefined]
    ]);
    expect(posted.map(activity => activity.object)).toEqual([actorFor('friend@good.example')]);
  });

  test('follows again an account whose accepted Follow was later dropped by reconciliation', async () => {
    const hourAgo = new Date(Date.now() - 60 * 60 * 1000).toISOString();
    const { run, posted } = createHarness({
      // Not in the following collection any more; the old Follows have no Undo.
      outboxFollows: [
        // Accepted, then removed by internal-followers-sync-api.unfollow.
        { id: `${ALICE}/activities/f1`, object: actorFor('carol@one.example'), published: hourAgo, answered: 'Accept' },
        // Accepted without a stored Accept (Mastodon), long ago, then removed.
        {
          id: `${ALICE}/activities/f2`,
          object: actorFor('dave@two.example'),
          published: new Date(Date.now() - PENDING_FOLLOW_MAX_AGE_MS - 60000).toISOString()
        },
        // Sent an hour ago, no answer yet: still pending.
        { id: `${ALICE}/activities/f3`, object: actorFor('erin@three.example'), published: hourAgo }
      ]
    });
    const result = await run({
      type: 'following',
      csv: 'carol@one.example\ndave@two.example\nerin@three.example\n'
    });
    expect(result.rows.map(row => [row.value, row.status, row.reason])).toEqual([
      ['carol@one.example', 'followed', undefined],
      ['dave@two.example', 'followed', undefined],
      ['erin@three.example', 'already_present', 'follow_pending']
    ]);
    expect(posted.map(activity => activity.object)).toEqual([
      actorFor('carol@one.example'),
      actorFor('dave@two.example')
    ]);
  });

  test('reads the blocked collection under bl:blocked when importing blocks', async () => {
    const already = actorFor('old@one.example');
    // Reimport of an existing entry: the import checks the blocked collection before completing its Block.
    const { run, posted, call } = createHarness({
      actor: { id: ALICE, outbox: `${ALICE}/outbox`, 'bl:blocked': `${ALICE}/blocked` },
      existingBlocks: [{ subjectCanonicalId: already, subjectProtocol: 'ap' }],
      blockedRows: [already]
    });
    await run({ type: 'blocks', csv: 'old@one.example\n' });
    expect(posted).toHaveLength(0);
    expect(
      call.mock.calls.some(
        ([action, params]) => action === 'triplestore.query' && params.query.includes(`<${ALICE}/blocked>`)
      )
    ).toBe(true);
  });

  test('caps the invalid rows listed in a response but counts them all', async () => {
    const { run } = createHarness();
    const csv = Array.from({ length: 250 }, (_, i) => `bad row ${i}`).join('\n');
    const result = await run({ type: 'mutes', csv });
    expect(result.rows).toHaveLength(100);
    expect(result.counts).toEqual({ invalid: 250 });
    expect(result.invalidTotal).toBe(250);
    expect(result.invalidRowsTruncated).toBe(true);
  });

  test('says whether imported domain blocks are enforced', async () => {
    const previous = process.env.TRUST_EVAL_MODE;
    try {
      delete process.env.TRUST_EVAL_MODE;
      const observe = await createHarness().run({ type: 'domain_blocks', csv: 'new.example\n' });
      expect(observe).toMatchObject({ trustEvaluationMode: 'observe', domainBlocksEnforced: false });

      process.env.TRUST_EVAL_MODE = 'enforce';
      const enforce = await createHarness().run({ type: 'domain_blocks', csv: 'new.example\n' });
      expect(enforce).toMatchObject({ trustEvaluationMode: 'enforce', domainBlocksEnforced: true });

      const follows = await createHarness().run({ type: 'following', csv: 'carol@one.example\n' });
      expect(follows).not.toHaveProperty('domainBlocksEnforced');
    } finally {
      if (previous === undefined) delete process.env.TRUST_EVAL_MODE;
      else process.env.TRUST_EVAL_MODE = previous;
    }
  });

  test('is rate limited per user', async () => {
    const { run, posted } = createHarness({ rateLimited: true });
    await expect(run({ type: 'following', csv: 'carol@one.example\n' })).rejects.toMatchObject({
      code: 429,
      type: 'RATE_LIMITED'
    });
    expect(posted).toHaveLength(0);
  });

  test('caps the number of processed rows', async () => {
    const { run } = createHarness();
    const csv = Array.from({ length: 2005 }, (_, i) => `u${i}@one.example`).join('\n');
    const result = await run({ type: 'mutes', csv });
    expect(result.processed).toBe(2000);
    expect(result.truncated).toBe(true);
  });
});
