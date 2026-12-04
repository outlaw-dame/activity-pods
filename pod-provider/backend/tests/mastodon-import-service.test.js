const serviceDefinition = require('../services/mastodon-import.service');

const ALICE = 'https://pod.example/alice';
const actorFor = acct => `https://${acct.split('@')[1]}/users/${acct.split('@')[0]}`;

function createHarness({
  following = [],
  existingBlocks = [],
  existingSources = [],
  unresolvable = [],
  flaky = {}
} = {}) {
  const service = {
    name: 'mastodon-import',
    settings: { ...serviceDefinition.settings, retries: 2 },
    logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn(), debug: jest.fn() },
    ...serviceDefinition.methods
  };
  const posted = [];
  const created = [];
  const failures = { ...flaky };

  const call = jest.fn(async (action, params = {}) => {
    switch (action) {
      case 'auth.account.findByWebId':
        return { username: 'alice', webId: ALICE };
      case 'activitypub.actor.get':
        return { id: ALICE, outbox: `${ALICE}/outbox`, blocked: `${ALICE}/blocked` };
      case 'user-settings-api.list':
        if (params.container === 'trust-sources') return { data: existingSources };
        return { data: params.container === 'blocks' ? existingBlocks : [] };
      case 'fediverse-move.resolveActor':
        if (unresolvable.includes(params.identifier)) throw new Error('WebFinger returned no ActivityPub actor link');
        return { actorUri: actorFor(params.identifier), actor: {} };
      case 'activitypub.follow.isFollowing':
        return following.includes(params.following);
      case 'triplestore.query':
        return [];
      case 'user-settings-api.create':
        created.push(params);
        return { data: params.data };
      case 'activitypub.outbox.post':
        if (failures[params.object] > 0) {
          failures[params.object] -= 1;
          throw Object.assign(new Error('upstream timeout'), { status: 503 });
        }
        posted.push(params);
        return { ...params, id: `${ALICE}/activities/${posted.length}` };
      default:
        throw new Error(`unexpected call ${action}`);
    }
  });

  const run = params =>
    serviceDefinition.actions.importCsv.handler.call(service, { meta: { webId: ALICE }, params, call });
  return { run, posted, created, call };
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
    const { run, posted } = createHarness({ unresolvable: ['ghost@gone.example'] });
    const result = await run({ type: 'blocks', csv: 'ghost@gone.example\nspam@bad.example\n' });

    expect(result.rows[0]).toMatchObject({ value: 'ghost@gone.example', status: 'failed' });
    expect(result.rows[1]).toMatchObject({ value: 'spam@bad.example', status: 'blocked' });
    expect(posted).toEqual([expect.objectContaining({ type: 'Block', object: actorFor('spam@bad.example') })]);
  });

  test('blocks create a dashboard entry and a Block activity, skipping existing entries', async () => {
    const { run, created, posted } = createHarness({
      existingBlocks: [{ subjectCanonicalId: '@old@one.example', subjectProtocol: 'ap' }]
    });
    const result = await run({ type: 'blocks', csv: 'old@one.example\nnew@two.example\n' });

    expect(result.counts).toEqual({ already_present: 1, blocked: 1 });
    expect(created).toEqual([
      { container: 'blocks', data: { subjectCanonicalId: actorFor('new@two.example'), subjectProtocol: 'ap' } }
    ]);
    expect(posted).toHaveLength(1);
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

  test('caps the number of processed rows', async () => {
    const { run } = createHarness();
    const csv = Array.from({ length: 2005 }, (_, i) => `u${i}@one.example`).join('\n');
    const result = await run({ type: 'mutes', csv });
    expect(result.processed).toBe(2000);
    expect(result.truncated).toBe(true);
  });
});
