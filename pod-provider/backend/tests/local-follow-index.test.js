const { default: LocalFollowIndexService } = require('../services/local-follow-index.service.mts');

const ORIGIN = 'https://pods.example';
const DAVE = 'https://mstdn.example/users/dave';

function makeService({ markerBuilt = false, accounts = [], following = {}, failDataset = null } = {}) {
  const updates = [];
  const call = jest.fn(async (action, params) => {
    if (action === 'triplestore.update') {
      updates.push(params);
      return undefined;
    }
    if (action === 'triplestore.query') {
      if (params.dataset === 'settings' && params.query.includes('builtVersion')) {
        return markerBuilt ? [{ v: { value: '1' } }] : [];
      }
      if (params.dataset === 'settings')
        return [{ actor: { value: `${ORIGIN}/alice` } }, { actor: { value: 'https://x.example/eve' } }];
      if (params.dataset === failDataset) throw new Error('down');
      return (following[params.dataset] || []).map(item => ({ item: { value: item } }));
    }
    if (action === 'auth.account.find') return accounts;
    throw new Error(`unexpected ${action}`);
  });
  const service = {
    settings: { origin: ORIGIN },
    logger: { info: jest.fn(), warn: jest.fn() },
    broker: { call }
  };
  for (const [name, fn] of Object.entries(LocalFollowIndexService.methods)) service[name] = fn.bind(service);
  return { service, call, updates };
}

describe('local-follow-index', () => {
  test('records a local actor following a remote one, and nothing else', async () => {
    const { service, call, updates } = makeService();
    const ctx = params => ({ params, call });
    await LocalFollowIndexService.events['activitypub.follow.added'].handler.call(
      service,
      ctx({ follower: `${ORIGIN}/alice`, following: DAVE })
    );
    // A remote actor following a local one, or two local actors, is not this index's business.
    await LocalFollowIndexService.events['activitypub.follow.added'].handler.call(
      service,
      ctx({ follower: DAVE, following: `${ORIGIN}/alice` })
    );
    await LocalFollowIndexService.events['activitypub.follow.added'].handler.call(
      service,
      ctx({ follower: `${ORIGIN}/alice`, following: `${ORIGIN}/bob` })
    );
    expect(updates).toHaveLength(1);
    expect(updates[0]).toMatchObject({ dataset: 'settings', webId: 'system' });
    expect(updates[0].query).toContain(`INSERT DATA { <${DAVE}>`);
    expect(updates[0].query).toContain(`<${ORIGIN}/alice>`);

    await LocalFollowIndexService.events['activitypub.follow.removed'].handler.call(
      service,
      ctx({ follower: `${ORIGIN}/alice`, following: DAVE })
    );
    expect(updates[1].query).toContain(`DELETE DATA { <${DAVE}>`);
  });

  test('followersOf answers from the settings dataset and keeps to this provider', async () => {
    const { service, call } = makeService();
    const result = await LocalFollowIndexService.actions.followersOf.handler.call(service, {
      params: { remoteActorUri: DAVE },
      call
    });
    expect(result).toEqual([`${ORIGIN}/alice`]);
    expect(call).toHaveBeenCalledWith('triplestore.query', expect.objectContaining({ dataset: 'settings' }));
  });

  test('rebuild reads each Pod in its own dataset and marks the index built', async () => {
    const { service, updates } = makeService({
      accounts: [{ webId: `${ORIGIN}/alice` }, { webId: `${ORIGIN}/bob` }],
      following: { alice: [DAVE, `${ORIGIN}/bob`], bob: ['https://other.example/u/c'] }
    });
    await expect(service.rebuild()).resolves.toEqual({ actors: 2, follows: 2, failed: 0 });
    const inserts = updates.map(u => u.query);
    expect(inserts.some(q => q.includes(`<${DAVE}>`) && q.includes(`<${ORIGIN}/alice>`))).toBe(true);
    expect(inserts.some(q => q.includes('<https://other.example/u/c>') && q.includes(`<${ORIGIN}/bob>`))).toBe(true);
    expect(inserts.some(q => q.includes('builtVersion'))).toBe(true);
  });

  test('a Pod that cannot be read leaves the marker unset, so the rebuild runs again', async () => {
    const { service, updates } = makeService({
      accounts: [{ webId: `${ORIGIN}/alice` }],
      failDataset: 'alice'
    });
    await expect(service.rebuild()).resolves.toEqual({ actors: 1, follows: 0, failed: 1 });
    expect(updates.some(u => u.query.includes('builtVersion'))).toBe(false);
  });

  test('a built index is not rebuilt', async () => {
    const { service, call } = makeService({ markerBuilt: true });
    await expect(service.rebuild()).resolves.toEqual({ actors: 0, follows: 0, failed: 0 });
    expect(call).not.toHaveBeenCalledWith('auth.account.find');
  });
});
