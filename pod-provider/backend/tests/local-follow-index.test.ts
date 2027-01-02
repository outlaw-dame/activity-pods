const { default: LocalFollowIndexService } = require('../services/local-follow-index.service.mts');

const ORIGIN = 'https://pods.example';
const DAVE = 'https://mstdn.example/users/dave';

interface ServiceOptions {
  markerBuilt?: boolean;
  accounts?: { webId: string }[];
  // Each dataset's followed actors.
  following?: Record<string, string[]>;
  failDataset?: string | null;
}

// The stand-in `this`: created() sets the state, and the loop in makeService adds the methods.
interface ServiceInstance {
  settings: { origin: string };
  logger: { info: jest.Mock; warn: jest.Mock };
  broker: { call: jest.Mock };
  ready: boolean;
  pending: string[] | null;
  retryTimer: ReturnType<typeof setTimeout> | null;
  rebuild: (only?: string[] | null) => Promise<{ actors: number; follows: number; failed: number }>;
  runRebuild: () => Promise<void>;
  [method: string]: unknown;
}

function makeService({ markerBuilt = false, accounts = [], following = {}, failDataset = null }: ServiceOptions = {}) {
  // The params of each triplestore.update.
  const updates: { query: string; [key: string]: unknown }[] = [];
  const call = jest.fn(async (action: string, params: any) => {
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
      return (following[params.dataset] || []).map((item: string) => ({ item: { value: item } }));
    }
    if (action === 'auth.account.find') return accounts;
    throw new Error(`unexpected ${action}`);
  });
  const service = {
    settings: { origin: ORIGIN },
    logger: { info: jest.fn(), warn: jest.fn() },
    broker: { call }
  } as ServiceInstance;
  LocalFollowIndexService.created.call(service);
  for (const [name, fn] of Object.entries<(...args: never[]) => unknown>(LocalFollowIndexService.methods))
    service[name] = fn.bind(service);
  return { service, call, updates };
}

describe('local-follow-index', () => {
  test('records a local actor following a remote one, and nothing else', async () => {
    const { service, call, updates } = makeService();
    const ctx = (params: Record<string, unknown>) => ({ params, call });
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
    expect(updates[0]!.query).toContain(`INSERT DATA { <${DAVE}>`);
    expect(updates[0]!.query).toContain(`<${ORIGIN}/alice>`);

    await LocalFollowIndexService.events['activitypub.follow.removed'].handler.call(
      service,
      ctx({ follower: `${ORIGIN}/alice`, following: DAVE })
    );
    expect(updates[1]!.query).toContain(`DELETE DATA { <${DAVE}>`);
  });

  test('followersOf answers from the settings dataset and keeps to this provider', async () => {
    const { service, call } = makeService();
    service.ready = true;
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

  test('followersOf asks for a retry until every Pod has been read once', async () => {
    const { service, call } = makeService({ accounts: [{ webId: `${ORIGIN}/alice` }] });
    const ask = () =>
      LocalFollowIndexService.actions.followersOf.handler.call(service, { params: { remoteActorUri: DAVE }, call });
    await expect(ask()).rejects.toMatchObject({ code: 503, type: 'FOLLOW_INDEX_NOT_READY' });
    await service.runRebuild();
    await expect(ask()).resolves.toEqual([`${ORIGIN}/alice`]);
  });

  test('a built index is ready at once', async () => {
    const { service } = makeService({ markerBuilt: true });
    await service.runRebuild();
    expect(service.ready).toBe(true);
    expect(LocalFollowIndexService.actions.status.handler.call(service)).toEqual({ ready: true, pending: 0 });
  });

  test('Pods that failed are retried on a timer, alone, until the marker is set', async () => {
    jest.useFakeTimers();
    try {
      const { service, call, updates } = makeService({
        accounts: [{ webId: `${ORIGIN}/alice` }, { webId: `${ORIGIN}/bob` }],
        following: { bob: [DAVE] },
        failDataset: 'alice'
      });
      await service.runRebuild();
      expect(service.ready).toBe(true);
      expect(service.pending).toEqual([`${ORIGIN}/alice`]);
      expect(updates.some(u => u.query.includes('builtVersion'))).toBe(false);

      // Alice's Pod comes back; the retry reads only her Pod and then sets the marker.
      call.mockClear();
      const original = call.getMockImplementation();
      call.mockImplementation(async (action, params) => {
        if (action === 'triplestore.query' && params.dataset === 'alice') return [];
        return original!(action, params);
      });
      jest.advanceTimersByTime(30_000);
      await Promise.resolve();
      // Let the retry's promise chain finish.
      for (let i = 0; i < 20; i += 1) await Promise.resolve();
      expect(call).not.toHaveBeenCalledWith('auth.account.find');
      expect(call).toHaveBeenCalledWith('triplestore.query', expect.objectContaining({ dataset: 'alice' }));
      expect(call).not.toHaveBeenCalledWith('triplestore.query', expect.objectContaining({ dataset: 'bob' }));
      expect(updates.some(u => u.query.includes('builtVersion'))).toBe(true);
      expect(service.pending).toEqual([]);
      LocalFollowIndexService.stopped.call(service);
    } finally {
      jest.useRealTimers();
    }
  });

  test('a rebuild that cannot even start is retried, and the index stays not ready', async () => {
    jest.useFakeTimers();
    try {
      const { service, call } = makeService();
      call.mockImplementationOnce(async () => {
        throw new Error('triplestore down');
      });
      await service.runRebuild();
      expect(service.ready).toBe(false);
      expect(service.retryTimer).not.toBeNull();
      LocalFollowIndexService.stopped.call(service);
      expect(service.retryTimer).toBeNull();
    } finally {
      jest.useRealTimers();
    }
  });

  describe('followedActors', () => {
    const ask = (service: ServiceInstance, rows: string[], params: { after?: string; limit?: number } = {}) => {
      const queries: string[] = [];
      const call = async (action: string, params: { query: string }) => {
        if (action === 'triplestore.query') queries.push(params.query);
        return rows.map(value => ({ remote: { value } }));
      };
      const answer = LocalFollowIndexService.actions.followedActors.handler.call(service, {
        params: { limit: 2, ...params },
        call
      });
      return { answer, queries };
    };

    test('gives a page of followed actors and where the next begins', async () => {
      const { service } = makeService();
      service.ready = true;
      const first = ask(service, ['https://a.example/1', DAVE]);
      await expect(first.answer).resolves.toEqual({
        origin: ORIGIN,
        actors: ['https://a.example/1', DAVE],
        next: DAVE
      });
      expect(first.queries[0]).not.toContain('FILTER');
      const last = ask(service, ['https://z.example/1'], { after: DAVE });
      await expect(last.answer).resolves.toEqual({ origin: ORIGIN, actors: ['https://z.example/1'], next: null });
      expect(last.queries[0]).toContain(`FILTER(STR(?remote) > "${DAVE}")`);
    });

    test('an address cannot end the string it is put in', async () => {
      const { service } = makeService();
      service.ready = true;
      const { answer, queries } = ask(service, [], { after: 'https://x.example/") } DELETE' });
      await answer;
      expect(queries[0]).toContain('> "https://x.example/\\") } DELETE")');
      await expect(ask(service, [], { after: 'urn:x' }).answer).rejects.toMatchObject({ code: 400 });
    });

    test('does not answer while any Pod is unread, as a missing actor would look unfollowed', async () => {
      const { service } = makeService();
      await expect(ask(service, []).answer).rejects.toMatchObject({ code: 503 });
      service.ready = true;
      service.pending = [`${ORIGIN}/alice`];
      await expect(ask(service, []).answer).rejects.toMatchObject({ code: 503 });
    });
  });
});
