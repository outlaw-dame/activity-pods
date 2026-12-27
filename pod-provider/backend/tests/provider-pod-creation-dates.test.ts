// The provider dashboard's creation dates: signup and groups.create store one, and an account from before that
// shows the dc:created of its WebID document, read from its own Pod. A date nobody recorded stays missing.
process.env.SEMAPPS_AVAILABLE_LOCALES ||= 'en';
process.env.SEMAPPS_AUTH_RESERVED_USER_NAMES ||= '';
jest.mock('../config/config.js', () => ({ BASE_URL: 'https://pods.example', ENABLE_GROUPS: true }));
const { UserSettingsApiService } = require('../services/dashboard/user-settings-api.service.mts');
const { GroupsService } = require('../services/groups.mts');
const { AuthService } = require('../services/core/auth.mts');
const { podCreationDates } = require('../lib/pod-created-at.mts');

interface Query {
  dataset: string;
  query: string;
  webId: string;
}
interface Answer {
  data: { username: string; createdAt?: string }[];
  total: number;
  pods: { total: number; newThisWeek: number; newThisMonth: number; activeThisMonth: number | null };
}

const DAY = 24 * 60 * 60 * 1000;
const daysAgo = (days: number) => new Date(Date.now() - days * DAY).toISOString();
const pod = (username: string, fields: object = {}) => ({
  webId: `https://pods.example/${username}`,
  username,
  ...fields
});

/** The dashboard service over `accounts`, with `inPods` the dc:created stored in each Pod's dataset. */
function dashboard(accounts: object[], inPods: Record<string, string | Error> = {}) {
  const queries: Query[] = [];
  const ctx = {
    meta: { webId: 'https://pods.example/provider' },
    params: {},
    call: jest.fn(async (action: string, params: Query) => {
      if (action === 'auth.account.find') return accounts;
      if (action !== 'triplestore.query') throw new Error(`Unexpected action: ${action}`);
      queries.push(params);
      const found = inPods[params.dataset];
      if (found instanceof Error) throw found;
      return found ? [{ created: { value: found } }] : [];
    })
  };
  const service = {
    settings: {},
    logger: { warn: jest.fn(), info: jest.fn(), error: jest.fn(), debug: jest.fn() },
    ...UserSettingsApiService.methods,
    requireProvider: jest.fn(),
    // Read elsewhere, and tested in provider-pods.test.ts.
    readPodDetails: jest.fn().mockResolvedValue({ disabled: new Set(), lastActive: new Map(), incidents: new Map() }),
    readLastActivityOrNull: jest.fn().mockResolvedValue(new Map()),
    providerActors: new Set(['https://pods.example/provider']),
    mrfProxyRaw: jest.fn().mockResolvedValue(null),
    _announcements: [],
    _invitations: [],
    _podDates: new Map()
  };
  const run = (action: 'providerListPods' | 'providerStats'): Promise<Answer> =>
    UserSettingsApiService.actions[action].call(service, ctx);
  return { run, queries, service };
}

describe('GET /provider/pods', () => {
  test('shows the stored date of a new account without reading its Pod', async () => {
    const createdAt = daysAgo(1);
    const { run, queries } = dashboard([pod('alice', { createdAt })]);
    expect((await run('providerListPods')).data[0]).toMatchObject({ username: 'alice', createdAt });
    expect(queries).toEqual([]);
  });

  test('shows the date in the Pod of an older account, sorts by it, and leaves an unknown one out', async () => {
    const [recent, old, oldest] = [daysAgo(1), daysAgo(40), daysAgo(400)];
    const { run, queries } = dashboard(
      [pod('unknown'), pod('carol'), pod('alice', { createdAt: recent }), pod('bob')],
      {
        bob: old,
        carol: oldest
      }
    );
    const { data, total } = await run('providerListPods');
    expect(total).toBe(4);
    expect(data.map(({ username, createdAt }) => [username, createdAt])).toEqual([
      ['alice', recent],
      ['bob', old],
      ['carol', oldest],
      ['unknown', undefined]
    ]);
    // Each query reads one WebID, in that Pod's own dataset.
    expect(queries.map(({ dataset }) => dataset).sort()).toEqual(['bob', 'carol', 'unknown']);
    for (const { dataset, query, webId } of queries) {
      expect(query).toContain(`<https://pods.example/${dataset}> <http://purl.org/dc/terms/created> ?created`);
      expect(webId).toBe('system');
    }
  });

  test('reads each Pod once', async () => {
    const { run, queries } = dashboard([pod('bob'), pod('unknown')], { bob: daysAgo(40) });
    const first = await run('providerListPods');
    expect(await run('providerListPods')).toEqual(first);
    expect(queries).toHaveLength(2);
  });

  test('still lists the Pods when one cannot be read, and asks that one again', async () => {
    const inPods: Record<string, string | Error> = { bob: new Error('store down'), carol: daysAgo(3) };
    const { run, service } = dashboard([pod('bob'), pod('carol')], inPods);
    const { data } = await run('providerListPods');
    expect(data.map(p => [p.username, p.createdAt])).toEqual([
      ['carol', inPods.carol],
      ['bob', undefined]
    ]);
    expect(service.logger.warn).toHaveBeenCalledTimes(1);
    inPods.bob = daysAgo(2);
    expect((await run('providerListPods')).data[0]).toMatchObject({ username: 'bob', createdAt: inPods.bob });
  });
});

test('a deleted account is neither listed, counted nor looked up', async () => {
  // As auth.account.setTombstone leaves it: only these fields, for a year, while its dataset is removed after a day.
  const deleted = pod('gone', { deletedAt: daysAgo(2) });
  const { run, queries } = dashboard([pod('alice', { createdAt: daysAgo(1) }), deleted], { gone: daysAgo(3) });
  const { data, total } = await run('providerListPods');
  expect([data.map(p => p.username), total]).toEqual([['alice'], 1]);
  expect((await run('providerStats')).pods).toMatchObject({ total: 1, newThisWeek: 1, newThisMonth: 1 });
  expect(queries).toEqual([]);
});

test('many Pods that cannot be read make one log line', async () => {
  const down = new Error('store down');
  const { run, service } = dashboard([pod('bob'), pod('carol'), pod('dave')], { bob: down, carol: down, dave: down });
  await run('providerListPods');
  expect(service.logger.warn.mock.calls).toEqual([[expect.stringContaining('not read for 3 Pod(s)')]]);
});

test('GET /provider/stats counts new Pods from stored and Pod dates', async () => {
  const { run } = dashboard(
    [pod('alice', { createdAt: daysAgo(1) }), pod('bob'), pod('carol'), pod('dave'), pod('unknown')],
    { bob: daysAgo(2), carol: daysAgo(20), dave: daysAgo(90) }
  );
  expect((await run('providerStats')).pods).toMatchObject({ total: 5, newThisWeek: 2, newThisMonth: 3 });
});

test('GET /provider/stats counts the Pods used in the last 30 days, and says when that is unknown', async () => {
  const deleted = pod('gone', { deletedAt: daysAgo(2) });
  const { run, service } = dashboard([pod('alice'), pod('bob'), pod('never'), deleted]);
  const read = service.readLastActivityOrNull;
  read.mockResolvedValue(
    new Map([
      ['https://pods.example/alice', daysAgo(1)],
      ['https://pods.example/bob', daysAgo(31)]
    ])
  );
  expect((await run('providerStats')).pods).toMatchObject({ total: 3, activeThisMonth: 1 });
  expect(read).toHaveBeenCalledWith(['alice', 'bob', 'never'].map(name => `https://pods.example/${name}`));

  read.mockResolvedValue(null);
  expect((await run('providerStats')).pods).toMatchObject({ total: 3, activeThisMonth: null });
});

describe('podCreationDates', () => {
  test('writes dates as ISO 8601 UTC and does not trust one that is invalid or in the future', async () => {
    const answers: Record<string, string> = { a: '2024-03-01T12:00:00+02:00', b: 'yesterday', c: daysAgo(-1) };
    const call = async (_action: string, { dataset }: Query) => [{ created: { value: answers[dataset] } }];
    expect(await podCreationDates([pod('a'), pod('b'), pod('c')], { call, cache: new Map() })).toEqual([
      '2024-03-01T10:00:00.000Z',
      undefined,
      undefined
    ]);
  });

  test('starts no lookup once its time is up, and leaves those Pods to the next request', async () => {
    const call = jest.fn();
    const cache = new Map();
    expect(await podCreationDates([pod('a')], { call, cache, budgetMs: 0 })).toEqual([undefined]);
    expect(call).not.toHaveBeenCalled();
    expect(cache.size).toBe(0);
  });

  test('runs a limited number of lookups at a time', async () => {
    let running = 0;
    let most = 0;
    const call = async () => {
      most = Math.max(most, ++running);
      await new Promise(resolve => setImmediate(resolve));
      running--;
      return [];
    };
    const accounts = Array.from({ length: 20 }, (_, i) => pod(`user${i}`));
    await podCreationDates(accounts, { call, cache: new Map(), concurrency: 3 });
    expect(most).toBe(3);
  });
});

describe('a new account stores its creation date', () => {
  /** Runs `action` until auth.account.create, and answers what it was given. */
  async function accountCreatedBy(
    action: { call(service: object, ctx: object): Promise<unknown> },
    service: object,
    params: object
  ) {
    const stop = new Error('stop after auth.account.create');
    let created: { createdAt: string } | undefined;
    const ctx = {
      params,
      meta: { webId: 'https://pods.example/alice' },
      call: async (name: string, input: { createdAt: string }) => {
        if (name === 'activitypub.actor.get') return { type: 'foaf:Person' };
        if (name !== 'auth.account.create') return true;
        created = input;
        throw stop;
      }
    };
    await expect(action.call(service, ctx)).rejects.toBe(stop);
    return created!;
  }
  const expectNow = (createdAt: string, before: number) => {
    expect(new Date(createdAt).toISOString()).toBe(createdAt);
    expect(Date.parse(createdAt)).toBeGreaterThanOrEqual(before);
    expect(Date.parse(createdAt)).toBeLessThanOrEqual(Date.now());
  };

  test('at signup, whatever date the request carries', async () => {
    const before = Date.now();
    const service = {
      logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn() },
      pickAccountData: (rest: object) => rest
    };
    const params = {
      username: 'alice',
      email: 'alice@example.org',
      password: 'x',
      createdAt: '2001-01-01T00:00:00.000Z'
    };
    expectNow((await accountCreatedBy(AuthService.actions.signup, service, params)).createdAt, before);
  });

  test('when a group is created', async () => {
    const before = Date.now();
    const { create } = GroupsService.actions;
    const params = { id: 'photography', type: 'foaf:Group' };
    expectNow((await accountCreatedBy(create.handler || create, {}, params)).createdAt, before);
  });
});
