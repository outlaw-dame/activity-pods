import type { SourceSearchRequest } from '../services/utils/provider-search-coordinator.mts';

const { ProviderSearchCoordinator } = require('../services/utils/provider-search-coordinator.mts');

/** Settles a source search that a test holds open. */
type Settle = (page: unknown) => void;
const req = (scope: string, query: string, limit = 10) => ({ scope, request: { query, limit } });
const page = (resourceId: string) => ({ results: [{ resourceId }] });
const wait = () => new Promise(resolve => setImmediate(resolve));
// Bind fixtures per request, not in the shared coordinator.
const bound = (sources: ReadonlyMap<string, unknown>, timeout?: number, maxActive?: number) => {
  const coordinator = new ProviderSearchCoordinator(timeout, maxActive);
  return {
    search: (plan: ReturnType<typeof req>[], signal?: AbortSignal) => coordinator.search(plan, sources, signal)
  };
};

test('only explicitly selected sources receive their own query and preserve grouping', async () => {
  const pub = {
    search: jest.fn<Promise<ReturnType<typeof page>>, [request: SourceSearchRequest]>(async () => page('shared'))
  };
  const personal = {
    search: jest.fn<Promise<ReturnType<typeof page>>, [request: SourceSearchRequest]>(async () => page('shared'))
  };
  const app = {
    search: jest.fn<Promise<ReturnType<typeof page>>, [request: SourceSearchRequest]>(async () => page('app'))
  };
  const c = bound(
    new Map([
      ['public', pub],
      ['personal', personal],
      ['application', app]
    ])
  );
  const results = await c.search([req('personal', 'personal fixture'), req('public', 'public fixture')]);
  expect(results).toEqual([
    { scope: 'personal', status: 'ok', page: page('shared') },
    { scope: 'public', status: 'ok', page: page('shared') }
  ]);
  expect(pub.search.mock.calls[0]![0]).toEqual({ query: 'public fixture', limit: 10 });
  expect(personal.search.mock.calls[0]![0]).toEqual({ query: 'personal fixture', limit: 10 });
  expect(app.search).not.toHaveBeenCalled();
});
test('missing, failed and invalid sources are unavailable, distinct from empty results', async () => {
  const c = bound(
    new Map([
      ['public', { search: async () => ({ results: [] }) }],
      [
        'personal',
        {
          search: async () => {
            throw Error('fixture backend details');
          }
        }
      ],
      ['provider', { search: async () => ({ results: [{ resourceId: 'one' }, { resourceId: 'two' }] }) }]
    ])
  );
  expect(
    await c.search([req('public', 'a'), req('personal', 'b'), req('application', 'c'), req('provider', 'd', 1)])
  ).toEqual([
    { scope: 'public', status: 'ok', page: { results: [] } },
    { scope: 'personal', status: 'unavailable' },
    { scope: 'application', status: 'unavailable' },
    { scope: 'provider', status: 'unavailable' }
  ]);
});
test('validates the complete plan before invoking any adapter', async () => {
  const pub = { search: jest.fn(async () => page('one')) };
  const c = bound(new Map([['public', pub]]));
  await expect(c.search([req('public', 'a'), req('public', 'b')])).rejects.toThrow('Invalid search plan');
  await expect(c.search([req('public', 'a'), req('personal', 'b', 101)])).rejects.toThrow('Invalid search plan');
  expect(pub.search).not.toHaveBeenCalled();
});
test('cancellation preserves outstanding-operation capacity until the adapter settles', async () => {
  let complete: Settle | undefined;
  const source = {
    search: jest.fn(
      () =>
        new Promise(resolve => {
          complete = resolve;
        })
    )
  };
  const c = bound(new Map([['public', source]]), 1000, 1);
  const ctl = new AbortController();
  const running = c.search([req('public', 'first')], ctl.signal);
  await wait();
  ctl.abort();
  expect(await running).toEqual([{ scope: 'public', status: 'unavailable' }]);
  expect(await c.search([req('public', 'second')])).toEqual([{ scope: 'public', status: 'unavailable' }]);
  expect(source.search).toHaveBeenCalledTimes(1);
  complete!(page('late'));
  await wait();
  source.search.mockResolvedValueOnce(page('fresh'));
  expect(await c.search([req('public', 'third')])).toEqual([{ scope: 'public', status: 'ok', page: page('fresh') }]);
});
test('deadline returns unavailable for a slow source without implicit fallback', async () => {
  let complete: Settle | undefined;
  const slow = {
    search: jest.fn(
      () =>
        new Promise(resolve => {
          complete = resolve;
        })
    )
  };
  const other = { search: jest.fn(async () => page('other')) };
  const c = bound(
    new Map([
      ['public', slow],
      ['personal', other]
    ]),
    100,
    2
  );
  expect(await c.search([req('public', 'a')])).toEqual([{ scope: 'public', status: 'unavailable' }]);
  expect(other.search).not.toHaveBeenCalled();
  complete!(page('late'));
});

test('a shared coordinator uses only the current request bindings, including overlapping personal queries', async () => {
  const c = new ProviderSearchCoordinator(1000, 2);
  let resolveA: Settle | undefined;
  const a = {
    search: jest.fn(
      () =>
        new Promise(resolve => {
          resolveA = resolve;
        })
    )
  };
  const b = { search: jest.fn(async () => page('b-only')) };
  const plan = [req('personal', 'same query')];
  const first = c.search(plan, new Map([['personal', a]]));
  await wait();
  expect(await c.search(plan, new Map([['personal', b]]))).toEqual([
    { scope: 'personal', status: 'ok', page: page('b-only') }
  ]);
  resolveA!(page('a-only'));
  expect(await first).toEqual([{ scope: 'personal', status: 'ok', page: page('a-only') }]);
  expect(a.search).toHaveBeenCalledTimes(1);
  expect(b.search).toHaveBeenCalledTimes(1);
  expect(await c.search(plan, new Map())).toEqual([{ scope: 'personal', status: 'unavailable' }]);
});

test('sparse plans are rejected before any source runs and sparse results are unavailable', async () => {
  const c = new ProviderSearchCoordinator();
  const source = { search: jest.fn(async () => ({ results: new Array(1) })) };
  const sources = new Map([['public', source]]);
  const malformed = [req('public', 'fixture')];
  malformed.length = 2;
  await expect(c.search(malformed, sources)).rejects.toThrow('Invalid search plan');
  expect(source.search).not.toHaveBeenCalled();
  expect(await c.search([req('public', 'fixture')], sources)).toEqual([{ scope: 'public', status: 'unavailable' }]);
});

test('capacity is shared across separate request binding maps', async () => {
  const c = new ProviderSearchCoordinator(1000, 1);
  let finish: Settle | undefined;
  const a = {
    search: jest.fn(
      () =>
        new Promise(resolve => {
          finish = resolve;
        })
    )
  };
  const b = { search: jest.fn(async () => page('b-only')) };
  const plan = [req('personal', 'fixture')];
  const first = c.search(plan, new Map([['personal', a]]));
  await wait();
  expect(await c.search(plan, new Map([['personal', b]]))).toEqual([{ scope: 'personal', status: 'unavailable' }]);
  expect(b.search).not.toHaveBeenCalled();
  finish!(page('a-only'));
  await first;
  await wait();
  expect(await c.search(plan, new Map([['personal', b]]))).toEqual([
    { scope: 'personal', status: 'ok', page: page('b-only') }
  ]);
});

test('scope budgets preserve capacity for unrelated sources until actual settlement', async () => {
  const c = new ProviderSearchCoordinator(1000, 2, { personal: 1 });
  let finish: Settle | undefined;
  const slow = {
    search: jest.fn(
      () =>
        new Promise(resolve => {
          finish = resolve;
        })
    )
  };
  const pub = { search: jest.fn(async () => page('public-only')) };
  const sources = new Map([
    ['personal', slow],
    ['public', pub]
  ]);
  const ctl = new AbortController();
  const first = c.search([req('personal', 'first')], sources, ctl.signal);
  await wait();
  ctl.abort();
  expect(await first).toEqual([{ scope: 'personal', status: 'unavailable' }]);
  expect(await c.search([req('personal', 'second'), req('public', 'public')], sources)).toEqual([
    { scope: 'personal', status: 'unavailable' },
    { scope: 'public', status: 'ok', page: page('public-only') }
  ]);
  expect(slow.search).toHaveBeenCalledTimes(1);
  finish!(page('late'));
  await wait();
  slow.search.mockResolvedValueOnce(page('fresh'));
  expect(await c.search([req('personal', 'third')], sources)).toEqual([
    { scope: 'personal', status: 'ok', page: page('fresh') }
  ]);
});
test('scope budgets validate configuration, snapshot limits and preserve global capacity', async () => {
  for (const limits of [
    { personal: 0 },
    { personal: 3 },
    { unknown: 1 },
    { personal: 1.5 },
    { personal: '1' },
    null,
    []
  ])
    expect(() => new ProviderSearchCoordinator(1000, 2, limits)).toThrow('Invalid search coordinator configuration');
  const limits = { personal: 1 };
  const c = new ProviderSearchCoordinator(1000, 2, limits);
  limits.personal = 2;
  let finishPersonal: Settle | undefined, finishPublic: Settle | undefined;
  const personal = {
    search: jest.fn(
      () =>
        new Promise(resolve => {
          finishPersonal = resolve;
        })
    )
  };
  const pub = {
    search: jest.fn(
      () =>
        new Promise(resolve => {
          finishPublic = resolve;
        })
    )
  };
  const provider = { search: jest.fn(async () => page('provider')) };
  const sources = new Map([
    ['personal', personal],
    ['public', pub],
    ['provider', provider]
  ]);
  const first = c.search([req('personal', 'a'), req('public', 'b')], sources);
  await wait();
  expect(await c.search([req('personal', 'c'), req('provider', 'd')], sources)).toEqual([
    { scope: 'personal', status: 'unavailable' },
    { scope: 'provider', status: 'unavailable' }
  ]);
  expect(provider.search).not.toHaveBeenCalled();
  finishPersonal!(page('personal'));
  finishPublic!(page('public'));
  await first;
  await wait();
  expect(await c.search([req('provider', 'd')], sources)).toEqual([
    { scope: 'provider', status: 'ok', page: page('provider') }
  ]);
});
