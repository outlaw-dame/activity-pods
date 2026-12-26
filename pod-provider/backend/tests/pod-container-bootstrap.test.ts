const {
  PodContainerBootstrapMiddleware,
  containerLevels,
  eachLimited
} = require('../middlewares/pod-container-bootstrap.mts');

const STORAGE = 'https://pod.example/alice';

interface ContainerOptions {
  path: string;
  [key: string]: unknown;
}
interface RegistryOptions {
  containers: ContainerOptions[];
  podProvider?: boolean;
  failPaths?: string[];
}

function registry({ containers, podProvider = true, failPaths = [] }: RegistryOptions) {
  const calls: string[] = [];
  const created = new Set<string>();
  let inFlight = 0;
  let maxInFlight = 0;
  const logs: { info: unknown[][]; warn: unknown[][] } = { info: [], warn: [] };
  const service = {
    name: 'ldp.registry',
    settings: { podProvider },
    logger: { info: (...a: unknown[]) => logs.info.push(a), warn: (...a: unknown[]) => logs.warn.push(a) },
    actions: {
      list: jest.fn(async () => Object.fromEntries(containers.map(c => [c.path, c])))
    }
  };
  const ctx = {
    params: { webId: `${STORAGE}`, accountData: { username: 'alice' } },
    call: jest.fn(async (action: string, params: { containerUri: string; [key: string]: unknown }) => {
      if (action === 'solid-storage.getUrl') return STORAGE;
      if (action !== 'ldp.container.createAndAttach') throw new Error(`unexpected ${action}`);
      const rel = params.containerUri.slice(STORAGE.length).replace(/^\/+|\/+$/g, '');
      const parent = rel.includes('/') ? rel.slice(0, rel.lastIndexOf('/')) : '';
      // A parent must exist before its child is created, as it would after createAndAttach's own parent step.
      if (rel && parent && !created.has(parent)) throw new Error(`parent ${parent} missing for ${rel}`);
      inFlight += 1;
      maxInFlight = Math.max(maxInFlight, inFlight);
      await new Promise(r => setTimeout(r, 5));
      inFlight -= 1;
      calls.push(rel);
      if (failPaths.includes(rel)) throw new Error('boom');
      created.add(rel);
    })
  };
  return { service, ctx, calls, created, logs, maxInFlight: () => maxInFlight };
}

function handlerFor(
  service: ReturnType<typeof registry>['service'],
  options: { enabled?: boolean; concurrency?: number }
) {
  const original = jest.fn();
  const wrapped = PodContainerBootstrapMiddleware(options).localEvent(original, {
    name: 'auth.registered',
    service
  });
  return { wrapped, original };
}

describe('containerLevels', () => {
  test('groups containers by depth and adds unregistered ancestors without permissions', () => {
    const levels = containerLevels([
      { path: '/as/note', acceptedTypes: ['Note'] },
      { path: '/' },
      { path: '/as/actor' },
      { path: '/files' }
    ]);
    expect(levels.map((l: ContainerOptions[]) => l.map(o => o.path))).toEqual([
      ['/'],
      ['/as', '/files'],
      ['/as/note', '/as/actor']
    ]);
    expect(levels[1][0]).toEqual({ path: '/as', permissions: {} });
  });

  test('registered options win over the implicit ancestor', () => {
    const levels = containerLevels([{ path: '/as/note' }, { path: '/as', title: 'AS' }]);
    expect(levels[0]).toEqual([{ path: '/as', title: 'AS' }]);
  });
});

describe('eachLimited', () => {
  test('never runs more than the limit at once and runs every item', async () => {
    let now = 0;
    let max = 0;
    const seen: number[] = [];
    await eachLimited([1, 2, 3, 4, 5, 6, 7], 3, async (i: number) => {
      now += 1;
      max = Math.max(max, now);
      await new Promise(r => setTimeout(r, 2));
      seen.push(i);
      now -= 1;
    });
    expect(max).toBe(3);
    expect(seen.sort()).toEqual([1, 2, 3, 4, 5, 6, 7]);
  });
});

describe('PodContainerBootstrapMiddleware', () => {
  const containers = [
    { path: '/' },
    { path: '/as/note' },
    { path: '/as/actor' },
    { path: '/as/collection' },
    { path: '/files' },
    { path: '/semapps/keys/public' },
    { path: '/semapps/keys/private' },
    { path: '/semapps/keys' }
  ];

  test('creates every container, parents before children, with bounded concurrency', async () => {
    const r = registry({ containers });
    const { wrapped, original } = handlerFor(r.service, { enabled: true, concurrency: 2 });
    await wrapped(r.ctx);
    expect(original).not.toHaveBeenCalled();
    expect(new Set(r.calls)).toEqual(
      new Set([
        '',
        'as',
        'as/note',
        'as/actor',
        'as/collection',
        'files',
        'semapps',
        'semapps/keys',
        'semapps/keys/public',
        'semapps/keys/private'
      ])
    );
    expect(r.maxInFlight()).toBe(2);
    expect(r.service.actions.list).toHaveBeenCalledWith({ dataset: 'alice' }, { parentCtx: r.ctx });
    const createCall = r.ctx.call.mock.calls.find(([, p]) => p?.containerUri === `${STORAGE}/as/note`);
    expect(createCall![1]).toEqual({
      containerUri: `${STORAGE}/as/note`,
      options: { path: '/as/note' },
      webId: STORAGE
    });
  });

  test('a container that fails is logged and the rest are still created', async () => {
    const r = registry({ containers, failPaths: ['files'] });
    const { wrapped } = handlerFor(r.service, { enabled: true, concurrency: 4 });
    await wrapped(r.ctx);
    expect(r.created.has('semapps/keys/private')).toBe(true);
    expect(r.created.has('files')).toBe(false);
    expect(r.logs.warn[0]![1]).toBe('/files');
  });

  test('does nothing outside the Pod provider config, like SemApps', async () => {
    const r = registry({ containers, podProvider: false });
    const { wrapped } = handlerFor(r.service, { enabled: true });
    await wrapped(r.ctx);
    expect(r.ctx.call).not.toHaveBeenCalled();
  });

  test('leaves other events, other services and the off switch alone', () => {
    const next = jest.fn();
    const mw = PodContainerBootstrapMiddleware({ enabled: true });
    expect(mw.localEvent(next, { name: 'auth.registered', service: { name: 'webid' } })).toBe(next);
    expect(mw.localEvent(next, { name: 'auth.connected', service: { name: 'ldp.registry' } })).toBe(next);
    expect(
      PodContainerBootstrapMiddleware({ enabled: false }).localEvent(next, {
        name: 'auth.registered',
        service: { name: 'ldp.registry' }
      })
    ).toBe(next);
  });
});

describe('signup timing', () => {
  test('records each step once and logs one line without email', () => {
    const { createSignupTiming } = require('../services/utils/signup-identity-provisioning.mts');
    let t = 1000;
    const timing = createSignupTiming({ enabled: true, now: () => t });
    t = 1200;
    timing.lap('webid');
    t = 1250;
    timing.lap('attachWebId');
    const info = jest.fn();
    timing.log({ info }, 'alice', 'ok');
    expect(info).toHaveBeenCalledWith('[signup] timing user=alice outcome=ok total=250ms webid=200ms attachWebId=50ms');
  });
});
