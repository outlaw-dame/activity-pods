jest.mock(
  'moleculer',
  () => ({
    Errors: {
      MoleculerError: class MoleculerError extends Error {
        constructor(message, code, type) {
          super(message);
          this.code = code;
          this.type = type;
        }
      }
    }
  }),
  { virtual: true }
);
jest.mock(
  'moleculer-web',
  () => ({ Errors: { UnAuthorizedError: class extends Error {}, ERR_INVALID_TOKEN: 'ERR_INVALID_TOKEN' } }),
  { virtual: true }
);

const serviceDefinition = require('../services/core/atproto-linking-retirement.service');

function binding(id, extra = {}) {
  return {
    canonicalAccountId: `https://pod.example/${id}`,
    atprotoSource: 'local',
    atprotoManaged: true,
    updatedAt: '2026-12-01T00:00:00.000Z',
    ...extra
  };
}

function createService(pages, detachImpl) {
  const calls = [];
  const ctx = {
    call: jest.fn(async (action, params) => {
      calls.push([action, params]);
      if (action === 'identitybindings.list') {
        const index = params.since ? Number(params.since) : 0;
        return pages[index];
      }
      if (action === 'identitybindings.detachExternalAtproto') {
        return detachImpl(params);
      }
      throw new Error(`unexpected call ${action}`);
    })
  };
  const service = {
    settings: serviceDefinition.settings,
    logger: { info: jest.fn(), warn: jest.fn() },
    ...serviceDefinition.methods
  };
  const run = (name, params = {}) => serviceDefinition.actions[name].handler.call(service, { ...ctx, params });
  return { run, calls };
}

describe('atproto-linking-retirement', () => {
  const pages = [
    { items: [binding('a'), binding('b', { atprotoSource: 'external', atprotoManaged: false })], nextCursor: '1' },
    { items: [binding('c', { atprotoManaged: false }), binding('d')], nextCursor: null }
  ];

  test('count pages through every binding and changes nothing', async () => {
    const { run, calls } = createService(pages, () => {
      throw new Error('must not detach');
    });
    const result = await run('count');
    expect(result).toEqual({
      dryRun: true,
      linkedCount: 2,
      canonicalAccountIds: ['https://pod.example/b', 'https://pod.example/c']
    });
    expect(calls.filter(([a]) => a === 'identitybindings.detachExternalAtproto')).toHaveLength(0);
    expect(calls.filter(([a]) => a === 'identitybindings.list')).toHaveLength(2);
  });

  test('detachAll detaches only linked bindings and reports failures without stopping', async () => {
    const { run } = createService(pages, ({ canonicalAccountId }) => {
      if (canonicalAccountId.endsWith('/c')) {
        const error = new Error('fenced');
        error.type = 'IDENTITY_BINDING_FENCED';
        throw error;
      }
      return { detached: true };
    });
    const result = await run('detachAll', { confirm: true });
    expect(result.linkedCount).toBe(2);
    expect(result.detachedCount).toBe(1);
    expect(result.results).toEqual([
      { canonicalAccountId: 'https://pod.example/b', detached: true, reason: null },
      { canonicalAccountId: 'https://pod.example/c', detached: false, reason: 'IDENTITY_BINDING_FENCED' }
    ]);
  });

  test('isLinked recognises external or unmanaged bindings only', () => {
    const { isLinked } = serviceDefinition.methods;
    expect(isLinked(binding('x'))).toBe(false);
    expect(isLinked(binding('x', { atprotoSource: 'external' }))).toBe(true);
    expect(isLinked(binding('x', { atprotoManaged: false }))).toBe(true);
    expect(isLinked(null)).toBe(false);
  });

  test('the HTTP detach route refuses without an explicit confirm', async () => {
    const { run } = createService(pages, () => ({ detached: true }));
    await expect(run('detachHttp', {})).rejects.toMatchObject({ type: 'CONFIRM_REQUIRED' });
  });

  test('token comparison is exact', () => {
    const { safeTokenEquals, parseBearerToken } = serviceDefinition.methods;
    expect(safeTokenEquals('secret-token', 'secret-token')).toBe(true);
    expect(safeTokenEquals('secret-token', 'secret-tokeX')).toBe(false);
    expect(safeTokenEquals('', '')).toBe(false);
    expect(parseBearerToken('Bearer abc')).toBe('abc');
    expect(parseBearerToken('Basic abc')).toBe(null);
  });
});
