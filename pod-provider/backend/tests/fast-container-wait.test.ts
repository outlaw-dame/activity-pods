const {
  waitForControlledContainer
}: typeof import('../services/utils/fast-container-wait.mts') = require('../services/utils/fast-container-wait.mts');

const WEBID = 'https://pod.example/alice';
const CONTAINER = 'https://pod.example/alice/key';

interface CtxOptions {
  existAfter?: number;
  getUri?: (params: Record<string, unknown>) => Promise<string>;
  exist?: (params: Record<string, unknown>) => Promise<boolean>;
}

function ctxWith({ existAfter = 0, getUri = async () => CONTAINER, exist }: CtxOptions = {}) {
  let checks = 0;
  const call = jest.fn(async (action: string, params: Record<string, unknown>): Promise<unknown> => {
    if (action === 'keys.container.getContainerUri') return getUri(params);
    if (action === 'ldp.container.exist') {
      if (exist) return exist(params);
      checks += 1;
      return checks > existAfter;
    }
    if (action === 'keys.container.waitForContainerCreation') return undefined;
    throw new Error(`unexpected ${action}`);
  });
  return { call, checks: () => checks };
}

describe('waitForControlledContainer', () => {
  test('polls quickly until the container exists, then runs the service’s own wait once for that container', async () => {
    const ctx = ctxWith({ existAfter: 3 });
    const started = Date.now();
    await waitForControlledContainer(ctx, 'keys.container', WEBID);
    expect(Date.now() - started).toBeLessThan(1000);
    expect(ctx.checks()).toBe(4);
    expect(ctx.call).toHaveBeenLastCalledWith('keys.container.waitForContainerCreation', { containerUri: CONTAINER });
  });

  test('hands over to the service’s own wait after maxWaitMs', async () => {
    const ctx = ctxWith({ exist: async () => false });
    await waitForControlledContainer(ctx, 'keys.container', WEBID, { maxWaitMs: 120 });
    expect(ctx.call).toHaveBeenLastCalledWith('keys.container.waitForContainerCreation', { containerUri: CONTAINER });
  });

  test('falls back to the original wait by webId when the container URI cannot be resolved', async () => {
    const ctx = ctxWith({
      getUri: async () => {
        throw new Error('no registry');
      }
    });
    await waitForControlledContainer(ctx, 'keys.container', WEBID);
    expect(ctx.call).toHaveBeenLastCalledWith('keys.container.waitForContainerCreation', { webId: WEBID });
  });

  test('passes the service’s own wait failure through', async () => {
    const ctx = ctxWith();
    ctx.call.mockImplementation(async action => {
      if (action === 'keys.container.getContainerUri') return CONTAINER;
      if (action === 'ldp.container.exist') return true;
      throw new Error('wait failed');
    });
    await expect(waitForControlledContainer(ctx, 'keys.container', WEBID)).rejects.toThrow('wait failed');
  });
});
