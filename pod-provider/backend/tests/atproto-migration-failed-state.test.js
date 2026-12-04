jest.mock('ioredis', () => jest.fn(), { virtual: true });

const serviceDefinition = require('../services/core/atproto-migration.service');

function service() {
  const saved = [];
  return {
    ...serviceDefinition.methods,
    saved,
    audit: jest.fn(),
    setState: jest.fn(async (id, state) => saved.push({ ...state }))
  };
}

describe('atproto-migration failed state', () => {
  test('markFailed keeps the last step reached', async () => {
    const svc = service();
    const state = { canonicalAccountId: 'https://pod.example/a', migrationState: 'identity_updated' };
    await svc.markFailed.call(svc, state, { type: 'X' }, 'c1');
    expect(state.migrationState).toBe('failed');
    expect(state.migrationFailedFromState).toBe('identity_updated');
  });

  test('failing again keeps the step from the first failure', async () => {
    const svc = service();
    const state = { canonicalAccountId: 'https://pod.example/a', migrationState: 'repo_imported' };
    await svc.markFailed.call(svc, state, { type: 'X' }, 'c1');
    await svc.markFailed.call(svc, state, { type: 'Y' }, 'c2');
    expect(state.migrationFailedFromState).toBe('repo_imported');
  });

  test('moving on to a step clears it, and the status reports it', async () => {
    const svc = service();
    const state = {
      canonicalAccountId: 'https://pod.example/a',
      migrationState: 'failed',
      migrationFailedFromState: 'pending'
    };
    expect(svc.statusResponse.call(svc, state, 'c').migrationFailedFromState).toBe('pending');
    await svc.updateState.call(svc, state.canonicalAccountId, state, 'service_auth_ready');
    expect(state.migrationFailedFromState).toBeNull();
    expect(svc.statusResponse.call(svc, state, 'c').migrationFailedFromState).toBeNull();
  });
});
