jest.mock('ioredis', () => jest.fn(), { virtual: true });

const { AtprotoMigrationService: serviceDefinition } = require('../services/core/atproto-migration.service.mts');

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

  test('rollback keeps the step the move had reached, through a failure', async () => {
    const svc = service();
    svc.requireCorrelationId = () => 'c';
    svc.getSecretBundle = async () => null;
    svc.deleteSecretBundle = async () => {};
    const state = { canonicalAccountId: 'https://pod.example/a', migrationState: 'identity_updated' };
    await svc.markFailed.call(svc, state, { type: 'X' }, 'c1');
    svc.getState = async () => state;
    const ctx = { params: { canonicalAccountId: state.canonicalAccountId }, call: jest.fn() };
    const result = await serviceDefinition.actions.rollbackMigration.handler.call(svc, ctx);
    expect(result.migrationState).toBe('rolled_back');
    expect(result.migrationRolledBackFromState).toBe('identity_updated');
  });

  test('the furthest step survives a resume that restarts from pending', async () => {
    const svc = service();
    const state = { canonicalAccountId: 'https://pod.example/a', migrationState: 'none' };
    await svc.updateState.call(svc, state.canonicalAccountId, state, 'pending');
    await svc.updateState.call(svc, state.canonicalAccountId, state, 'identity_updated');
    await svc.markFailed.call(svc, state, { type: 'X' }, 'c1');
    await svc.updateState.call(svc, state.canonicalAccountId, state, 'pending');
    await svc.markFailed.call(svc, state, { type: 'Y' }, 'c2');
    expect(state.migrationFailedFromState).toBe('pending');
    expect(state.migrationHighestStep).toBe('identity_updated');
    expect(svc.statusResponse.call(svc, state, 'c').migrationHighestStep).toBe('identity_updated');
  });
});
