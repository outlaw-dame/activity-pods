const { ServiceBroker } = require('moleculer');
const { AtprotoMigrationApiService } = require('../services/atproto-migration-api.service.mts');
import type { Context, ServiceBroker as MoleculerServiceBroker } from 'moleculer';

// POST /rollback is an alias of cancel. It used to call this.actions.cancel.handler(ctx), which doesn't exist on a
// Moleculer service (this.actions.cancel is a function), so every rollback failed with a TypeError.
describe('atproto-migration-api rollback', () => {
  let broker: MoleculerServiceBroker;
  const rollbackCalls: { params: unknown; meta: unknown }[] = [];

  beforeAll(async () => {
    broker = new ServiceBroker({ logger: false });
    broker.createService({ name: 'api', actions: { addRoute() {} } });
    broker.createService({ name: 'auth.account', actions: {} });
    broker.createService({
      name: 'atproto-migration',
      actions: {
        rollbackMigration(ctx: Context) {
          rollbackCalls.push({ params: ctx.params, meta: ctx.meta });
          return { status: 'rolled_back' };
        }
      }
    });
    broker.createService(AtprotoMigrationApiService);
    await broker.start();
  });

  afterAll(() => broker.stop());

  beforeEach(() => {
    rollbackCalls.length = 0;
  });

  test('rolls back the signed-in owner, like cancel', async () => {
    const webId = 'https://pod.example/alice';
    const result = await broker.call('atproto-migration-api.rollback', {}, { meta: { webId, correlationId: 'req-1' } });
    expect(result).toEqual({ status: 'rolled_back', cancelled: true });
    expect(rollbackCalls).toHaveLength(1);
    expect(rollbackCalls[0]!.params).toEqual({ canonicalAccountId: webId });
    expect(rollbackCalls[0]!.meta).toMatchObject({ initiatedBy: webId, correlationId: 'req-1' });
  });

  test("keeps cancel's owner check", async () => {
    await expect(
      broker.call(
        'atproto-migration-api.rollback',
        { canonicalAccountId: 'https://pod.example/bob' },
        { meta: { webId: 'https://pod.example/alice' } }
      )
    ).rejects.toMatchObject({ code: 403, type: 'ACCESS_DENIED' });
    await expect(broker.call('atproto-migration-api.rollback', {}, { meta: { webId: 'anon' } })).rejects.toMatchObject({
      code: 401
    });
    expect(rollbackCalls).toHaveLength(0);
  });
});
