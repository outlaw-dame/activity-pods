'use strict';

process.env.SEMAPPS_AVAILABLE_LOCALES ||= 'en';
process.env.SEMAPPS_AUTH_RESERVED_USER_NAMES ||= 'admin';

const {
  ActivityPubDeliveryReconcilerService: service
} = require('../services/activitypub-delivery-reconciler.service.mts');

test('account cursor persists keyset progress and deletes state at wraparound', async () => {
  const redis = {
    get: jest.fn(async () => 'urn:AuthAccount:010'),
    eval: jest.fn(async () => 1)
  };
  const context = {
    reconciliationRedis: redis,
    settings: { accountCursorKey: 'cursor-key', reconciliationLockKey: 'lease-key' }
  };

  await expect(service.methods.getAccountCursor.call(context)).resolves.toBe('urn:AuthAccount:010');
  await expect(service.methods.setAccountCursor.call(context, 'urn:AuthAccount:011', 'owner-token')).resolves.toBe(true);
  expect(redis.eval).toHaveBeenCalledWith(expect.stringContaining("redis.call('get', KEYS[1]) ~= ARGV[1]"), 2, 'lease-key', 'cursor-key', 'owner-token', '0', 'urn:AuthAccount:011');

  await expect(service.methods.setAccountCursor.call(context, null, 'owner-token')).resolves.toBe(true);
  expect(redis.eval).toHaveBeenCalledWith(expect.stringContaining("redis.call('del', KEYS[2])"), 2, 'lease-key', 'cursor-key', 'owner-token', '1', '');

  redis.eval.mockResolvedValueOnce(0);
  await expect(service.methods.setAccountCursor.call(context, null, 'stale-token')).resolves.toBe(false);
});

test('empty account cursor state starts at the first keyset page', async () => {
  const context = {
    reconciliationRedis: { get: jest.fn(async () => null) },
    settings: { accountCursorKey: 'cursor-key' }
  };

  await expect(service.methods.getAccountCursor.call(context)).resolves.toBeNull();
});
