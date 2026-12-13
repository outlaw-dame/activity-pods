/**
 * Expired MLS KeyPackages are deleted where they are stored: in each Pod's own dataset. Before: the sweep ran
 * against a `users` dataset that Pod providers don't have, failed on every run ("The dataset users doesn't
 * exist") and never removed anything.
 */
const { sweepExpiredKeyPackages } = require('../services/mls-keys.service.mts');

const cutoff = '2026-11-14T00:00:00.000Z';

function fakeBroker({ datasets, fail = () => null }) {
  const updates = [];
  const call = async (action, params) => {
    if (action === 'triplestore.dataset.list') return datasets;
    if (action === 'triplestore.update') {
      updates.push(params);
      const error = fail(params.dataset);
      if (error) throw error;
      return undefined;
    }
    throw new Error(`unexpected action ${action}`);
  };
  return { call, updates };
}

test('sweeps every listed dataset, never a fixed users dataset', async () => {
  const { call, updates } = fakeBroker({ datasets: ['settings', 'testr1', 'alice', 'alice', '', null] });
  const result = await sweepExpiredKeyPackages(call, cutoff);
  expect(updates.map(u => u.dataset)).toEqual(['settings', 'testr1', 'alice']);
  expect(updates.every(u => u.webId === 'system')).toBe(true);
  expect(updates[0].query).toContain('mls:KeyPackage');
  expect(updates[0].query).toContain(cutoff);
  expect(updates.some(u => u.dataset === 'users')).toBe(false);
  expect(result).toEqual({ datasets: 3, failed: 0, firstError: null });
});

test('a dataset that fails is counted and the others are still swept', async () => {
  const { call, updates } = fakeBroker({
    datasets: ['a', 'b', 'c'],
    fail: dataset => (dataset === 'b' ? new Error('The dataset b does not exist') : null)
  });
  const result = await sweepExpiredKeyPackages(call, cutoff);
  expect(updates.map(u => u.dataset)).toEqual(['a', 'b', 'c']);
  expect(result).toEqual({ datasets: 3, failed: 1, firstError: 'The dataset b does not exist' });
});

test('no datasets means no updates', async () => {
  const { call, updates } = fakeBroker({ datasets: [] });
  expect(await sweepExpiredKeyPackages(call, cutoff)).toEqual({ datasets: 0, failed: 0, firstError: null });
  expect(updates).toEqual([]);
});
