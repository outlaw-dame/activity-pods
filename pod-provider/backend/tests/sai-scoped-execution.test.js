const { executeScopedTransaction, readScopedOutcome } = require('../services/utils/sai-scoped-execution.mts');
const plan = { update: 'update', outcomeQuery: 'outcome' };
const binding = value => ({ type: 'literal', datatype: 'http://www.w3.org/2001/XMLSchema#boolean', value: String(value) });
const snapshot = (recorded, current, projection) => [{ recorded: binding(recorded), current: binding(current), projection: binding(projection) }];
test('lost write response is resolved by the persisted receipt and exact projection', async () => {
  const store = { select: jest.fn().mockResolvedValueOnce(snapshot(false, false, false))
    .mockResolvedValueOnce(snapshot(true, true, true)), update: jest.fn(async () => { throw Error('timeout'); }) };
  await expect(executeScopedTransaction(store, plan)).resolves.toBe('committed-current');
  expect(store.update).toHaveBeenCalledTimes(1);
});
test.each([
  [snapshot(true, true, true), 'committed-current'],
  [snapshot(true, false, false), 'committed-not-current'],
  [snapshot(true, true, false), 'reconciliation-required']
])('known outcome is read-only on retries', async (rows, expected) => {
  const store = { select: jest.fn(async () => rows), update: jest.fn() };
  await expect(executeScopedTransaction(store, plan)).resolves.toBe(expected);
  expect(store.update).not.toHaveBeenCalled();
});
test('unconfirmed update is not silently retried or reported successful', async () => {
  const store = { select: jest.fn(async () => snapshot(false, false, false)), update: jest.fn(async () => {}) };
  await expect(executeScopedTransaction(store, plan)).resolves.toBe('unconfirmed');
  expect(store.update).toHaveBeenCalledTimes(1);
});
test.each([[], [{ recorded: true }], [...snapshot(true,true,true), ...snapshot(true,true,true)]])(
  'ambiguous or malformed readback denies before writing', async rows => {
    const store = { select: jest.fn(async () => rows), update: jest.fn() };
    await expect(executeScopedTransaction(store, plan)).resolves.toBe('reconciliation-required');
    expect(store.update).not.toHaveBeenCalled();
    await expect(readScopedOutcome(store, plan)).rejects.toThrow();
  });
test('failed post-update readback requires reconciliation', async () => {
  const store = { select: jest.fn().mockResolvedValueOnce(snapshot(false,false,false)).mockRejectedValueOnce(Error('down')),
    update: jest.fn(async () => {}) };
  await expect(executeScopedTransaction(store, plan)).resolves.toBe('reconciliation-required');
});
