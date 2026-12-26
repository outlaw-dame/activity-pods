const {
  scopedEpochWhere,
  readScopedEpoch,
  beginScopedEpoch,
  finishScopedEpoch
} = require('../services/utils/sai-scoped-epoch.mts');
const owner = 'https://provider.example/alice',
  app = 'https://app.example/client';
const token = '00000000-0000-4000-8000-000000000001',
  prefix = 'urn:apods:sai:mutation:v1:';
const binding = (value: string, type = 'uri') => ({ type, value });
const rows = (status = 'open') => [
  { p: binding(prefix + 'epochOwner'), o: binding(owner) },
  { p: binding(prefix + 'epochGrantee'), o: binding(app) },
  { p: binding(prefix + 'epochToken'), o: binding(token, 'literal') },
  { p: binding(prefix + 'epochStatus'), o: binding(status, 'literal') }
];
test('exact epoch guard binds the open token; absent guard refuses any lifecycle record', () => {
  expect(scopedEpochWhere(owner, app, token)).toContain(token);
  expect(scopedEpochWhere(owner, app, token)).toContain('"open"');
  expect(scopedEpochWhere(owner, app)).toContain('FILTER NOT EXISTS');
  expect(() => scopedEpochWhere(owner, app, 'malformed')).toThrow();
});
test('blocked lifecycle refuses takeover before writing', async () => {
  const store = { select: jest.fn(async () => rows('blocked')), update: jest.fn() };
  await expect(beginScopedEpoch(store, owner, app)).rejects.toThrow();
  expect(store.update).not.toHaveBeenCalled();
});
test('ambiguous epoch fails closed', async () => {
  await expect(readScopedEpoch({ select: async () => [...rows(), rows()[0]] }, owner, app)).rejects.toThrow();
});
test('lost finish response is only accepted after exact persisted readback', async () => {
  const store = {
    select: jest.fn(async () => rows('closed')),
    update: jest.fn(async () => {
      throw Error('lost response');
    })
  };
  await expect(finishScopedEpoch(store, owner, app, token, 'closed')).resolves.toEqual({ token, status: 'closed' });
  expect(store.update).toHaveBeenCalledTimes(1);
  await expect(
    finishScopedEpoch({ ...store, select: async () => rows('blocked') }, owner, app, token, 'closed')
  ).rejects.toThrow();
});
