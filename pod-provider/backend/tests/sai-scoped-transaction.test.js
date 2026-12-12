const { compileScopedTransaction } = require('../services/utils/sai-scoped-transaction.mts');
const owner = 'https://provider.example/alice', storageRoot = owner + '/data';
const evidence = { owner, storageRoot, registrySetUri: storageRoot + '/set', registryUri: storageRoot + '/registry',
  dataRegistrationUri: storageRoot + '/articles', resourceUri: storageRoot + '/one', shapeTreeUri: 'https://shapes.example/article#tree' };
const app = 'https://app.example/reader', other = 'https://app.example/other';
const op = '00000000-0000-4000-8000-000000000001';
const row = (grantee, accessModes = []) => ({ grantee, accessModes });
const request = { expectedRevision: 0, operationId: op, previous: [row(app), row(other)],
  desired: [row(app, ['acl:Read', 'acl:Write']), row(other, ['acl:Read'])] };
test('compiles deterministic native resource projection and immutable operation identity', () => {
  const a = compileScopedTransaction(evidence, request);
  const b = compileScopedTransaction(evidence, { ...request, previous: [...request.previous].reverse(),
    desired: [row(other, ['acl:Read']), row(app, ['acl:Write', 'acl:Read'])] });
  expect(a).toEqual(b);
  expect(compileScopedTransaction(Object.fromEntries(Object.entries(evidence).reverse()), request)).toEqual(a);
  expect(a.revision).toBe(1);
  expect(a.update).toContain('hasDataInstance');
  expect(a.update).toContain('SelectedFromRegistry');
  expect(a.update).toContain('accessTo');
  expect(a.update).not.toContain('acl#default');
  expect(a.receiptQuery).toContain(a.digest);
  const changed = compileScopedTransaction(evidence, { ...request, desired: [row(app, ['acl:Read']), row(other)] });
  expect(changed.digest).not.toBe(a.digest);
  expect(changed.rows).toEqual(a.rows);
});
test.each([
  { expectedRevision: -1 }, { expectedRevision: Number.MAX_SAFE_INTEGER }, { operationId: 'invalid' },
  { previous: [] }, { desired: [] }, { desired: [row(app, ['acl:Control']), row(other)] },
  { previous: [row(app, ['acl:Read']), row(other)] }, { desired: [row(app), row(app)] },
  { desired: [row(app), row('https://foreign.example/other')] }
])('rejects invalid scope or revision before compiling: %j', patch => {
  expect(() => compileScopedTransaction(evidence, { ...request, ...patch })).toThrow();
});
