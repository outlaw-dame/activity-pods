const {
  compileScopedTransaction,
  compileScopedDelegationPolicy,
  compileScopedDelegatedGrant,
  compileScopedDelegatedRemoval
} = require('../services/utils/sai-scoped-transaction.mts');
const owner = 'https://provider.example/alice',
  root = owner + '/data',
  grantor = 'https://social.example/bob',
  child = 'https://social.example/carol';
const evidence = {
  owner,
  storageRoot: root,
  registrySetUri: root + '/set',
  registryUri: root + '/registry',
  dataRegistrationUri: root + '/articles',
  resourceUri: root + '/one',
  shapeTreeUri: 'https://shapes.example/tree'
};
const op = (n: number) => '00000000-0000-4000-8000-' + String(n).padStart(12, '0');
const modes = ['acl:Read', 'acl:Write'];
const parent = compileScopedTransaction(evidence, {
  expectedRevision: 0,
  operationId: op(1),
  previous: [{ grantee: grantor, accessModes: [] }],
  desired: [{ grantee: grantor, accessModes: modes }]
});
const policy = { expectedRevision: 1, operationId: op(2), grantor, parentModes: modes, authenticatedOwner: owner };
const request = {
  parentGrant: parent.rows[0].grant.slice(1, -1),
  dataOwner: owner,
  grantedBy: grantor,
  grantee: child,
  granteeType: 'interop:SocialAgent',
  dataRegistration: evidence.dataRegistrationUri,
  shapeTree: evidence.shapeTreeUri,
  scope: 'interop:SelectedFromRegistry',
  instances: [evidence.resourceUri],
  accessModes: ['acl:Read']
};
const context = {
  authenticatedWebId: grantor,
  verifiedGranteeType: 'interop:SocialAgent',
  verifiedGranteeWebId: child,
  parentCurrent: true
};
const delegation = { expectedRevision: 2, operationId: op(3), grantor, parentModes: modes, request, context };
test('owner opt-in and child projection bind the exact parent and selected resource', () => {
  expect(compileScopedDelegationPolicy(evidence, policy).update).toContain('delegationLimit');
  const plan = compileScopedDelegatedGrant(evidence, delegation);
  expect(plan.update).toContain('DelegatedDataGrant');
  expect(plan.update).toContain('delegationOfGrant');
  expect(plan.update).not.toContain('acl#default');
  expect(plan.revision).toBe(3);
  expect(() => compileScopedDelegationPolicy(evidence, { ...policy, authenticatedOwner: grantor })).toThrow();
});
test.each([
  { accessModes: ['acl:Append'] },
  { instances: [root + '/sibling'] },
  { scope: 'interop:All', instances: [] },
  { parentGrant: root + '/foreign' },
  { grantee: 'https://social.example/other' }
])('attenuation rejects %j', patch => {
  expect(() => compileScopedDelegatedGrant(evidence, { ...delegation, request: { ...request, ...patch } })).toThrow();
});
test('only verified social agent and current parent are admitted', () => {
  for (const patch of [
    { parentCurrent: false },
    { authenticatedWebId: child },
    { verifiedGranteeType: 'interop:Application' }
  ]) {
    expect(() => compileScopedDelegatedGrant(evidence, { ...delegation, context: { ...context, ...patch } })).toThrow();
  }
});
test('direct owner mutation and child removal both include the exact dependent projection', () => {
  const delegated = compileScopedDelegatedGrant(evidence, delegation);
  const slot = { grantor, child: { grantee: child, accessModes: ['acl:Read'] } };
  const revoke = compileScopedTransaction(evidence, {
    expectedRevision: 3,
    operationId: op(4),
    previous: [{ grantee: grantor, accessModes: modes }],
    desired: [{ grantee: grantor, accessModes: [] }],
    previousDelegations: [slot]
  });
  expect(revoke.update).toContain(delegated.childGrant);
  expect(revoke.update).toContain(delegated.childPermission);
  expect(revoke.update).not.toContain('hasRegistrySet');
  const remove = compileScopedDelegatedRemoval(evidence, {
    expectedRevision: 3,
    operationId: op(5),
    grantor,
    parentModes: modes,
    authenticatedWebId: grantor,
    previous: slot
  });
  expect(remove.revocationOnly).toBe(true);
  expect(remove.update).not.toContain('hasRegistrySet');
});
