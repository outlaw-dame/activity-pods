const { nativeMembershipWhere } = require('../services/utils/sai-native-membership.mts');
const owner = 'https://provider.example/alice';
const storageRoot = owner + '/data';
const evidence = {
  owner, storageRoot, registrySetUri: storageRoot + '/registries', registryUri: storageRoot + '/registry',
  dataRegistrationUri: storageRoot + '/articles', shapeTreeUri: 'https://shapes.example/article#tree',
  resourceUri: storageRoot + '/flat-resource'
};
test('native mutation guard includes registry chain, exact containment and ambiguity checks', () => {
  const query = nativeMembershipWhere(evidence);
  expect(query).toContain('hasRegistrySet');
  expect(query).toContain('hasDataRegistry');
  expect(query).toContain('hasDataRegistration');
  expect(query).toContain('<' + evidence.resourceUri + '>');
  expect(query).toContain('sameTerm(?saiOtherRegistration');
  expect(query).not.toContain('INSERT');
});
test.each([
  { owner: 'http://provider.example/alice' },
  { owner: owner + '#me' },
  { storageRoot: owner + '2/data' },
  { registrySetUri: storageRoot + '/%252fescape' },
  { registryUri: storageRoot + '/registry#fragment' },
  { dataRegistrationUri: storageRoot + '/articles?query=1' },
  { resourceUri: storageRoot + '/articles' },
  { resourceUri: storageRoot + '/x> } INSERT DATA {' },
  { resourceUri: storageRoot + '/%2fother' },
  { resourceUri: storageRoot + '/x\u0001y' },
  { resourceUri: 'https://foreign.example/alice/data/article' },
  { shapeTreeUri: 'https://shapes.example/../bad' }
])('refuses malformed or cross-scope evidence %j', patch => {
  expect(() => nativeMembershipWhere({ ...evidence, ...patch })).toThrow('Native data registration scope refused');
});
