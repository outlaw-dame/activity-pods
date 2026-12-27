const { DataRegistrationsService: service } = require('../services/sai/data-registrations.mts');
const owner = 'https://provider.example/alice';
const root = owner + '/data';
const registration = root + '/articles';
const resource = root + '/c79f5951-dff6-4729-b827-31208acdb6e9';
const tree = 'https://shapes.example/articles#tree';
const other = 'https://provider.example/bob';
const binding = (value: string) => ({ type: 'uri', value });
const row = { owner: binding(owner), tree: binding(tree), dataRegistrationUri: binding(registration) };
/** A call the service dispatched, with its Moleculer params. */
interface Dispatch {
  name: string;
  params: any;
}
function fixture(overrides: Record<string, unknown> = {}) {
  const calls: Dispatch[] = [];
  const ctx = {
    params: { shapeTreeUri: tree, podOwner: owner, resourceUri: resource },
    meta: { webId: owner, dataset: 'untrusted' } as { webId: string; dataset: string; impersonatedUser?: string },
    async call(name: string, params: unknown) {
      calls.push({ name, params });
      if (Object.hasOwn(overrides, name)) return overrides[name];
      switch (name) {
        case 'solid-storage.getUrl':
          return root;
        case 'ldp.remote.isRemote':
          return false;
        case 'auth.account.findByWebId':
          return { webId: owner, username: 'alice' };
        case 'triplestore.query':
          return [row];
        case 'data-registry.get':
          return {
            id: root + '/registry-id',
            type: 'interop:DataRegistry',
            'interop:hasDataRegistration': [registration]
          };
        case 'ldp.container.includes':
          return true;
        default:
          throw Error('Unexpected dispatch ' + name);
      }
    }
  };
  const self = {
    actions: {
      getByShapeTree: (params: unknown, opts: { parentCtx: object }) =>
        service.actions.getByShapeTree.call(self, { ...opts.parentCtx, params })
    }
  };
  return {
    ctx,
    calls,
    read: () => service.actions.getByShapeTree.call(self, ctx),
    membership: () => service.actions.resolveResourceMembership.handler.call(self, ctx)
  };
}
test('lookup returns the exact owner/tree/container and bounds ambiguity at the store', async () => {
  const f = fixture();
  await expect(f.read()).resolves.toBe(registration);
  const query = f.calls.find(c => c.name === 'triplestore.query')!.params;
  expect(query.dataset).toBe('alice');
  expect(query.query).toContain('LIMIT 2');
  expect(query.query).toContain('<' + owner + '>');
  expect(query.query).toContain('<' + tree + '>');
  await expect(fixture({ 'triplestore.query': [] }).read()).resolves.toBeUndefined();
});
test('native RDF/JS SELECT named nodes and raw SPARQL URI bindings are equivalent, never literals', async () => {
  const native = Object.fromEntries(
    Object.entries(row).map(([key, term]) => [key, { termType: 'NamedNode', value: term.value }])
  );
  await expect(fixture({ 'triplestore.query': [native] }).read()).resolves.toBe(registration);
  await expect(fixture({ 'triplestore.query': [native] }).membership()).resolves.toMatchObject({
    dataRegistrationUri: registration
  });
  for (const bad of [
    { value: registration },
    { termType: 'Literal', value: registration },
    { type: 'uri', termType: 'Literal', value: registration },
    { type: 'literal', termType: 'NamedNode', value: registration },
    { termType: 'NamedNode', value: 7 }
  ]) {
    await expect(fixture({ 'triplestore.query': [{ ...native, dataRegistrationUri: bad }] }).read()).rejects.toThrow(
      'Native data registration scope refused'
    );
  }
});
test('unsafe SPARQL identifiers fail before storage dispatch', async () => {
  for (const value of [
    'https://shapes.example/a> } #',
    'https://shapes.example/a\u0000b',
    'https://shapes.example/a%252fb',
    'urn:bad',
    'https://user:pass@shapes.example/a'
  ]) {
    const f = fixture();
    f.ctx.params.shapeTreeUri = value;
    await expect(f.read()).rejects.toThrow('Native data registration scope refused');
    expect(f.calls).toEqual([]);
  }
});
test('remote owners and reserved datasets cannot select a local dataset with a matching path', async () => {
  const f = fixture({ 'ldp.remote.isRemote': true });
  await expect(f.read()).rejects.toThrow('Native data registration scope refused');
  expect(f.calls.map(c => c.name)).toEqual(['ldp.remote.isRemote']);
  const reserved = fixture();
  reserved.ctx.params.podOwner = 'https://provider.example/settings';
  await expect(reserved.read()).rejects.toThrow();
  expect(reserved.calls).toEqual([]);
});
test('duplicate, mismatched, non-IRI and cross-Pod bindings cannot select a registration', async () => {
  for (const value of [
    [row, row],
    [{ ...row, owner: binding(other) }],
    [{ ...row, tree: binding(tree + '2') }],
    [{ ...row, dataRegistrationUri: binding(other + '/data/articles') }],
    [{ ...row, dataRegistrationUri: { value: registration, type: 'literal' } }],
    null
  ]) {
    await expect(fixture({ 'triplestore.query': value }).read()).rejects.toThrow(
      'Native data registration scope refused'
    );
  }
});
test('membership requires direct owner, actual registry membership and actual LDP containment; flat resource IDs work', async () => {
  const f = fixture();
  await expect(f.membership()).resolves.toEqual({
    owner,
    registryUri: root + '/registry-id',
    dataRegistrationUri: registration,
    shapeTreeUri: tree,
    resourceUri: resource
  });
  expect(f.ctx.meta.dataset).toBe('alice');
  expect(f.calls.at(-1)).toEqual({
    name: 'ldp.container.includes',
    params: { containerUri: registration, resourceUri: resource, webId: owner }
  });
  const app = fixture();
  app.ctx.meta.impersonatedUser = owner;
  await expect(app.membership()).rejects.toThrow();
  expect(app.calls).toEqual([]);
});
test('no registry or membership proof means denial, not lexical inference', async () => {
  const validRegistry = { id: root + '/registry-id', type: 'interop:DataRegistry' };
  for (const value of [
    null,
    { ...validRegistry, 'interop:hasDataRegistration': [] },
    { ...validRegistry, 'interop:hasDataRegistration': [registration, registration] },
    { ...validRegistry, 'interop:hasDataRegistration': [registration, other + '/data/articles'] }
  ]) {
    const f = fixture({ 'data-registry.get': value });
    await expect(f.membership()).rejects.toThrow();
    expect(f.calls.some(c => c.name === 'ldp.container.includes')).toBe(false);
  }
  await expect(fixture({ 'ldp.container.includes': false }).membership()).rejects.toThrow();
  const foreign = fixture();
  foreign.ctx.params.resourceUri = other + '/data/one';
  await expect(foreign.membership()).rejects.toThrow();
  expect(foreign.calls.some(c => c.name === 'triplestore.query')).toBe(false);
});
