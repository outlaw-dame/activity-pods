const {
  executeScopedTransaction,
  readScopedOutcome,
  prepareScopedTransaction,
  readScopedRequestOutcome,
  runScopedRequest,
  readScopedRevocationEvidence
} = require('../services/utils/sai-scoped-execution.mts');
const plan = { update: 'update', outcomeQuery: 'outcome' };
// A SPARQL result binding. Some tests corrupt one (a non-string value, an RDF/JS termType) on purpose.
interface TermBinding {
  type: string;
  datatype: string;
  value: unknown;
  termType?: string;
}
const binding = (value: unknown): TermBinding => ({
  type: 'literal',
  datatype: 'http://www.w3.org/2001/XMLSchema#boolean',
  value: String(value)
});
const snapshot = (recorded: unknown, current: unknown, projection: unknown) => [
  { recorded: binding(recorded), current: binding(current), projection: binding(projection) }
];
test('lost write response is resolved by the persisted receipt and exact projection', async () => {
  const store = {
    select: jest
      .fn()
      .mockResolvedValueOnce(snapshot(false, false, false))
      .mockResolvedValueOnce(snapshot(true, true, true)),
    update: jest.fn(async () => {
      throw Error('timeout');
    })
  };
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
test.each(
  [[], [{ recorded: true }], [...snapshot(true, true, true), ...snapshot(true, true, true)]].map(rows => [rows])
)('ambiguous or malformed readback denies before writing', async rows => {
  const store = { select: jest.fn(async () => rows), update: jest.fn() };
  await expect(executeScopedTransaction(store, plan)).resolves.toBe('reconciliation-required');
  expect(store.update).not.toHaveBeenCalled();
  await expect(readScopedOutcome(store, plan)).rejects.toThrow();
});
test('failed post-update readback requires reconciliation', async () => {
  const store = {
    select: jest
      .fn()
      .mockResolvedValueOnce(snapshot(false, false, false))
      .mockRejectedValueOnce(Error('down')),
    update: jest.fn(async () => {})
  };
  await expect(executeScopedTransaction(store, plan)).resolves.toBe('reconciliation-required');
});

const owner = 'https://provider.example/alice',
  root = owner + '/data',
  app = 'https://app.example/client';
const evidence = {
  owner,
  storageRoot: root,
  registrySetUri: root + '/set',
  registryUri: root + '/registry',
  dataRegistrationUri: root + '/articles',
  resourceUri: root + '/one',
  shapeTreeUri: 'https://shapes.example/tree'
};
const input = {
  expectedRevision: 1,
  operationId: '00000000-0000-4000-8000-000000000001',
  desired: [{ grantee: app, accessModes: [] }]
};
const uri = (value: string) => ({ type: 'uri', value });
const revision = (value: number) => ({
  type: 'literal',
  datatype: 'http://www.w3.org/2001/XMLSchema#integer',
  value: String(value)
});
const read = { grantee: uri(app), revision: revision(1), mode: uri('http://www.w3.org/ns/auth/acl#Read') };
test('authoritative previous modes are derived from one bounded store snapshot', async () => {
  const store = {
    select: jest.fn(async (q: string) => (q.startsWith('SELECT ?grantor') ? [] : [read])),
    update: jest.fn()
  };
  const compiled = await prepareScopedTransaction(store, evidence, input);
  expect(compiled.revocationOnly).toBe(true);
  expect(compiled.update).toContain('acl#Read');
  expect(store.select.mock.calls[0]![0]).toContain('VALUES');
  expect(store.update).not.toHaveBeenCalled();
});
test.each(
  [
    [],
    [{ ...read, revision: revision(2) }],
    [{ ...read, grantee: uri('https://foreign.example/app') }],
    [{ ...read, mode: uri('http://www.w3.org/ns/auth/acl#Control') }],
    [read, read],
    [read, { grantee: read.grantee, revision: read.revision }]
  ].map(rows => [rows])
)('invalid managed state refuses before writing', async rows => {
  const store = { select: jest.fn(async () => rows), update: jest.fn() };
  await expect(prepareScopedTransaction(store, evidence, input)).rejects.toThrow();
  expect(store.update).not.toHaveBeenCalled();
});

// One row of the request-level readback.
interface RequestRow {
  present: TermBinding;
  recorded: TermBinding;
  current: TermBinding;
  later: TermBinding;
  projection: TermBinding;
}
const requestSnapshot = (
  present: unknown,
  recorded: unknown,
  current: unknown,
  later: unknown,
  projection: unknown
): [RequestRow] => [
  {
    present: binding(present),
    recorded: binding(recorded),
    current: binding(current),
    later: binding(later),
    projection: binding(projection)
  }
];
test.each([
  [requestSnapshot(true, true, true, false, true), 'committed-current'],
  [requestSnapshot(true, true, false, true, false), 'committed-not-current'],
  [requestSnapshot(true, false, true, false, true), 'reconciliation-required'],
  [requestSnapshot(true, true, false, false, false), 'reconciliation-required']
])('restart recovery never writes when the operation identity is already present', async (rows, expected) => {
  const store = { select: jest.fn(async () => rows), update: jest.fn() };
  await expect(runScopedRequest(store, evidence, input)).resolves.toBe(expected);
  expect(store.update).not.toHaveBeenCalled();
});
test('request-level readback rejects non-string boolean bindings', async () => {
  const rows = requestSnapshot(true, true, true, false, true);
  rows[0].recorded.value = true;
  await expect(readScopedRequestOutcome({ select: async () => rows }, evidence, input)).rejects.toThrow();
});

test('contradictory RDF/JS and SPARQL binding types deny before any write', async () => {
  const rows = requestSnapshot(true, true, true, false, true);
  rows[0].recorded.termType = 'NamedNode';
  const store = { select: jest.fn(async () => rows), update: jest.fn() };
  await expect(runScopedRequest(store, evidence, input)).resolves.toBe('reconciliation-required');
  expect(store.update).not.toHaveBeenCalled();
  const contradictory = { ...read, grantee: { ...read.grantee, termType: 'Literal' } };
  await expect(
    prepareScopedTransaction({ select: async () => [contradictory], update: store.update }, evidence, input)
  ).rejects.toThrow();
  expect(store.update).not.toHaveBeenCalled();
});
test('native RDF/JS bindings support the same exact authoritative read', async () => {
  const native = {
    grantee: { termType: 'NamedNode', value: app },
    revision: {
      termType: 'Literal',
      value: '1',
      datatype: { termType: 'NamedNode', value: 'http://www.w3.org/2001/XMLSchema#integer' }
    },
    mode: { termType: 'NamedNode', value: read.mode.value }
  };
  await expect(
    prepareScopedTransaction(
      { select: async (q: string) => (q.startsWith('SELECT ?grantor') ? [] : [native]) },
      evidence,
      input
    )
  ).resolves.toMatchObject({ revocationOnly: true });
});

const provenance = {
  revision: revision(1),
  registrySetUri: uri(evidence.registrySetUri),
  registryUri: uri(evidence.registryUri),
  dataRegistrationUri: uri(evidence.dataRegistrationUri),
  shapeTreeUri: uri(evidence.shapeTreeUri)
};
test('recover immutable old registry provenance for removal only', async () => {
  const store = { select: jest.fn<Promise<(typeof provenance)[]>, [query: string]>(async () => [provenance]) };
  await expect(
    readScopedRevocationEvidence(store, owner, root, evidence.resourceUri, evidence.shapeTreeUri, input.desired)
  ).resolves.toEqual(evidence);
  expect(store.select.mock.calls[0]![0]).toContain('LIMIT 2');
  await expect(
    readScopedRevocationEvidence(store, owner, root, evidence.resourceUri, evidence.shapeTreeUri, [
      { grantee: app, accessModes: ['acl:Read'] }
    ])
  ).rejects.toThrow();
  expect(store.select).toHaveBeenCalledTimes(1);
});
test.each(
  [
    [],
    [provenance, provenance],
    [{ ...provenance, revision: revision(0) }],
    [{ ...provenance, registryUri: uri('https://provider.example/bob/data/registry') }],
    [{ ...provenance, shapeTreeUri: uri('https://shapes.example/other') }],
    [{ ...provenance, registrySetUri: { value: evidence.registrySetUri } }]
  ].map(rows => [rows])
)('reject absent, contradictory or cross-Pod historical provenance', async rows => {
  await expect(
    readScopedRevocationEvidence(
      { select: async () => rows },
      owner,
      root,
      evidence.resourceUri,
      evidence.shapeTreeUri,
      input.desired
    )
  ).rejects.toThrow();
});

test('unexpected delegation state prevents owner mutation preparation', async () => {
  const store = {
    select: jest.fn(async q =>
      q.startsWith('SELECT ?grantor')
        ? [{ grantor: uri(app), parentGrant: uri(root + '/parent'), p: uri('urn:unexpected'), o: uri(app) }]
        : [read]
    ),
    update: jest.fn()
  };
  await expect(prepareScopedTransaction(store, evidence, input)).rejects.toThrow();
  expect(store.update).not.toHaveBeenCalled();
});
