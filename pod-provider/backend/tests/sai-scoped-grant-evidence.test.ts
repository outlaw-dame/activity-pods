const {
  compileScopedGrantEvidence,
  compileImmutableScopedGrantCandidate
} = require('../services/utils/sai-scoped-transaction.mts');
const {
  readScopedGrantEvidence,
  executeImmutableCandidate,
  readImmutableCandidateOutcome
} = require('../services/utils/sai-scoped-execution.mts');
const owner = 'https://provider.example/alice',
  root = owner + '/data',
  grantee = 'https://agent.example/bob';
const evidence = {
  owner,
  storageRoot: root,
  registrySetUri: root + '/set',
  registryUri: root + '/registry',
  dataRegistrationUri: root + '/reg',
  resourceUri: root + '/one',
  shapeTreeUri: 'https://shapes.example/tree'
};
const uri = (value: string) => ({ type: 'uri', value });
const lit = (value: string | number | boolean, type: string) => ({
  type: 'literal',
  value: String(value),
  datatype: 'http://www.w3.org/2001/XMLSchema#' + type
});
const input = { grantee, revision: 1 };
const state = { grantee: uri(grantee), revision: lit(1, 'integer'), mode: uri('http://www.w3.org/ns/auth/acl#Read') };
function fixture(current = true) {
  return {
    select: jest.fn(async q => {
      if (q.startsWith('SELECT ?grantee')) return [state];
      if (q.startsWith('SELECT ?grantor') || q.startsWith('SELECT ?p ?o')) return [];
      if (q.startsWith('SELECT ?current')) return [{ current: lit(current, 'boolean') }];
      throw Error('unexpected query');
    }),
    update: jest.fn()
  };
}
test('exact grant evidence uses bounded authoritative reads and no writes', async () => {
  const store = fixture();
  const result = await readScopedGrantEvidence(store, evidence, input);
  expect(result).toMatchObject({ owner, grantee, revision: 1, accessModes: ['acl:Read'], delegationAllowed: false });
  expect(Object.isFrozen(result)).toBe(true);
  expect(Object.isFrozen(result.accessModes)).toBe(true);
  expect(store.select.mock.calls.at(-1)![0]).toContain('hasRegistrySet');
  expect(store.update).not.toHaveBeenCalled();
});
test('a missing exact projection or withdrawn membership refuses the candidate evidence', async () => {
  const store = fixture(false);
  await expect(readScopedGrantEvidence(store, evidence, input)).rejects.toThrow('not current');
  expect(store.update).not.toHaveBeenCalled();
});
test('grant evidence compiler rejects child mode expansion and invalid revisions', () => {
  const base = { ...input, accessModes: ['acl:Read'] };
  expect(() => compileScopedGrantEvidence(evidence, { ...base, revision: 0 })).toThrow();
  expect(() =>
    compileScopedGrantEvidence(evidence, {
      ...base,
      delegation: { grantor: grantee, child: { grantee: 'https://agent.example/carol', accessModes: ['acl:Write'] } }
    })
  ).toThrow();
});

test('discovery obtains revision from authoritative state rather than caller input', async () => {
  const store = fixture();
  await expect(readScopedGrantEvidence(store, evidence, { grantee })).resolves.toMatchObject({ revision: 1 });
  const read = jest.fn(async q =>
    q.startsWith('SELECT ?grantee')
      ? [state, { ...state, revision: lit(2, 'integer'), mode: uri('http://www.w3.org/ns/auth/acl#Write') }]
      : []
  );
  await expect(readScopedGrantEvidence({ select: read }, evidence, { grantee })).rejects.toThrow('Stale or malformed');
  expect(read).toHaveBeenCalledTimes(1);
});

test('discovery refuses an absent or changed application epoch following preflight', async () => {
  const store = fixture();
  await expect(
    readScopedGrantEvidence(store, evidence, { grantee, admittedEpoch: '00000000-0000-4000-8000-000000000001' })
  ).rejects.toThrow('admission epoch changed');
  expect(store.select.mock.calls.some(([q]) => q.startsWith('SELECT ?current'))).toBe(false);
  expect(store.update).not.toHaveBeenCalled();
});

test('immutable candidate is deterministic, revision-bound and links child to replacement parent', () => {
  const carol = 'https://agent.example/carol';
  const base = {
    ...input,
    accessModes: ['acl:Write', 'acl:Read'],
    delegation: { grantor: grantee, child: { grantee: carol, accessModes: ['acl:Read'] } }
  };
  const one = compileImmutableScopedGrantCandidate(evidence, base);
  const same = compileImmutableScopedGrantCandidate(evidence, { ...base, accessModes: ['acl:Read', 'acl:Write'] });
  expect(one).toEqual(same);
  const newer = compileImmutableScopedGrantCandidate(evidence, { ...base, revision: 2 });
  expect(newer.grantUri).not.toBe(one.grantUri);
  expect(newer.childGrantUri).not.toBe(one.childGrantUri);
  expect(one.update).toContain('<' + one.grantUri + '>');
  expect(one.update).toContain('<' + one.childGrantUri + '>');
  expect(one.update).toContain('FILTER(?current)');
  expect(one.update).toContain('FILTER NOT EXISTS');
  expect(one.update).not.toContain('DELETE {');
  expect(one.currentQuery).toContain('hasRegistrySet');
  expect(one.recordedQuery).not.toContain('hasRegistrySet');
  expect(() => compileImmutableScopedGrantCandidate(evidence, { ...base, accessModes: ['acl:Write'] })).toThrow();
});

test('candidate execution admits exactly one write and requires authoritative readback', async () => {
  const plan = compileImmutableScopedGrantCandidate(evidence, { ...input, accessModes: ['acl:Read'] });
  const bindings = (admitted: boolean, recorded: boolean, absent: boolean) => [
    { admitted: lit(admitted, 'boolean'), recorded: lit(recorded, 'boolean'), absent: lit(absent, 'boolean') }
  ];
  const select = jest
    .fn()
    .mockResolvedValueOnce(bindings(true, false, true))
    .mockResolvedValueOnce(bindings(true, true, false));
  const update = jest.fn().mockRejectedValue(new Error('lost acknowledgement'));
  await expect(executeImmutableCandidate({ select, update }, plan)).resolves.toBe('recorded-current');
  expect(update).toHaveBeenCalledTimes(1);
  expect(select.mock.calls).toEqual([[plan.outcomeQuery], [plan.outcomeQuery]]);
  for (const [row, expected] of [
    [bindings(false, false, true), 'not-admitted'],
    [bindings(false, true, false), 'recorded-not-current'],
    [bindings(true, false, false), 'reconciliation-required'],
    [bindings(true, true, true), 'reconciliation-required'],
    [[], 'reconciliation-required']
  ]) {
    const update = jest.fn();
    await expect(executeImmutableCandidate({ select: async () => row, update }, plan)).resolves.toBe(expected);
    expect(update).not.toHaveBeenCalled();
  }
  const unconfirmed = {
    select: jest.fn().mockResolvedValue(bindings(true, false, true)),
    update: jest.fn().mockResolvedValue(undefined)
  };
  await expect(executeImmutableCandidate(unconfirmed, plan)).resolves.toBe('reconciliation-required');
  expect(unconfirmed.update).toHaveBeenCalledTimes(1);
  await expect(readImmutableCandidateOutcome({ select: async () => bindings(true, false, true) }, plan)).resolves.toBe(
    'ready'
  );
});

test('need-bound candidate requires a revision-bound exact owner-approved snapshot and never expands modes', () => {
  const approvedNeed = {
    needUri: 'https://agent.example/bob#need',
    groupUri: 'https://agent.example/bob#group',
    requestedModes: ['acl:Write', 'acl:Read']
  };
  const base = { ...input, accessModes: ['acl:Read'], approvedNeed };
  const bound = compileImmutableScopedGrantCandidate(evidence, base);
  const unbound = compileImmutableScopedGrantCandidate(evidence, { ...input, accessModes: ['acl:Read'] });
  expect(bound.grantUri).not.toBe(unbound.grantUri);
  expect(bound.approvedNeedReceiptUri).toMatch(/^urn:apods:sai:approved-need:v1:[a-f0-9]{64}$/);
  expect(bound.update).toContain('satisfiesAccessNeed');
  expect(bound.update).toContain('approved-need-snapshots:v1');
  expect(bound.currentQuery).toContain('approved-need-snapshots:v1');
  expect(bound.recordedQuery).not.toContain('approved-need-snapshots:v1');
  expect(bound).toEqual(
    compileImmutableScopedGrantCandidate(evidence, {
      ...base,
      approvedNeed: { ...approvedNeed, requestedModes: ['acl:Read', 'acl:Write'] }
    })
  );
  const alternate = compileImmutableScopedGrantCandidate(evidence, {
    ...base,
    approvedNeed: { ...approvedNeed, needUri: 'https://agent.example/bob#alternate' }
  });
  expect(alternate.approvedNeedReceiptUri).toBe(bound.approvedNeedReceiptUri);
  expect(alternate.grantUri).not.toBe(bound.grantUri);
  expect(compileImmutableScopedGrantCandidate(evidence, { ...base, revision: 2 }).approvedNeedReceiptUri).not.toBe(
    bound.approvedNeedReceiptUri
  );
  for (const invalid of [
    { ...approvedNeed, requestedModes: ['acl:Write'] },
    { ...approvedNeed, requestedModes: ['acl:Read', 'acl:Control'] },
    { ...approvedNeed, requestedModes: ['acl:Read', 'acl:Read'] },
    { ...approvedNeed, needUri: 'http://agent.example/need' },
    { ...approvedNeed, needUri: approvedNeed.groupUri },
    { ...approvedNeed, needUri: 'https://agent.example/need> ?p ?o' }
  ]) {
    expect(() => compileImmutableScopedGrantCandidate(evidence, { ...base, approvedNeed: invalid })).toThrow();
  }
});

test('owner-approved need receipt participates in the same conditional permission transaction and request fingerprint', () => {
  const {
    compileScopedTransaction,
    scopedRequestOutcomeQuery
  } = require('../services/utils/sai-scoped-transaction.mts');
  const approvedNeed = {
    needUri: 'https://agent.example/bob#need',
    groupUri: 'https://agent.example/bob#group',
    requestedModes: ['acl:Read', 'acl:Write']
  };
  const request = {
    expectedRevision: 0,
    operationId: '00000000-0000-4000-8000-000000000001',
    previous: [{ grantee, accessModes: [] }],
    desired: [{ grantee, accessModes: ['acl:Read'] }],
    approvedNeed
  };
  const plan = compileScopedTransaction(evidence, request);
  const candidate = compileImmutableScopedGrantCandidate(evidence, {
    ...input,
    accessModes: ['acl:Read'],
    approvedNeed
  });
  expect(plan.approvedNeedReceiptUri).toBe(candidate.approvedNeedReceiptUri);
  expect(plan.update).toContain('approved-need-snapshots:v1');
  expect(plan.outcomeQuery).toContain('approved-need-snapshots:v1');
  expect(scopedRequestOutcomeQuery(evidence, request)).toContain('approved-need-snapshots:v1');
  expect(plan.requestDigest).not.toBe(
    compileScopedTransaction(evidence, { ...request, approvedNeed: undefined }).requestDigest
  );
  expect(plan.requestDigest).not.toBe(
    compileScopedTransaction(evidence, {
      ...request,
      approvedNeed: { ...approvedNeed, needUri: 'https://agent.example/bob#other' }
    }).requestDigest
  );
  expect(plan.requestDigest).toBe(
    compileScopedTransaction(evidence, {
      ...request,
      approvedNeed: { ...approvedNeed, requestedModes: ['acl:Write', 'acl:Read'] }
    }).requestDigest
  );
  expect(() => compileScopedTransaction(evidence, { ...request, desired: [{ grantee, accessModes: [] }] })).toThrow();
  expect(() =>
    compileScopedTransaction(evidence, { ...request, desired: [{ grantee, accessModes: ['acl:Append'] }] })
  ).toThrow();
  expect(() =>
    compileScopedTransaction(evidence, {
      ...request,
      desired: [...request.desired, { grantee: 'https://agent.example/carol', accessModes: ['acl:Read'] }]
    })
  ).toThrow();
});

test('bounded AccessGrant envelope binds exact current Need-backed DataGrants without reusing DataGrant identities', () => {
  const { compileImmutableAccessGrantCandidate } = require('../services/utils/sai-scoped-transaction.mts');
  const approvedNeed = {
    needUri: 'https://agent.example/bob#need',
    groupUri: 'https://agent.example/bob#group',
    requestedModes: ['acl:Read']
  };
  const one = { evidence, input: { ...input, accessModes: ['acl:Read'], approvedNeed } };
  const two = {
    evidence: { ...evidence, resourceUri: root + '/two' },
    input: { ...one.input, approvedNeed: { ...approvedNeed, needUri: 'https://agent.example/bob#need-two' } }
  };
  const at = '2026-12-12T00:00:00.000Z';
  const plan = compileImmutableAccessGrantCandidate([one, two], at);
  expect(plan).toEqual(compileImmutableAccessGrantCandidate([two, one], at));
  expect(plan.dataGrantUris).toHaveLength(2);
  expect(plan.update).toContain('hasDataGrant');
  expect(plan.update).toContain('satisfiesAccessNeed');
  expect(plan.currentQuery).toContain('approved-need-snapshots:v1');
  expect(plan.recordedQuery).not.toContain('approved-need-snapshots:v1');
  expect(plan.recordedQuery).toContain('DATATYPE(?envelopeTimestamp)');
  expect(plan.recordedQuery).toContain('!sameTerm(?otherEnvelopeTimestamp, ?envelopeTimestamp)');
  expect(plan.dataGrantUris).not.toContain(compileImmutableScopedGrantCandidate(evidence, one.input).grantUri);
  const replacement = compileImmutableAccessGrantCandidate([two], at);
  expect(replacement.accessGrantUri).not.toBe(plan.accessGrantUri);
  expect(plan.dataGrantUris).not.toContain(replacement.dataGrantUris[0]);
  expect(compileImmutableAccessGrantCandidate([one, two], '2026-12-12T00:00:01.000Z').accessGrantUri).toBe(
    plan.accessGrantUri
  );
  for (const bad of [
    [],
    [one, one],
    [one, { ...two, input: { ...two.input, approvedNeed: undefined } }],
    [
      one,
      {
        ...two,
        input: {
          ...two.input,
          approvedNeed: { ...two.input.approvedNeed, groupUri: 'https://agent.example/bob#foreign' }
        }
      }
    ],
    [{ ...one, input: { ...one.input, delegation: { grantor: grantee } } }]
  ]) {
    expect(() => compileImmutableAccessGrantCandidate(bad, at)).toThrow();
  }
  expect(() => compileImmutableAccessGrantCandidate([one], '2026-02-30T00:00:00.000Z')).toThrow();
});

test('reviewed semantic digest is bound to immutable candidate and exact operation receipt', () => {
  const { compileScopedTransaction } = require('../services/utils/sai-scoped-transaction.mts');
  const approvedNeed = {
    needUri: 'https://agent.example/bob#need',
    groupUri: 'https://agent.example/bob#group',
    requestedModes: ['acl:Read'],
    reviewDigest: 'a'.repeat(64)
  };
  const request = {
    expectedRevision: 0,
    operationId: '00000000-0000-4000-8000-000000000001',
    previous: [{ grantee, accessModes: [] }],
    desired: [{ grantee, accessModes: ['acl:Read'] }],
    approvedNeed
  };
  const plan = compileScopedTransaction(evidence, request);
  const one = compileImmutableScopedGrantCandidate(evidence, { ...input, accessModes: ['acl:Read'], approvedNeed });
  const other = { ...approvedNeed, reviewDigest: 'b'.repeat(64) };
  expect(plan.approvedNeedReceiptUri).toBe(one.approvedNeedReceiptUri);
  expect(plan.update).toContain('reviewDigest');
  expect(one.currentQuery).toContain('reviewDigest');
  expect(one.grantUri).not.toBe(
    compileImmutableScopedGrantCandidate(evidence, { ...input, accessModes: ['acl:Read'], approvedNeed: other })
      .grantUri
  );
  expect(plan.requestDigest).not.toBe(
    compileScopedTransaction(evidence, { ...request, approvedNeed: other }).requestDigest
  );
  expect(() =>
    compileScopedTransaction(evidence, { ...request, approvedNeed: { ...approvedNeed, reviewDigest: 'not-a-digest' } })
  ).toThrow();
});

test('private grant registry selection binds exact registration, immutable current envelope and predecessor', () => {
  const {
    compileScopedRegistryReplacement,
    compileScopedRegistryWithdrawal,
    compileImmutableAccessGrantCandidate
  } = require('../services/utils/sai-scoped-transaction.mts');
  const approvedNeed = { needUri: grantee + '#need', groupUri: grantee + '#group', requestedModes: ['acl:Read'] };
  const items = [{ evidence, input: { ...input, accessModes: ['acl:Read'], approvedNeed } }];
  const at = '2026-12-12T00:00:00.000Z';
  const reg = {
    owner,
    storageRoot: root,
    registrySetUri: evidence.registrySetUri,
    agentRegistryUri: root + '/agents',
    appRegistrationUri: root + '/app-registration',
    grantee,
    groupUri: approvedNeed.groupUri
  };
  const previous = { revision: 0, accessGrantUri: null };
  const plan = compileScopedRegistryReplacement(items, at, reg, previous);
  expect(plan).toEqual(compileScopedRegistryReplacement(items, at, reg, previous));
  expect(plan.accessGrantUri).toBe(compileImmutableAccessGrantCandidate(items, at).accessGrantUri);
  expect(plan.update).toContain('hasApplicationRegistration');
  expect(plan.update).toContain('approved-need-snapshots:v1');
  expect(plan.update).toContain('scoped-registry-selections:v1');
  expect(plan.update).not.toContain('interop:hasAccessGrant');
  expect(plan.recordedQuery).not.toContain('hasApplicationRegistration');
  const remove = compileScopedRegistryWithdrawal(reg, { revision: 1, accessGrantUri: plan.accessGrantUri });
  expect(remove.revision).toBe(2);
  expect(remove.accessGrantUri).toBeNull();
  expect(remove.selectionUri).toBe(plan.selectionUri);
  expect(remove.currentQuery).not.toContain('hasApplicationRegistration');
  expect(() => compileScopedRegistryWithdrawal(reg, previous)).toThrow();
  expect(() =>
    compileScopedRegistryReplacement(items, at, { ...reg, grantee: 'https://agent.example/foreign' }, previous)
  ).toThrow();
  expect(() =>
    compileScopedRegistryReplacement(items, at, { ...reg, appRegistrationUri: 'https://foreign.example/app' }, previous)
  ).toThrow();
  expect(() =>
    compileScopedRegistryReplacement(items, at, reg, { revision: 1, accessGrantUri: plan.accessGrantUri })
  ).toThrow();
});

test('registry predecessor read refuses mixed identity, missing fields and contradictory selection state', async () => {
  const { readScopedRegistrySelection } = require('../services/utils/sai-scoped-execution.mts');
  const reg = {
    owner,
    storageRoot: root,
    registrySetUri: evidence.registrySetUri,
    agentRegistryUri: root + '/agents',
    appRegistrationUri: root + '/app-registration',
    grantee,
    groupUri: grantee + '#group'
  };
  const prefix = 'urn:apods:sai:mutation:v1:';
  const grant = root + '/sai-access-grant-version-' + 'a'.repeat(64);
  const fields = {
    owner,
    storageRoot: root,
    registrySetUri: reg.registrySetUri,
    agentRegistryUri: reg.agentRegistryUri,
    appRegistrationUri: reg.appRegistrationUri,
    grantee,
    accessNeedGroup: reg.groupUri,
    accessGrantUri: grant
  };
  const rows = [
    ...Object.entries(fields).map(([k, v]) => ({ p: uri(prefix + k), o: uri(v) })),
    { p: uri(prefix + 'revision'), o: lit(1, 'integer') },
    { p: uri(prefix + 'selectionStatus'), o: lit('selected', 'string') }
  ];
  const store = { select: jest.fn().mockResolvedValue(rows), update: jest.fn() };
  await expect(readScopedRegistrySelection(store, reg)).resolves.toEqual({ revision: 1, accessGrantUri: grant });
  expect(store.select.mock.calls[0][0]).toContain('LIMIT 11');
  expect(store.update).not.toHaveBeenCalled();
  for (const bad of [
    rows.slice(1),
    [...rows, rows[0]],
    rows.map(r => (r.p.value === prefix + 'grantee' ? { ...r, o: uri('https://foreign.example/app') } : r)),
    rows.map(r => (r.p.value === prefix + 'selectionStatus' ? { ...r, o: lit('withdrawn', 'string') } : r))
  ]) {
    await expect(readScopedRegistrySelection({ select: async () => bad }, reg)).rejects.toThrow();
  }
  await expect(readScopedRegistrySelection({ select: async () => [] }, reg)).resolves.toEqual({
    revision: 0,
    accessGrantUri: null
  });
});

test('authenticated discovery checks the exact recorded current selection in one read, refuses changed principal and never writes', async () => {
  const { discoverCurrentScopedRegistryGrant } = require('../services/utils/sai-scoped-execution.mts');
  const approvedNeed = { needUri: grantee + '#need', groupUri: grantee + '#group', requestedModes: ['acl:Read'] };
  const registration = {
    owner,
    storageRoot: root,
    registrySetUri: evidence.registrySetUri,
    agentRegistryUri: root + '/agents',
    appRegistrationUri: root + '/app-registration',
    grantee,
    groupUri: approvedNeed.groupUri
  };
  const items = [{ evidence, input: { ...input, accessModes: ['acl:Read'], approvedNeed } }];
  const bindings = (a: boolean, r: boolean, b: boolean) => [
    { admitted: lit(a, 'boolean'), recorded: lit(r, 'boolean'), absent: lit(b, 'boolean') }
  ];
  const store = {
    select: jest.fn<Promise<ReturnType<typeof bindings>>, [query: string]>(async () => bindings(true, true, false)),
    update: jest.fn()
  };
  const principal = { principal: grantee, owner, dataset: 'alice' };
  const resolve = jest.fn(async () => ({
    store,
    items,
    registration,
    grantedAt: '2026-12-12T00:00:00.000Z',
    previous: { revision: 0, accessGrantUri: null }
  }));
  const result = await discoverCurrentScopedRegistryGrant(async () => principal, resolve);
  expect(result).toMatchObject({ owner, grantee, revision: 1, evidenceOnly: true, permissionsChanged: false });
  expect(store.select).toHaveBeenCalledTimes(1);
  expect(store.select.mock.calls[0]![0]).toContain('scoped-registry-selections:v1');
  expect(store.select.mock.calls[0]![0]).toContain('approved-need-snapshots:v1');
  expect(store.update).not.toHaveBeenCalled();
  for (const row of [bindings(true, false, true), bindings(false, true, false), bindings(true, true, true), []]) {
    store.select.mockResolvedValueOnce(row);
    await expect(discoverCurrentScopedRegistryGrant(async () => principal, resolve)).rejects.toThrow();
  }
  const changed = jest
    .fn()
    .mockResolvedValueOnce(principal)
    .mockResolvedValueOnce({ ...principal, principal: 'https://foreign.example/actor' });
  await expect(discoverCurrentScopedRegistryGrant(changed, resolve)).rejects.toThrow();
  const noResolve = jest.fn();
  await expect(discoverCurrentScopedRegistryGrant(async () => null, noResolve)).rejects.toThrow();
  expect(noResolve).not.toHaveBeenCalled();
  await expect(
    discoverCurrentScopedRegistryGrant(
      async () => ({ ...principal, principal: 'https://foreign.example/actor' }),
      resolve
    )
  ).rejects.toThrow();
  expect(store.update).not.toHaveBeenCalled();
});

test('durable registry discovery refuses unauthorized principal before reading private grant state', async () => {
  const { discoverDurableScopedRegistryGrant } = require('../services/utils/sai-scoped-execution.mts');
  const registration = {
    owner,
    storageRoot: root,
    registrySetUri: evidence.registrySetUri,
    agentRegistryUri: root + '/agents',
    appRegistrationUri: root + '/app-registration',
    grantee,
    groupUri: grantee + '#group'
  };
  const store = { select: jest.fn().mockResolvedValue([]), update: jest.fn() };
  const resolve = async () => ({ store, registration });
  await expect(
    discoverDurableScopedRegistryGrant(
      async () => ({ owner, principal: 'https://foreign.example/actor', dataset: 'alice' }),
      resolve
    )
  ).rejects.toThrow();
  expect(store.select).not.toHaveBeenCalled();
  await expect(
    discoverDurableScopedRegistryGrant(async () => ({ owner, principal: grantee, dataset: 'alice' }), resolve)
  ).rejects.toThrow();
  expect(store.select).toHaveBeenCalledTimes(1);
  expect(store.update).not.toHaveBeenCalled();
});

test('reviewed grant publication composes immutable issuance and registry selection without mutating ACL', () => {
  const {
    compileReviewedScopedGrantPublication,
    compileScopedRegistryReplacement,
    compileImmutableAccessGrantCandidate
  } = require('../services/utils/sai-scoped-transaction.mts');
  const approvedNeed = {
    needUri: grantee + '#need',
    groupUri: grantee + '#group',
    requestedModes: ['acl:Read'],
    reviewDigest: 'a'.repeat(64)
  };
  const items = [{ evidence, input: { ...input, accessModes: ['acl:Read'], approvedNeed } }];
  const at = '2026-12-12T00:00:00.000Z';
  const reg = {
    owner,
    storageRoot: root,
    registrySetUri: evidence.registrySetUri,
    agentRegistryUri: root + '/agents',
    appRegistrationUri: root + '/app-registration',
    grantee,
    groupUri: approvedNeed.groupUri
  };
  const previous = { revision: 0, accessGrantUri: null };
  const issue = compileReviewedScopedGrantPublication(items, at, reg, previous);
  const replace = compileScopedRegistryReplacement(items, at, reg, previous);
  const envelope = compileImmutableAccessGrantCandidate(items, at);
  expect(issue.accessGrantUri).toBe(envelope.accessGrantUri);
  expect(issue.dataGrantUris).toEqual(envelope.dataGrantUris);
  expect(issue.receiptUri).toBe(replace.receiptUri);
  expect(issue.currentQuery).toEqual(replace.currentQuery);
  const mutation = issue.update.split(' WHERE { ')[0];
  expect(mutation).toContain('immutable-grant-candidates:v1');
  expect(mutation).toContain('immutable-access-grant-candidates:v1');
  expect(mutation).toContain('scoped-registry-selections:v1');
  expect(mutation).not.toContain('http://semapps.org/webacl');
  expect(issue.update).toContain('approved-need-snapshots:v1');
  expect(() =>
    compileReviewedScopedGrantPublication(
      [{ evidence, input: { ...items[0]!.input, approvedNeed: { ...approvedNeed, reviewDigest: undefined } } }],
      at,
      reg,
      previous
    )
  ).toThrow();
});

test('reviewed publication recovery refuses ambiguous timestamps and never writes an existing envelope', async () => {
  const { runReviewedScopedGrantPublication } = require('../services/utils/sai-scoped-execution.mts');
  const approvedNeed = {
    needUri: grantee + '#need',
    groupUri: grantee + '#group',
    requestedModes: ['acl:Read'],
    reviewDigest: 'a'.repeat(64)
  };
  const items = [{ evidence, input: { ...input, accessModes: ['acl:Read'], approvedNeed } }];
  const reg = {
    owner,
    storageRoot: root,
    registrySetUri: evidence.registrySetUri,
    agentRegistryUri: root + '/agents',
    appRegistrationUri: root + '/app-registration',
    grantee,
    groupUri: approvedNeed.groupUri
  };
  const previous = { revision: 0, accessGrantUri: null };
  const now = () => '2026-12-12T00:00:05.000Z';
  const time = { timestamp: lit('2026-12-12T00:00:00Z', 'dateTime') };
  const store = { select: jest.fn(), update: jest.fn() };
  for (const bad of [[{}], [time, time], [{ timestamp: lit('not-a-time', 'dateTime') }]]) {
    store.select.mockResolvedValueOnce(bad);
    await expect(runReviewedScopedGrantPublication(store, items, reg, previous, now)).resolves.toEqual({
      outcome: 'reconciliation-required'
    });
  }
  store.select
    .mockResolvedValueOnce([time])
    .mockResolvedValueOnce([
      { admitted: lit(true, 'boolean'), recorded: lit(true, 'boolean'), absent: lit(false, 'boolean') }
    ]);
  const recovered = await runReviewedScopedGrantPublication(store, items, reg, previous, now);
  expect(recovered).toMatchObject({ outcome: 'recorded-current', revision: 1 });
  expect(store.select.mock.calls.at(-1)[0]).toContain('2026-12-12T00:00:00.000Z');
  store.select
    .mockResolvedValueOnce([time])
    .mockResolvedValueOnce([
      { admitted: lit(false, 'boolean'), recorded: lit(true, 'boolean'), absent: lit(false, 'boolean') }
    ]);
  await expect(runReviewedScopedGrantPublication(store, items, reg, previous, now)).resolves.toEqual({
    outcome: 'recorded-not-current'
  });
  expect(store.update).not.toHaveBeenCalled();
});
