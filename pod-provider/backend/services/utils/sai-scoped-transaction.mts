import { createHash } from 'node:crypto';
import { nativeMembershipWhere, checkedIri, within } from './sai-native-membership.mts';
import { normalizeResourceAuthorizationBatch } from './sai-v23-policy.mts';

type Evidence = Parameters<typeof nativeMembershipWhere>[0];
type Batch = ReturnType<typeof normalizeResourceAuthorizationBatch>['authorizations'];
const interop = 'http://www.w3.org/ns/solid/interop#';
const acl = 'http://www.w3.org/ns/auth/acl#';
const rdfType = '<http://www.w3.org/1999/02/22-rdf-syntax-ns#type>';
const ledger = '<urn:apods:sai:mutation-ledger:v1>';
const aclGraph = '<http://semapps.org/webacl>';
const ns = 'urn:apods:sai:mutation:v1:';
const term = (value: string) => '<' + value + '>';
const pred = (value: string) => term(ns + value);
const hash = (value: unknown) => createHash('sha256').update(JSON.stringify(value)).digest('hex');
type Triple = readonly [string, string, string];
function deny(): never {
  throw Object.assign(new Error('Scoped SAI transaction refused'), { code: 'SAI_SCOPED_TRANSACTION_REFUSED', statusCode: 409 });
}
const statement = (t: Triple) => t.join(' ') + ' .';
const statements = (ts: readonly Triple[]) => ts.map(statement).join('\n');
const graph = (g: string, content: string) => 'GRAPH ' + g + ' { ' + content + ' }';
const sorted = (rows: Batch) => [...rows].sort((a, b) => a.grantee < b.grantee ? -1 : a.grantee > b.grantee ? 1 : 0)
  .map(row => ({ grantee: row.grantee, accessModes: [...row.accessModes].sort() }));

function identities(evidence: Evidence) {
  const root = checkedIri(evidence.storageRoot).replace(/\/$/u, '');
  const key = hash([evidence.owner, evidence.resourceUri]);
  const state = term(ns + 'resource:' + key);
  return {
    root, key, state,
    forGrantee(grantee: string) {
      const id = hash([key, grantee]);
      return { authorization: term(checkedIri(root + '/sai-authorization-' + id)),
        grant: term(checkedIri(root + '/sai-grant-' + id)), permission: term(ns + 'acl:' + id) };
    }
  };
}

function exactSubject(subject: string, triples: Triple[], g?: string): string {
  const wrap = (s: string) => g ? graph(g, s) : s;
  const allowed = triples.map(t => '(sameTerm(?p, ' + t[1] + ') && sameTerm(?o, ' + t[2] + '))').join(' || ');
  return (triples.length ? wrap(statements(triples)) + '\n' : '') +
    'FILTER NOT EXISTS { ' + wrap(subject + ' ?p ?o . ' +
    (allowed ? 'FILTER(!(' + allowed + '))' : '')) + ' }';
}

const provenanceKeys = ['owner', 'storageRoot', 'registrySetUri', 'registryUri',
  'dataRegistrationUri', 'shapeTreeUri', 'resourceUri'] as const;

function stateTriples(evidence: Evidence, revision: string): Triple[] {
  const { state, root } = identities(evidence);
  return [[state, pred('revision'), revision], ...provenanceKeys.map((k): Triple =>
    [state, pred(k), term(k === 'storageRoot' ? root : evidence[k])])];
}

/** Read exactly the previously committed membership identity, without
 * requiring the former registration to still exist. The caller independently
 * admits the owner and actual storage root. This is removal-only evidence,
 * never an alternate way to grant access.
 */
export function scopedRevocationEvidenceQuery(owner: string, storageRoot: string, resourceUri: string) {
  checkedIri(owner);
  if (!owner.startsWith('https://')) deny();
  const root = within(owner, storageRoot).replace(/\/$/u, '');
  const resource = within(root, resourceUri);
  const state = term(ns + 'resource:' + hash([owner, resource]));
  const variables = ['registrySetUri', 'registryUri', 'dataRegistrationUri', 'shapeTreeUri'] as const;
  const fixed: Triple[] = [[state, pred('revision'), '?revision'],
    [state, pred('owner'), term(owner)], [state, pred('storageRoot'), term(root)],
    [state, pred('resourceUri'), term(resource)],
    ...variables.map((key): Triple => [state, pred(key), '?' + key])];
  return 'SELECT ?revision ' + variables.map(k => '?' + k).join(' ') +
    ' WHERE { ' + exactSubject(state, fixed, ledger) + ' } LIMIT 2';
}

function projections(evidence: Evidence, granteeUri: string, modes: string[]) {
  const { authorization, grant, permission } = identities(evidence).forGrantee(granteeUri);
  const owner = term(evidence.owner), resource = term(evidence.resourceUri), grantee = term(granteeUri);
  function projection(subject: string, kind: string, scope: string, modes: string[]): Triple[] {
    if (!modes.length) return [];
    return [
      [subject, rdfType, term(interop + kind)],
      [subject, term(interop + 'dataOwner'), owner],
      [subject, term(interop + 'grantedBy'), owner],
      [subject, term(interop + 'grantee'), grantee],
      [subject, term(interop + 'registeredShapeTree'), term(evidence.shapeTreeUri)],
      [subject, term(interop + 'hasDataRegistration'), term(evidence.dataRegistrationUri)],
      [subject, term(interop + 'hasDataInstance'), resource],
      [subject, term(interop + scope), term(interop + 'SelectedFromRegistry')],
      ...modes.map((m): Triple => [subject, term(interop + 'accessMode'), term(acl + m.slice(4))])
    ];
  }
  function aclProjection(modes: string[]): Triple[] {
    return modes.length ? [[permission, rdfType, term(acl + 'Authorization')],
      [permission, term(acl + 'agent'), grantee], [permission, term(acl + 'accessTo'), resource],
      ...modes.map((m): Triple => [permission, term(acl + 'mode'), term(acl + m.slice(4))])] : [];
  }

  return { authorization, grant, permission,
    a: projection(authorization, 'DataAuthorization', 'scopeOfAuthorization', modes),
    b: projection(grant, 'DataGrant', 'scopeOfGrant', modes), c: aclProjection(modes) };
}


interface ScopedRequest { expectedRevision: number; operationId: string; desired: unknown }
function requestIdentity(evidence: Evidence, input: ScopedRequest) {
  nativeMembershipWhere(evidence);
  if (!input || !Number.isSafeInteger(input.expectedRevision) || input.expectedRevision < 0 ||
      input.expectedRevision >= Number.MAX_SAFE_INTEGER || typeof input.operationId !== 'string' ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(input.operationId)) deny();
  const desired = sorted(normalizeResourceAuthorizationBatch(evidence.owner, evidence.resourceUri, input.desired).authorizations);
  if (!desired.length || desired.some(r => r.accessModes.includes('acl:Control'))) deny();
  const ids = identities(evidence);
  const canonical = [evidence.owner, ids.root, evidence.registrySetUri, evidence.registryUri,
    evidence.dataRegistrationUri, evidence.shapeTreeUri, evidence.resourceUri];
  const requestDigest = hash([canonical, input.expectedRevision, desired]);
  const receipt = term(ns + 'operation:' + hash([ids.key, input.operationId]));
  const revision = input.expectedRevision + 1;
  return { ids, desired, canonical, requestDigest, receipt, revision };
}
/** Recover an original desired-state request after process restart without
 * reconstructing the old modes. Exact receipt request fingerprint and
 * projection are read in one snapshot. A reused operation ID with different
 * content or malformed revision never authorizes another write.
 */
export function scopedRequestOutcomeQuery(evidence: Evidence, input: ScopedRequest): string {
  const { ids, desired, requestDigest, receipt, revision } = requestIdentity(evidence, input);
  const fixed: Triple[] = [[receipt, pred('resource'), ids.state],
    [receipt, pred('requestDigest'), '"' + requestDigest + '"'], [receipt, pred('revision'), String(revision)],
    [receipt, pred('digest'), '?receiptDigest']];
  const receiptPattern = exactSubject(receipt, fixed, ledger) +
    ' FILTER(isLiteral(?receiptDigest) && DATATYPE(?receiptDigest) = <http://www.w3.org/2001/XMLSchema#string> && ' +
    'REGEX(STR(?receiptDigest), "^[0-9a-f]{64}$"))';
  const currentPattern = exactSubject(ids.state, stateTriples(evidence, String(revision)), ledger);
  const laterPattern = exactSubject(ids.state, stateTriples(evidence, '?laterRevision'), ledger) +
    ' FILTER(DATATYPE(?laterRevision) = <http://www.w3.org/2001/XMLSchema#integer> && ' +
    'REGEX(STR(?laterRevision), "^[1-9][0-9]*$") && ?laterRevision > ' + revision +
    ' && ?laterRevision <= ' + Number.MAX_SAFE_INTEGER + ')';
  const projected = desired.flatMap(row => {
    const { authorization, grant, permission, a, b, c } = projections(evidence, row.grantee, row.accessModes);
    return [exactSubject(authorization, a), exactSubject(grant, b), exactSubject(permission, c, aclGraph)];
  }).join('\n');
  return 'SELECT ?present ?recorded ?current ?later ?projection WHERE { ' +
    'BIND(EXISTS { ' + graph(ledger, receipt + ' ?rp ?ro .') + ' } AS ?present) ' +
    'BIND(EXISTS { ' + receiptPattern + ' } AS ?recorded) ' +
    'BIND(EXISTS { ' + currentPattern + ' } AS ?current) ' +
    'BIND(EXISTS { ' + laterPattern + ' } AS ?later) ' +
    'BIND(EXISTS { ' + projected + ' } AS ?projection) }';
}

/** One authoritative snapshot of revision and requested grantees' managed
 * modes. This is a candidate read, not a capability. The later mutation
 * compares all old RDF/ACL triples atomically and fails on any discrepancy.
 */
export function scopedStateReadQuery(evidence: Evidence, desired: unknown) {
  nativeMembershipWhere(evidence); // Validate all identifiers, even for cleanup.
  const rows = sorted(normalizeResourceAuthorizationBatch(evidence.owner, evidence.resourceUri, desired).authorizations);
  if (!rows.length || rows.some(row => row.accessModes.includes('acl:Control'))) deny();
  const ids = identities(evidence);
  const values = rows.map(row => '(' + term(row.grantee) + ' ' + ids.forGrantee(row.grantee).authorization + ')').join(' ');
  return 'SELECT ?grantee ?revision ?mode WHERE { VALUES (?grantee ?authorization) { ' + values + ' } ' +
    'OPTIONAL { ' + graph(ledger, ids.state + ' ' + pred('revision') + ' ?revision .') + ' } ' +
    'OPTIONAL { ?authorization ' + term(interop + 'accessMode') + ' ?mode . } } LIMIT ' + (rows.length * 4 + 1);
}

/** Candidate storage projection, deliberately not wired to a service or HTTP.
 * All input evidence and previous managed modes must come from authenticated
 * native reads, never untrusted caller snapshots. This only supports owner
 * direct grants with the existing WebACL modes; Control is withheld.
 * Native controlled-container indexing, grant visibility, all other writers,
 * account status and cache invalidation must qualify before activation.
 */
export function compileScopedTransaction(evidence: Evidence, input: {
  expectedRevision: number;
  operationId: string;
  previous: unknown;
  desired: unknown;
}) {
  const membership = nativeMembershipWhere(evidence);
  const { ids, desired, canonical, requestDigest, receipt, revision: next } = requestIdentity(evidence, input);
  const previous = sorted(normalizeResourceAuthorizationBatch(evidence.owner, evidence.resourceUri, input.previous).authorizations);
  if (!desired.length || previous.length !== desired.length ||
      previous.some((r, i) => r.grantee !== desired[i]?.grantee) ||
      [...previous, ...desired].some(r => r.accessModes.includes('acl:Control')) ||
      (input.expectedRevision === 0 && previous.some(r => r.accessModes.length))) deny();

  // Identity excludes mutable registration and mode values: relocation or
  // contradictory old state must conflict instead of orphaning an ACL.
  const { state } = ids;
  const digest = hash([canonical, input.expectedRevision, previous, desired]);
  const revision = pred('revision');
  const receiptTriples: Triple[] = [
    [receipt, pred('resource'), state], [receipt, pred('digest'), '"' + digest + '"'],
    [receipt, pred('requestDigest'), '"' + requestDigest + '"'], [receipt, revision, String(next)]
  ];
  // Membership identity is immutable for this resource ledger. A relocated
  // resource must be reconciled explicitly; it cannot silently orphan grants
  // by changing provenance, even when mutating a different grantee.
  const oldState: Triple[] = input.expectedRevision === 0 ? [] : stateTriples(evidence, String(input.expectedRevision));
  const newState: Triple[] = stateTriples(evidence, String(next));
  const oldRdf: Triple[] = [], newRdf: Triple[] = [], oldAcl: Triple[] = [], newAcl: Triple[] = [];
  // A removal-only transaction may clean up an existing grant after
  // membership is withdrawn. Its old RDF/ACL must still match exactly.
  // Any nonempty desired permission requires current membership.
  const revocationOnly = desired.every(r => r.accessModes.length === 0);
  if (revocationOnly && !previous.some(r => r.accessModes.length)) deny();
  const where: string[] = revocationOnly ? [] : [membership];
  const readback: string[] = [];
  // No unknown triples are deleted: verify the complete expected subject
  // shape, including absence, under the same store transaction.

  where.push(exactSubject(state, oldState, ledger), exactSubject(receipt, [], ledger));
  const rows = desired.map((row, i) => {
    const { authorization, grant, permission } = ids.forGrantee(row.grantee);
    const { a, b, c } = projections(evidence, row.grantee, previous[i]!.accessModes);
    where.push(exactSubject(authorization, a), exactSubject(grant, b), exactSubject(permission, c, aclGraph));
    oldRdf.push(...a, ...b); oldAcl.push(...c);
    const { a: nextA, b: nextB, c: nextC } = projections(evidence, row.grantee, row.accessModes);
    newRdf.push(...nextA, ...nextB);
    newAcl.push(...nextC);
    readback.push(exactSubject(authorization, nextA), exactSubject(grant, nextB),
      exactSubject(permission, nextC, aclGraph));
    return Object.freeze({ grantee: row.grantee, authorization, grant, permission });
  });
  const deletion = [statements(oldRdf), graph(aclGraph, statements(oldAcl)), graph(ledger, statements(oldState))].join('\n');
  const insertion = [statements(newRdf), graph(aclGraph, statements(newAcl)),
    graph(ledger, statements([...newState, ...receiptTriples]))].join('\n');
  const receiptPattern = exactSubject(receipt, receiptTriples, ledger);
  const currentPattern = exactSubject(state, newState, ledger);
  // A single snapshot distinguishes historical receipt from current exact
  // projection; separate ASK requests could race another mutation.
  const outcomeQuery = 'SELECT ?recorded ?current ?projection WHERE { ' +
    'BIND(EXISTS { ' + receiptPattern + ' } AS ?recorded) ' +
    'BIND(EXISTS { ' + currentPattern + ' } AS ?current) ' +
    'BIND(EXISTS { ' + readback.join('\n') + ' } AS ?projection) }';
  return Object.freeze({
    update: 'DELETE { ' + deletion + ' } INSERT { ' + insertion + ' } WHERE { ' + where.join('\n') + ' }',
    receiptQuery: 'ASK WHERE { ' + receiptPattern + ' }',
    currentQuery: 'ASK WHERE { ' + currentPattern + ' }',
    outcomeQuery, revocationOnly,
    expectedRevision: input.expectedRevision, revision: next, digest, requestDigest, rows: Object.freeze(rows)
  });
}
