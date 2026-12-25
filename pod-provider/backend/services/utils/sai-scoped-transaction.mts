import { createHash } from 'node:crypto';
import { nativeMembershipWhere, checkedIri, within } from './sai-native-membership.mts';
import { normalizeResourceAuthorizationBatch, authorizeDelegatedGrant } from './sai-v23-policy.mts';
import { scopedEpochWhere } from './sai-scoped-epoch.mts';
import type { ScopedAdmissionEpoch } from './sai-scoped-epoch.mts';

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


interface ScopedRequest { expectedRevision: number; operationId: string; desired: unknown; admissionEpochs?: readonly ScopedAdmissionEpoch[];
  /** Internal only: independently admitted owner decision and reviewed Need
   * snapshot; never forward an untrusted HTTP body directly. */
  approvedNeed?:ApprovedScopedNeed;
}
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
  const revision = input.expectedRevision + 1;
  if(input.approvedNeed!==undefined&&(desired.length!==1||!desired[0]?.accessModes.length))deny();
  const approval=input.approvedNeed===undefined?undefined:approvedScopedNeed(evidence,
    {revision,grantee:desired[0]!.grantee,accessModes:desired[0]!.accessModes},input.approvedNeed);
  // Keep legacy request digests stable. Bound requests include the exact
  // normalized reviewed Need and approved modes through the desired batch.
  const requestDigest = hash([canonical, input.expectedRevision, desired,
    ...(approval?[approval.binding]:[])]);
  const receipt = term(ns + 'operation:' + hash([ids.key, input.operationId]));
  return { ids, desired, canonical, requestDigest, receipt, revision,approval };
}
/** Same live-admission predicate for mutation and current-success readback.
 * Historical receipts are unchanged; pure removal needs no live membership.
 * An absent epoch matches only a never-managed principal.
 */
function scopedLiveAdmission(evidence: Evidence, desired: ReturnType<typeof sorted>,
  epochs: readonly ScopedAdmissionEpoch[] = []) {
  if (new Set(epochs.map(e=>e.grantee)).size !== epochs.length || epochs.some(e=>
    typeof e.token !== 'string' || !desired.some(row=>row.grantee===e.grantee && row.accessModes.length))) deny();
  const active = desired.filter(row=>row.accessModes.length);
  return active.length ? [nativeMembershipWhere(evidence), ...active.map(row=>
    scopedEpochWhere(evidence.owner,row.grantee,epochs.find(e=>e.grantee===row.grantee)?.token))] : [];
}

/** Recover an original desired-state request after process restart without
 * reconstructing the old modes. Exact receipt request fingerprint and
 * projection are read in one snapshot. A reused operation ID with different
 * content or malformed revision never authorizes another write.
 */
export function scopedRequestOutcomeQuery(evidence: Evidence, input: ScopedRequest): string {
  const { ids, desired, requestDigest, receipt, revision,approval } = requestIdentity(evidence, input);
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
  const projected = [...scopedLiveAdmission(evidence,desired,input.admissionEpochs), ...(approval?[approval.guard]:[]), ...desired.flatMap(row => {
    const { authorization, grant, permission, a, b, c } = projections(evidence, row.grantee, row.accessModes);
    return [exactSubject(authorization, a), exactSubject(grant, b), exactSubject(permission, c, aclGraph),
      slotProjection(evidence, row.grantee).pattern];
  })].join('\n');
  return 'SELECT ?present ?recorded ?current ?later ?projection WHERE { ' +
    'BIND(EXISTS { ' + graph(ledger, receipt + ' ?rp ?ro .') + ' } AS ?present) ' +
    'BIND(EXISTS { ' + receiptPattern + ' } AS ?recorded) ' +
    'BIND(EXISTS { ' + currentPattern + ' } AS ?current) ' +
    'BIND(EXISTS { ' + laterPattern + ' } AS ?later) ' +
    'BIND(EXISTS { ' + projected + ' } AS ?projection) }';
}


/** A deliberately bounded, single-hop delegated slot per direct grantee.
 * Only an authenticated owner can enable the policy. Child identities are
 * deterministic; a direct parent mutation clears the policy and child in
 * the same conditional RDF update. No public service consumes these
 * primitives. Multi-hop and application-consent exception are withheld.
 */
export interface ScopedDelegationSlot {
  grantor: string;
  child?: { grantee: string; accessModes: readonly string[] };
}
function delegationIds(evidence: Evidence, grantor: string) {
  const ids = identities(evidence);
  const id = hash([ids.key, grantor]);
  return {
    parentGrant: ids.forGrantee(grantor).grant,
    slot: term(ns + 'delegation:' + id),
    childGrant: term(checkedIri(ids.root + '/sai-delegated-grant-' + id)),
    childPermission: term(ns + 'delegated-acl:' + id)
  };
}
function slotProjection(evidence: Evidence, grantor: string, slot?: ScopedDelegationSlot) {
  const ids = delegationIds(evidence, grantor);
  const policy: Triple[] = [], rdf: Triple[] = [], rights: Triple[] = [];
  if (slot) {
    if (slot.grantor !== grantor) deny();
    policy.push([ids.slot, pred('parentGrant'), ids.parentGrant],
      [ids.slot, pred('grantor'), term(grantor)], [ids.slot, pred('delegationLimit'), '1']);
    if (slot.child) {
      const normalized = sorted(normalizeResourceAuthorizationBatch(evidence.owner, evidence.resourceUri,
        [{ grantee: slot.child.grantee, accessModes: slot.child.accessModes }]).authorizations)[0]!;
      if (normalized.grantee === grantor || !normalized.accessModes.length ||
          normalized.accessModes.includes('acl:Control')) deny();
      const child = term(normalized.grantee), resource = term(evidence.resourceUri);
      policy.push([ids.slot, pred('childGrantee'), child],
        ...normalized.accessModes.map((mode): Triple => [ids.slot, pred('childMode'), term(acl + mode.slice(4))]));
      rdf.push([ids.childGrant, rdfType, term(interop + 'DelegatedDataGrant')],
        [ids.childGrant, term(interop + 'dataOwner'), term(evidence.owner)],
        [ids.childGrant, term(interop + 'grantedBy'), term(grantor)],
        [ids.childGrant, term(interop + 'grantee'), child],
        [ids.childGrant, term(interop + 'delegationOfGrant'), ids.parentGrant],
        [ids.childGrant, term(interop + 'registeredShapeTree'), term(evidence.shapeTreeUri)],
        [ids.childGrant, term(interop + 'hasDataRegistration'), term(evidence.dataRegistrationUri)],
        [ids.childGrant, term(interop + 'hasDataInstance'), resource],
        [ids.childGrant, term(interop + 'scopeOfGrant'), term(interop + 'SelectedFromRegistry')],
        ...normalized.accessModes.map((mode): Triple => [ids.childGrant, term(interop + 'accessMode'), term(acl + mode.slice(4))]));
      rights.push([ids.childPermission, rdfType, term(acl + 'Authorization')],
        [ids.childPermission, term(acl + 'agent'), child], [ids.childPermission, term(acl + 'accessTo'), resource],
        ...normalized.accessModes.map((mode): Triple => [ids.childPermission, term(acl + 'mode'), term(acl + mode.slice(4))]));
    }
  }
  return { ...ids, policy, rdf, rights,
    pattern: [exactSubject(ids.slot, policy, ledger), exactSubject(ids.childGrant, rdf),
      exactSubject(ids.childPermission, rights, aclGraph)].join('\n') };
}
export function scopedDelegationSlotReadQuery(evidence: Evidence, desired: unknown) {
  nativeMembershipWhere(evidence);
  const rows = sorted(normalizeResourceAuthorizationBatch(evidence.owner, evidence.resourceUri, desired).authorizations);
  if (!rows.length) deny();
  const values = rows.map(row => {
    const ids = delegationIds(evidence, row.grantee);
    return '(' + term(row.grantee) + ' ' + ids.slot + ' ' + ids.parentGrant + ')';
  }).join(' ');
  return 'SELECT ?grantor ?parentGrant ?p ?o WHERE { VALUES (?grantor ?slot ?parentGrant) { ' + values +
    ' } ' + graph(ledger, '?slot ?p ?o .') + ' } LIMIT ' + (rows.length * 7 + 1);
}

interface DelegationMutationInput {
  expectedRevision: number;
  operationId: string;
  grantor: string;
  parentModes: unknown;
}
function compileDelegationMutation(evidence: Evidence, input: DelegationMutationInput,
  oldSlot: ScopedDelegationSlot | undefined, newSlot: ScopedDelegationSlot | undefined,
  kind: string, requiresMembership = true) {
  const membership = nativeMembershipWhere(evidence);
  const parentInput = [{ grantee: input.grantor, accessModes: input.parentModes }];
  const { ids, desired, canonical, receipt, revision: next } = requestIdentity(evidence, {
    expectedRevision: input.expectedRevision, operationId: input.operationId, desired: parentInput
  });
  const parent = desired[0]!;
  if (!parent.accessModes.length || input.expectedRevision < 1 ||
      [oldSlot, newSlot].some(slot => slot?.child?.accessModes.some(mode => !parent.accessModes.includes(mode as typeof parent.accessModes[number])))) deny();
  const before = slotProjection(evidence, parent.grantee, oldSlot);
  const after = slotProjection(evidence, parent.grantee, newSlot);
  const parentProjection = projections(evidence, parent.grantee, parent.accessModes);
  const oldState = stateTriples(evidence, String(input.expectedRevision));
  const newState = stateTriples(evidence, String(next));
  const requestDigest = hash([kind, canonical, input.expectedRevision, parent, oldSlot ?? null, newSlot ?? null]);
  const digest = requestDigest;
  const receiptTriples: Triple[] = [[receipt, pred('resource'), ids.state],
    [receipt, pred('digest'), '"' + digest + '"'], [receipt, pred('requestDigest'), '"' + requestDigest + '"'],
    [receipt, pred('revision'), String(next)]];
  const live = requiresMembership ? [membership,scopedEpochWhere(evidence.owner,parent.grantee),
    ...(newSlot?.child ? [scopedEpochWhere(evidence.owner,newSlot.child.grantee)] : [])] : [];
  const parentExact = [exactSubject(parentProjection.authorization, parentProjection.a),
    exactSubject(parentProjection.grant, parentProjection.b), exactSubject(parentProjection.permission, parentProjection.c, aclGraph)];
  const where = [...live,exactSubject(ids.state, oldState, ledger),
    exactSubject(receipt, [], ledger), ...parentExact, before.pattern].join('\n');
  const readback = [...live,...parentExact,after.pattern].join('\n');
  const deletion = [statements(before.rdf), graph(aclGraph, statements(before.rights)),
    graph(ledger, statements([...oldState, ...before.policy]))].join('\n');
  const insertion = [statements(after.rdf), graph(aclGraph, statements(after.rights)),
    graph(ledger, statements([...newState, ...receiptTriples, ...after.policy]))].join('\n');
  const recorded = exactSubject(receipt, receiptTriples, ledger);
  const current = exactSubject(ids.state, newState, ledger);
  return Object.freeze({
    update: 'DELETE { ' + deletion + ' } INSERT { ' + insertion + ' } WHERE { ' + where + ' }',
    receiptQuery: 'ASK WHERE { ' + recorded + ' }',
    currentQuery: 'ASK WHERE { ' + current + ' }',
    outcomeQuery: 'SELECT ?recorded ?current ?projection WHERE { BIND(EXISTS { ' + recorded +
      ' } AS ?recorded) BIND(EXISTS { ' + current + ' } AS ?current) BIND(EXISTS { ' + readback + ' } AS ?projection) }',
    expectedRevision: input.expectedRevision, revision: next, digest, requestDigest,
    revocationOnly: !newSlot?.child && Boolean(oldSlot?.child), rows: Object.freeze([]),
    childGrant: after.childGrant, childPermission: after.childPermission
  });
}
/** Explicit owner opt-in, conditional on the exact original direct grant. */
export function compileScopedDelegationPolicy(evidence: Evidence, input: DelegationMutationInput & { authenticatedOwner: string }) {
  if (input.authenticatedOwner !== evidence.owner) deny();
  return compileDelegationMutation(evidence, input, undefined, { grantor: input.grantor }, 'enable-delegation');
}
/** The independently verified social agent may delegate only a strict
 * subset of its exact owner-issued grant for this selected resource.
 */
export function compileScopedDelegatedGrant(evidence: Evidence, input: DelegationMutationInput & {
  request: unknown;
  context: Parameters<typeof authorizeDelegatedGrant>[2];
}) {
  if (input.context.verifiedGranteeType !== 'interop:SocialAgent' ||
      input.context.authenticatedWebId !== input.grantor) deny();
  const parent = sorted(normalizeResourceAuthorizationBatch(evidence.owner, evidence.resourceUri,
    [{ grantee: input.grantor, accessModes: input.parentModes }]).authorizations)[0]!;
  const parentGrant = delegationIds(evidence, parent.grantee).parentGrant.slice(1,-1);
  const child = authorizeDelegatedGrant({
    id: parentGrant, dataOwner: evidence.owner, grantedBy: evidence.owner, grantee: parent.grantee,
    dataRegistration: evidence.dataRegistrationUri, shapeTree: evidence.shapeTreeUri,
    scope: 'interop:SelectedFromRegistry', instances: [evidence.resourceUri], accessModes: parent.accessModes,
    delegationAllowed: true, delegationLimit: 1
  }, input.request, input.context);
  if (child.scope !== 'interop:SelectedFromRegistry' || child.instances.length !== 1 ||
      child.instances[0] !== evidence.resourceUri || child.accessModes.includes('acl:Control') ||
      child.delegationAllowed !== false || child.delegationLimit !== 0) deny();
  return compileDelegationMutation(evidence, input, { grantor: parent.grantee },
    { grantor: parent.grantee, child: { grantee: child.grantee, accessModes: child.accessModes } }, 'delegate-selected');
}
/** A grantor or owner may remove the exact child even without membership.
 * The current direct parent and slot are independently checked at commit.
 */
export function compileScopedDelegatedRemoval(evidence: Evidence, input: DelegationMutationInput & {
  authenticatedWebId: string; previous: ScopedDelegationSlot
}) {
  if (input.authenticatedWebId !== evidence.owner && input.authenticatedWebId !== input.grantor) deny();
  if (input.previous.grantor !== input.grantor || !input.previous.child) deny();
  return compileDelegationMutation(evidence, input, input.previous, { grantor: input.grantor }, 'revoke-delegation', false);
}


/** Internal exact-current grant evidence. The final store snapshot binds the
 * candidate modes, complete RDF/ACL projections, membership and lifecycle
 * epochs together. Not a bearer capability or public grant-listing route.
 */
export function compileScopedGrantEvidence(evidence: Evidence, input: {
  revision: number; grantee: string; accessModes: unknown;
  delegation?: ScopedDelegationSlot; admissionEpochs?: readonly ScopedAdmissionEpoch[];
}) {
  if (!Number.isSafeInteger(input.revision) || input.revision < 1) deny();
  const membership = nativeMembershipWhere(evidence);
  const direct = sorted(normalizeResourceAuthorizationBatch(evidence.owner, evidence.resourceUri,
    [{grantee: input.grantee, accessModes: input.accessModes}]).authorizations)[0]!;
  if (!direct.accessModes.length || direct.accessModes.includes('acl:Control')) deny();
  const slot = input.delegation;
  if (slot && (slot.grantor !== direct.grantee ||
      slot.child?.accessModes.some(mode => !direct.accessModes.includes(mode as typeof direct.accessModes[number])))) deny();
  const child = slot?.child ? sorted(normalizeResourceAuthorizationBatch(evidence.owner, evidence.resourceUri,
    [{grantee:slot.child.grantee,accessModes:slot.child.accessModes}]).authorizations)[0] : undefined;
  const principals = [direct.grantee, ...(child ? [child.grantee] : [])];
  const epochs = input.admissionEpochs ?? [];
  if (new Set(epochs.map(e=>e.grantee)).size !== epochs.length ||
      epochs.some(e=>typeof e.token !== 'string' || !principals.includes(e.grantee))) deny();
  const p = projections(evidence,direct.grantee,direct.accessModes);
  const d = slotProjection(evidence,direct.grantee,slot);
  const ids = identities(evidence);
  const where = [membership, exactSubject(ids.state,stateTriples(evidence,String(input.revision)),ledger),
    exactSubject(p.authorization,p.a), exactSubject(p.grant,p.b), exactSubject(p.permission,p.c,aclGraph),
    d.pattern, ...principals.map(grantee=>scopedEpochWhere(evidence.owner,grantee,epochs.find(e=>e.grantee===grantee)?.token))].join('\n');
  return Object.freeze({
    query:'SELECT ?current WHERE { BIND(EXISTS { '+where+' } AS ?current) }',
    grant:Object.freeze({
      owner:evidence.owner,resourceUri:evidence.resourceUri,shapeTreeUri:evidence.shapeTreeUri,
      dataRegistrationUri:evidence.dataRegistrationUri,revision:input.revision,
      grantee:direct.grantee,authorizationUri:p.authorization.slice(1,-1),grantUri:p.grant.slice(1,-1),
      accessModes:Object.freeze([...direct.accessModes]),delegationAllowed:Boolean(slot),
      delegationLimit:slot ? 1 : 0,
      ...(child ? {child:Object.freeze({grantee:child.grantee,grantUri:d.childGrant.slice(1,-1),
        parentGrantUri:p.grant.slice(1,-1),accessModes:Object.freeze([...child.accessModes]),delegationAllowed:false,delegationLimit:0})} : {})
    })
  });
}

/**
 * Disposable immutable-version candidate. The stable legacy grant and ACL
 * identities are still the sole internal permission projection. This separate
 * named graph is NOT an externally readable grant registry, a new permission
 * writer, or a complete SAI AccessGrant / AccessNeed issuance implementation.
 * The exact existing current-evidence guard is evaluated in the same update
 * as insertion; a stale or inconsistent candidate cannot be materialized.
 */
export interface ApprovedScopedNeed {
  needUri:string;
  groupUri:string;
  requestedModes:readonly string[];
  /** Provider-derived exact reviewed document/decision digest. */
  reviewDigest?:string;
}
const approvedNeedGraph='<urn:apods:sai:approved-need-snapshots:v1>';
const envelopeGraph='<urn:apods:sai:immutable-access-grant-candidates:v1>';
function approvedNeedReceipt(evidence:Evidence,grantee:string,revision:number){
  return term('urn:apods:sai:approved-need:v1:'+hash([evidence.owner,evidence.resourceUri,grantee,revision]));
}
/** Bounded reconstruction read. The result is not authority: the final
 * immutable current proof checks every exact RDF predicate and live ACL. */
export function scopedApprovedNeedReadQuery(evidence:Evidence,grantee:string,revision:number){
  nativeMembershipWhere(evidence);checkedIri(grantee);
  if(!Number.isSafeInteger(revision)||revision<1)deny();
  const receipt=approvedNeedReceipt(evidence,grantee,revision);
  return 'SELECT ?need ?group ?requested ?digest WHERE { '+graph(approvedNeedGraph,
    receipt+' '+pred('accessNeed')+' ?need ; '+pred('accessNeedGroup')+' ?group ; '+
      pred('requestedMode')+' ?requested ; '+pred('reviewDigest')+' ?digest .')+' } LIMIT 4';
}

/** An independently admitted, owner-approved, same-dataset snapshot is
 * required. This compiler cannot establish external document provenance or
 * mint consent. The receipt has one deterministic identity per exact
 * resource revision and grantee; competing Need bindings cannot coexist.
 * Only the bounded WebACL mode subset and explicit resource scope qualify.
 */
function approvedScopedNeed(evidence:Evidence,snapshot:Pick<ReturnType<typeof compileScopedGrantEvidence>['grant'],'revision'|'grantee'|'accessModes'>,
  need:ApprovedScopedNeed){
  const needUri=checkedIri(need.needUri,true),groupUri=checkedIri(need.groupUri,true);
  if(!needUri.startsWith('https://')||!groupUri.startsWith('https://')||needUri===groupUri||
    !Array.isArray(need.requestedModes)||need.requestedModes.length<1||need.requestedModes.length>3||
    new Set(need.requestedModes).size!==need.requestedModes.length||
    need.requestedModes.some(mode=>!['acl:Read','acl:Write','acl:Append'].includes(mode)))deny();
  const requested=[...need.requestedModes].sort();
  if(need.reviewDigest!==undefined&&(typeof need.reviewDigest!=='string'||!/^[a-f0-9]{64}$/u.test(need.reviewDigest)))deny();
  if(snapshot.accessModes.some(mode=>!requested.includes(mode)))deny();
  const receipt=approvedNeedReceipt(evidence,snapshot.grantee,snapshot.revision);
  const triples:Triple[]=[
    [receipt,pred('owner'),term(evidence.owner)],
    [receipt,pred('grantee'),term(snapshot.grantee)],
    [receipt,pred('resourceUri'),term(evidence.resourceUri)],
    [receipt,pred('shapeTreeUri'),term(evidence.shapeTreeUri)],
    [receipt,pred('revision'),String(snapshot.revision)],
    [receipt,pred('accessNeed'),term(needUri)],
    [receipt,pred('accessNeedGroup'),term(groupUri)],
    ...(need.reviewDigest?[[receipt,pred('reviewDigest'),'"'+need.reviewDigest+'"'] as Triple]:[]),
    ...requested.map((m):Triple=>[receipt,pred('requestedMode'),term(acl+m.slice(4))]),
    ...snapshot.accessModes.map((m):Triple=>[receipt,pred('approvedMode'),term(acl+m.slice(4))])
  ];
  const binding=[needUri,groupUri,requested,...(need.reviewDigest?[need.reviewDigest]:[])];
  return {receipt,needUri,groupUri,requested,binding,triples,guard:exactSubject(receipt,triples,approvedNeedGraph)};
}
type ImmutableScopedInput=Parameters<typeof compileScopedGrantEvidence>[1] & {approvedNeed?:ApprovedScopedNeed};
function immutableScopedGrantParts(evidence: Evidence,input:ImmutableScopedInput) {
  const current = compileScopedGrantEvidence(evidence,input);
  const snapshot = current.grant;
  const epochs = [...(input.admissionEpochs ?? [])].sort((a,b)=>a.grantee < b.grantee ? -1 : a.grantee > b.grantee ? 1 : 0)
    .map(e=>[e.grantee,e.token]);
  const root = identities(evidence).root;
  const need=input.approvedNeed===undefined?undefined:approvedScopedNeed(evidence,snapshot,input.approvedNeed);
  // Keep all existing unbound version IDs stable. The approved binding is
  // a different immutable version and includes the exact reviewed need.
  const version = hash([need?'apods-sai-need-bound-grant-version-v1':'apods-sai-grant-version-v1',
    provenanceKeys.map(k=>k==='storageRoot'?root:evidence[k]),
    snapshot.revision,snapshot.grantee,snapshot.accessModes,snapshot.delegationAllowed,epochs,
    snapshot.child ? [snapshot.child.grantee,snapshot.child.accessModes] : null,
    ...(need?[need.binding]:[])]);
  const direct = term(checkedIri(root+'/sai-grant-version-'+version));
  const child = snapshot.child ? term(checkedIri(root+'/sai-delegated-grant-version-'+hash([version,snapshot.child.grantee]))) : undefined;
  const original = projections(evidence,snapshot.grantee,[...snapshot.accessModes]);
  const slot = slotProjection(evidence,snapshot.grantee,input.delegation);
  const versionGraph = '<urn:apods:sai:immutable-grant-candidates:v1>';
  const directTriples = original.b.map((t):Triple=>[direct,t[1],t[2]]);
  const childTriples = child ? slot.rdf.map((t):Triple=>[child,t[1],t[2]===original.grant?direct:t[2]]) : [];
  if(need)directTriples.push([direct,term(interop+'satisfiesAccessNeed'),term(need.needUri)]);
  const guard = '{ '+current.query+' } FILTER(?current)'+(need?' '+need.guard:'');
  const absent = [exactSubject(direct,[],versionGraph),...(child?[exactSubject(child,[],versionGraph)]:[])].join('\n');
  const recorded = [exactSubject(direct,directTriples,versionGraph),...(child?[exactSubject(child,childTriples,versionGraph)]:[])].join('\n');
  const plan=Object.freeze({
    grantUri:direct.slice(1,-1), childGrantUri:child?.slice(1,-1),
    ...(need?{approvedNeedReceiptUri:need.receipt.slice(1,-1)}:{}),
    update:'INSERT { '+graph(versionGraph,statements([...directTriples,...childTriples]))+' } WHERE { '+guard+' '+absent+' }',
    recordedQuery:'ASK WHERE { '+recorded+' }',
    currentQuery:'ASK WHERE { '+guard+' '+recorded+' }',
    outcomeQuery:'SELECT ?admitted ?recorded ?absent WHERE { '+
      'BIND(EXISTS { '+guard+' } AS ?admitted) '+
      'BIND(EXISTS { '+recorded+' } AS ?recorded) '+
      'BIND(EXISTS { '+absent+' } AS ?absent) }'
  });
  return {plan,directTriples,guard,recorded,absent,snapshot,need,
    insertion:graph(versionGraph,statements([...directTriples,...childTriples]))};
}
export function compileImmutableScopedGrantCandidate(evidence:Evidence,input:ImmutableScopedInput){
  return immutableScopedGrantParts(evidence,input).plan;
}

/** Bounded compatibility envelope for the current SAI AccessGrant shape.
 * DataGrant copies have identities unique to this envelope; unchanged
 * underlying evidence can be reused without linking the same DataGrant
 * to multiple AccessGrants. This graph is internal, not the Agent Registry
 * and does not change WebACL. The current draft has a proposal to remove
 * AccessGrant grouping; authorization remains independent of the envelope.
 *
 * The caller supplies independently admitted same-dataset candidates and a
 * trusted issuance timestamp. No delegated or duplicate-Need grouping yet.
 */
type AccessGrantItems=readonly {evidence:Evidence;input:ImmutableScopedInput}[];
function immutableAccessGrantParts(items:AccessGrantItems,grantedAt:string){
  if(!Array.isArray(items)||!items.length||items.length>16||typeof grantedAt!=='string'||
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u.test(grantedAt)||
    !Number.isFinite(Date.parse(grantedAt))||new Date(grantedAt).toISOString()!==grantedAt)deny();
  const parts=items.map(({evidence,input})=>({evidence,parts:immutableScopedGrantParts(evidence,input)}));
  const first=parts[0]!;
  const owner=first.evidence.owner,root=identities(first.evidence).root,grantee=first.parts.snapshot.grantee;
  const group=first.parts.need?.groupUri;
  if(!group||parts.some(({evidence,parts:p})=>evidence.owner!==owner||identities(evidence).root!==root||
      p.snapshot.grantee!==grantee||p.need?.groupUri!==group||p.snapshot.delegationAllowed||p.snapshot.child)||
      new Set(parts.map(({parts:p})=>p.need?.needUri)).size!==parts.length||
      new Set(parts.map(({evidence})=>evidence.resourceUri)).size!==parts.length)deny();
  const ordered=parts.sort((a,b)=>a.parts.plan.grantUri<b.parts.plan.grantUri?-1:a.parts.plan.grantUri>b.parts.plan.grantUri?1:0);
  // Timestamp deliberately excluded from identity: a retry with a different
  // issuance timestamp cannot mint a duplicate envelope for the same set.
  const version=hash(['apods-sai-access-grant-envelope-v1',owner,root,grantee,group,ordered.map(({parts:p})=>p.plan.grantUri)]);
  const envelope=term(checkedIri(root+'/sai-access-grant-version-'+version));
  const g=envelopeGraph;
  const copies=ordered.map(({parts:p})=>{
    const id=term(checkedIri(root+'/sai-access-grant-data-'+hash([version,p.plan.grantUri])));
    return {id,triples:p.directTriples.map((t):Triple=>[id,t[1],t[2]])};
  });
  const envelopeTriples:Triple[]=[
    [envelope,rdfType,term(interop+'AccessGrant')],
    [envelope,term(interop+'grantedBy'),term(owner)],
    [envelope,term(interop+'grantee'),term(grantee)],
    [envelope,term(interop+'grantedAt'),'"'+grantedAt+'"^^<http://www.w3.org/2001/XMLSchema#dateTime>'],
    [envelope,term(interop+'hasAccessNeedGroup'),term(group)],
    ...copies.map((c):Triple=>[envelope,term(interop+'hasDataGrant'),c.id])
  ];
  const absent=[exactSubject(envelope,[],g),...copies.map(c=>exactSubject(c.id,[],g))].join('\n');
  // RDF stores may canonicalize xsd:dateTime lexical forms (e.g. .000Z
  // to Z). Match the typed instant, not its lexical spelling, while still
  // rejecting multiple distinct RDF terms and all unexpected predicates.
  const timestampPredicate=term(interop+'grantedAt');
  const timestampTriple=envelopeTriples.find(t=>t[1]===timestampPredicate)!;
  const timestampVar='?envelopeTimestamp';
  const recordTriples=envelopeTriples.map((t):Triple=>t[1]===timestampPredicate?[t[0],t[1],timestampVar]:t);
  const exactTimestamp=' FILTER(isLiteral('+timestampVar+') && DATATYPE('+timestampVar+') = '+
    '<http://www.w3.org/2001/XMLSchema#dateTime> && '+timestampVar+' = '+timestampTriple[2]+') '+
    'FILTER NOT EXISTS { '+graph(g,envelope+' '+timestampPredicate+' ?otherEnvelopeTimestamp . '+
      'FILTER(!sameTerm(?otherEnvelopeTimestamp, '+timestampVar+'))')+' }';
  const recorded=[exactSubject(envelope,recordTriples,g)+exactTimestamp,...copies.map(c=>exactSubject(c.id,c.triples,g))].join('\n');
  const guard=ordered.map(({parts:p})=>'{ '+p.guard+' '+p.recorded+' }').join('\n');
  const plan=Object.freeze({
    accessGrantUri:envelope.slice(1,-1),
    dataGrantUris:Object.freeze(copies.map(c=>c.id.slice(1,-1))),
    update:'INSERT { '+graph(g,statements([...envelopeTriples,...copies.flatMap(c=>c.triples)]))+' } WHERE { '+guard+' '+absent+' }',
    recordedQuery:'ASK WHERE { '+recorded+' }',
    currentQuery:'ASK WHERE { '+guard+' '+recorded+' }',
    outcomeQuery:'SELECT ?admitted ?recorded ?absent WHERE { '+
      'BIND(EXISTS { '+guard+' } AS ?admitted) '+
      'BIND(EXISTS { '+recorded+' } AS ?recorded) '+
      'BIND(EXISTS { '+absent+' } AS ?absent) }'
  });
  // A newly issued envelope may atomically materialize missing immutable
  // direct versions, but must never overwrite contradictory versions or
  // an already occupied envelope identity. Existing versions must match
  // exactly; existing envelopes use the regular replacement path instead.
  const issueGuard=ordered.map(({parts:p})=>'{ '+p.guard+' { { '+p.absent+' } UNION { '+p.recorded+' } } }').join('\n')+' '+absent;
  const issueInsertion=[...ordered.map(({parts:p})=>p.insertion),
    graph(g,statements([...envelopeTriples,...copies.flatMap(c=>c.triples)]))].join('\n');
  return {plan,guard,recorded,issueGuard,issueInsertion,owner,root,grantee,group,registrySetUri:first.evidence.registrySetUri};
}
export function compileImmutableAccessGrantCandidate(items:AccessGrantItems,grantedAt:string){
  return immutableAccessGrantParts(items,grantedAt).plan;
}

export interface ScopedRegistryIdentity {
  owner:string;storageRoot:string;registrySetUri:string;agentRegistryUri:string;
  appRegistrationUri:string;grantee:string;groupUri:string;
}
export interface ScopedRegistryPrevious {revision:number;accessGrantUri:string|null}
const selectionGraph='<urn:apods:sai:scoped-registry-selections:v1>';
function registryIdentity(input:ScopedRegistryIdentity){
  const owner=checkedIri(input.owner),root=within(owner,input.storageRoot).replace(/\/$/u,'');
  const registrySet=within(root,input.registrySetUri),agentRegistry=within(root,input.agentRegistryUri);
  const registration=within(root,input.appRegistrationUri),grantee=checkedIri(input.grantee),group=checkedIri(input.groupUri,true);
  if(!owner.startsWith('https://')||!grantee.startsWith('https://')||!group.startsWith('https://')||
    owner===grantee||new Set([registrySet,agentRegistry,registration]).size!==3)deny();
  const state=term(ns+'registry-selection:'+hash([owner,root,grantee,group]));
  return {owner,root,registrySet,agentRegistry,registration,grantee,group,state};
}
/** One bounded read of the exact managed subject; never filter out damage
 * and mistake it for an absent predecessor. Identity terms are derived by
 * the same validation path as the conditional mutation. */
export function scopedRegistrySelectionReadQuery(input:ScopedRegistryIdentity){
  const i=registryIdentity(input);
  return Object.freeze({
    query:'SELECT ?p ?o WHERE { '+graph(selectionGraph,i.state+' ?p ?o .')+' } LIMIT 11',
    identity:Object.freeze({owner:i.owner,storageRoot:i.root,registrySetUri:i.registrySet,
      agentRegistryUri:i.agentRegistry,appRegistrationUri:i.registration,grantee:i.grantee,accessNeedGroup:i.group})
  });
}
function registryMembership(i:ReturnType<typeof registryIdentity>){
  const o=term(i.owner),rs=term(i.registrySet),ar=term(i.agentRegistry),r=term(i.registration),a=term(i.grantee);
  const p=(s:string)=>term(interop+s);
  return [
    o+' '+p('hasRegistrySet')+' '+rs+' .',
    rs+' '+rdfType+' '+p('RegistrySet')+' ; '+p('hasAgentRegistry')+' '+ar+' .',
    ar+' '+rdfType+' '+p('AgentRegistry')+' ; '+p('hasApplicationRegistration')+' '+r+' .',
    r+' '+rdfType+' '+p('ApplicationRegistration')+' ; '+p('registeredBy')+' '+o+' ; '+p('registeredAgent')+' '+a+' .',
    'FILTER NOT EXISTS { '+o+' '+p('hasRegistrySet')+' ?otherSet . FILTER(!sameTerm(?otherSet,'+rs+')) }',
    'FILTER NOT EXISTS { '+rs+' '+p('hasAgentRegistry')+' ?otherAgentRegistry . FILTER(!sameTerm(?otherAgentRegistry,'+ar+')) }',
    'FILTER NOT EXISTS { '+r+' '+p('registeredBy')+' ?otherOwner . FILTER(!sameTerm(?otherOwner,'+o+')) }',
    'FILTER NOT EXISTS { '+r+' '+p('registeredAgent')+' ?otherAgent . FILTER(!sameTerm(?otherAgent,'+a+')) }',
    'FILTER NOT EXISTS { ?otherRegistration '+rdfType+' '+p('ApplicationRegistration')+' ; '+p('registeredBy')+' '+o+' ; '+p('registeredAgent')+' '+a+' . FILTER(!sameTerm(?otherRegistration,'+r+')) }'
  ].join('\n');
}
function registrySelectionReceipt(i:ReturnType<typeof registryIdentity>,revision:number){
  return term(ns+'registry-selection-receipt:'+hash([i.state,revision]));
}
function registryAccessGrant(i:ReturnType<typeof registryIdentity>,uri:string|null){
  if(uri===null)return null;
  const value=within(i.root,uri),prefix=i.root+'/sai-access-grant-version-';
  if(!value.startsWith(prefix)||!/^[a-f0-9]{64}$/u.test(value.slice(prefix.length)))deny();
  return term(value);
}
/** Exact known subjects only, bounded cardinalities. Preliminary reads
 * reconstruct an existing receipt; the final outcome query rechecks the
 * full recorded selection, immutable grant graph and live authority. */
export function scopedRegistryReconstructionQueries(registration:ScopedRegistryIdentity,selection:ScopedRegistryPrevious){
  const i=registryIdentity(registration);
  if(!Number.isSafeInteger(selection.revision)||selection.revision<1||!selection.accessGrantUri)deny();
  const grant=registryAccessGrant(i,selection.accessGrantUri)!;
  const receipt=registrySelectionReceipt(i,selection.revision);
  return Object.freeze({
    previous:'SELECT ?previousRevision ?previousGrant WHERE { '+graph(selectionGraph,
      receipt+' '+pred('previousRevision')+' ?previousRevision . OPTIONAL { '+receipt+' '+pred('previousAccessGrantUri')+' ?previousGrant . }')+' } LIMIT 2',
    envelope:'SELECT ?grantedAt ?dataGrant WHERE { '+graph(envelopeGraph,
      grant+' '+term(interop+'grantedAt')+' ?grantedAt ; '+term(interop+'hasDataGrant')+' ?dataGrant .')+' } LIMIT 17',
    dataGrants(uris:readonly string[]){
      const prefix=i.root+'/sai-access-grant-data-';
      if(!uris.length||uris.length>16||new Set(uris).size!==uris.length||uris.some(uri=>!within(i.root,uri).startsWith(prefix)||
        !/^[a-f0-9]{64}$/u.test(uri.slice(prefix.length))))deny();
      return 'SELECT ?dataGrant ?resourceUri ?shapeTreeUri ?needUri ?mode WHERE { VALUES ?dataGrant { '+uris.map(term).join(' ')+' } '+
        graph(envelopeGraph,'?dataGrant '+term(interop+'hasDataInstance')+' ?resourceUri ; '+term(interop+'registeredShapeTree')+
          ' ?shapeTreeUri ; '+term(interop+'satisfiesAccessNeed')+' ?needUri ; '+term(interop+'accessMode')+' ?mode .')+' } LIMIT 49';
    }
  });
}
function registrySelectionPlan(input:ScopedRegistryIdentity,previous:ScopedRegistryPrevious,nextGrant:string|null,live:string,
  issuance?:{readyLive:string;insertion:string}){
  const i=registryIdentity(input);
  if(!previous||!Number.isSafeInteger(previous.revision)||previous.revision<0||previous.revision>=Number.MAX_SAFE_INTEGER||
    (previous.revision===0&&previous.accessGrantUri!==null)||previous.accessGrantUri===nextGrant)deny();
  const oldGrant=registryAccessGrant(i,previous.accessGrantUri),newGrant=registryAccessGrant(i,nextGrant);
  const revision=previous.revision+1;
  const receipt=registrySelectionReceipt(i,revision);
  const identity:Triple[]=[
    [i.state,pred('owner'),term(i.owner)],[i.state,pred('storageRoot'),term(i.root)],
    [i.state,pred('registrySetUri'),term(i.registrySet)],[i.state,pred('agentRegistryUri'),term(i.agentRegistry)],
    [i.state,pred('appRegistrationUri'),term(i.registration)],[i.state,pred('grantee'),term(i.grantee)],
    [i.state,pred('accessNeedGroup'),term(i.group)]
  ];
  const state=(rev:number,grant:string|null):Triple[]=>[
    ...identity,[i.state,pred('revision'),String(rev)],
    [i.state,pred('selectionStatus'),grant?'"selected"':'"withdrawn"'],
    ...(grant?[[i.state,pred('accessGrantUri'),grant] as Triple]:[])
  ];
  const before=previous.revision===0?[]:state(previous.revision,oldGrant);
  const after=state(revision,newGrant);
  const receiptTriples:Triple[]=[
    ...after.map((t):Triple=>[receipt,t[1],t[2]]),
    [receipt,pred('selection'),i.state],
    [receipt,pred('previousRevision'),String(previous.revision)],
    ...(oldGrant?[[receipt,pred('previousAccessGrantUri'),oldGrant] as Triple]:[])
  ];
  const oldExact=exactSubject(i.state,before,selectionGraph),newExact=exactSubject(i.state,after,selectionGraph);
  const emptyReceipt=exactSubject(receipt,[],selectionGraph),recorded=exactSubject(receipt,receiptTriples,selectionGraph);
  const ready=oldExact+' '+emptyReceipt+' '+(issuance?.readyLive??live);
  const current=newExact+' '+recorded+' '+live;
  // Existing immutable-outcome executor may be reused: before write only
  // the exact absent receipt + predecessor admits; after write only exact
  // receipt + successor admits. A historic receipt cannot restore a pointer.
  const admitted='{ '+ready+' } UNION { '+current+' }';
  return Object.freeze({
    selectionUri:i.state.slice(1,-1),receiptUri:receipt.slice(1,-1),revision,accessGrantUri:nextGrant,
    update:'DELETE { '+graph(selectionGraph,statements(before))+' } INSERT { '+
      graph(selectionGraph,statements([...after,...receiptTriples]))+' '+(issuance?.insertion??'')+' } WHERE { '+ready+' }',
    recordedQuery:'ASK WHERE { '+recorded+' }',
    currentQuery:'ASK WHERE { '+current+' }',
    outcomeQuery:'SELECT ?admitted ?recorded ?absent WHERE { '+
      'BIND(EXISTS { '+admitted+' } AS ?admitted) BIND(EXISTS { '+recorded+' } AS ?recorded) '+
      'BIND(EXISTS { '+emptyReceipt+' } AS ?absent) }'
  });
}
/** Private current-selection index. Exact native Agent Registry membership
 * and all immutable grant/current ACL evidence are checked in the same
 * conditional operation. No public LDP link or ACL mutation here: existing
 * ApplicationRegistration documents may be anonymously readable. A later
 * authenticated discovery service must re-evaluate currentQuery, not trust
 * the pointer alone. Previous revision must come from authoritative read.
 */
function registryReplacementParts(items:AccessGrantItems,grantedAt:string,registration:ScopedRegistryIdentity,previous:ScopedRegistryPrevious,
  issue=false){
  const p=immutableAccessGrantParts(items,grantedAt),i=registryIdentity(registration);
  if(p.owner!==i.owner||p.root!==i.root||p.grantee!==i.grantee||p.group!==i.group||
    p.registrySetUri!==i.registrySet||items.some(({evidence})=>evidence.registrySetUri!==i.registrySet))deny();
  const membership=registryMembership(i);
  if(issue&&items.some(({input})=>!input.approvedNeed?.reviewDigest))deny();
  return {replacement:registrySelectionPlan(registration,previous,p.plan.accessGrantUri,
    membership+' '+p.guard+' '+p.recorded,issue?{readyLive:membership+' '+p.issueGuard,insertion:p.issueInsertion}:undefined),envelope:p.plan};
}
export function compileScopedRegistryReplacement(items:AccessGrantItems,grantedAt:string,
  registration:ScopedRegistryIdentity,previous:ScopedRegistryPrevious){
  return registryReplacementParts(items,grantedAt,registration,previous).replacement;
}
/** One same-dataset conditional publication for previously committed,
 * current owner-reviewed direct permissions. Atomically issue missing
 * immutable Data Grant versions, a new envelope, private registry
 * selection and its receipt. No ACL writes or public LDP link. The
 * original trusted timestamp and expected predecessor must be retained
 * for a retry; an already issued envelope is handled by replacement.
 * A lost response is recovered with the existing immutable outcome proof.
 */
export function compileReviewedScopedGrantPublication(items:AccessGrantItems,grantedAt:string,
  registration:ScopedRegistryIdentity,previous:ScopedRegistryPrevious){
  const {replacement,envelope}=registryReplacementParts(items,grantedAt,registration,previous,true);
  const grant=term(envelope.accessGrantUri);
  // A subject with other triples but no timestamp is occupied, not absent.
  // DISTINCT avoids multiplying rows by the number of immutable predicates.
  const timestampQuery='SELECT DISTINCT ?timestamp WHERE { '+graph(envelopeGraph,
    grant+' ?p ?o . OPTIONAL { '+grant+' '+term(interop+'grantedAt')+' ?timestamp . }')+' } LIMIT 2';
  return Object.freeze({...replacement,dataGrantUris:envelope.dataGrantUris,timestampQuery});
}
/** Reconstruct the exact selection receipt from provider-admitted grant
 * evidence and the authoritative predecessor. No external caller supplies
 * a SPARQL query, receipt or arbitrary grant identity. Currentness must
 * include all live resource ACL, reviewed Need, application membership,
 * and selection revision guards in a single store snapshot.
 */
export function compileScopedRegistryDiscovery(items:AccessGrantItems,grantedAt:string,
  registration:ScopedRegistryIdentity,previous:ScopedRegistryPrevious){
  const {replacement,envelope}=registryReplacementParts(items,grantedAt,registration,previous);
  // Reuse the exact replacement outcome predicate, without executing a write.
  return Object.freeze({outcomeQuery:replacement.outcomeQuery,selectionUri:replacement.selectionUri,
    revision:replacement.revision,accessGrantUri:envelope.accessGrantUri,
    dataGrantUris:envelope.dataGrantUris,owner:registration.owner,grantee:registration.grantee,
    groupUri:registration.groupUri});
}
/** Removal-only: no live application registration or old grant required.
 * Independent owner/dataset admission remains the caller's responsibility.
 * A tombstone preserves revision monotonicity; history is never deleted.
 */
export function compileScopedRegistryWithdrawal(registration:ScopedRegistryIdentity,previous:ScopedRegistryPrevious){
  if(!previous?.accessGrantUri||previous.revision<1)deny();
  return registrySelectionPlan(registration,previous,null,'');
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
  previousDelegations?: readonly ScopedDelegationSlot[];
  admissionEpochs?: readonly ScopedAdmissionEpoch[];
  approvedNeed?:ApprovedScopedNeed;
}) {
  const { ids, desired, canonical, requestDigest, receipt, revision: next,approval } = requestIdentity(evidence, input);
  const previous = sorted(normalizeResourceAuthorizationBatch(evidence.owner, evidence.resourceUri, input.previous).authorizations);
  if (!desired.length || previous.length !== desired.length ||
      previous.some((r, i) => r.grantee !== desired[i]?.grantee) ||
      [...previous, ...desired].some(r => r.accessModes.includes('acl:Control')) ||
      (input.expectedRevision === 0 && previous.some(r => r.accessModes.length))) deny();

  // Identity excludes mutable registration and mode values: relocation or
  // contradictory old state must conflict instead of orphaning an ACL.
  const { state } = ids;
  const slots = [...(input.previousDelegations ?? [])].sort((a,b) => a.grantor < b.grantor ? -1 : a.grantor > b.grantor ? 1 : 0);
  if (new Set(slots.map(s => s.grantor)).size !== slots.length || slots.some(slot => {
    const parent = previous.find(r => r.grantee === slot.grantor);
    return !parent?.accessModes.length || slot.child?.accessModes.some(m => !parent.accessModes.includes(m as typeof parent.accessModes[number]));
  })) deny();
  const digest = hash([canonical, input.expectedRevision, previous, desired, ...(slots.length ? [slots] : []),
    ...(approval?[approval.binding]:[])]);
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
  const oldRdf: Triple[] = [], newRdf: Triple[] = [], oldAcl: Triple[] = [], newAcl: Triple[] = [], oldPolicies: Triple[] = [];
  // A removal-only transaction may clean up an existing grant after
  // membership is withdrawn. Its old RDF/ACL must still match exactly.
  // Any nonempty desired permission requires current membership.
  const revocationOnly = desired.every(r => r.accessModes.length === 0);
  if (revocationOnly && !previous.some(r => r.accessModes.length)) deny();
  const live = scopedLiveAdmission(evidence,desired,input.admissionEpochs);
  const where: string[] = [...live];
  const readback: string[] = [...live];
  // No unknown triples are deleted: verify the complete expected subject
  // shape, including absence, under the same store transaction.

  where.push(exactSubject(state, oldState, ledger), exactSubject(receipt, [], ledger));
  if(approval){
    where.push(exactSubject(approval.receipt,[],approvedNeedGraph));
    readback.push(approval.guard);
  }
  const rows = desired.map((row, i) => {
    const { authorization, grant, permission } = ids.forGrantee(row.grantee);
    const { a, b, c } = projections(evidence, row.grantee, previous[i]!.accessModes);
    where.push(exactSubject(authorization, a), exactSubject(grant, b), exactSubject(permission, c, aclGraph));
    const delegation = slotProjection(evidence, row.grantee, slots.find(s => s.grantor === row.grantee));
    where.push(delegation.pattern);
    oldRdf.push(...a, ...b, ...delegation.rdf); oldAcl.push(...c, ...delegation.rights);
    oldPolicies.push(...delegation.policy);
    const { a: nextA, b: nextB, c: nextC } = projections(evidence, row.grantee, row.accessModes);
    newRdf.push(...nextA, ...nextB);
    newAcl.push(...nextC);
    readback.push(exactSubject(authorization, nextA), exactSubject(grant, nextB),
      exactSubject(permission, nextC, aclGraph), slotProjection(evidence, row.grantee).pattern);
    return Object.freeze({ grantee: row.grantee, authorization, grant, permission });
  });
  const deletion = [statements(oldRdf), graph(aclGraph, statements(oldAcl)), graph(ledger, statements([...oldState, ...oldPolicies]))].join('\n');
  const insertion = [statements(newRdf), graph(aclGraph, statements(newAcl)),
    graph(ledger, statements([...newState, ...receiptTriples])),
    ...(approval?[graph(approvedNeedGraph,statements(approval.triples))]:[])].join('\n');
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
    expectedRevision: input.expectedRevision, revision: next, digest, requestDigest, rows: Object.freeze(rows),
    ...(approval?{approvedNeedReceiptUri:approval.receipt.slice(1,-1)}:{})
  });
}
