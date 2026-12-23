import { compileScopedTransaction, scopedStateReadQuery, scopedRequestOutcomeQuery, scopedRevocationEvidenceQuery, scopedDelegationSlotReadQuery, compileScopedGrantEvidence, compileImmutableScopedGrantCandidate } from './sai-scoped-transaction.mts';
import type { ScopedDelegationSlot, ScopedRegistryIdentity, ScopedRegistryPrevious } from './sai-scoped-transaction.mts';
import { scopedRegistrySelectionReadQuery, compileScopedRegistryDiscovery, scopedRegistryReconstructionQueries, scopedApprovedNeedReadQuery, compileReviewedScopedGrantPublication } from './sai-scoped-transaction.mts';
import type { ScopedAdmissionEpoch } from './sai-scoped-epoch.mts';
import { readScopedEpoch } from './sai-scoped-epoch.mts';
import { normalizeResourceAuthorizationBatch } from './sai-v23-policy.mts';
import { nativeMembershipWhere } from './sai-native-membership.mts';

type Plan = ReturnType<typeof compileScopedTransaction>;
interface ScopedStore {
  update: (query: string) => Promise<unknown>;
  select: (query: string) => Promise<unknown>;
}
export type ScopedOutcome = 'committed-current' | 'committed-not-current' | 'reconciliation-required' | 'unconfirmed';

function booleanBinding(row: Record<string, unknown>, name: string): boolean {
  const binding = row[name];
  if (!binding || typeof binding !== 'object') throw new Error('Malformed scoped transaction readback');
  const term = binding as Record<string, unknown>;
  if ((term.type === undefined && term.termType === undefined) ||
      (term.type !== undefined && !['literal', 'typed-literal'].includes(String(term.type))) ||
      (term.termType !== undefined && term.termType !== 'Literal')) {
    throw new Error('Malformed scoped transaction readback');
  }
  const datatype = typeof term.datatype === 'string' ? term.datatype :
    (term.datatype as { value?: unknown } | undefined)?.value;
  if (datatype !== 'http://www.w3.org/2001/XMLSchema#boolean' ||
      typeof term.value !== 'string' || !['true', 'false', '1', '0'].includes(term.value)) throw new Error('Malformed scoped transaction readback');
  return term.value === 'true' || term.value === '1';
}
export async function readScopedOutcome(store: ScopedStore, plan: Plan): Promise<ScopedOutcome> {
  const rows = await store.select(plan.outcomeQuery);
  if (!Array.isArray(rows) || rows.length !== 1 || !rows[0] || typeof rows[0] !== 'object') {
    throw new Error('Ambiguous scoped transaction readback');
  }
  const recorded = booleanBinding(rows[0], 'recorded');
  const current = booleanBinding(rows[0], 'current');
  const projection = booleanBinding(rows[0], 'projection');
  if (!recorded) return 'unconfirmed';
  if (!current) return 'committed-not-current';
  return projection ? 'committed-current' : 'reconciliation-required';
}

/**
 * Disposable/internal execution primitive. Caller MUST independently admit
 * owner, dataset, operation, previous state, current authority and cache
 * handling. No service or HTTP route consumes it yet.
 * Never blindly retry an ambiguous store update; only the exact original
 * plan may be resubmitted by an independently admitted caller.
 */
export async function executeScopedTransaction(store: ScopedStore, plan: Plan): Promise<ScopedOutcome> {
  let before: ScopedOutcome;
  try {
    before = await readScopedOutcome(store, plan);
  } catch {
    return 'reconciliation-required';
  }
  if (before !== 'unconfirmed') return before;
  try {
    await store.update(plan.update);
  } catch {
    // A transport failure does not imply the update was rolled back.
    // The independent durable receipt determines the observable outcome.
  }
  try {
    return await readScopedOutcome(store, plan);
  } catch {
    return 'reconciliation-required';
  }
}

type ImmutableCandidate = Pick<ReturnType<typeof compileImmutableScopedGrantCandidate>,'update'|'outcomeQuery'>;
export type ImmutableCandidateOutcome = 'ready' | 'recorded-current' | 'recorded-not-current' |
  'not-admitted' | 'reconciliation-required';

/** Internal proof only. One read distinguishes historical records, stale
 * authority and conflicting/incomplete candidate data; never infer grant
 * currentness from an immutable record's existence. */
export async function readImmutableCandidateOutcome(store: Pick<ScopedStore,'select'>,
  plan: ImmutableCandidate): Promise<ImmutableCandidateOutcome> {
  const rows=await store.select(plan.outcomeQuery);
  if(!Array.isArray(rows)||rows.length!==1||!rows[0]||typeof rows[0]!=='object')
    throw new Error('Ambiguous immutable candidate readback');
  const admitted=booleanBinding(rows[0],'admitted');
  const recorded=booleanBinding(rows[0],'recorded');
  const absent=booleanBinding(rows[0],'absent');
  if(recorded===absent)return 'reconciliation-required';
  if(recorded)return admitted?'recorded-current':'recorded-not-current';
  return admitted?'ready':'not-admitted';
}

/** Caller must independently admit owner, dataset and exact original plan.
 * No public issuance, no ACL writes, no automatic retry after uncertainty.
 * A transport acknowledgement alone does not prove an insertion. */
export async function executeImmutableCandidate(store: ScopedStore,
  plan: ImmutableCandidate): Promise<Exclude<ImmutableCandidateOutcome,'ready'>> {
  let before:ImmutableCandidateOutcome;
  try{before=await readImmutableCandidateOutcome(store,plan);}catch{return 'reconciliation-required';}
  if(before!=='ready')return before;
  try{await store.update(plan.update);}catch{ /* Resolve lost acknowledgement via authoritative readback. */ }
  try{
    const after=await readImmutableCandidateOutcome(store,plan);
    return after==='ready'?'reconciliation-required':after;
  }catch{return 'reconciliation-required';}
}

type Evidence = Parameters<typeof compileScopedTransaction>[0];
const xsd = 'http://www.w3.org/2001/XMLSchema#';
const acl = 'http://www.w3.org/ns/auth/acl#';
function readTerm(value: unknown) {
  if (!value || typeof value !== 'object') throw new Error('Malformed managed SAI state');
  const term = value as Record<string, unknown>;
  const type = term.type ?? term.termType;
  if (term.type !== undefined && term.termType !== undefined &&
      !((term.type === 'uri' && term.termType === 'NamedNode') ||
        (['literal', 'typed-literal'].includes(String(term.type)) && term.termType === 'Literal'))) {
    throw new Error('Contradictory managed SAI binding');
  }
  const datatype = typeof term.datatype === 'string' ? term.datatype :
    (term.datatype as { value?: unknown } | undefined)?.value;
  if (typeof term.value !== 'string') throw new Error('Malformed managed SAI state');
  return { type, datatype, value: term.value };
}
function readGrantTimestamp(value:unknown){
  const t=readTerm(value);
  if(!['literal','typed-literal','Literal'].includes(String(t.type))||t.datatype!==xsd+'dateTime'||
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/u.test(t.value)||
    !Number.isFinite(Date.parse(t.value)))throw new Error('Malformed grant timestamp');
  return new Date(t.value).toISOString();
}
function readUri(value: unknown) {
  const term = readTerm(value);
  if (!['uri', 'NamedNode'].includes(String(term.type))) throw new Error('Malformed managed SAI IRI');
  return term.value;
}
function readRevision(value: unknown) {
  if (value === undefined) return 0;
  const term = readTerm(value);
  if (!['literal', 'typed-literal', 'Literal'].includes(String(term.type)) || term.datatype !== xsd + 'integer' ||
      !/^[1-9][0-9]*$/u.test(term.value) || !Number.isSafeInteger(Number(term.value))) {
    throw new Error('Malformed managed SAI revision');
  }
  return Number(term.value);
}

/** Internal authoritative predecessor read. This is NOT a grant discovery
 * result: a selected envelope may be stale or revoked. The caller must
 * independently admit owner/dataset and compile the exact conditional
 * replacement or withdrawal. No writes or caller-provided revision.
 */
export async function readScopedRegistrySelection(store:Pick<ScopedStore,'select'>,
  registration:ScopedRegistryIdentity):Promise<Readonly<ScopedRegistryPrevious>>{
  const {query,identity}=scopedRegistrySelectionReadQuery(registration);
  const rows=await store.select(query);
  if(!Array.isArray(rows)||rows.length>10)throw new Error('Ambiguous scoped registry selection');
  if(!rows.length)return Object.freeze({revision:0,accessGrantUri:null});
  const prefix='urn:apods:sai:mutation:v1:';
  const allowed=new Set([...Object.keys(identity),'revision','selectionStatus','accessGrantUri']);
  const values=new Map<string,unknown>();
  for(const row of rows){
    if(!row||typeof row!=='object')throw new Error('Malformed scoped registry selection');
    const p=readUri(row.p);
    const key=p.slice(prefix.length);
    if(!p.startsWith(prefix)||!allowed.has(key)||values.has(key)||row.o===undefined)
      throw new Error('Unexpected scoped registry selection');
    values.set(key,row.o);
  }
  for(const [key,expected] of Object.entries(identity))
    if(readUri(values.get(key))!==expected)throw new Error('Contradictory scoped registry identity');
  const revision=readRevision(values.get('revision')),status=readTerm(values.get('selectionStatus'));
  const rawStatus=values.get('selectionStatus') as Record<string,unknown>;
  if(!revision||!['literal','typed-literal','Literal'].includes(String(status.type))||
    (status.datatype!==undefined&&status.datatype!==xsd+'string')||rawStatus.language||rawStatus['xml:lang'])
    throw new Error('Invalid scoped registry selection status');
  let accessGrantUri:string|null=null;
  if(status.value==='selected'){
    accessGrantUri=readUri(values.get('accessGrantUri'));
    const root=identity.storageRoot+'/sai-access-grant-version-';
    if(!accessGrantUri.startsWith(root)||!/^[a-f0-9]{64}$/u.test(accessGrantUri.slice(root.length))||values.size!==10)
      throw new Error('Invalid scoped registry grant identity');
  }else if(status.value!=='withdrawn'||values.has('accessGrantUri')||values.size!==9)
    throw new Error('Contradictory scoped registry selection status');
  return Object.freeze({revision,accessGrantUri});
}

/** Provider-internal authenticated read composition. authenticate must be
 * the provider's direct-principal authentication capability, not a request
 * field, asserted caller URI or impersonation metadata. The resolve callback
 * must obtain the grant inputs and predecessor from the admitted Pod dataset,
 * not deserialize a caller-supplied proof. No broker/HTTP route here.
 */
async function readCurrentScopedRegistryGrant(
  authenticate:()=>Promise<{principal:string;dataset:string;owner:string}|null>,
  resolve:(admission:Readonly<{principal:string;dataset:string;owner:string}>)=>Promise<{
    store:Pick<ScopedStore,'select'>;items:Parameters<typeof compileScopedRegistryDiscovery>[0];
    grantedAt:string;registration:ScopedRegistryIdentity;previous:ScopedRegistryPrevious;
  }|null>,readEpoch?:string){
  const admitted=await authenticate();
  if(!admitted||typeof admitted.principal!=='string'||typeof admitted.owner!=='string'||
    typeof admitted.dataset!=='string'||!/^[a-z0-9][a-z0-9._-]{0,127}$/u.test(admitted.dataset)||
    ['system','settings'].includes(admitted.dataset))throw new Error('Scoped grant discovery refused');
  const scope=Object.freeze({principal:admitted.principal,dataset:admitted.dataset,owner:admitted.owner});
  const resolved=await resolve(scope);
  if(!resolved||resolved.registration.owner!==scope.owner||
    ![resolved.registration.owner,resolved.registration.grantee].includes(scope.principal))
    throw new Error('Scoped grant discovery refused');
  if(readEpoch!==undefined&&(scope.principal!==resolved.registration.grantee||
    scope.principal===scope.owner||typeof readEpoch!=='string'||!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(readEpoch)||resolved.items.some(item=>
      !item.input.admissionEpochs?.some(epoch=>epoch.grantee===scope.principal&&epoch.token===readEpoch))))
    throw new Error('Scoped grant discovery refused');
  const plan=compileScopedRegistryDiscovery(resolved.items,resolved.grantedAt,resolved.registration,resolved.previous);
  // Copy only exact direct Read members before asynchronous evaluation; the
  // final current receipt covers these same compiled items. Never enumerate.
  const resources=readEpoch===undefined?undefined:Object.freeze(resolved.items
    .filter(item=>item.input.accessModes instanceof Array&&item.input.accessModes.includes('acl:Read'))
    .map(item=>Object.freeze({resourceUri:item.evidence.resourceUri,
      dataRegistrationUri:item.evidence.dataRegistrationUri,shapeTreeUri:item.evidence.shapeTreeUri,
      revision:item.input.revision})).sort((a,b)=>a.resourceUri<b.resourceUri?-1:a.resourceUri>b.resourceUri?1:0));
  // Use a single boolean snapshot of receipt, pointer, current membership,
  // grant and WebACL, rather than returning the result of a pointer lookup.
  const rows=await resolved.store.select(plan.outcomeQuery);
  if(!Array.isArray(rows)||rows.length!==1||!rows[0]||typeof rows[0]!=='object'||
    !booleanBinding(rows[0],'admitted')||!booleanBinding(rows[0],'recorded')||
    booleanBinding(rows[0],'absent'))throw new Error('Scoped grant discovery refused');
  const after=await authenticate();
  if(!after||after.principal!==scope.principal||after.dataset!==scope.dataset||after.owner!==scope.owner)
    throw new Error('Scoped grant discovery refused');
  return {grant:Object.freeze({evidenceOnly:true,permissionsChanged:false,owner:plan.owner,grantee:plan.grantee,
    groupUri:plan.groupUri,revision:plan.revision,accessGrantUri:plan.accessGrantUri,dataGrantUris:plan.dataGrantUris}),resources};
}

/** Preserve the existing public evidence shape. The selected read list is
 * a separate internal capability, not an addition to the discovery response. */
export async function discoverCurrentScopedRegistryGrant(
  authenticate:Parameters<typeof readCurrentScopedRegistryGrant>[0],
  resolve:Parameters<typeof readCurrentScopedRegistryGrant>[1]){
  return (await readCurrentScopedRegistryGrant(authenticate,resolve)).grant;
}

/** Candidate internal search scope, bound to an authenticated direct app
 * and its current lifecycle epoch. The resolver must be provider-owned.
 * No raw resource list or grant URI can be supplied by an HTTP request.
 * A result is not a lease; repeat the complete proof before disclosure. */
export async function discoverCurrentScopedRegistryReadSelection(
  authenticate:Parameters<typeof readCurrentScopedRegistryGrant>[0],
  resolve:Parameters<typeof readCurrentScopedRegistryGrant>[1],requiredEpoch:string){
  if(typeof requiredEpoch!=='string'||!requiredEpoch.length)throw new Error('Scoped grant discovery refused');
  const result=await readCurrentScopedRegistryGrant(authenticate,resolve,requiredEpoch);
  return Object.freeze({...result.grant,resources:result.resources!,epoch:requiredEpoch});
}

/** Exact bounded authoritative slot read. The subsequent resource revision
 * and exact-subject checks serialize it with concurrent delegated writes.
 */
export async function readScopedDelegationSlots(store: Pick<ScopedStore, 'select'>, evidence: Evidence,
  desired: unknown): Promise<readonly ScopedDelegationSlot[]> {
  const batch = normalizeResourceAuthorizationBatch(evidence.owner, evidence.resourceUri, desired).authorizations;
  const rows = await store.select(scopedDelegationSlotReadQuery(evidence, desired));
  if (!Array.isArray(rows) || rows.length > batch.length * 7) throw new Error('Ambiguous delegation state');
  const allowed = new Set(batch.map(r => r.grantee));
  const groups = new Map<string, { parent: string; values: Map<string, unknown[]> }>();
  const prefix = 'urn:apods:sai:mutation:v1:';
  for (const row of rows) {
    if (!row || typeof row !== 'object') throw new Error('Malformed delegation state');
    const grantor = readUri(row.grantor), parent = readUri(row.parentGrant), p = readUri(row.p);
    if (!allowed.has(grantor) || !['parentGrant','grantor','delegationLimit','childGrantee','childMode'].some(k => p === prefix + k)) {
      throw new Error('Unexpected delegation state');
    }
    const entry = groups.get(grantor) ?? { parent, values: new Map<string, unknown[]>() };
    if (entry.parent !== parent) throw new Error('Contradictory delegation parent');
    const values = entry.values.get(p) ?? [];
    values.push(row.o);
    entry.values.set(p, values);
    groups.set(grantor, entry);
  }
  const result: ScopedDelegationSlot[] = [];
  for (const [grantor, entry] of groups) {
    const value = (key: string) => entry.values.get(prefix + key) ?? [];
    const one = (key: string) => {
      const values = value(key);
      if (values.length !== 1) throw new Error('Ambiguous delegation predicate');
      return values[0];
    };
    if (readUri(one('parentGrant')) !== entry.parent || readUri(one('grantor')) !== grantor ||
        readRevision(one('delegationLimit')) !== 1) throw new Error('Invalid delegation policy');
    const children = value('childGrantee'), modes = value('childMode');
    if (!children.length && !modes.length) { result.push({grantor}); continue; }
    if (children.length !== 1 || modes.length < 1 || modes.length > 3) throw new Error('Ambiguous child grant');
    const grantee = readUri(children[0]);
    const accessModes = modes.map(m => {
      const mode = readUri(m);
      if (![acl + 'Read', acl + 'Write', acl + 'Append'].includes(mode)) throw new Error('Invalid child mode');
      return 'acl:' + mode.slice(acl.length);
    }).sort();
    if (new Set(accessModes).size !== accessModes.length) throw new Error('Duplicate child mode');
    result.push({ grantor, child: { grantee, accessModes } });
  }
  return result;
}

/** Read the previous state for precisely the proposed grantees. The desired
 * input is normalized independently; callers never provide old modes. An
 * exact old projection comparison in the update catches later races and
 * damaged/incomplete RDF or ACL records, including unseen extra predicates.
 * No owner identity or dataset admission is performed by this helper.
 */
async function readScopedPreviousModes(store: Pick<ScopedStore,'select'>, evidence: Evidence,
  expectedRevision: number | undefined, desired: ReturnType<typeof normalizeResourceAuthorizationBatch>['authorizations']) {
  const rows = await store.select(scopedStateReadQuery(evidence, desired));
  if (!Array.isArray(rows) || rows.length < desired.length || rows.length > desired.length * 3) {
    throw new Error('Ambiguous managed SAI state');
  }
  const previous = new Map(desired.map(row => [row.grantee, new Set<string>()]));
  const seen = new Set<string>(), absent = new Set<string>();
  let revision = expectedRevision;
  for (const row of rows) {
    if (!row || typeof row !== 'object') throw new Error('Malformed managed SAI state');
    const observed = readRevision(row.revision);
    if (revision === undefined) revision = observed;
    if (observed !== revision) throw new Error('Stale or malformed managed SAI revision');
    const grantee = readUri(row.grantee), modes = previous.get(grantee);
    if (!modes) throw new Error('Unexpected managed SAI grantee');
    seen.add(grantee);
    if (row.mode === undefined) {
      if (absent.has(grantee) || modes.size) throw new Error('Ambiguous managed SAI modes');
      absent.add(grantee);
      continue;
    }
    const mode = readUri(row.mode);
    if (absent.has(grantee) || ![acl + 'Read', acl + 'Write', acl + 'Append'].includes(mode) ||
        modes.has(mode)) throw new Error('Ambiguous managed SAI modes');
    modes.add(mode);
  }
  if (seen.size !== desired.length) throw new Error('Missing managed SAI state');
  return {revision:revision!, previous:[...previous].map(([grantee, modes]) => ({ grantee, accessModes: [...modes].map(m => 'acl:' + m.slice(acl.length)) }))};
}
export async function prepareScopedTransaction(store: ScopedStore, evidence: Evidence, input: {
  expectedRevision: number; operationId: string; desired: unknown; admissionEpochs?: readonly ScopedAdmissionEpoch[];
  approvedNeed?:Parameters<typeof compileScopedTransaction>[1]['approvedNeed'];
}) {
  const desired = normalizeResourceAuthorizationBatch(evidence.owner,evidence.resourceUri,input.desired).authorizations;
  const { previous } = await readScopedPreviousModes(store,evidence,input.expectedRevision,desired);
  return compileScopedTransaction(evidence, {
    expectedRevision: input.expectedRevision, operationId: input.operationId, desired,
    admissionEpochs: input.admissionEpochs, approvedNeed:input.approvedNeed,
    previousDelegations: await readScopedDelegationSlots(store,evidence,desired), previous
  });
}

/** Caller must independently admit owner/dataset. Read-only, no authority
 * transfer and no cached or historical grant returned as current evidence.
 */
export async function readScopedGrantEvidence(store: Pick<ScopedStore,'select'>,evidence: Evidence,
  input:{grantee:string;revision?:number;admittedEpoch?:string}) {
  if (input.revision !== undefined && (!Number.isSafeInteger(input.revision) || input.revision < 1)) throw new Error('Invalid grant evidence revision');
  const desired = normalizeResourceAuthorizationBatch(evidence.owner,evidence.resourceUri,
    [{grantee:input.grantee,accessModes:[]}]).authorizations;
  const observed = await readScopedPreviousModes(store,evidence,input.revision,desired);
  const previous = observed.previous[0]!;
  if (observed.revision < 1 || !previous.accessModes.length) throw new Error('No current managed grant');
  const slots = await readScopedDelegationSlots(store,evidence,desired);
  const slot = slots[0];
  const admissionEpochs: ScopedAdmissionEpoch[] = [];
  for (const grantee of [previous.grantee,...(slot?.child ? [slot.child.grantee] : [])]) {
    const epoch = await readScopedEpoch(store,evidence.owner,grantee);
    if (epoch && epoch.status !== 'open') throw new Error('Managed grant lifecycle blocked');
    if (grantee===previous.grantee && input.admittedEpoch!==undefined && epoch?.token!==input.admittedEpoch)
      throw new Error('Managed grant admission epoch changed');
    if (epoch) admissionEpochs.push({grantee,token:epoch.token});
  }
  const snapshot = compileScopedGrantEvidence(evidence,{revision:observed.revision,grantee:previous.grantee,
    accessModes:previous.accessModes,delegation:slot,admissionEpochs});
  const rows = await store.select(snapshot.query);
  if (!Array.isArray(rows) || rows.length !== 1 || !rows[0] || typeof rows[0] !== 'object' ||
      !booleanBinding(rows[0],'current')) throw new Error('Scoped grant evidence is not current');
  return snapshot.grant;
}

type Request = Parameters<typeof scopedRequestOutcomeQuery>[1];
export async function readScopedRequestOutcome(store: ScopedStore, evidence: Evidence, input: Request): Promise<ScopedOutcome> {
  const rows = await store.select(scopedRequestOutcomeQuery(evidence, input));
  if (!Array.isArray(rows) || rows.length !== 1 || !rows[0] || typeof rows[0] !== 'object') {
    throw new Error('Ambiguous scoped request readback');
  }
  const present = booleanBinding(rows[0], 'present'), recorded = booleanBinding(rows[0], 'recorded');
  const current = booleanBinding(rows[0], 'current'), later = booleanBinding(rows[0], 'later');
  const projection = booleanBinding(rows[0], 'projection');
  if (!present) return recorded ? 'reconciliation-required' : 'unconfirmed';
  if (!recorded || current && later) return 'reconciliation-required';
  if (current) return projection ? 'committed-current' : 'reconciliation-required';
  return later ? 'committed-not-current' : 'reconciliation-required';
}
/** Retry the original admitted desired-state request after restart; do not
 * require the caller to retain old modes or a compiled SPARQL query. The
 * caller must still prove current owner/dataset authority independently.
 */
export async function runScopedRequest(store: ScopedStore, evidence: Evidence, input: Request): Promise<ScopedOutcome> {
  const recover = () => readScopedRequestOutcome(store, evidence, input);
  try {
    const known = await recover();
    if (known !== 'unconfirmed') return known;
  } catch { return 'reconciliation-required'; }
  let plan: Plan;
  try {
    plan = await prepareScopedTransaction(store, evidence, input);
  } catch {
    // Another attempt may already have committed while we read old modes.
    try { return await recover(); } catch { return 'reconciliation-required'; }
  }
  await executeScopedTransaction(store, plan);
  // Only the independently bound request-level snapshot is returned.
  try { return await recover(); } catch { return 'reconciliation-required'; }
}

/** Reconstruct old evidence only for a removal request. A current
 * independently authenticated owner/storage root is still mandatory.
 * Never accept old registry or registration identifiers from the caller.
 */

export async function readScopedRevocationEvidence(store: Pick<ScopedStore, 'select'>, owner: string,
  storageRoot: string, resourceUri: string, shapeTreeUri: string, desired: unknown): Promise<Evidence> {
  const batch = normalizeResourceAuthorizationBatch(owner, resourceUri, desired);
  if (!batch.authorizations.length || batch.authorizations.some(r => r.accessModes.length)) {
    throw new Error('Only removal may recover historical scoped provenance');
  }
  return (await readScopedProvenance(store,owner,storageRoot,resourceUri,shapeTreeUri)).evidence;
}
/** Recover provenance, not permission. Used only as input to an exact
 * conditional removal or a fully revalidated current-grant read. */
async function readScopedProvenance(store:Pick<ScopedStore,'select'>,owner:string,storageRoot:string,resourceUri:string,shapeTreeUri:string){
  const rows = await store.select(scopedRevocationEvidenceQuery(owner, storageRoot, resourceUri));
  if (!Array.isArray(rows) || rows.length !== 1 || !rows[0] || typeof rows[0] !== 'object' ||
      readRevision(rows[0].revision) < 1) throw new Error('Missing or ambiguous scoped provenance');
  const row = rows[0];
  const evidence = { owner, storageRoot, resourceUri,
    registrySetUri: readUri(row.registrySetUri), registryUri: readUri(row.registryUri),
    dataRegistrationUri: readUri(row.dataRegistrationUri), shapeTreeUri: readUri(row.shapeTreeUri) };
  if (evidence.shapeTreeUri !== shapeTreeUri) throw new Error('Historical scoped Shape Tree mismatch');
  nativeMembershipWhere(evidence);
  return Object.freeze({evidence:Object.freeze(evidence),revision:readRevision(row.revision)});
}

/** Recover a prior publication attempt using its deterministic envelope
 * identity, not a caller-retained issuance timestamp. The independently
 * admitted original predecessor and reviewed items MUST be unchanged.
 * An existing envelope is read-only recovery, never permission to select
 * it again. Use the separate explicit replacement flow for that decision.
 * If two fresh attempts race with different provider timestamps, reconcile
 * only the actual stored timestamp and the exact original selection receipt.
 */
export async function runReviewedScopedGrantPublication(store:ScopedStore,
  items:Parameters<typeof compileReviewedScopedGrantPublication>[0],registration:ScopedRegistryIdentity,
  previous:ScopedRegistryPrevious,now:()=>string=()=>new Date().toISOString(),recoveryOnly=false){
  interface Result {outcome:Exclude<ImmutableCandidateOutcome,'ready'>;accessGrantUri?:string;dataGrantUris?:readonly string[];revision?:number}
  const failure:Result={outcome:'reconciliation-required'};
  const result=(outcome:Exclude<ImmutableCandidateOutcome,'ready'>,plan:ReturnType<typeof compileReviewedScopedGrantPublication>):Result=>
    outcome==='recorded-current'&&plan.accessGrantUri?
      Object.freeze({outcome,accessGrantUri:plan.accessGrantUri,dataGrantUris:plan.dataGrantUris,revision:plan.revision}):{outcome};
  try{
    const initial=compileReviewedScopedGrantPublication(items,now(),registration,previous);
    const readTimestamp=async()=>{
      const rows=await store.select(initial.timestampQuery);
      if(!Array.isArray(rows)||rows.length>1)throw Error('Ambiguous grant publication timestamp');
      if(!rows.length)return null;
      if(!rows[0]||typeof rows[0]!=='object')throw Error('Malformed grant publication timestamp');
      return readGrantTimestamp(rows[0].timestamp);
    };
    const recover=async(timestamp:string)=>{
      const exact=compileReviewedScopedGrantPublication(items,timestamp,registration,previous);
      const outcome=await readImmutableCandidateOutcome(store,exact);
      return outcome==='ready'?failure:result(outcome,exact);
    };
    const before=await readTimestamp();
    if(before!==null)return await recover(before);
    if(recoveryOnly)return {outcome:'not-admitted' as const};
    const outcome=await executeImmutableCandidate(store,initial);
    if(outcome==='recorded-current')return result(outcome,initial);
    // A competing timestamp can make the exact receipt appear recorded
    // but not current under our tentative plan. Reconstruct the stored
    // instant even for that outcome; only the exact final proof can
    // distinguish a true historical selection from a timestamp race.
    // No second write, even when the original response was ambiguous.
    const after=await readTimestamp();
    return after===null?result(outcome,initial):await recover(after);
  }catch{return failure;}
}

/** Recover the current selection from existing durable RDF records without
 * a caller-retained issuance request or a second source of grant truth.
 * Every preliminary value is only reconstruction input; discovery refuses
 * unless the final exact receipt/selection/current ACL query succeeds.
 */
async function reconstructScopedRegistryGrant(store:Pick<ScopedStore,'select'>,registration:ScopedRegistryIdentity,requiredEpoch?:string){
  const selected=await readScopedRegistrySelection(store,registration);
  if(!selected.accessGrantUri)throw new Error('Scoped grant discovery refused');
  const queries=scopedRegistryReconstructionQueries(registration,selected);
  const bounded=async(query:string,min:number,max:number):Promise<Record<string,unknown>[] >=>{
    const rows=await store.select(query);
    if(!Array.isArray(rows)||rows.length<min||rows.length>max||rows.some(row=>!row||typeof row!=='object'))
      throw new Error('Malformed scoped grant reconstruction');
    return rows;
  };
  const one=(await bounded(queries.previous,1,1))[0]!;
  const previousTerm=readTerm(one.previousRevision);
  const prior=selected.revision-1;
  if(!['literal','typed-literal','Literal'].includes(String(previousTerm.type))||previousTerm.datatype!==xsd+'integer'||previousTerm.value!==String(prior))
    throw new Error('Contradictory selection predecessor');
  const previous={revision:prior,accessGrantUri:one.previousGrant===undefined?null:readUri(one.previousGrant)};
  const envelope=await bounded(queries.envelope,1,16);
  const grantedAt=readGrantTimestamp(envelope[0]!.grantedAt);
  const dataGrants=envelope.map(row=>{
    if(readGrantTimestamp(row.grantedAt)!==grantedAt)throw new Error('Contradictory grant timestamp');
    return readUri(row.dataGrant);
  });
  const records=await bounded(queries.dataGrants(dataGrants),1,dataGrants.length*3);
  const byGrant=new Map<string,{resourceUri:string;shapeTreeUri:string;needUri:string;modes:Set<string>}>();
  const mode=(value:unknown)=>{
    const iri=readUri(value);
    if(![acl+'Read',acl+'Write',acl+'Append'].includes(iri))throw new Error('Unsupported grant access mode');
    return 'acl:'+iri.slice(acl.length);
  };
  for(const row of records){
    const id=readUri(row.dataGrant),resourceUri=readUri(row.resourceUri),shapeTreeUri=readUri(row.shapeTreeUri),needUri=readUri(row.needUri),m=mode(row.mode);
    if(!dataGrants.includes(id))throw new Error('Unexpected grant record');
    const item=byGrant.get(id)??{resourceUri,shapeTreeUri,needUri,modes:new Set<string>()};
    if(item.resourceUri!==resourceUri||item.shapeTreeUri!==shapeTreeUri||item.needUri!==needUri||item.modes.has(m))
      throw new Error('Contradictory grant record');
    item.modes.add(m);byGrant.set(id,item);
  }
  if(byGrant.size!==dataGrants.length)throw new Error('Missing grant record');
  // All grouped direct grants have the same grantee. Read lifecycle once;
  // final exact proof checks it again for every current resource.
  const epoch=await readScopedEpoch(store,registration.owner,registration.grantee);
  if((epoch&&epoch.status!=='open')||(requiredEpoch!==undefined&&epoch?.token!==requiredEpoch))
    throw new Error('Scoped grant discovery refused');
  const admissionEpochs=epoch?[{grantee:registration.grantee,token:epoch.token}]:[];
  const items:Parameters<typeof compileScopedRegistryDiscovery>[0][number][]=[];
  for(const item of byGrant.values()){
    const {evidence,revision}=await readScopedProvenance(store,registration.owner,registration.storageRoot,item.resourceUri,item.shapeTreeUri);
    const needRows=await bounded(scopedApprovedNeedReadQuery(evidence,registration.grantee,revision),1,3);
    const requestedModes:string[]=[];
    let reviewDigest:string|undefined;
    for(const row of needRows){
      const digest=readTerm(row.digest);
      if(readUri(row.need)!==item.needUri||readUri(row.group)!==registration.groupUri||
        !['literal','typed-literal','Literal'].includes(String(digest.type))||
        (digest.datatype!==undefined&&digest.datatype!==xsd+'string')||!/^[a-f0-9]{64}$/u.test(digest.value)||
        (reviewDigest!==undefined&&reviewDigest!==digest.value))throw new Error('Contradictory owner-reviewed Need');
      reviewDigest=digest.value;requestedModes.push(mode(row.requested));
    }
    if(new Set(requestedModes).size!==requestedModes.length)throw new Error('Duplicate requested mode');
    items.push({evidence,input:{revision,grantee:registration.grantee,accessModes:[...item.modes],admissionEpochs,
      approvedNeed:{needUri:item.needUri,groupUri:registration.groupUri,requestedModes,reviewDigest}}});
  }
  const plan=compileScopedRegistryDiscovery(items,grantedAt,registration,previous);
  if(plan.revision!==selected.revision||plan.accessGrantUri!==selected.accessGrantUri||
    plan.dataGrantUris.length!==dataGrants.length||plan.dataGrantUris.some(id=>!dataGrants.includes(id)))
    throw new Error('Contradictory reconstructed grant identity');
  return {store,items,grantedAt,registration,previous};
}
/** Concrete durable reader composition. Provider authenticates a direct
 * principal, admits the owner's actual dataset and obtains the native
 * registry identity; no caller provides historical grant inputs. This
 * is still an internal capability, not a publicly mounted endpoint. */
export async function discoverDurableScopedRegistryGrant(
  authenticate:Parameters<typeof discoverCurrentScopedRegistryGrant>[0],
  resolveRegistration:(admission:Readonly<{principal:string;dataset:string;owner:string}>)=>Promise<{
    store:Pick<ScopedStore,'select'>;registration:ScopedRegistryIdentity;requiredEpoch?:string
  }|null>){
  return discoverCurrentScopedRegistryGrant(authenticate,async scope=>{
    const resolved=await resolveRegistration(scope);
    if(!resolved||resolved.registration.owner!==scope.owner||
      ![resolved.registration.owner,resolved.registration.grantee].includes(scope.principal))
      throw new Error('Scoped grant discovery refused');
    return reconstructScopedRegistryGrant(resolved.store,resolved.registration,resolved.requiredEpoch);
  });
}

/** Reconstruct the exact current native selection, without using caller
 * grant records. Still gated: no HTTP route or search activation. */
export async function discoverDurableScopedRegistryReadSelection(
  authenticate:Parameters<typeof discoverCurrentScopedRegistryGrant>[0],
  resolveRegistration:(admission:Readonly<{principal:string;dataset:string;owner:string}>)=>Promise<{
    store:Pick<ScopedStore,'select'>;registration:ScopedRegistryIdentity;requiredEpoch:string
  }|null>,requiredEpoch:string){
  return discoverCurrentScopedRegistryReadSelection(authenticate,async scope=>{
    const resolved=await resolveRegistration(scope);
    if(!resolved||scope.principal!==resolved.registration.grantee||scope.owner!==resolved.registration.owner||
      scope.principal===scope.owner||resolved.requiredEpoch!==requiredEpoch)
      throw new Error('Scoped grant discovery refused');
    return reconstructScopedRegistryGrant(resolved.store,resolved.registration,requiredEpoch);
  },requiredEpoch);
}
