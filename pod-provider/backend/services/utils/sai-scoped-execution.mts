import { compileScopedTransaction, scopedStateReadQuery } from './sai-scoped-transaction.mts';
import { normalizeResourceAuthorizationBatch } from './sai-v23-policy.mts';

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
  if (!['literal', 'typed-literal', 'Literal'].includes(String(term.type ?? term.termType))) {
    throw new Error('Malformed scoped transaction readback');
  }
  const datatype = typeof term.datatype === 'string' ? term.datatype :
    (term.datatype as { value?: unknown } | undefined)?.value;
  if (datatype !== 'http://www.w3.org/2001/XMLSchema#boolean' ||
      !['true', 'false', '1', '0'].includes(String(term.value))) throw new Error('Malformed scoped transaction readback');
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

type Evidence = Parameters<typeof compileScopedTransaction>[0];
const xsd = 'http://www.w3.org/2001/XMLSchema#';
const acl = 'http://www.w3.org/ns/auth/acl#';
function readTerm(value: unknown) {
  if (!value || typeof value !== 'object') throw new Error('Malformed managed SAI state');
  const term = value as Record<string, unknown>;
  const type = term.type ?? term.termType;
  const datatype = typeof term.datatype === 'string' ? term.datatype :
    (term.datatype as { value?: unknown } | undefined)?.value;
  if (typeof term.value !== 'string') throw new Error('Malformed managed SAI state');
  return { type, datatype, value: term.value };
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
/** Read the previous state for precisely the proposed grantees. The desired
 * input is normalized independently; callers never provide old modes. An
 * exact old projection comparison in the update catches later races and
 * damaged/incomplete RDF or ACL records, including unseen extra predicates.
 * No owner identity or dataset admission is performed by this helper.
 */
export async function prepareScopedTransaction(store: ScopedStore, evidence: Evidence, input: {
  expectedRevision: number; operationId: string; desired: unknown;
}) {
  const desired = normalizeResourceAuthorizationBatch(evidence.owner, evidence.resourceUri, input.desired).authorizations;
  const rows = await store.select(scopedStateReadQuery(evidence, desired));
  if (!Array.isArray(rows) || rows.length < desired.length || rows.length > desired.length * 3) {
    throw new Error('Ambiguous managed SAI state');
  }
  const previous = new Map(desired.map(row => [row.grantee, new Set<string>()]));
  const seen = new Set<string>(), absent = new Set<string>();
  for (const row of rows) {
    if (!row || typeof row !== 'object' || readRevision(row.revision) !== input.expectedRevision) {
      throw new Error('Stale or malformed managed SAI revision');
    }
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
  return compileScopedTransaction(evidence, {
    expectedRevision: input.expectedRevision, operationId: input.operationId, desired,
    previous: [...previous].map(([grantee, modes]) => ({ grantee, accessModes: [...modes].map(m => 'acl:' + m.slice(acl.length)) }))
  });
}
