import type { compileScopedTransaction } from './sai-scoped-transaction.mts';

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
