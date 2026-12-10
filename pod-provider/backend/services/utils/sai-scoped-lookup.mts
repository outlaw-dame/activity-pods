const namespace = 'http://www.w3.org/ns/solid/interop#';

type Row = Record<string, unknown> & { id?: unknown };
/** The Moleculer Context parts the lookup reads. */
export interface ScopedLookupContext {
  params: { podOwner?: unknown; appUri?: unknown };
}
/** A SAI container service whose list action the lookup calls. */
export interface ScopedLookupService {
  actions: {
    list: (params: { filters: Record<string, unknown>; webId: unknown }, opts: { parentCtx: unknown }) =>
      Promise<Record<string, unknown>>;
  };
}

// Grants and authorizations may share need identifiers across applications.
export async function findScopedRecord(service: ScopedLookupService, ctx: ScopedLookupContext, ownerProperty: string,
  needProperty: string, needUri: unknown): Promise<Row | undefined> {
  const { podOwner, appUri } = ctx.params;
  const scope = { [ownerProperty]: podOwner, grantee: appUri, [needProperty]: needUri };
  if (!Object.values(scope).every(value => typeof value === 'string' && value.length > 0 &&
      value.length <= 2048 && !/[\s<>"{}|^`\\]/u.test(value))) throw new Error('Incomplete SAI grant scope');
  const filters = Object.fromEntries(Object.entries(scope).map(([key, value]) => [namespace + key, value]));
  const container = await service.actions.list({ filters, webId: podOwner }, { parentCtx: ctx });
  const items = container['ldp:contains'] as Row | Row[] | undefined;
  if (items === undefined || (Array.isArray(items) && !items.length)) return undefined;
  const rows = Array.isArray(items) ? items : [items];
  if (rows.length !== 1 || !rows[0]?.id ||
      Object.entries(scope).some(([key, value]) => rows[0]!['interop:' + key] !== value)) {
    throw new Error('Ambiguous or mismatched SAI grant scope');
  }
  return rows[0];
}
