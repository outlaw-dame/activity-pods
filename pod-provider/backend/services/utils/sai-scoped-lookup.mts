import { hasNativeAppLookupIdentity } from './sai-v23-policy.mts';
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

// Identity scopes must be explicit even for internal system reads. An
// absent filter must never turn an application lookup into a full listing.
export function hasScopedAppIdentity(owner: unknown, app: unknown): boolean {
  return hasNativeAppLookupIdentity(owner, app);
}
function canonicalRecordUri(value: unknown): value is string {
  if (typeof value !== 'string' || value.length > 2048 || /[\s<>"{}|^`\\]/u.test(value)) return false;
  try {
    const uri = new URL(value);
    return ['https:', 'http:'].includes(uri.protocol) && uri.href === value && !uri.username &&
      !uri.password && !uri.search && !uri.hash && !/%(?:2e|2f|5c|25)/iu.test(uri.pathname);
  } catch { return false; }
}
// SemApps logical LDP containers may contain flat resources in the Pod
// storage root. Containment is established by the native list action, not
// inferred from a lexical container path. Bind both to the same Pod root.
export function requireScopedAppContainer(value: unknown, storageRoot: unknown, owner: unknown): string {
  if (!canonicalRecordUri(value) || !canonicalRecordUri(storageRoot) || typeof owner !== 'string')
    throw new Error('Incomplete SAI grant scope');
  const principal = new URL(owner);
  principal.hash = '';
  if (!canonicalRecordUri(principal.href) ||
      !storageRoot.startsWith(principal.href.replace(/\/$/u, '') + '/') ||
      !value.startsWith(storageRoot.replace(/\/$/u, '') + '/'))
    throw new Error('Incomplete SAI grant scope');
  return value;
}
function validateRows(value: unknown, scope: Record<string, unknown>, storageRoot?: string): Row[] {
  if (value === undefined) return [];
  const rows = Array.isArray(value) ? value : [value];
  const seen = new Set<string>();
  // Validate the whole result before a consumer can act on any record.
  for (const row of rows) {
    if (!row || typeof row !== 'object' || Array.isArray(row) || !canonicalRecordUri(row.id) ||
        (row['@id'] !== undefined && row['@id'] !== row.id) || seen.has(row.id) ||
        Object.entries(scope).some(([key, expected]) => row['interop:' + key] !== expected) ||
        (storageRoot !== undefined && !row.id.startsWith(storageRoot.replace(/\/$/u, '') + '/'))) {
      throw new Error('Ambiguous or mismatched SAI grant scope');
    }
    seen.add(row.id);
  }
  return rows as Row[];
}
export function exactScopedAppRecords(value: unknown, owner: unknown, app: unknown,
  ownerProperty: 'grantedBy' | 'dataOwner', storageRoot: unknown): Row[] {
  if (!hasScopedAppIdentity(owner, app) || !canonicalRecordUri(storageRoot))
    throw new Error('Incomplete SAI grant scope');
  return validateRows(value, { [ownerProperty]: owner, grantee: app }, storageRoot);
}

// Grants and authorizations may share need identifiers across applications.
export async function findScopedRecord(service: ScopedLookupService, ctx: ScopedLookupContext, ownerProperty: string,
  needProperty: string, needUri: unknown): Promise<Row | undefined> {
  const { podOwner, appUri } = ctx.params;
  const scope = { [ownerProperty]: podOwner, grantee: appUri, [needProperty]: needUri };
  if (!hasScopedAppIdentity(podOwner, appUri) || !Object.values(scope).every(value => typeof value === 'string' && value.length > 0 &&
      value.length <= 2048 && !/[\s<>"{}|^`\\]/u.test(value))) throw new Error('Incomplete SAI grant scope');
  const filters = Object.fromEntries(Object.entries(scope).map(([key, value]) => [namespace + key, value]));
  const container = await service.actions.list({ filters, webId: podOwner }, { parentCtx: ctx });
  const rows = validateRows(container['ldp:contains'], scope);
  if (rows.length > 1) throw new Error('Ambiguous or mismatched SAI grant scope');
  return rows[0];
}
