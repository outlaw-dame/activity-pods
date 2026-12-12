/** Provider-local SAI 2.3 admission policy. No network or mutation here.
 * These checks run on trusted, freshly read native grant evidence and an
 * independently authenticated principal. A caller-supplied RDF type is
 * never proof that an agent is an application. No routes are enabled here.
 */
const MODES = new Set(['acl:Read','acl:Append','acl:Write','acl:Control']);
type AccessMode = 'acl:Read' | 'acl:Append' | 'acl:Write' | 'acl:Control';
type AgentType = 'interop:Application' | 'interop:SocialAgent';
type JsonRecord = Record<string, unknown>;
function deny(): never {
  throw Object.assign(new Error('SAI authorization scope refused'), { code: 'SAI_SCOPE_REFUSED', statusCode: 403 });
}
function exact(value: unknown, keys: string[]): JsonRecord {
  if (!value || typeof value !== 'object' || Object.getPrototypeOf(value) !== Object.prototype ||
      Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) deny();
  return value as JsonRecord;
}
function iri(value: unknown, fragment = false): string {
  if (typeof value !== 'string' || value.length > 2048 || /[\s<>"{}|^`\\]/u.test(value)) deny();
  let u: URL;
  try { u = new URL(value); } catch { deny(); }
  if (u.protocol !== 'https:' || u.href !== value || u.username || u.password ||
      u.search || (!fragment && u.hash) || /%(?:2f|5c|25|2e)/iu.test(u.pathname)) deny();
  return value;
}
function ownerResource(owner: string, resource: unknown): string {
  const uri = iri(resource);
  if (!uri.startsWith(owner + '/')) deny();
  return uri;
}
function array<T>(value: unknown, max: number, parse: (entry: unknown) => T): readonly T[] {
  if (!Array.isArray(value) || value.length > max) deny();
  const items: T[] = [];
  for (let i=0;i<value.length;i++) {
    if (!Object.hasOwn(value,i)) deny();
    items.push(parse(value[i]));
  }
  if (new Set(items).size !== items.length) deny();
  return Object.freeze(items);
}
function modes(value: unknown): readonly AccessMode[] {
  return array(value,4,v=>{ if (typeof v !== 'string' || !MODES.has(v)) deny(); return v as AccessMode; });
}
/** Legacy DataAuthorization hooks install container/default ACLs. Only
 * an explicit unqualified All grant can use that path. Selected resources
 * and delegation must never be interpreted as a whole-container grant. */
export function isLegacyWholeRegistrationAuthorization(value: unknown): boolean {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const row = value as JsonRecord;
  const ns = 'http://www.w3.org/ns/solid/interop#';
  if (row['interop:scopeOfAuthorization'] !== 'interop:All' ||
      (row[ns+'scopeOfAuthorization'] !== undefined && row[ns+'scopeOfAuthorization'] !== ns+'All')) return false;
  // Scope-bearing instance/delegation fields are not understood by the
  // legacy ACL projector. Reject their presence instead of widening them.
  for (const key of Object.keys(row)) {
    const term = key.startsWith('interop:') ? key.slice(8) : key.startsWith(ns) ? key.slice(ns.length) : key;
    if (/^(hasDataInstance|hasSelectedDataInstance|hasDataInstanceUri|hasDelegatedDataGrant|hasParentGrant|delegationAllowed|delegationLimit|scopeOfGrant)$/u.test(term) &&
        row[key] !== undefined) return false;
  }
  return true;
}
export function requireLegacyWholeRegistrationAuthorization(value: unknown): void {
  if (!isLegacyWholeRegistrationAuthorization(value)) deny();
}
export function normalizeResourceAuthorizationBatch(owner: unknown, resource: unknown, input: unknown) {
  const principal = iri(owner);
  const resourceUri = ownerResource(principal,resource);
  const entries = array(input,64,entry=>{
    const row = exact(entry,['grantee','accessModes']);
    const grantee = iri(row.grantee);
    if (grantee === principal) deny();
    return Object.freeze({grantee, accessModes:modes(row.accessModes)});
  });
  if (new Set(entries.map(r=>r.grantee)).size !== entries.length) deny();
  // Validate the entire batch before the first mutation. Empty modes are
  // an explicit removal; omission is not an implicit revocation.
  return Object.freeze({owner:principal,resourceUri,authorizations:entries});
}
interface DelegationContext {
  authenticatedWebId: string;
  verifiedGranteeType: AgentType;
  verifiedGranteeWebId: string;
  parentCurrent: boolean;
  // Independently read native consent for the exact application, grantor,
  // data owner and resource scope. A generic list of modes is not evidence.
  applicationConsent?: unknown;
}
export function authorizeDelegatedGrant(parentEvidence: unknown, request: unknown, context: DelegationContext) {
  const parent = exact(parentEvidence,['id','dataOwner','grantedBy','grantee','dataRegistration','shapeTree','scope',
    'instances','accessModes','delegationAllowed','delegationLimit']);
  const dataOwner=iri(parent.dataOwner), parentId=ownerResource(dataOwner,parent.id);
  // This first implementation supports an original owner-issued parent
  // only. Multi-hop grants need an independently verified complete chain.
  if (parent.grantedBy !== dataOwner || context.parentCurrent !== true) deny();
  const grantor=iri(context.authenticatedWebId);
  if (parent.grantee !== grantor || grantor === dataOwner) deny();
  const registration=ownerResource(dataOwner,parent.dataRegistration),shapeTree=iri(parent.shapeTree,true);
  const scope=parent.scope;
  if (scope !== 'interop:All' && scope !== 'interop:SelectedFromRegistry') deny();
  const parentModes=modes(parent.accessModes), parentInstances=array(parent.instances,128,v=>ownerResource(dataOwner,v));
  if (!parentModes.length || (scope === 'interop:All' ? parentInstances.length !== 0 : parentInstances.length === 0)) deny();
  if (typeof parent.delegationAllowed !== 'boolean' || !Number.isSafeInteger(parent.delegationLimit) ||
      (parent.delegationLimit as number)<0 || (parent.delegationLimit as number)>32) deny();
  const row=exact(request,['parentGrant','dataOwner','grantedBy','grantee','granteeType','dataRegistration','shapeTree',
    'scope','instances','accessModes']);
  const grantee=iri(row.grantee);
  if (grantee === dataOwner || grantee === grantor || row.parentGrant !== parentId ||
      row.dataOwner !== dataOwner || row.grantedBy !== grantor || row.dataRegistration !== registration ||
      row.shapeTree !== shapeTree || row.granteeType !== context.verifiedGranteeType ||
      grantee !== context.verifiedGranteeWebId) deny();
  const requestedModes=modes(row.accessModes), requestedInstances=array(row.instances,128,v=>ownerResource(dataOwner,v));
  if (!requestedModes.length || requestedModes.some(v=>!parentModes.includes(v))) deny();
  // Only exact scope or a strict All -> Selected reduction is admitted.
  if (row.scope !== 'interop:All' && row.scope !== 'interop:SelectedFromRegistry') deny();
  if (row.scope === 'interop:All' && (scope !== 'interop:All' || requestedInstances.length)) deny();
  if (row.scope === 'interop:SelectedFromRegistry' && (!requestedInstances.length ||
      (scope === 'interop:SelectedFromRegistry' && requestedInstances.some(v=>!parentInstances.includes(v))))) deny();
  if (context.verifiedGranteeType === 'interop:Application') {
    const consent=exact(context.applicationConsent,['current','consentingWebId','appUri','dataOwner',
      'dataRegistration','shapeTree','scope','instances','accessModes']);
    if (consent.current !== true || consent.consentingWebId !== grantor ||
        consent.appUri !== grantee || consent.dataOwner !== dataOwner ||
        consent.dataRegistration !== registration || consent.shapeTree !== shapeTree) deny();
    const consentModes=modes(consent.accessModes);
    const consentInstances=array(consent.instances,128,v=>ownerResource(dataOwner,v));
    if (requestedModes.some(v=>!consentModes.includes(v))) deny();
    if (consent.scope === 'interop:All') {
      if (consentInstances.length) deny();
    } else if (consent.scope === 'interop:SelectedFromRegistry') {
      if (!consentInstances.length || row.scope !== 'interop:SelectedFromRegistry' ||
          requestedInstances.some(v=>!consentInstances.includes(v))) deny();
    } else deny();
    // No downstream re-delegation from application exception.
    return Object.freeze({parentGrant:parentId,dataOwner,grantedBy:grantor,grantee,granteeType:context.verifiedGranteeType,
      dataRegistration:registration,shapeTree,scope:row.scope,instances:requestedInstances,accessModes:requestedModes,
      delegationAllowed:false,delegationLimit:0});
  }
  // Fix upstream's !granteeType === 'interop:Application' precedence bug:
  // social delegation requires an explicit positive remaining depth.
  if (context.verifiedGranteeType !== 'interop:SocialAgent' || parent.delegationAllowed !== true ||
      (parent.delegationLimit as number)<1) deny();
  const remaining=(parent.delegationLimit as number)-1;
  return Object.freeze({parentGrant:parentId,dataOwner,grantedBy:grantor,grantee,granteeType:context.verifiedGranteeType,
    dataRegistration:registration,shapeTree,scope:row.scope,instances:requestedInstances,accessModes:requestedModes,
    delegationAllowed:remaining>0,delegationLimit:remaining});
}

/** Internal app-control uses this lookup even for native system actions and
 * anonymous visitors. They are not registered applications. Never query
 * with undefined identity (an omitted filter could broaden the query).
 */
export function hasNativeAppLookupIdentity(owner: unknown, app: unknown): boolean {
  const valid = (value: unknown) => {
    if (typeof value !== 'string' || value.length > 2048 || /[\s<>"{}|^`\\]/u.test(value)) return false;
    try {
      const uri = new URL(value);
      return ['http:', 'https:'].includes(uri.protocol) && uri.href === value && !uri.username && !uri.password;
    } catch { return false; }
  };
  return valid(owner) && valid(app);
}

/** Validate the native registration result without inventing a v2.3 grant.
 * A duplicate or contradictory record is reconciliation, not "first wins".
 */
export function exactNativeAppRegistration(value: unknown, owner: unknown, app: unknown): JsonRecord | undefined {
  if (typeof owner !== 'string' || typeof app !== 'string' || !owner || !app ||
      owner.length>2048 || app.length>2048 || /[\s<>"{}|^`\\]/u.test(owner+app)) deny();
  const rows=value===undefined ? [] : Array.isArray(value) ? value : [value];
  if (!rows.length) return undefined;
  if (rows.length!==1 || !rows[0] || typeof rows[0]!=='object') deny();
  const row=rows[0] as JsonRecord;
  const id=row.id ?? row['@id'];
  if (typeof id!=='string' || id.length>2048 || !id.startsWith(owner.replace(/\/$/u,'')+'/') ||
      (row.id!==undefined && row['@id']!==undefined && row.id!==row['@id']) ||
      row['interop:registeredBy']!==owner || row['interop:registeredAgent']!==app) deny();
  let uri: URL;
  try { uri=new URL(id); } catch { deny(); }
  if (!['http:','https:'].includes(uri.protocol) || uri.href!==id || uri.username ||
      uri.password || uri.search || uri.hash || /%(?:2f|5c|25|2e)/iu.test(uri.pathname)) deny();
  return row;
}

interface RegistrationReadContext {
  params?: unknown;
  meta?: { webId?: unknown; impersonatedUser?: unknown; dataset?: unknown };
  call: (name:string, params:Record<string,unknown>, options:{timeout:number;retries:number})=>Promise<unknown>;
}
/** All native registration lifecycle operations require a direct owner.
 * Legacy local development may use HTTP WebIDs; the opt-in v2.3 discovery
 * route continues to require canonical HTTPS. Never trust a caller dataset.
 */
export async function resolveNativeRegistrationOwner(ctx: RegistrationReadContext): Promise<string> {
  if (!ctx.meta || ctx.meta.impersonatedUser || !hasNativeAppLookupIdentity(ctx.meta.webId,ctx.meta.webId)) deny();
  const owner=ctx.meta.webId as string;
  const opts={timeout:5000,retries:0};
  const account=await ctx.call('auth.account.findByWebId',{webId:owner},opts) as JsonRecord | null;
  if (!account || account.webId!==owner || typeof account.username!=='string' ||
      !/^[a-z0-9][a-z0-9._-]{0,127}$/u.test(account.username) || ['settings','system'].includes(account.username) ||
      account.disabled===true || account.deleted===true || account.deletedAt!=null ||
      account.suspendedAt!=null || ['suspended','deleted'].includes(account.status as string)) deny();
  ctx.meta.dataset=account.username;
  return owner;
}
export async function readNativeAppRegistration(ctx: RegistrationReadContext, enabled: boolean) {
  if (enabled !== true || !ctx.meta || ctx.meta.impersonatedUser) deny();
  const params=exact(ctx.params,['agent']), owner=iri(ctx.meta.webId), agent=iri(params.agent);
  if (await resolveNativeRegistrationOwner(ctx)!==owner) deny();
  const opts={timeout:5000,retries:0};
  return exactNativeAppRegistration(await ctx.call('app-registrations.getForAgent',
    {agentUri:agent,podOwner:owner},opts),owner,agent) || null;
}
