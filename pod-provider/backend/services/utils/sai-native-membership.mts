export function refuse(): never {
  throw Object.assign(new Error('Native data registration scope refused'), { code: 'SAI_DATA_REGISTRATION_SCOPE_REFUSED', statusCode: 403 });
}
export function checkedIri(value: unknown, fragment = false): string {
  if (typeof value !== 'string' || !value.length || value.length > 2048 || /[\s<>"{}|^`\\]/u.test(value)) refuse();
  for (const ch of value) if (ch.codePointAt(0)! < 32 || ch.codePointAt(0) === 127) refuse();
  let uri: URL;
  try { uri = new URL(value); } catch { refuse(); }
  if (!['http:', 'https:'].includes(uri.protocol) || uri.href !== value || uri.username ||
      uri.password || uri.search || (!fragment && uri.hash) || /%(?:2e|2f|5c|25)/iu.test(uri.pathname)) refuse();
  return value;
}
export function within(root: string, value: unknown): string {
  const uri = checkedIri(value);
  if (!uri.startsWith(root.replace(/\/$/u, '') + '/')) refuse();
  return uri;
}

interface MembershipEvidence {
  owner: string;
  storageRoot: string;
  registrySetUri: string;
  registryUri: string;
  dataRegistrationUri: string;
  shapeTreeUri: string;
  resourceUri: string;
}

const INTEROP = 'http://www.w3.org/ns/solid/interop#';
const RDF_TYPE = '<http://www.w3.org/1999/02/22-rdf-syntax-ns#type>';
const LDP_CONTAINS = '<http://www.w3.org/ns/ldp#contains>';
const interop = (name: string) => '<' + INTEROP + name + '>';
const term = (iri: string) => '<' + iri + '>';

/**
 * Same-dataset WHERE guard for a future conditional resource mutation.
 * Input must come from fresh authenticated native preflight and the actual
 * storage/registry-set lookup, not from the HTTP caller. This checks RDF
 * state at commit time, not account status, the ACL or the mutation revision.
 * Use in the default graph of the exact authenticated Pod dataset only.
 * No write, route, durable capability or permission is created here.
 */
export function nativeMembershipWhere(evidence: MembershipEvidence): string {
  if (!evidence || typeof evidence !== 'object') refuse();
  const owner = checkedIri(evidence.owner);
  if (!owner.startsWith('https://')) refuse();
  const root = within(owner, evidence.storageRoot);
  const registrySet = within(root, evidence.registrySetUri);
  const registry = within(root, evidence.registryUri);
  const registration = within(root, evidence.dataRegistrationUri);
  const resource = within(root, evidence.resourceUri);
  const tree = checkedIri(evidence.shapeTreeUri, true);
  if (new Set([registrySet, registry, registration, resource]).size !== 4) refuse();

  const o = term(owner), rs = term(registrySet), r = term(registry);
  const d = term(registration), x = term(resource), t = term(tree);
  return `
    ${o} ${interop('hasRegistrySet')} ${rs} .
    ${rs} ${RDF_TYPE} ${interop('RegistrySet')} ;
      ${interop('hasDataRegistry')} ${r} .
    ${r} ${RDF_TYPE} ${interop('DataRegistry')} ;
      ${interop('hasDataRegistration')} ${d} .
    ${d} ${RDF_TYPE} ${interop('DataRegistration')} ;
      ${interop('registeredBy')} ${o} ;
      ${interop('registeredShapeTree')} ${t} ;
      ${LDP_CONTAINS} ${x} .
    FILTER EXISTS { ${x} ?saiMemberPredicate ?saiMemberObject . }
    FILTER NOT EXISTS { ${o} ${interop('hasRegistrySet')} ?saiOtherSet .
      FILTER(!sameTerm(?saiOtherSet, ${rs})) }
    FILTER NOT EXISTS { ${d} ${interop('registeredBy')} ?saiOtherOwner .
      FILTER(!sameTerm(?saiOtherOwner, ${o})) }
    FILTER NOT EXISTS { ${d} ${interop('registeredShapeTree')} ?saiOtherTree .
      FILTER(!sameTerm(?saiOtherTree, ${t})) }
    FILTER NOT EXISTS { ?saiOtherRegistration ${RDF_TYPE} ${interop('DataRegistration')} ;
      ${interop('registeredBy')} ${o} ; ${interop('registeredShapeTree')} ${t} .
      FILTER(!sameTerm(?saiOtherRegistration, ${d})) }
    FILTER NOT EXISTS { ${rs} ${interop('hasDataRegistry')} ?saiOtherRegistry .
      ?saiOtherRegistry ${interop('hasDataRegistration')} ${d} .
      FILTER(!sameTerm(?saiOtherRegistry, ${r})) }
  `;
}
