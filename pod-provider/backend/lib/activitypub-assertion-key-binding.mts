/**
 * Read-only, internal storage qualification for the existing SemApps key
 * service. This is NOT signing authority or an admission/action endpoint.
 * The caller must first establish the actor/account with the existing local
 * signer authority check, and authenticate the current published actor/key
 * and exact activity before any proof is produced. No caller uses this in
 * production yet; the real store proof exercises it against persisted data.
 */
import { podDatasetOf } from '../middlewares/collection-pod-dataset.mts';
import { isSafeIri } from '../middlewares/lazy-post-collections.mts';

interface QueryContext {
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}
interface LocalActorAccount {
  webId?: unknown;
  username?: unknown;
  group?: unknown;
}
interface StoredAssertionKeyBinding {
  publicKeyId: string;
  privateKeyId: string;
}
interface KeyBindingRow {
  publicKey?: { value?: unknown };
  privateKey?: { value?: unknown };
  binding?: { value?: unknown };
}

// A WebID and public verification method may contain a fragment, unlike a
// private LDP key resource. Use the actual provider dataset mapping, not
// an actor URL-prefix heuristic (e.g. /alice/profile/card#me).
function scopedIri(value: unknown, baseUrl: unknown, dataset: string, allowFragment: boolean): value is string {
  if (!isSafeIri(value) || podDatasetOf(value, baseUrl) !== dataset) return false;
  const uri = new URL(value);
  return !uri.username && !uri.password && !uri.search && (allowFragment || !uri.hash) && uri.href === value;
}

/**
 * At most two candidate rows, before any validity filtering, so an ambiguous
 * public attachment or private link cannot become an apparently unique valid
 * key just because the other candidate has an invalid owner or material.
 * Only IDs and a binding verdict are selected. No private key bytes, public
 * key bytes or arbitrary actor data are returned. sameTerm is intentional:
 * SPARQL value inequality on two sec:multibase typed literals is not defined
 * by RDF value semantics and can silently miss conflicting key material.
 */
export async function resolveStoredAssertionKeyBinding(
  ctx: QueryContext,
  { actorUri, account, baseUrl }: { actorUri: string; account: LocalActorAccount; baseUrl: unknown }
): Promise<StoredAssertionKeyBinding | null> {
  const dataset = account.username;
  if (account.webId !== actorUri || typeof dataset !== 'string' || !dataset ||
      (account.group !== undefined && account.group !== false) ||
      !scopedIri(actorUri, baseUrl, dataset, true)) return null;
  const rows = await ctx.call('triplestore.query', {
    query: `PREFIX as: <https://www.w3.org/ns/activitystreams#>
PREFIX sec: <https://w3id.org/security#>
PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>
SELECT DISTINCT ?publicKey ?privateKey ?binding WHERE {
  <${actorUri}> a as:Person ; sec:assertionMethod ?publicKey .
  FILTER NOT EXISTS { <${actorUri}> a ?nonPerson . VALUES ?nonPerson { as:Group as:Service as:Application as:Organization } }
  ?publicKey a <urn:ed25519-key> .
  OPTIONAL { ?privateKey rdfs:seeAlso ?publicKey . }
  BIND(IF(BOUND(?privateKey) && EXISTS {
    ?publicKey sec:owner <${actorUri}> ; sec:controller <${actorUri}> ; sec:publicKeyMultibase ?material .
    ?privateKey a <urn:ed25519-key> ; sec:owner <${actorUri}> ; sec:controller <${actorUri}> ; sec:publicKeyMultibase ?material .
    FILTER(isLiteral(?material) && STRSTARTS(STR(?material), "z6Mk"))
    FILTER NOT EXISTS { ?publicKey sec:owner|sec:controller ?other . FILTER(!sameTerm(?other, <${actorUri}>)) }
    FILTER NOT EXISTS { ?privateKey sec:owner|sec:controller ?other . FILTER(!sameTerm(?other, <${actorUri}>)) }
    FILTER NOT EXISTS { ?publicKey sec:publicKeyMultibase ?other . FILTER(!sameTerm(?other, ?material)) }
    FILTER NOT EXISTS { ?privateKey sec:publicKeyMultibase ?other . FILTER(!sameTerm(?other, ?material)) }
    FILTER NOT EXISTS { ?privateKey rdfs:seeAlso ?other . FILTER(!sameTerm(?other, ?publicKey)) }
    FILTER NOT EXISTS { ?publicKey sec:revoked|sec:expires|sec:expiration ?status }
    FILTER NOT EXISTS { ?privateKey sec:revoked|sec:expires|sec:expiration ?status }
  }, "valid", "invalid") AS ?binding)
} LIMIT 2`,
    accept: 'application/sparql-results+json',
    dataset,
    webId: 'system'
  });
  if (!Array.isArray(rows) || rows.length !== 1) return null;
  const row = rows[0] as KeyBindingRow | undefined;
  const publicKeyId = row?.publicKey?.value;
  const privateKeyId = row?.privateKey?.value;
  if (row?.binding?.value !== 'valid' || !scopedIri(publicKeyId, baseUrl, dataset, true) ||
      !scopedIri(privateKeyId, baseUrl, dataset, false) || publicKeyId === privateKeyId ||
      publicKeyId === actorUri || privateKeyId === actorUri) return null;
  return { publicKeyId, privateKeyId };
}
