/**
 * Inactive owner-Pod receipt kernel for a public local root Create only.
 * No route, managed admission caller, Add emitter or independent datastore.
 * The local signer provides the exact verified inner Create, never a wrapper.
 */
import { createHash, randomUUID, randomBytes } from 'node:crypto';
import { podDatasetOf } from '../middlewares/collection-pod-dataset.mts';
import { isSafeIri, readStoredRootCreate } from '../middlewares/lazy-post-collections.mts';
import { signStoredPublicRootCreateProof } from './activitypub-stored-create-proof.mts';
import { CAN_REPLY_IRI, describeReplyPolicy } from '../utils/reply-policies.mts';
import { replyInteractionPolicyOf } from '../utils/reply-interaction-policy.mts';
import { resolveNativeRegistrationOwner } from '../services/utils/sai-v23-policy.mts';
import type { StoredCreateProofWitness } from './activitypub-stored-create-proof.mts';

const AS = 'https://www.w3.org/ns/activitystreams#';
const AS_CONTEXT = 'https://www.w3.org/ns/activitystreams';
const RDF = 'http://www.w3.org/1999/02/22-rdf-syntax-ns#';
const XSD = 'http://www.w3.org/2001/XMLSchema#';
const SEC = 'https://w3id.org/security#';
const RDFS = 'http://www.w3.org/2000/01/rdf-schema#';
const ACL = 'http://www.w3.org/ns/auth/acl#';
const NS = 'urn:apods:conversation-admission:v1:';
const LEDGER = '<urn:apods:conversation-admission:v1>';
const ACL_GRAPH = '<http://semapps.org/webacl>';
const hex = /^[0-9a-f]{64}$/u;
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const hash = (value: string) => createHash('sha256').update(value).digest('hex');
const term = (value: string) => '<' + value + '>';
const str = (value: string) => JSON.stringify(value);
const p = (value: string) => term(NS + value);
const graph = (content: string) => 'GRAPH ' + LEDGER + ' { ' + content + ' }';
type Triple = readonly [string, string, string];
const statements = (triples: readonly Triple[]) => triples.map(t => t.join(' ') + ' .').join('\n');

interface Account { username?: unknown; webId?: unknown; group?: unknown }
interface Input { actorUri: string; rootUri: string; activityUri: string; account: Account; baseUrl: unknown }
interface Context { call: (action: string, params: Record<string, unknown>, options?: { meta?: Record<string, unknown>; timeout?: number; retries?: number }) => Promise<unknown> }
interface Identity { dataset: string; owner: string; root: string; create: string; history: string; scopeId: string; receiptId: string; addId: string }
interface RdfTerm { termType: string; value: string; language?: string; datatype?: RdfTerm }
interface RdfQuad { subject: RdfTerm; predicate: RdfTerm; object: RdfTerm; graph: RdfTerm }
interface Binding { type?: unknown; termType?: unknown; value?: unknown; datatype?: unknown; language?: unknown; 'xml:lang'?: unknown }
interface Row { p?: Binding; o?: Binding; epoch?: Binding }
interface Receipt {
  epoch: string; digest: string; proofDigest: string; proofKey: string; attempt: string;
}
export type RootAdmissionResult =
  | { ok: true; status: 'recorded' | 'existing'; receiptId: string; addId: string; createDigest: string }
  | { ok: false; error: 'NOT_AUTHORIZED' | 'NOT_OPTED_IN' | 'CONFLICT' | 'CONDITION_CHANGED' | 'UNAVAILABLE'; retryable: boolean };
type AdmissionFailure = Extract<RootAdmissionResult, { ok: false }>;
const refused = (error: AdmissionFailure['error'], retryable = false): AdmissionFailure => ({ ok: false, error, retryable });

function canonicalUri(value: unknown): value is string {
  if (!isSafeIri(value)) return false;
  try {
    const uri = new URL(value);
    return !uri.username && !uri.password && !uri.search && !uri.hash && uri.href === value;
  } catch { return false; }
}
/** IDs derive only from the exact existing personal owner/root/Create. */
export function rootAdmissionIdentity(input: Input): Identity | null {
  const { actorUri: owner, rootUri: root, activityUri: create, account, baseUrl } = input;
  const dataset = account.username;
  if (typeof dataset !== 'string' || !dataset || account.webId !== owner ||
      (account.group !== undefined && account.group !== false) ||
      ![owner, root, create].every(uri => canonicalUri(uri) && podDatasetOf(uri, baseUrl) === dataset) ||
      owner.endsWith('/') || !root.startsWith(owner + '/') || !create.startsWith(owner + '/') || root === create) return null;
  const history = root + '/context/history';
  const scopeHash = hash(JSON.stringify([owner, root, history]));
  const receiptHash = hash(JSON.stringify([owner, history, create]));
  return { dataset, owner, root, create, history, scopeId: NS + 'scope:' + scopeHash,
    receiptId: NS + 'receipt:' + receiptHash, addId: owner + '/activities/managed-add-' + receiptHash };
}
function exactSubject(subject: string, triples: readonly Triple[]) {
  const allowed = triples.map(t => '(sameTerm(?extraP, ' + t[1] + ') && sameTerm(?extraO, ' + t[2] + '))').join(' || ');
  return statements(triples) + '\nFILTER NOT EXISTS { ' + subject + ' ?extraP ?extraO . FILTER(!(' + allowed + ')) }';
}
function scopeTriples(ids: Identity, epoch: string): Triple[] {
  const s = term(ids.scopeId);
  return [[s, p('owner'), term(ids.owner)], [s, p('root'), term(ids.root)],
    [s, p('history'), term(ids.history)], [s, p('mode'), str('enabled')], [s, p('epoch'), epoch]];
}
async function select(ctx: Context, ids: Identity, query: string): Promise<Row[]> {
  const rows = await ctx.call('triplestore.query', { query, dataset: ids.dataset, webId: 'system',
    accept: 'application/sparql-results+json' }, { meta: { dataset: ids.dataset, webId: 'system', $cache: false } });
  if (!Array.isArray(rows)) throw Error('Unexpected store read');
  return rows as Row[];
}
function currentScopePattern(ids: Identity) {
  return graph(exactSubject(term(ids.scopeId), scopeTriples(ids, '?epoch')) +
    '\nFILTER(DATATYPE(?epoch) = <' + XSD + 'string>) ' +
    'BIND(IRI(CONCAT(' + str(ids.scopeId + ':withdrawn:') + ', STR(?epoch))) AS ?withdrawal) ' +
    'FILTER NOT EXISTS { ?withdrawal ?wp ?wo . }');
}
async function scopeEpoch(ctx: Context, ids: Identity, additionalGuard = ''): Promise<string | null> {
  const rows = await select(ctx, ids, 'SELECT ?epoch WHERE { ' + currentScopePattern(ids) + '\n' + additionalGuard + ' } LIMIT 2');
  const epoch = rows[0]?.epoch?.value;
  return rows.length === 1 && bindingKind(rows[0]?.epoch, 'literal') && typeof epoch === 'string' && hex.test(epoch) ? epoch : null;
}
async function optIn(ctx: Context, ids: Identity): Promise<string | null> { return scopeEpoch(ctx, ids); }
function receiptTriples(ids: Identity, receipt: Receipt): Triple[] {
  const r = term(ids.receiptId);
  return [[r, term(RDF + 'type'), p('RootCreateReceipt')], [r, p('scope'), term(ids.scopeId)],
    [r, p('owner'), term(ids.owner)], [r, p('author'), term(ids.owner)], [r, p('root'), term(ids.root)],
    [r, p('history'), term(ids.history)], [r, p('create'), term(ids.create)], [r, p('add'), term(ids.addId)],
    [r, p('epoch'), str(receipt.epoch)], [r, p('digest'), str(receipt.digest)],
    [r, p('proofDigest'), str(receipt.proofDigest)], [r, p('proofKey'), term(receipt.proofKey)], [r, p('attempt'), str(receipt.attempt)]];
}
function bindingKind(entry: Binding | undefined, kind: 'uri' | 'literal'): boolean {
  if (!entry || (entry.type === undefined && entry.termType === undefined)) return false;
  if (kind === 'uri') return (entry.type === undefined || entry.type === 'uri') &&
    (entry.termType === undefined || entry.termType === 'NamedNode');
  if ((entry.type !== undefined && !['literal', 'typed-literal'].includes(String(entry.type))) ||
      (entry.termType !== undefined && entry.termType !== 'Literal') || entry.language || entry['xml:lang'] !== undefined) return false;
  const datatype = typeof entry.datatype === 'string' ? entry.datatype :
    (entry.datatype as { value?: unknown } | undefined)?.value;
  // SPARQL Results JSON may omit datatype for a plain string literal.
  // A language-tagged literal or a non-string explicit datatype is never an epoch/receipt field.
  return datatype === XSD + 'string' ||
    (entry.type === 'literal' && entry.termType === undefined && entry.datatype === undefined);
}
function receiptValue(rows: Row[], name: string, expectedType: 'uri' | 'literal'): string | null {
  const matches = rows.filter(row => bindingKind(row.p, 'uri') && row.p?.value === name);
  const entry = matches[0]?.o;
  return matches.length === 1 && bindingKind(entry, expectedType) && typeof entry?.value === 'string' ? entry.value : null;
}
/** A malformed or pre-existing subject is a collision, not a replay success. */
async function readReceipt(ctx: Context, ids: Identity): Promise<Receipt | 'collision' | null> {
  const rows = await select(ctx, ids, 'SELECT ?p ?o WHERE { ' + graph(term(ids.receiptId) + ' ?p ?o .') + ' } LIMIT 14');
  if (!rows.length) return null;
  if (rows.length !== 13) return 'collision';
  const values = {
    epoch: receiptValue(rows, NS + 'epoch', 'literal'), digest: receiptValue(rows, NS + 'digest', 'literal'),
    proofDigest: receiptValue(rows, NS + 'proofDigest', 'literal'), proofKey: receiptValue(rows, NS + 'proofKey', 'uri'),
    attempt: receiptValue(rows, NS + 'attempt', 'literal')
  };
  if (!values.epoch || !hex.test(values.epoch) || !values.digest || !hex.test(values.digest) ||
      !values.proofDigest || !hex.test(values.proofDigest) || !isSafeIri(values.proofKey) ||
      !values.attempt || !uuid.test(values.attempt)) return 'collision';
  const receipt = values as Receipt;
  const fixed = [[RDF + 'type', NS + 'RootCreateReceipt'], [NS + 'scope', ids.scopeId],
    [NS + 'owner', ids.owner], [NS + 'author', ids.owner], [NS + 'root', ids.root],
    [NS + 'history', ids.history], [NS + 'create', ids.create], [NS + 'add', ids.addId]];
  return fixed.every(([predicate, object]) => predicate && receiptValue(rows, predicate, 'uri') === object) ? receipt : 'collision';
}

function rdfTerm(node: RdfTerm): string {
  if (node.termType === 'NamedNode' && isSafeIri(node.value)) return term(node.value);
  if (node.termType !== 'Literal') throw Error('Non-flat Create');
  const literal = str(node.value);
  if (node.language) {
    if (!/^[a-zA-Z]+(?:-[a-zA-Z0-9]+)*$/u.test(node.language)) throw Error('Invalid language');
    return literal + '@' + node.language;
  }
  const type = node.datatype?.value;
  if (!isSafeIri(type)) throw Error('Invalid datatype');
  return literal + '^^' + term(type);
}
/** Convert the actual signed document (minus proof, original AS context) using
 * the existing JSON-LD parser, then atomically fence every direct RDF triple.
 * No blank nodes, extra graph or subject: deliberately flat local root Create. */
async function createTriples(ctx: Context, ids: Identity, signed: Record<string, unknown>): Promise<Triple[]> {
  const { proof, ...document } = signed;
  void proof;
  const input = { ...document, '@context': AS_CONTEXT };
  const rdf = await ctx.call('jsonld.parser.toRDF', { input },
    { meta: { dataset: ids.dataset, webId: 'anon', $cache: false } });
  if (!Array.isArray(rdf) || Buffer.byteLength(JSON.stringify(rdf)) > 128 * 1024) throw Error('Invalid RDF');
  const quads = rdf as RdfQuad[];
  if (!quads.length || quads.length > 64 || quads.some(q => q.graph.termType !== 'DefaultGraph' ||
      q.subject.termType !== 'NamedNode' || q.subject.value !== ids.create || q.predicate.termType !== 'NamedNode')) throw Error('Non-flat Create');
  const triples = quads.map(q => [rdfTerm(q.subject), rdfTerm(q.predicate), rdfTerm(q.object)] as const);
  const contains = (predicate: string, object: string) =>
    triples.some(t => t[1] === term(predicate) && t[2] === term(object));
  if (!contains(RDF + 'type', AS + 'Create') || !contains(AS + 'actor', ids.owner) ||
      !contains(AS + 'object', ids.root) || !contains(AS + 'context', ids.history) ||
      !contains(AS + 'to', AS + 'Public')) throw Error('Wrong Create');
  return triples;
}
function exactObjects(subject: string, predicate: string, objects: string[]) {
  const required = objects.map(o => subject + ' ' + predicate + ' ' + o + ' .').join('\n');
  const allowed = objects.map(o => 'sameTerm(?other, ' + o + ')').join(' || ');
  return required + '\nFILTER NOT EXISTS { ' + subject + ' ' + predicate + ' ?other . ' +
    (allowed ? 'FILTER(!(' + allowed + '))' : '') + ' }';
}
function directPublicRead(uri: string) {
  return 'FILTER EXISTS { GRAPH ' + ACL_GRAPH + ' { ?acl a <' + ACL + 'Authorization> ; <' + ACL +
    'accessTo> ' + term(uri) + ' ; <' + ACL + 'mode> <' + ACL + 'Read> ; <' + ACL +
    'agentClass> <http://xmlns.com/foaf/0.1/Agent> . } }';
}
export function storedOwnerAssertionKeyWhere(ids: Pick<Identity,'owner'>, witness: StoredCreateProofWitness) {
  const owner = term(ids.owner), pub = term(witness.publicKeyId), priv = term(witness.privateKeyId);
  if (!isSafeIri(ids.owner) || !isSafeIri(witness.publicKeyId) || !isSafeIri(witness.privateKeyId) ||
      !/^z[1-9A-HJ-NP-Za-km-z]{1,80}$/u.test(witness.publicMaterial)) throw Error('Invalid observation');
  const key = '<urn:ed25519-key>', assertion = term(SEC + 'assertionMethod'), material = term(SEC + 'publicKeyMultibase');
  const pair = [pub, priv].flatMap(id => [
    id + ' a ' + key + ' ; ' + material + ' ?material .',
    exactObjects(id, term(SEC + 'owner'), [owner]), exactObjects(id, term(SEC + 'controller'), [owner]),
    'FILTER NOT EXISTS { ' + id + ' ' + material + ' ?otherMaterial . FILTER(!sameTerm(?otherMaterial, ?material)) }',
    'FILTER NOT EXISTS { ' + id + ' ' + [SEC + 'revoked', SEC + 'expires', SEC + 'expiration'].map(term).join('|') + ' ?status }'
  ]);
  return [owner + ' a ' + term(AS + 'Person') + ' ; ' + assertion + ' ' + pub + ' .',
    'FILTER NOT EXISTS { ' + owner + ' a ?otherType . VALUES ?otherType { ' +
      ['Group', 'Service', 'Application', 'Organization'].map(t => term(AS + t)).join(' ') + ' } }',
    'FILTER NOT EXISTS { ' + owner + ' ' + assertion + ' ?otherKey . ?otherKey a ' + key +
      ' . FILTER(!sameTerm(?otherKey, ' + pub + ')) }',
    ...pair, 'FILTER(isLiteral(?material) && STR(?material) = ' + str(witness.publicMaterial) + ')',
    exactObjects(priv, term(RDFS + 'seeAlso'), [pub]),
    'FILTER NOT EXISTS { ?otherPrivate ' + term(RDFS + 'seeAlso') + ' ' + pub +
      ' . FILTER(!sameTerm(?otherPrivate, ' + priv + ')) }',
    directPublicRead(ids.owner), directPublicRead(witness.publicKeyId)].join('\n');
}
function currentRootGuard(ids: Identity, triples: Triple[]) {
  const owner = term(ids.owner), root = term(ids.root), create = term(ids.create);
  const audience = (predicate: string) => triples.filter(t => t[1] === term(predicate)).map(t => t[2]);
  const rootGuard = [exactObjects(root, term(RDF + 'type'), [term(AS + 'Note')]),
    exactObjects(root, term(AS + 'attributedTo'), [owner]),
    ...['inReplyTo', 'bto', 'bcc', 'audience'].map(t => exactObjects(root, term(AS + t), [])),
    exactObjects(root, term(AS + 'to'), audience(AS + 'to')), exactObjects(root, term(AS + 'cc'), audience(AS + 'cc')),
    'FILTER NOT EXISTS { ' + root + ' ' + term(AS + 'context') + ' ?otherContext . FILTER(!sameTerm(?otherContext, ' + term(ids.root + '/context') + ')) }',
    directPublicRead(ids.root), directPublicRead(ids.create)].join('\n');
  const membership = [owner + ' ' + term(AS + 'outbox') + ' ?outbox . ?outbox ' + term(AS + 'items') + ' ' + create + ' .',
    'FILTER(isIRI(?outbox) && STRSTARTS(STR(?outbox), ' + str(ids.owner + '/') + '))',
    'FILTER NOT EXISTS { ' + owner + ' ' + term(AS + 'outbox') + ' ?otherOutbox . FILTER(!sameTerm(?otherOutbox, ?outbox)) }',
    'FILTER NOT EXISTS { ?outbox ' + term(AS + 'items') + ' ?otherCreate . ?otherCreate a ' + term(AS + 'Create') +
      ' ; ' + term(AS + 'actor') + ' ' + owner + ' ; ' + term(AS + 'object') + ' ' + root +
      ' . FILTER(!sameTerm(?otherCreate, ' + create + ')) }'].join('\n');
  return rootGuard + '\n' + membership + '\n' + exactSubject(create, triples);
}
function updateQuery(ids: Identity, receipt: Receipt, triples: Triple[], witness: StoredCreateProofWitness) {
  return 'INSERT { ' + graph(statements(receiptTriples(ids, receipt))) + ' } WHERE { ' +
    graph(exactSubject(term(ids.scopeId), scopeTriples(ids, str(receipt.epoch)))) + '\n' +
    'FILTER NOT EXISTS { ' + graph(term(ids.scopeId + ':withdrawn:' + receipt.epoch) + ' ?wp ?wo .') + ' }\n' +
    'FILTER NOT EXISTS { ' + graph(term(ids.receiptId) + ' ?p ?o .') + ' }\n' +
    'FILTER NOT EXISTS { ' + term(ids.addId) + ' ?addP ?addO . }\n' +
    'FILTER NOT EXISTS { ' + graph('?otherReceipt ' + p('add') + ' ' + term(ids.addId) + ' .') + ' }\n' +
    currentRootGuard(ids, triples) + '\n' + storedOwnerAssertionKeyWhere(ids, witness) + ' }';
}

/** No caller-supplied proof, proof boolean, author or target; genuine local
 * signer and current Pod are the only input. The durable receipt is evidence,
 * NOT an authorization to subsequently emit Add or insert history members. */
export async function qualifyRootCreateAdmission(ctx: Context, input: Input): Promise<RootAdmissionResult> {
  try {
    const ids = rootAdmissionIdentity(input);
    if (!ids) return refused('NOT_AUTHORIZED');
    const epoch = await optIn(ctx, ids);
    if (!epoch) return refused('NOT_OPTED_IN');
    let witness: StoredCreateProofWitness | undefined;
    const proof = await signStoredPublicRootCreateProof(ctx, input, result => { witness = result; });
    if (!proof.ok || !witness) return refused('NOT_AUTHORIZED');
    const observation: StoredCreateProofWitness = witness;
    const receipt: Receipt = { epoch, digest: observation.createDigest,
      proofDigest: hash(JSON.stringify(proof.activity.proof)), proofKey: observation.publicKeyId, attempt: randomUUID() };
    const same = (value: Receipt | 'collision' | null): value is Receipt =>
      value !== null && value !== 'collision' && value.epoch === receipt.epoch && value.digest === receipt.digest;
    const outcome = (value: Receipt): RootAdmissionResult => ({ ok: true,
      status: value.attempt === receipt.attempt ? 'recorded' : 'existing',
      receiptId: ids.receiptId, addId: ids.addId, createDigest: value.digest });
    const previous = await readReceipt(ctx, ids);
    if (previous !== null) {
      if (!same(previous)) return refused('CONFLICT');
      return await optIn(ctx, ids) === epoch ? outcome(previous) : refused('CONDITION_CHANGED');
    }
    const triples = await createTriples(ctx, ids, proof.activity);
    const query = updateQuery(ids, receipt, triples, observation);
    let uncertain = false;
    try {
      await ctx.call('triplestore.update', { query, dataset: ids.dataset, webId: 'system' },
        { meta: { dataset: ids.dataset, webId: 'system', $cache: false } });
    } catch { uncertain = true; }
    // Even an ambiguous response may have durably committed. No blind retry.
    const saved = await readReceipt(ctx, ids);
    if (same(saved)) return await optIn(ctx, ids) === epoch ? outcome(saved) : refused('CONDITION_CHANGED');
    if (saved !== null) return refused('CONFLICT');
    return uncertain ? refused('UNAVAILABLE', true) : refused('CONDITION_CHANGED');
  } catch { return refused('UNAVAILABLE', true); }
}

/** Read historical evidence for the verified local owner only. Never proves
 * current admission. A withdrawn scope keeps its first receipt for audit;
 * neither anonymously visible nor written to a second storage authority. */
export async function readRootCreateAdmission(ctx: Context, input: Input) {
  try {
    const ids = rootAdmissionIdentity(input);
    if (!ids) return null;
    const root = await ctx.call('ldp.resource.get', { resourceUri: ids.root, webId: ids.owner,
      accept: 'application/ld+json' }, { meta: { dataset: ids.dataset, webId: ids.owner, $cache: false } });
    if (!root || typeof root !== 'object' || (('id' in root ? root.id : '@id' in root ? root['@id'] : null) !== ids.root)) return null;
    const receipt = await readReceipt(ctx, ids);
    if (!receipt || receipt === 'collision') return null;
    return { receiptId: ids.receiptId, addId: ids.addId, createDigest: receipt.digest,
      scopeStillEnabled: await optIn(ctx, ids) === receipt.epoch };
  } catch { return null; }
}

/** Inactive direct-owner lifecycle, never exposed as an action or route.
 * Authentication metadata comes from the existing native owner boundary,
 * not a requested actor, app impersonation or caller dataset. */
interface LifecycleContext extends Context { meta: Record<string, unknown> }
interface LifecycleInput { rootUri: string; activityUri: string; operation: 'enable' | 'withdraw'; expectedEpoch: string | null }
type LifecycleResult =
  | { ok: true; status: 'enabled' | 'withdrawn'; epoch: string }
  | { ok: false; error: 'NOT_AUTHORIZED' | 'CONFLICT' | 'UNAVAILABLE' };
async function lifecycleIdentity(ctx: LifecycleContext, input: Pick<LifecycleInput, 'rootUri' | 'activityUri'>, baseUrl: unknown) {
  const meta = { ...ctx.meta };
  const owner = await resolveNativeRegistrationOwner({
    meta, call: async (name, params, opts) => {
      const account = await ctx.call(name, params, { ...opts, meta });
      if (account && typeof account === 'object' && 'group' in account && account.group !== false && account.group !== undefined)
        throw Error('Group owner refused');
      return account;
    }
  });
  return rootAdmissionIdentity({ actorUri: owner, rootUri: input.rootUri, activityUri: input.activityUri,
    baseUrl, account: { webId: owner, username: meta.dataset, group: false } });
}
function withdrawalTriples(ids: Identity, epoch: string): Triple[] {
  const w = term(ids.scopeId + ':withdrawn:' + epoch);
  return [[w, p('scope'), term(ids.scopeId)], [w, p('epoch'), str(epoch)]];
}
async function withdrawn(ctx: Context, ids: Identity, epoch: string) {
  const rows = await select(ctx, ids, 'SELECT ?p ?o WHERE { ' + graph(
    term(ids.scopeId + ':withdrawn:' + epoch) + ' ?p ?o .') + ' } LIMIT 3');
  return rows.length === 2 && receiptValue(rows, NS + 'scope', 'uri') === ids.scopeId &&
    receiptValue(rows, NS + 'epoch', 'literal') === epoch;
}
export async function readOwnerRootAdmissionEpoch(ctx: LifecycleContext,
  input: Pick<LifecycleInput, 'rootUri' | 'activityUri'>, baseUrl: unknown): Promise<string | null> {
  try {
    const ids = await lifecycleIdentity(ctx, input, baseUrl);
    return ids ? await optIn(ctx, ids) : null;
  } catch { return null; }
}
export async function mutateOwnerRootAdmissionEpoch(ctx: LifecycleContext, input: LifecycleInput, baseUrl: unknown): Promise<LifecycleResult> {
  let ids: Identity | null;
  try { ids = await lifecycleIdentity(ctx, input, baseUrl); }
  catch { return { ok: false, error: 'NOT_AUTHORIZED' }; }
  if (!ids) return { ok: false, error: 'NOT_AUTHORIZED' };
  try {
    const perform = async (query: string) => {
      // Resolve ambiguous acknowledgements only through exact authoritative readback.
      try { await ctx.call('triplestore.update', { query, dataset: ids!.dataset, webId: 'system' },
        { meta: { dataset: ids!.dataset, webId: 'system', $cache: false } }); } catch { /* no blind retry */ }
    };
    if (input.operation === 'enable' && input.expectedEpoch === null) {
      const current = await optIn(ctx, ids);
      if (current) return { ok: false, error: 'CONFLICT' };
      const candidate = await readStoredRootCreate(ctx, { rootUri: ids.root, ownerUri: ids.owner, dataset: ids.dataset,
        webId: 'anon', baseUrl, jsonContext: AS_CONTEXT, fresh: true });
      if (!candidate || candidate.activityUri !== ids.create) return { ok: false, error: 'NOT_AUTHORIZED' };
      const triples = await createTriples(ctx, ids, candidate.activity);
      // The raw Create was not signed here. Require exact actor/type/object/context and public audience;
      // the existing root guard checks matching public root, unique persisted owner outbox and direct ACL.
      for (const [predicate, expected] of [[RDF + 'type', AS + 'Create'], [AS + 'actor', ids.owner],
        [AS + 'object', ids.root], [AS + 'context', ids.history]]) {
        const found = triples.filter(t => t[1] === term(predicate!));
        if (found.length !== 1 || found[0]?.[2] !== term(expected!)) return { ok: false, error: 'NOT_AUTHORIZED' };
      }
      if (triples.some(t => ['bto', 'bcc', 'audience'].map(x => term(AS + x)).includes(t[1])))
        return { ok: false, error: 'NOT_AUTHORIZED' };
      const epoch = randomBytes(32).toString('hex');
      await perform('INSERT { ' + graph(statements(scopeTriples(ids, str(epoch)))) + ' } WHERE { ' +
        'FILTER NOT EXISTS { ' + graph(term(ids.scopeId) + ' ?p ?o .') + ' } ' +
        'FILTER NOT EXISTS { ' + graph(term(ids.scopeId + ':withdrawn:' + epoch) + ' ?wp ?wo .') + ' } ' +
        term(ids.owner) + ' a ' + term(AS + 'Person') + ' . ' +
        'FILTER NOT EXISTS { ' + term(ids.owner) + ' a ?otherType . VALUES ?otherType { ' +
        ['Group', 'Service', 'Application', 'Organization'].map(t => term(AS + t)).join(' ') + ' } } ' +
        directPublicRead(ids.owner) + '\n' + currentRootGuard(ids, triples) + ' }');
      return await optIn(ctx, ids) === epoch ? { ok: true, status: 'enabled', epoch } : { ok: false, error: 'CONFLICT' };
    }
    if (input.operation !== 'withdraw' || typeof input.expectedEpoch !== 'string' || !hex.test(input.expectedEpoch))
      return { ok: false, error: 'CONFLICT' };
    const epoch = input.expectedEpoch;
    if (await withdrawn(ctx, ids, epoch)) return { ok: true, status: 'withdrawn', epoch };
    const state = scopeTriples(ids, str(epoch)), tombstone = withdrawalTriples(ids, epoch);
    // Revocation works even if a public root has disappeared or become private.
    // A stale expected epoch can never delete a newer scope.
    await perform('DELETE { ' + graph(statements(state)) + ' } INSERT { ' + graph(statements(tombstone)) +
      ' } WHERE { ' + graph(exactSubject(term(ids.scopeId), state)) +
      ' FILTER NOT EXISTS { ' + graph(term(ids.scopeId + ':withdrawn:' + epoch) + ' ?wp ?wo .') + ' } }');
    return await withdrawn(ctx, ids, epoch) ? { ok: true, status: 'withdrawn', epoch } : { ok: false, error: 'CONFLICT' };
  } catch { return { ok: false, error: 'UNAVAILABLE' }; }
}

/** Inactive read-only observation for a *trusted already routed* local inbox.
 * Root is derived from the immediate parent, never a caller's claimed root.
 * The candidate's proof is not verified here and the result is not admission. */
export interface RoutedManagedScopeObservation {
  ownerUri: string; rootUri: string; rootCreateUri: string; historyUri: string; parentUri: string;
  authorUri: string; activityUri: string; objectUri: string; epoch: string;
}
export async function observeRoutedManagedRootScope(ctx: Context, input: {
  /** Exact canonical inbox resolved by the existing provider recipient routing.
   * Shared/alias inboxes are not accepted without that per-owner resolution. */
  routedInboxUri: string; transportActorUri: string; activity: unknown; baseUrl: unknown;
}): Promise<RoutedManagedScopeObservation | null> {
  try {
    const { routedInboxUri, transportActorUri, activity, baseUrl } = input;
    if (!canonicalUri(routedInboxUri) || !routedInboxUri.endsWith('/inbox') || typeof baseUrl !== 'string') return null;
    const owner = routedInboxUri.slice(0, -'/inbox'.length);
    if (!canonicalUri(owner) || new URL(owner).origin !== new URL(baseUrl).origin) return null;
    const row = (value: unknown): Record<string, unknown> | null =>
      value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : null;
    const bare = (value: unknown): unknown => {
      if (typeof value === 'string') return value;
      const ref = row(value);
      return ref && Object.keys(ref).length === 1 ? ref.id : null;
    };
    const publicOnly = (value: Record<string, unknown>) => {
      const to = Array.isArray(value.to) ? value.to : [value.to];
      return to.length === 1 && [AS + 'Public', 'as:Public', 'Public'].includes(String(to[0])) &&
        ['cc', 'bto', 'bcc', 'audience'].every(name => value[name] === undefined);
    };
    const candidate = row(activity), note = row(candidate?.object), proof = row(candidate?.proof);
    if (!candidate || !note || !proof || candidate.type !== 'Create' || note.type !== 'Note' ||
        proof.type !== 'DataIntegrityProof' || proof.cryptosuite !== 'eddsa-jcs-2022' || proof.proofPurpose !== 'assertionMethod' ||
        typeof proof.proofValue !== 'string' || proof.proofValue.length > 128 || !isSafeIri(proof.verificationMethod) || !publicOnly(candidate) || !publicOnly(note)) return null;
    const author = bare(candidate.actor), create = candidate.id, object = note.id, root = bare(note.inReplyTo);
    if (!canonicalUri(author) || !canonicalUri(create) || !canonicalUri(object) || !canonicalUri(root) ||
        new URL(author).protocol !== 'https:' || new URL(author).origin === new URL(owner).origin || author !== transportActorUri || bare(note.attributedTo) !== author ||
        new URL(create).origin !== new URL(author).origin || new URL(object).origin !== new URL(author).origin ||
        !root.startsWith(owner + '/') || bare(candidate.context) !== root + '/context/history') return null;
    const proofKey = new URL(proof.verificationMethod);
    if (proofKey.origin !== new URL(author).origin || proofKey.username || proofKey.password || proofKey.search) return null;
    // This is routed-recipient identity, not owner impersonation. Never forge
    // native owner session metadata or scan all accounts.
    const account = row(await ctx.call('auth.account.findByWebId', { webId: owner }));
    if (!account || account.webId !== owner || typeof account.username !== 'string' ||
        !/^[a-z0-9][a-z0-9._-]{0,127}$/u.test(account.username) || ['settings', 'system'].includes(account.username) ||
        account.disabled === true || account.deleted === true || account.deletedAt != null || account.suspendedAt != null ||
        ['suspended','deleted'].includes(String(account.status)) || (account.group !== undefined && account.group !== false)) return null;
    const dataset = account.username;
    const readPublic = async (resourceUri: string) => row(await ctx.call('ldp.resource.get', {
      resourceUri, webId: 'anon', accept: 'application/ld+json', jsonContext: AS_CONTEXT
    }, { meta: { dataset, webId: 'anon', $cache: false } }));
    const actor = await readPublic(owner), rootDoc = await readPublic(root);
    if (!actor || actor.id !== owner || actor.type !== 'Person' || bare(actor.inbox) !== routedInboxUri ||
        !rootDoc || rootDoc.id !== root || rootDoc.type !== 'Note' || bare(rootDoc.attributedTo) !== owner ||
        rootDoc.inReplyTo !== undefined) return null;
    // Existing pure reply-policy evaluator over the actual local root. The
    // first gate only admits its explicit positive no-policy case; an
    // existing explicit policy requiring approval remains unqualified, never bypassed.
    const policy = describeReplyPolicy(rootDoc, author);
    if (!policy.mayReply || policy.requiresApproval || policy.reason !== 'no_policy' || policy.authorityUri !== owner ||
        replyInteractionPolicyOf(rootDoc)) return null;
    const rootCreate = await readStoredRootCreate(ctx, { rootUri: root, ownerUri: owner, dataset,
      webId: 'anon', baseUrl, jsonContext: AS_CONTEXT, fresh: true });
    if (!rootCreate) return null;
    const ids = rootAdmissionIdentity({ actorUri: owner, rootUri: root, activityUri: rootCreate.activityUri, account, baseUrl });
    if (!ids) return null;
    const triples = await createTriples(ctx, ids, rootCreate.activity);
    // Check current exact scope+root/Create+direct ACL+absence of an explicit
    // reply policy in one actual store read, not an earlier success snapshot.
    const epoch = await scopeEpoch(ctx, ids, directPublicRead(owner) + '\n' +
      // ActivityStreams context compacts inbox from the LDP predicate, not as:inbox.
      exactObjects(term(owner), term('http://www.w3.org/ns/ldp#inbox'), [term(routedInboxUri)]) + '\n' +
      'FILTER NOT EXISTS { ' + term(owner) + ' ' + term(AS + 'inbox') + ' ?nonCanonicalInbox . }\n' +
      term(owner) + ' a ' + term(AS + 'Person') + ' . ' +
      'FILTER NOT EXISTS { ' + term(owner) + ' a ?otherType . VALUES ?otherType { ' +
      ['Group', 'Service', 'Application', 'Organization'].map(t => term(AS + t)).join(' ') + ' } }\n' +
      currentRootGuard(ids, triples) +
      '\nFILTER NOT EXISTS { ' + term(root) + ' ' + term(CAN_REPLY_IRI) + ' ?policy . }');
    return epoch ? { ownerUri: owner, rootUri: root, rootCreateUri: ids.create, historyUri: ids.history,
      parentUri: root, authorUri: author, activityUri: create, objectUri: object, epoch } : null;
  } catch { return null; }
}
