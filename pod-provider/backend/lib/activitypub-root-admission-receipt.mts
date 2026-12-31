/**
 * Inactive owner-Pod receipt kernel for a public local root Create only.
 * No route, managed admission caller, Add emitter or independent datastore.
 * The local signer provides the exact verified inner Create, never a wrapper.
 */
import { createHash, randomUUID } from 'node:crypto';
import { podDatasetOf } from '../middlewares/collection-pod-dataset.mts';
import { isSafeIri } from '../middlewares/lazy-post-collections.mts';
import { signStoredPublicRootCreateProof } from './activitypub-stored-create-proof.mts';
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
interface Context { call: (action: string, params: Record<string, unknown>, options?: { meta: Record<string, unknown> }) => Promise<unknown> }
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
async function optIn(ctx: Context, ids: Identity): Promise<string | null> {
  const rows = await select(ctx, ids, 'SELECT ?epoch WHERE { ' + graph(exactSubject(term(ids.scopeId),
    scopeTriples(ids, '?epoch')) + '\nFILTER(DATATYPE(?epoch) = <' + XSD + 'string>) ' +
    'BIND(IRI(CONCAT(' + str(ids.scopeId + ':withdrawn:') + ', STR(?epoch))) AS ?withdrawal) ' +
    'FILTER NOT EXISTS { ?withdrawal ?wp ?wo . }') + ' } LIMIT 2');
  const epoch = rows[0]?.epoch?.value;
  return rows.length === 1 && bindingKind(rows[0]?.epoch, 'literal') && typeof epoch === 'string' && hex.test(epoch) ? epoch : null;
}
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
function keyGuard(ids: Identity, witness: StoredCreateProofWitness) {
  const owner = term(ids.owner), pub = term(witness.publicKeyId), priv = term(witness.privateKeyId);
  if (!isSafeIri(witness.publicKeyId) || !isSafeIri(witness.privateKeyId) ||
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
function updateQuery(ids: Identity, receipt: Receipt, triples: Triple[], witness: StoredCreateProofWitness) {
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
  return 'INSERT { ' + graph(statements(receiptTriples(ids, receipt))) + ' } WHERE { ' +
    graph(exactSubject(term(ids.scopeId), scopeTriples(ids, str(receipt.epoch)))) + '\n' +
    'FILTER NOT EXISTS { ' + graph(term(ids.scopeId + ':withdrawn:' + receipt.epoch) + ' ?wp ?wo .') + ' }\n' +
    'FILTER NOT EXISTS { ' + graph(term(ids.receiptId) + ' ?p ?o .') + ' }\n' +
    'FILTER NOT EXISTS { ' + term(ids.addId) + ' ?addP ?addO . }\n' +
    'FILTER NOT EXISTS { ' + graph('?otherReceipt ' + p('add') + ' ' + term(ids.addId) + ' .') + ' }\n' +
    rootGuard + '\n' + membership + '\n' + exactSubject(create, triples) + '\n' + keyGuard(ids, witness) + ' }';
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
