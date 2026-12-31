/**
 * Inactive independent provider verifier of exact original compact JCS Create.
 * No action/route, admission, signer, storage or delivery. Uses the existing
 * Digital Bazaar public-key cryptography and narrow guarded sidecar read
 * contract; actual provider owner-scope CAS remains a separate boundary.
 */
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { isDeepStrictEqual } from 'node:util';
import type { SidecarRemoteFetch } from '../utils/sidecar-remote-fetch.mts';

const require = createRequire(import.meta.url);
const AS = 'https://www.w3.org/ns/activitystreams';
const DI = 'https://w3id.org/security/data-integrity/v2';
const MK = 'https://w3id.org/security/multikey/v1';
const SEC = 'https://w3id.org/security#';
const PUBLIC = `${AS}#Public`;
const MAX = 256 * 1024;
const hex = /^[0-9a-f]{64}$/u;
// Exact native Fedify 2.4.7 default context hash from pinned Create.toJsonLd.
// No arbitrary context alias or remote loader. Requalify on library upgrade.
const NATIVE_CONTEXT = '3283594b5db2e120e750f1246119347ec674ab7fe453c69f33ee52bb7952fa49';
const ASSERTION_ALIAS = { assertionMethod: { '@id': `${SEC}assertionMethod`, '@type': '@id' } };
const allowedContext = new Set([AS, DI, MK, 'https://w3id.org/security/v1', 'https://w3id.org/security/v2',
  'https://w3id.org/security/data-integrity/v1', 'https://gotosocial.org/ns', 'https://www.w3.org/ns/did/v1']);
const digest = (v: string) => createHash('sha256').update(v).digest('hex');
type Json = Record<string, unknown>;
const record = (v: unknown): Json | null => v !== null && typeof v === 'object' && !Array.isArray(v) ? v as Json : null;
const fields = (v: Json, allowed: readonly string[]) => Object.keys(v).every(name => allowed.includes(name));
function uri(value: unknown, fragment = false): URL | null {
  if (typeof value !== 'string' || value.length > 2048) return null;
  try {
    const result = new URL(value);
    return result.href === value && result.protocol === 'https:' && !result.username && !result.password &&
      !result.search && (fragment || !result.hash) ? result : null;
  } catch { return null; }
}
function ref(value: unknown): unknown {
  if (typeof value === 'string') return value;
  const node = record(value);
  return node && Object.keys(node).length === 1 ? node.id : null;
}
function compact(raw: string): Json | null {
  if (typeof raw !== 'string' || Buffer.byteLength(raw, 'utf8') > MAX) return null;
  try {
    const v = record(JSON.parse(raw));
    if (!v || JSON.stringify(v) !== raw) return null;
    const pending: unknown[] = [v];
    while (pending.length) {
      const item = pending.pop();
      if (typeof item === 'string' && /[\uD800-\uDFFF]/u.test(item)) return null;
      if (Array.isArray(item)) pending.push(...item);
      else if (record(item)) pending.push(...Object.keys(item as Json), ...Object.values(item as Json));
    }
    return v;
  } catch { return null; }
}
function publicOnly(v: Json): boolean {
  const to = Array.isArray(v.to) ? v.to : [v.to];
  return to.length === 1 && typeof to[0] === 'string' && [PUBLIC, 'as:Public', 'Public'].includes(to[0]) &&
    ['cc','bto','bcc','audience'].every(name => v[name] === undefined);
}
function copiedPublicAudience(v:Json,followers:string|null):boolean {
  if(followers===null)return publicOnly(v);
  const to=Array.isArray(v.to)?v.to:[v.to],cc=Array.isArray(v.cc)?v.cc:[v.cc];
  return to.length===1&&typeof to[0]==='string'&&[PUBLIC,'as:Public','Public'].includes(to[0])&&
    cc.length===1&&cc[0]===followers&&['bto','bcc','audience'].every(name=>!Object.hasOwn(v,name));
}
function compareProjection(v: Json,followers:string|null=null): Json | null {
  const note = record(v.object);
  return note && copiedPublicAudience(v,followers) && copiedPublicAudience(note,followers) ? { ...v, to: PUBLIC, object: { ...note, to: PUBLIC } } : null;
}
function safeKeyContext(value: unknown) {
  const contexts = Array.isArray(value) ? value : [value];
  return contexts.length > 0 && contexts.length <= 8 && contexts.every(context => typeof context === 'string'
    ? allowedContext.has(context) : isDeepStrictEqual(context, ASSERTION_ALIAS));
}
function actorKeyContext(value: unknown) {
  const contexts = Array.isArray(value) ? value : [value];
  return safeKeyContext(value) && contexts.includes(AS) && contexts.includes(MK) &&
    contexts.some(context => isDeepStrictEqual(context, ASSERTION_ALIAS) || context === DI ||
      context === 'https://w3id.org/security/v2' || context === 'https://w3id.org/security/data-integrity/v1');
}
interface Base58 { decode(value: string): Uint8Array; encode(value: Uint8Array): string }
interface Cryptosuite {
  canonize(value: unknown): Promise<string>;
  createVerifyData(options: { cryptosuite: Cryptosuite; document: Json; proof: Json }): Promise<Uint8Array>;
}
interface Multikey { verifier(): { verify(options: { data: Uint8Array; signature: Uint8Array }): Promise<boolean> } }
function packages() {
  const base58 = require('base58-universal') as Base58;
  const multi = require('@digitalbazaar/ed25519-multikey') as { from(value: Json): Promise<Multikey> };
  const { createVerifyCryptosuite } = require('@digitalbazaar/eddsa-jcs-2022-cryptosuite') as { createVerifyCryptosuite(): Cryptosuite };
  return { base58, multi, suite: createVerifyCryptosuite() };
}
function decode(value: unknown, base58: Base58): Uint8Array | null {
  if (typeof value !== 'string' || !value.startsWith('z') || value.length > 128) return null;
  const bytes = base58.decode(value.slice(1));
  return base58.encode(bytes) === value.slice(1) ? bytes : null;
}
function currentKey(v: Json, method: string, author: string, base58: Base58): boolean {
  if (v.id !== method || v.type !== 'Multikey' || ref(v.controller) !== author ||
      (v.owner !== undefined && ref(v.owner) !== author) ||
      (v['@context'] !== undefined && (!safeKeyContext(v['@context']) ||
        !(Array.isArray(v['@context']) ? v['@context'] : [v['@context']]).includes(MK))) ||
      ['@id','@type'].some(name => v[name] !== undefined) ||
      ['secretKeyMultibase','secretKey','secretKeyJwk','privateKeyPem','privateKey','privateKeyJwk'].some(name =>
        v[name] !== undefined || v[`sec:${name}`] !== undefined || v[SEC + name] !== undefined) ||
      ['controller','owner','publicKeyMultibase'].some(name => v[`sec:${name}`] !== undefined || v[SEC + name] !== undefined) ||
      ['revoked','expires','expiration'].some(name => v[name] !== undefined || v[`sec:${name}`] !== undefined || v[SEC + name] !== undefined)) return false;
  const bytes = decode(v.publicKeyMultibase, base58);
  return !!bytes && bytes.length === 34 && bytes[0] === 0xed && bytes[1] === 1;
}
export interface ManagedOriginalScope {
  ownerUri: string; rootUri: string; rootCreateUri: string; historyUri: string; parentUri: string;
  activityUri: string; objectUri: string; authorUri: string; epoch: string;
}
export interface ManagedOriginalProofEvidence extends ManagedOriginalScope {
  verificationMethod: string; createDigest: string; proofDigest: string;
  originalDigest: string; normalizedDigest: string;
}
type Reader = Pick<SidecarRemoteFetch, 'fetchManagedAssertionDocument'>;

/**
 * The expected scope must originate from provider current routed owner/root
 * observation, not remote content or sidecar-supplied authorization claims.
 * @param {object} input - Original and ordinary maps and current trusted scope.
 * @param {string} input.rawBody - Exact received compact JSON.
 * @param {string} input.normalizedBody - Independently bounded ordinary projection.
 * @param {string} input.transportActorUri - Verified transport actor identity.
 * @param {ManagedOriginalScope} input.scope - Current observed provider owner/root/epoch.
 * @param {Reader} reader - Existing strict guarded remote assertion reader.
 * @returns {Promise<ManagedOriginalProofEvidence | null>} Verified exact proof evidence, or refusal.
 */
interface OriginalInput {rawBody:string;normalizedBody:string;transportActorUri:string;scope:ManagedOriginalScope}
export async function verifyProviderManagedOriginalCreate(input:OriginalInput,reader:Reader):Promise<ManagedOriginalProofEvidence|null>{
  // Bootstrap f228 scope remains exactly its previous Public-only contract.
  return verifyProviderManagedOriginalCreateInternal(input,reader);
}
async function verifyProviderManagedOriginalCreateInternal(input:OriginalInput,reader:Reader,
  publishedScope?:{followers:string|null}):Promise<ManagedOriginalProofEvidence|null>{
  try {
    const { rawBody, normalizedBody, transportActorUri, scope } = input;
    const scopeRecord = record(scope);
    if (!scopeRecord || Object.keys(scopeRecord).length !== 9 ||
        !fields(scopeRecord,['ownerUri','rootUri','rootCreateUri','historyUri','parentUri','activityUri','objectUri','authorUri','epoch']) ||
        typeof scope.epoch !== 'string') return null;
    const owner = uri(scope.ownerUri), root = uri(scope.rootUri), rootCreate = uri(scope.rootCreateUri),
      author = uri(scope.authorUri), activity = uri(scope.activityUri), object = uri(scope.objectUri);
    if (!owner || !root || !rootCreate || !author || !activity || !object || !hex.test(scope.epoch) ||
      !root.href.startsWith(`${owner.href  }/`) || !rootCreate.href.startsWith(`${owner.href  }/`) ||
      root.href === rootCreate.href || scope.parentUri !== root.href || scope.historyUri !== `${root.href  }/context/${publishedScope?'managed-history':'history'}` ||
      owner.origin === author.origin || activity.origin !== author.origin || object.origin !== author.origin ||
      transportActorUri !== author.href) return null;
    const original = compact(rawBody), projection = compact(normalizedBody);
    if (!original || !projection) return null;
    const followers=publishedScope?.followers??null;
    const originalComparison = compareProjection(original,followers), projectedComparison = compareProjection(projection,followers);
    if (!originalComparison || !projectedComparison || !isDeepStrictEqual(originalComparison, projectedComparison)) return null;
    const note = record(original.object), proof = record(original.proof);
    if (!note || !proof || !fields(original, ['@context','id','type','actor','context','to','object','proof','published','updated',...(followers?['cc']:[])]) ||
      original.id !== activity.href || original.type !== 'Create' || ref(original.actor) !== author.href || ref(original.context) !== scope.historyUri ||
      !fields(note, ['id','type','attributedTo','inReplyTo','content','to','published','updated','summary','name','mediaType','sensitive',...(followers?['cc']:[])]) ||
      note.id !== object.href || note.type !== 'Note' || ref(note.attributedTo) !== author.href || ref(note.inReplyTo) !== scope.parentUri ||
      typeof note.content !== 'string' || ['published','updated','summary','name','mediaType'].some(name => note[name] !== undefined && typeof note[name] !== 'string') ||
      ['published','updated'].some(name => original[name] !== undefined && typeof original[name] !== 'string') ||
      (note.sensitive !== undefined && typeof note.sensitive !== 'boolean') ||
      !fields(proof, ['@context','type','created','cryptosuite','proofPurpose','proofValue','verificationMethod']) ||
      proof.type !== 'DataIntegrityProof' || proof.cryptosuite !== 'eddsa-jcs-2022' || proof.proofPurpose !== 'assertionMethod' ||
      typeof proof.created !== 'string' || !Number.isFinite(Date.parse(proof.created)) ||
      !isDeepStrictEqual(proof['@context'], original['@context'])) return null;
    const key = uri(proof.verificationMethod, true);
    if (!key || key.origin !== author.origin) return null;
    const { base58, multi, suite } = packages();
    const context = original['@context'];
    if (!isDeepStrictEqual(context,[AS,DI]) && digest(await suite.canonize(context)) !== NATIVE_CONTEXT) return null;
    const signature = decode(proof.proofValue, base58);
    if (!signature || signature.length !== 64) return null;
    const act = await reader.fetchManagedAssertionDocument({ actorUri: author.href });
    if (!act || act.cached !== false || act.finalUrl !== author.href || act.body.id !== author.href || act.body.type !== 'Person' ||
      !actorKeyContext(act.body['@context']) ||
      ['@id','@type','sec:assertionMethod',`${SEC}assertionMethod`].some(name => act.body[name] !== undefined)) return null;
    const assertions = Array.isArray(act.body.assertionMethod) ? act.body.assertionMethod : [act.body.assertionMethod];
    const matches = assertions.filter(item => typeof item === 'string' ? item === key.href : record(item)?.id === key.href);
    if (matches.length !== 1) return null;
    const embedded = record(matches[0]), embeddedKey = embedded?.type === 'Multikey' ? embedded : null;
    if (embedded && !embeddedKey && (Object.keys(embedded).length !== 1 || embedded.id !== key.href)) return null;
    const keyDocUri = new URL(key.href); keyDocUri.hash = '';
    let publicDocument: Json | null = embeddedKey;
    if (keyDocUri.href !== author.href) {
      const remote = await reader.fetchManagedAssertionDocument({ actorUri: author.href, verificationMethodUri: key.href });
      publicDocument = remote?.cached === false && remote.finalUrl === keyDocUri.href ? remote.body : null;
      if (!publicDocument || publicDocument['@context'] === undefined) return null;
    }
    if (!publicDocument || !currentKey(publicDocument, key.href, author.href, base58) ||
      (embeddedKey && (!currentKey(embeddedKey,key.href,author.href,base58) ||
        embeddedKey.publicKeyMultibase !== publicDocument.publicKeyMultibase))) return null;
    const published = { '@context': MK, id: key.href, type: 'Multikey', controller: author.href, publicKeyMultibase: publicDocument.publicKeyMultibase };
    const verifier = await multi.from(published);
    const { proof: _proof, ...unsigned } = original;
    void _proof;
    const document = structuredClone(unsigned), options = structuredClone(proof);
    // Digital Bazaar pinned suite tests object-entry identity for proof context
    // prefixes. Only after exact deep equality and fixed context validation,
    // share the clone's identical context object. Verify unchanged canonical
    // document and options before/after; NEVER replace Public aliases here.
    const originalCanonical = await suite.canonize(unsigned), proofCanonical = await suite.canonize(proof);
    options['@context'] = document['@context'];
    if (await suite.canonize(options) !== proofCanonical) return null;
    const data = await suite.createVerifyData({ cryptosuite: suite, document, proof: options });
    if (data.length !== 64 || await suite.canonize(document) !== originalCanonical ||
      await suite.canonize(options) !== proofCanonical ||
      Buffer.from(data.subarray(32)).toString('hex') !== digest(originalCanonical) ||
      Buffer.from(data.subarray(0,32)).toString('hex') !== digest(await suite.canonize(Object.fromEntries(Object.entries(proof).filter(([name]) => name !== 'proofValue')))) ||
      !(await verifier.verifier().verify({ data, signature }))) return null;
    return { ...scope, verificationMethod: key.href, createDigest: digest(originalCanonical),
      proofDigest: digest(proofCanonical), originalDigest: digest(rawBody), normalizedDigest: digest(await suite.canonize(projection)) };
  } catch { return null; }
}


// Explicit published authority supplied only by a current provider scope
// observation, never inferred from an incoming context or a verified flag.
// This independently verifies proof; it does not reauthorize scope or admit.
export interface PublishedManagedOriginalScope extends ManagedOriginalScope {
  version:'published-managed-v2';rootRawSha:string;audienceMode:'public-only'|'public-followers';followersUri:string|null;
}
export interface PublishedManagedOriginalProofEvidence extends ManagedOriginalProofEvidence {
  version:'published-managed-v2';rootRawSha:string;audienceMode:'public-only'|'public-followers';followersUri:string|null;
}
export async function verifyProviderPublishedManagedOriginalCreate(input:Omit<OriginalInput,'scope'>&{scope:PublishedManagedOriginalScope},reader:Reader):Promise<PublishedManagedOriginalProofEvidence|null>{
  try{
    const scope=record(input.scope);
    if(!scope||Object.keys(scope).length!==13||!fields(scope,['version','rootRawSha','audienceMode','followersUri',
      'ownerUri','rootUri','rootCreateUri','historyUri','parentUri','activityUri','objectUri','authorUri','epoch'])||
      scope.version!=='published-managed-v2'||typeof scope.rootRawSha!=='string'||!hex.test(scope.rootRawSha))return null;
    const owner=uri(scope.ownerUri);
    if(!owner||!['public-only','public-followers'].includes(String(scope.audienceMode)))return null;
    const followers=scope.audienceMode==='public-followers'?uri(scope.followersUri):null;
    if(scope.audienceMode==='public-followers'?(!followers||followers.href!==owner.href+'/followers'):scope.followersUri!==null)return null;
    const {version,rootRawSha,audienceMode,followersUri,...base}=input.scope;
    const proof=await verifyProviderManagedOriginalCreateInternal({...input,scope:base},reader,{followers:followers?.href??null});
    return proof?{...proof,version,rootRawSha,audienceMode,followersUri}:null;
  }catch{return null;}
}
