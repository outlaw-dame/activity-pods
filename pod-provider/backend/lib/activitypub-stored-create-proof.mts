/**
 * Inactive provider-local stored-public-Create proof qualification.
 *
 * No Moleculer action, REST route, delivery or admission caller. The existing
 * signing service establishes the actor/account first. This helper reads an
 * exact current public root/Create and its owner's unique existing assertion
 * key, signs a clone, independently verifies the proof against the published
 * public key, then checks that the read authority did not change.
 */
import { createRequire } from 'node:module';
import { createHash } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { podDatasetOf } from '../middlewares/collection-pod-dataset.mts';
import { isSafeIri, readStoredRootCreate } from '../middlewares/lazy-post-collections.mts';
import { presentActivityStreamsActor } from '../utils/activitypub-main-key.mts';
import { ACTIVITYSTREAMS, MAX_SIGNABLE_BYTES } from './ld-signature.mts';
import { resolveStoredAssertionKeyBinding } from './activitypub-assertion-key-binding.mts';
import type { readReviewedManagedBirthForProof } from './activitypub-managed-birth-reservation.mts';

const require = createRequire(import.meta.url);
const AS = ACTIVITYSTREAMS + '#';
const SEC = 'https://w3id.org/security#';
const DI = 'https://w3id.org/security/data-integrity/v2';
const MK = 'https://w3id.org/security/multikey/v1';
const PUBLIC = AS + 'Public';
const JSON_LD = 'application/ld+json';
type RecordValue = Record<string, unknown>;
interface Account {
  username?: unknown;
  webId?: unknown;
  group?: unknown;
}
interface ProofContext {
  call: (action: string, params: RecordValue, options?: { meta: RecordValue }) => Promise<unknown>;
}
export type StoredPublicCreateProofResult =
  | { ok: true; activity: RecordValue }
  | { ok: false; error: 'NOT_AUTHORIZED' | 'KEY_UNAVAILABLE' | 'INVALID_KEY' | 'AUTHORITY_CHANGED' | 'PROOF_FAILED' | 'UNAVAILABLE'; retryable: boolean };
type Failure = Extract<StoredPublicCreateProofResult, { ok: false }>;
type FailureCode = Failure['error'];
class Refusal extends Error {
  constructor(code: FailureCode) {
    super(code);
    this.code = code;
  }
  readonly code: FailureCode;
}
function deny(code: FailureCode = 'NOT_AUTHORIZED'): never { throw new Refusal(code); }

function asRecord(value: unknown): RecordValue | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as RecordValue : null;
}
function field(value: RecordValue, terms: readonly string[]): unknown {
  const present = terms.filter(term => Object.hasOwn(value, term));
  if (present.length > 1) deny();
  const [term] = present;
  return term === undefined ? undefined : value[term];
}
const asField = (value: RecordValue, term: string) => field(value, [term, `as:${term}`, AS + term]);
const secField = (value: RecordValue, term: string) => field(value, [term, `sec:${term}`, SEC + term]);
const array = (value: unknown): unknown[] => value === undefined ? [] : Array.isArray(value) ? value : [value];
function reference(value: unknown): string | null {
  if (typeof value === 'string') return value;
  const record = asRecord(value);
  if (!record) return null;
  const id = field(record, ['id', '@id']);
  return typeof id === 'string' ? id : null;
}
function singleRef(value: unknown): string | null {
  const entries = array(value);
  return entries.length === 1 ? reference(entries[0]) : null;
}
function typeIs(value: RecordValue, type: string) {
  const entries = array(field(value, ['type', '@type']));
  return entries.length === 1 && typeof entries[0] === 'string' && [type, `as:${type}`, AS + type].includes(entries[0]);
}
function exactAsContext(value: RecordValue) {
  const contexts = array(value['@context']);
  return contexts.length === 1 && contexts[0] === ACTIVITYSTREAMS;
}
function normalizeAudience(value: unknown): string[] | null {
  const refs = array(value).map(reference).map(ref => ref === 'Public' || ref === 'as:Public' ? PUBLIC : ref);
  if (!refs.every(isSafeIri)) return null;
  return [...new Set(refs)].sort();
}
function publicAudience(value: RecordValue): string | null {
  if (asField(value, 'bto') !== undefined || asField(value, 'bcc') !== undefined || asField(value, 'audience') !== undefined) return null;
  const to = normalizeAudience(asField(value, 'to'));
  const cc = normalizeAudience(asField(value, 'cc'));
  return to?.includes(PUBLIC) && cc ? JSON.stringify({ to, cc }) : null;
}
function unsigned(value: RecordValue) {
  if (secField(value, 'proof') !== undefined || secField(value, 'signature') !== undefined ||
      !Object.hasOwn(value, '@context') || Buffer.byteLength(JSON.stringify(value), 'utf8') > MAX_SIGNABLE_BYTES) return false;
  // Never emit a security credential even if a malformed public RDF record contains one.
  const sensitive = new Set(['secretKeyMultibase', 'secretKey', 'secretKeyJwk', 'privateKeyPem', 'privateKey', 'privateKeyJwk']);
  const pending: unknown[] = [value];
  while (pending.length > 0) {
    const item = pending.pop();
    if (Array.isArray(item)) { pending.push(...item); continue; }
    const record = asRecord(item);
    if (!record) continue;
    if (Object.keys(record).some(key => sensitive.has(key.replace(/^sec:|^https:\/\/w3id\.org\/security#/u, '')))) return false;
    pending.push(...Object.values(record));
  }
  return true;
}
function rootReferenceOnly(value: unknown, rootUri: string) {
  const items = array(value);
  if (items.length !== 1 || reference(items[0]) !== rootUri) return false;
  const record = asRecord(items[0]);
  return !record || Object.keys(record).every(key => key === 'id' || key === '@id');
}
function exactLiteral(value: unknown): string | null {
  if (typeof value === 'string') return value;
  const record = asRecord(value);
  if (!record || typeof record['@value'] !== 'string') return null;
  const type = record['@type'];
  return type === 'sec:multibase' || type === SEC + 'multibase' ? record['@value'] : null;
}

interface Base58 {
  decode(value: string): Uint8Array;
  encode(value: Uint8Array): string;
}
interface Signer {
  sign(options: { data: Uint8Array }): Promise<Uint8Array>;
}
interface Verifier {
  verify(options: { data: Uint8Array; signature: Uint8Array }): Promise<boolean>;
}
interface Multikey {
  signer(): Signer;
  verifier(): Verifier;
}
interface Cryptosuite {
  createVerifyData(options: { cryptosuite: Cryptosuite; document: RecordValue; proof: RecordValue }): Promise<Uint8Array>;
}
// Load only on this inactive method's explicit use, not at provider startup.
function cryptoPackages() {
  const multi = require('@digitalbazaar/ed25519-multikey') as { from: (value: RecordValue) => Promise<Multikey> };
  const base58 = require('base58-universal') as Base58;
  const { DataIntegrityProof } = require('@digitalbazaar/data-integrity') as { DataIntegrityProof: new (options: RecordValue) => unknown };
  const { createSignCryptosuite, createVerifyCryptosuite } = require('@digitalbazaar/eddsa-jcs-2022-cryptosuite') as {
    createSignCryptosuite: () => Cryptosuite; createVerifyCryptosuite: () => Cryptosuite;
  };
  const jsigs = require('jsonld-signatures') as {
    sign: (value: RecordValue, options: RecordValue) => Promise<unknown>;
    purposes: { AssertionProofPurpose: new () => unknown };
  };
  return { multi, base58, DataIntegrityProof, createSignCryptosuite, createVerifyCryptosuite, jsigs };
}
function decodeMultibase(value: string, base58: Base58): Uint8Array {
  if (value.length > 128 || !value.startsWith('z')) deny('INVALID_KEY');
  try {
    const bytes = base58.decode(value.slice(1));
    if (base58.encode(bytes) !== value.slice(1)) deny('INVALID_KEY');
    return bytes;
  } catch {
    return deny('INVALID_KEY');
  }
}
function keyBytes(value: string, base58: Base58, header: [number, number], lengths: number[]): Uint8Array {
  const bytes = decodeMultibase(value, base58);
  if (bytes[0] !== header[0] || bytes[1] !== header[1] || !lengths.includes(bytes.length - 2)) deny('INVALID_KEY');
  return bytes.subarray(2);
}

/** All crypto inputs are obtained from exact local published/stored records; the returned value contains only a proof. */
async function signAndVerify(
  activity: RecordValue, actorUri: string, publicKeyId: string, publicMaterial: string, privateMaterial: string
): Promise<{ activity: RecordValue; createDigest: string }> {
  const packages = cryptoPackages();
  const pub = keyBytes(publicMaterial, packages.base58, [0xed, 1], [32]);
  const secret = keyBytes(privateMaterial, packages.base58, [0x80, 0x26], [32, 64]);
  // The pinned Multikey import alone validates neither codec nor key correspondence.
  const published = { '@context': MK, type: 'Multikey', id: publicKeyId, controller: actorUri, publicKeyMultibase: publicMaterial };
  const expected = { ...structuredClone(activity), '@context': [ACTIVITYSTREAMS, DI] };
  try {
    if (secret.length === 64 && !Buffer.from(secret.subarray(32)).equals(Buffer.from(pub))) deny('INVALID_KEY');
    const signer = await packages.multi.from({ ...published, secretKeyMultibase: privateMaterial });
    const verifier = await packages.multi.from(published);
    const result = asRecord(await packages.jsigs.sign(structuredClone(expected), {
      suite: new packages.DataIntegrityProof({ signer: signer.signer(), cryptosuite: packages.createSignCryptosuite() }),
      purpose: new packages.jsigs.purposes.AssertionProofPurpose(),
      // JCS does not need external documents for this known fixed context.
      documentLoader: async () => { throw new Refusal('PROOF_FAILED'); }
    }));
    if (!result) deny('PROOF_FAILED');
    const { proof: proofValue, ...document } = result;
    const proof = asRecord(proofValue);
    if (!proof || !isDeepStrictEqual(document, expected) || proof.type !== 'DataIntegrityProof' ||
        proof.cryptosuite !== 'eddsa-jcs-2022' || proof.verificationMethod !== publicKeyId ||
        proof.proofPurpose !== 'assertionMethod' || typeof proof.created !== 'string' ||
        !isDeepStrictEqual(proof['@context'], expected['@context']) || typeof proof.proofValue !== 'string') deny('PROOF_FAILED');
    const signature = decodeMultibase(proof.proofValue, packages.base58);
    if (signature.length !== 64) deny('PROOF_FAILED');
    const suite = packages.createVerifyCryptosuite();
    const data = await suite.createVerifyData({
      cryptosuite: suite, document: structuredClone(document), proof: structuredClone(proof)
    });
    // Import the published public key independently. Never accept proof creation
    // alone: an inconsistent 32-byte seed or fabricated legacy suffix must fail.
    if (!(await verifier.verifier().verify({ data, signature }))) deny('INVALID_KEY');
    if (data.length !== 64) deny('PROOF_FAILED');
    // W3C eddsa-jcs-2022 verify data is proof-options SHA-256 || document SHA-256.
    return { activity: result, createDigest: Buffer.from(data.subarray(32)).toString('hex') };
  } catch (error) {
    if (error instanceof Refusal) throw error;
    return deny('PROOF_FAILED');
  } finally {
    // Best-effort zeroing of this decoded copy; the library/JS heap may have
    // other ephemeral copies, so this is not a promise of secure memory erasure.
    secret.fill(0);
  }
}

function keyIsCurrent(record: RecordValue, actorUri: string, keyId: string): boolean {
  const types = array(field(record, ['type', '@type']));
  return types.some(type => type === 'Multikey' || type === 'sec:Multikey' || type === SEC + 'Multikey') &&
    reference(record) === keyId && singleRef(secField(record, 'owner')) === actorUri &&
    singleRef(secField(record, 'controller')) === actorUri &&
    secField(record, 'revoked') === undefined && secField(record, 'expires') === undefined &&
    secField(record, 'expiration') === undefined;
}
function actorNamesKey(actor: RecordValue, actorUri: string, publicKeyId: string): boolean {
  const presented = presentActivityStreamsActor(actor);
  if (reference(presented) !== actorUri || !typeIs(presented, 'Person')) return false;
  const refs = array(secField(presented, 'assertionMethod')).map(reference);
  return refs.every(ref => ref !== null) && refs.filter(ref => ref === publicKeyId).length === 1;
}

/** Ephemeral, non-secret observation for the inactive receipt kernel only.
 * It is derived by this method; no external caller-supplied proof/flag is trusted. */
export interface StoredCreateProofWitness {
  publicKeyId: string;
  privateKeyId: string;
  publicMaterial: string;
  createDigest: string;
}

// Private shared implementation of the existing provider-key proof authority.
async function signWithCurrentOwnerKey(ctx:ProofContext,actorUri:string,account:Account,baseUrl:unknown,activity:RecordValue,
  checkCurrent:()=>Promise<boolean>,wrapSigned?:(inner:RecordValue)=>RecordValue):Promise<{activity:RecordValue;witness:StoredCreateProofWitness;wrapper?:RecordValue;wrapperDigest?:string}>{
  const dataset=account.username as string;
  const read = async (uri: string, viewer: string, fixedContext = false, action = 'ldp.resource.get') => {
    const value = asRecord(await ctx.call(action, {
      resourceUri: uri, accept: JSON_LD, webId: viewer,
      ...(fixedContext ? { jsonContext: ACTIVITYSTREAMS } : {})
    }, { meta: { dataset, webId: viewer, $cache: false } }));
    if (!value || reference(value) !== uri) deny();
    return value;
  };
  const binding = await resolveStoredAssertionKeyBinding(ctx, { actorUri, account, baseUrl });
  if (!binding) deny('KEY_UNAVAILABLE');
  const readPublished = async () => {
    const actor = await read(actorUri, 'anon');
    if (!actorNamesKey(actor, actorUri, binding.publicKeyId)) deny('KEY_UNAVAILABLE');
    const key = await read(binding.publicKeyId, 'anon', false, 'keys.container.get');
    const material = exactLiteral(secField(key, 'publicKeyMultibase'));
    if (!keyIsCurrent(key, actorUri, binding.publicKeyId) || !material ||
        secField(key, 'secretKeyMultibase') !== undefined || secField(key, 'privateKeyPem') !== undefined ||
        secField(key, 'privateKey') !== undefined) deny('KEY_UNAVAILABLE');
    return material;
  };
  const publicMaterial = await readPublished();
  const privateKey = await read(binding.privateKeyId, actorUri, false, 'keys.container.get');
  const privateMaterial = exactLiteral(secField(privateKey, 'secretKeyMultibase'));
  if (!keyIsCurrent(privateKey, actorUri, binding.privateKeyId) ||
      singleRef(field(privateKey, ['rdfs:seeAlso', 'http://www.w3.org/2000/01/rdf-schema#seeAlso', 'seeAlso'])) !== binding.publicKeyId ||
      exactLiteral(secField(privateKey, 'publicKeyMultibase')) !== publicMaterial || !privateMaterial) deny('INVALID_KEY');
  const signed = await signAndVerify(activity, actorUri, binding.publicKeyId, publicMaterial, privateMaterial);
  const wrapped=wrapSigned?await signAndVerify(wrapSigned(signed.activity),actorUri,binding.publicKeyId,publicMaterial,privateMaterial):null;

  // Inactive qualification only: catch in-flight revocation/rotation, audience
  // change or stored representation change without ever repeating a secret read.
  // A future delivery must still bind its durable receipt to a current revision.
  const currentBinding = await resolveStoredAssertionKeyBinding(ctx, { actorUri, account, baseUrl });
  if (!isDeepStrictEqual(currentBinding, binding) || await readPublished() !== publicMaterial ||
      !await checkCurrent()) deny('AUTHORITY_CHANGED');
  return { activity: signed.activity, witness: { ...binding, publicMaterial, createDigest: signed.createDigest },
    ...(wrapped?{wrapper:wrapped.activity,wrapperDigest:wrapped.createDigest}:{}) };

}

/** Internal only. Input contains IDs and an already validated local account, never caller-supplied activity JSON or key data. */
export async function signStoredPublicRootCreateProof(ctx: ProofContext, input: {
  actorUri: string; rootUri: string; activityUri: string; account: Account; baseUrl: unknown;
}, onVerified?: (witness: StoredCreateProofWitness) => void): Promise<StoredPublicCreateProofResult> {
  try {
    const { actorUri, rootUri, activityUri, account, baseUrl } = input;
    const dataset = account.username;
    if (account.webId !== actorUri || typeof dataset !== 'string' || !dataset ||
        (account.group !== undefined && account.group !== false) || ![actorUri, rootUri, activityUri].every(uri => isSafeIri(uri) && podDatasetOf(uri, baseUrl) === dataset)) deny();
    // The f228 root Create resolver already proves same-Pod ownership and exact
    // outbox membership. Use its original stored read, not a second ID authority.
    const read = async (uri: string, viewer: string, fixedContext = false, action = 'ldp.resource.get') => {
      const value = asRecord(await ctx.call(action, {
        resourceUri: uri, accept: JSON_LD, webId: viewer,
        ...(fixedContext ? { jsonContext: ACTIVITYSTREAMS } : {})
      }, { meta: { dataset, webId: viewer, $cache: false } }));
      if (!value || reference(value) !== uri) deny();
      return value;
    };
    const readCreate = async () => {
      const candidate = await readStoredRootCreate(ctx, {
        rootUri, ownerUri: actorUri, dataset, webId: 'anon', baseUrl, jsonContext: ACTIVITYSTREAMS, fresh: true
      });
      if (!candidate || candidate.activityUri !== activityUri) deny();
      return candidate.activity;
    };
    const activity = await readCreate();
    const root = await read(rootUri, 'anon', true);
    const audience = publicAudience(activity);
    if (!exactAsContext(activity) || !exactAsContext(root) || !unsigned(activity) || !unsigned(root) ||
        !typeIs(activity, 'Create') || !typeIs(root, 'Note') || asField(root, 'inReplyTo') !== undefined ||
        singleRef(asField(activity, 'actor')) !== actorUri || singleRef(asField(root, 'attributedTo')) !== actorUri ||
        !rootReferenceOnly(asField(activity, 'object'), rootUri) || !audience || publicAudience(root) !== audience) deny();

    const signed = await signWithCurrentOwnerKey(ctx,actorUri,account,baseUrl,activity,async()=>
      isDeepStrictEqual(await readCreate(),activity)&&isDeepStrictEqual(await read(rootUri,'anon',true),root));
    onVerified?.(signed.witness);
    return { ok: true, activity: signed.activity };
  } catch (error) {
    if (error instanceof Refusal) return { ok: false, error: error.code, retryable: error.code === 'AUTHORITY_CHANGED' };
    // Never return a raw broker/library error which might carry key material or context.
    const code = (error as { code?: unknown } | null)?.code;
    return [401, 403, 404].includes(Number(code))
      ? { ok: false, error: 'NOT_AUTHORIZED', retryable: false }
      : { ok: false, error: 'UNAVAILABLE', retryable: true };
  }
}

// Inactive newborn managed root scoped to the reviewed exact persisted draft; no route or arbitrary activity input.
export async function signReviewedManagedBirthCreateProof(
  ctx:Parameters<typeof readReviewedManagedBirthForProof>[0],
  input:Parameters<typeof readReviewedManagedBirthForProof>[1],baseUrl:unknown
):Promise<StoredPublicCreateProofResult>{
  try{
    const {readReviewedManagedBirthForProof}=await import('./activitypub-managed-birth-reservation.mts');
    const candidate=await readReviewedManagedBirthForProof(ctx,input,baseUrl);
    if(!candidate||!unsigned(candidate.activity)||!exactAsContext(candidate.activity))deny();
    const {ids,activity}=candidate;
    const account={webId:ids.owner,username:ids.dataset,group:false};
    const signed=await signWithCurrentOwnerKey(ctx,ids.owner,account,baseUrl,activity,async()=>
      isDeepStrictEqual(await readReviewedManagedBirthForProof(ctx,input,baseUrl),candidate));
    return {ok:true,activity:signed.activity};
  }catch(error){
    if(error instanceof Refusal)return {ok:false,error:error.code,retryable:error.code==='AUTHORITY_CHANGED'};
    return {ok:false,error:'UNAVAILABLE',retryable:true};
  }
}

// Inactive same-Pod materialization candidate: create both exact proof maps
// under one existing key read, then recheck current reviewed authority. No
// caller supplies wrapper, actor, target, context, key or raw content.
export async function signReviewedManagedBirthBundle(
  ctx:Parameters<typeof readReviewedManagedBirthForProof>[0],
  input:Parameters<typeof readReviewedManagedBirthForProof>[1],baseUrl:unknown
){
  try{
    const {readReviewedManagedBirthForProof}=await import('./activitypub-managed-birth-reservation.mts');
    const candidate=await readReviewedManagedBirthForProof(ctx,input,baseUrl);
    if(!candidate||!unsigned(candidate.activity)||!exactAsContext(candidate.activity))deny();
    const {ids}=candidate;
    const published=new Date().toISOString();
    const activity={...candidate.activity,published,object:{...candidate.activity.object as RecordValue,published}};
    const account={webId:ids.owner,username:ids.dataset,group:false};
    const signed=await signWithCurrentOwnerKey(ctx,ids.owner,account,baseUrl,activity,async()=>
      isDeepStrictEqual(await readReviewedManagedBirthForProof(ctx,input,baseUrl),candidate),inner=>({
        '@context':ACTIVITYSTREAMS,id:ids.rootAddId,type:'Add',actor:ids.owner,to:PUBLIC,context:ids.managedHistory,published,
        target:{id:ids.managedHistory,type:'OrderedCollection',attributedTo:ids.owner},object:inner,...(candidate.choice.followers?{cc:candidate.choice.followers}:{})
      }));
    if(!signed.wrapper||!signed.wrapperDigest||!isDeepStrictEqual(signed.wrapper.object,signed.activity))deny('PROOF_FAILED');
    return {ok:true as const,ids,epoch:candidate.epoch,digest:candidate.digest,choice:candidate.choice,activity:signed.activity,
      add:signed.wrapper,addDigest:signed.wrapperDigest,witness:signed.witness};
  }catch(error){
    return {ok:false as const,error:error instanceof Refusal?error.code:'UNAVAILABLE'};
  }
}

// Public-only current owner proof material for the disposable send gate. No
// secret key values, createKey calls or caller-supplied material.
async function readDisposableCurrentOwnerProofKey(
  ctx:ProofContext,{actorUri,account,baseUrl}:{actorUri:string;account:Account;baseUrl:unknown}
){
  try{
    if(process.env.NODE_ENV!=='test'||process.env.APODS_MANAGED_BIRTH_DISPOSABLE!=='confirmed'||account.username!=='managedallocator')return null;
    const dataset=account.username,binding=await resolveStoredAssertionKeyBinding(ctx,{actorUri,account,baseUrl});
    if(!binding)return null;
    const scoped={meta:{dataset,webId:'anon',$cache:false}};
    const actor=asRecord(await ctx.call('ldp.resource.get',{resourceUri:actorUri,accept:JSON_LD,webId:'anon'},scoped));
    if(!actor||!actorNamesKey(actor,actorUri,binding.publicKeyId))return null;
    const key=asRecord(await ctx.call('keys.container.get',{resourceUri:binding.publicKeyId,accept:JSON_LD,webId:'anon'},scoped));
    if(!key||!keyIsCurrent(key,actorUri,binding.publicKeyId)||secField(key,'secretKeyMultibase')!==undefined||
      secField(key,'privateKeyPem')!==undefined||secField(key,'privateKey')!==undefined)return null;
    const material=exactLiteral(secField(key,'publicKeyMultibase'));
    if(!material||asRecord(await ctx.call('webacl.resource.hasRights',{resourceUri:binding.privateKeyId,rights:{read:true},webId:actorUri},
      {meta:{dataset,webId:actorUri,$cache:false}}))?.read!==true)return null;
    return {binding,material,publicFingerprint:createHash('sha256').update(material).digest('hex')};
  }catch{return null;}
}

// Final immediately pre-transport observation, no repeated cryptographic
// verification or private-key read, and no public material returned.
export async function observeDisposableCurrentOwnerProofKey(
  ctx:ProofContext,input:{actorUri:string;account:Account;baseUrl:unknown}
){
  const current=await readDisposableCurrentOwnerProofKey(ctx,input);
  return current?{proofKey:current.binding.publicKeyId,publicFingerprint:current.publicFingerprint}:null;
}

// One existing current public-key verifier, used for local root bundles
// and scoped foreign Add/Remove outer maps. It never reads a private key.
async function verifyDisposableCurrentOwnerMaps(
  ctx:ProofContext,{actorUri,account,baseUrl,maps}:{actorUri:string;account:Account;baseUrl:unknown;maps:RecordValue[]}
){
  try{
    const initial=await readDisposableCurrentOwnerProofKey(ctx,{actorUri,account,baseUrl});
    if(!initial)return null;
    const {binding,material:publicMaterial,publicFingerprint}=initial;
    const packages=cryptoPackages();
    keyBytes(publicMaterial,packages.base58,[0xed,1],[32]);
    const verifier=await packages.multi.from({'@context':MK,type:'Multikey',id:binding.publicKeyId,controller:actorUri,publicKeyMultibase:publicMaterial});
    const digests:string[]=[];
    for(const signed of maps){
      const {proof:proofValue,...document}=structuredClone(signed),proof=asRecord(proofValue);
      if(!proof||!isDeepStrictEqual(document['@context'],[ACTIVITYSTREAMS,DI])||
        !isDeepStrictEqual(proof['@context'],document['@context'])||proof.type!=='DataIntegrityProof'||
        proof.cryptosuite!=='eddsa-jcs-2022'||proof.verificationMethod!==binding.publicKeyId||
        proof.proofPurpose!=='assertionMethod'||typeof proof.proofValue!=='string')return null;
      const signature=decodeMultibase(proof.proofValue,packages.base58);
      if(signature.length!==64)return null;
      const suite=packages.createVerifyCryptosuite();
      const data=await suite.createVerifyData({cryptosuite:suite,document,proof});
      if(data.length!==64||!await verifier.verifier().verify({data,signature}))return null;
      digests.push(Buffer.from(data.subarray(32)).toString('hex'));
    }
    if(!isDeepStrictEqual(await readDisposableCurrentOwnerProofKey(ctx,{actorUri,account,baseUrl}),initial))return null;
    return {proofKey:binding.publicKeyId,publicFingerprint,digests};
  }catch{return null;}
}

// Disposable send qualification only. Input is the exact durable owner Add
// from the scoped reader, never an ingress-supplied proof or accepted flag.
export async function verifyDisposableCurrentStoredOwnerBundle(
  ctx:ProofContext,{actorUri,account,baseUrl,storedAdd}:{actorUri:string;account:Account;baseUrl:unknown;storedAdd:RecordValue}
):Promise<{proofKey:string;publicFingerprint:string;createDigest:string;addDigest:string}|null>{
  const inner=asRecord(storedAdd.object);
  if(storedAdd.type!=='Add'||storedAdd.actor!==actorUri||!inner||inner.type!=='Create'||inner.actor!==actorUri)return null;
  const result=await verifyDisposableCurrentOwnerMaps(ctx,{actorUri,account,baseUrl,maps:[inner,storedAdd]});
  return result?{proofKey:result.proofKey,publicFingerprint:result.publicFingerprint,createDigest:result.digests[0]!,addDigest:result.digests[1]!}:null;
}

/** The inner foreign author is checked by the independent remote JCS
 * verifier. Verify only the owner-signed outer Add or scoped Remove here. */
async function verifyDisposableCurrentOwnerManagedActivity(
  ctx:ProofContext,{actorUri,account,baseUrl,storedAdd,expectedType}:{actorUri:string;account:Account;baseUrl:unknown;storedAdd:RecordValue;expectedType:'Add'|'Remove'}
){
  if(storedAdd.type!==expectedType||storedAdd.actor!==actorUri)return null;
  const result=await verifyDisposableCurrentOwnerMaps(ctx,{actorUri,account,baseUrl,maps:[storedAdd]});
  return result?{proofKey:result.proofKey,publicFingerprint:result.publicFingerprint,addDigest:result.digests[0]!}:null;
}

export async function verifyDisposableCurrentOwnerAdd(ctx:ProofContext,input:{actorUri:string;account:Account;baseUrl:unknown;storedAdd:RecordValue}){
  return verifyDisposableCurrentOwnerManagedActivity(ctx,{...input,expectedType:'Add'});
}
export async function verifyDisposableCurrentOwnerRemove(ctx:ProofContext,input:{actorUri:string;account:Account;baseUrl:unknown;storedRemove:RecordValue}){
  return verifyDisposableCurrentOwnerManagedActivity(ctx,{actorUri:input.actorUri,account:input.account,baseUrl:input.baseUrl,storedAdd:input.storedRemove,expectedType:'Remove'});
}

// Inactive end-to-end local owner Add receipt qualification. The real remote
// author proof is independently verified by the provider before any owner key
// read, and the original inner Create is never re-signed by the owner.
export async function qualifyDisposableManagedForeignCreate(
  ctx:Parameters<typeof readReviewedManagedBirthForProof>[0],
  input:import('./activitypub-managed-birth-reservation.mts').DisposableManagedForeignInput,
  reader:Parameters<typeof import('./activitypub-managed-original-proof.mts').verifyProviderPublishedManagedOriginalCreate>[1]
){
  try{
    const {prepareDisposableManagedForeignAdmission,confirmDisposableManagedForeignScope,disposableManagedForeignUnsignedAdd,commitDisposableManagedForeignAdmission}
      =await import('./activitypub-managed-birth-reservation.mts');
    const prepared=await prepareDisposableManagedForeignAdmission(ctx,input,reader);
    if(!prepared)return null;
    const {candidate,existing}=prepared,{ids}=candidate;
    if(existing)return {status:'existing',receiptId:candidate.identity.receiptId,addId:candidate.identity.addId,raw:existing.raw,sha:existing.sha};
    const account={webId:ids.owner,username:ids.dataset,group:false};
    const signed=await signWithCurrentOwnerKey(ctx,ids.owner,account,input.baseUrl,
      disposableManagedForeignUnsignedAdd(candidate,new Date().toISOString()),()=>confirmDisposableManagedForeignScope(ctx,candidate));
    return commitDisposableManagedForeignAdmission(ctx,candidate,signed);
  }catch{return null;}
}

// Direct native owner, exact persisted historic membership; no foreign
// Delete or caller-supplied signer/wrapper. No runtime route/event.
export async function qualifyDisposableManagedScopedRemove(
  ctx:Parameters<typeof readReviewedManagedBirthForProof>[0],
  input:import('./activitypub-managed-birth-reservation.mts').DisposableManagedRemoveInput,baseUrl:unknown
){
  try{
    const {prepareDisposableManagedRemove,confirmDisposableManagedRemove,disposableManagedUnsignedScopedRemove,commitDisposableManagedRemove}
      =await import('./activitypub-managed-birth-reservation.mts');
    const prepared=await prepareDisposableManagedRemove(ctx,input,baseUrl);if(!prepared)return null;
    const {candidate,existing}=prepared,{ids}=candidate.stored.candidate;
    if(existing)return {status:'existing',removeId:candidate.removeId,raw:existing.raw,sha:existing.sha};
    const signed=await signWithCurrentOwnerKey(ctx,ids.owner,{webId:ids.owner,username:ids.dataset,group:false},baseUrl,
      disposableManagedUnsignedScopedRemove(candidate,new Date().toISOString()),()=>confirmDisposableManagedRemove(ctx,candidate));
    return commitDisposableManagedRemove(ctx,candidate,signed);
  }catch{return null;}
}
