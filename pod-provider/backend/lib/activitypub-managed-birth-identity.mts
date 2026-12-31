/**
 * Inactive structural managed-root birth identity only. Does not authorize a
 * root, create an epoch, mutate a resource or scope, or cause any delivery.
 * Keep ordinary f228 identity/record handling unchanged. Only a later actual
 * authenticated new-root creation transaction may establish birth consent.
 */
import { createHash } from 'node:crypto';
import { rootAdmissionIdentity } from './activitypub-root-admission-receipt.mts';

type Input = Parameters<typeof rootAdmissionIdentity>[0];
const NS = 'urn:apods:managed-conversation:v2:';
const digest = (fields: string[]) => createHash('sha256').update(JSON.stringify(fields)).digest('hex');
type Json = Record<string, unknown>;
const row = (v: unknown): Json | null => v !== null && typeof v === 'object' && !Array.isArray(v) ? v as Json : null;
function reference(v: unknown): unknown {
  if (typeof v === 'string') return v;
  const node = row(v);
  return node && Object.keys(node).length === 1 ? node.id : null;
}
export interface ManagedBirthIdentity {
  mode: 'managed-container-v2'; dataset: string; owner: string; root: string; create: string; storageRoot: string;
  posts: string; ordinaryHistory: string; managedHistory: string; replies: string;
  scopeId: string; birthReceiptId: string; rootAddId: string; draftRoot: string; draftCreate: string;
}

/**
 * Derive a distinct hypothetical identity from the existing canonical
 * owner-Pod identifiers. Derivation alone is not new-root eligibility or
 * consent; old roots can also be named and must still be refused at birth.
 * @param {Input} input - Existing structural owner/Pod/root/Create bound identity.
 * @returns {ManagedBirthIdentity | null} Distinct versioned identity or invalid.
 */
export function deriveManagedBirthIdentity(input: Input): ManagedBirthIdentity | null {
  const old = rootAdmissionIdentity(input);
  if (!old || old.root.endsWith('/') || !/^[a-z0-9][a-z0-9._-]{0,127}$/u.test(old.dataset) ||
      ['settings','system'].includes(old.dataset)) return null;
  const { dataset, owner, root, create } = old;
  const storageRoot=root.slice(0,root.lastIndexOf('/'));
  if(!storageRoot.startsWith(`${owner}/`)||create.slice(0,create.lastIndexOf('/'))!==storageRoot)return null;
  const posts = `${root}/context`, managedHistory = `${root}/context/managed-history`;
  if (create === managedHistory || create === old.history || create === posts || create === `${root}/replies`) return null;
  const scopeHash = digest(['managed-container-v2',owner,root,managedHistory]);
  const birthHash = digest(['managed-birth-v2',owner,root,managedHistory,create]);
  return { mode:'managed-container-v2',dataset,owner,root,create,storageRoot,posts,ordinaryHistory:old.history,managedHistory,replies:`${root}/replies`,
    scopeId:`${NS}scope:${scopeHash}`,birthReceiptId:`${NS}birth:${birthHash}`,
    rootAddId:`${storageRoot}/managed-add-${birthHash}`,
    draftRoot:`${storageRoot}/managed-draft-note-${birthHash}`,
    draftCreate:`${storageRoot}/managed-draft-create-${birthHash}` };
}

/**
 * Pure pre-advertisement pointer relation over exact compact maps. Does not
 * assert these maps are stored, new, signed or consented, or that an Add
 * already exists. Unknown/expanded contextHistory IRI mapping is a separate
 * protocol gate; do not add an unverified alias here.
 * @param {ManagedBirthIdentity} identity - Previously structurally derived managed identity.
 * @param {unknown} root - Hypothetical root Note map.
 * @param {unknown} create - Hypothetical immutable root Create map.
 * @returns {boolean} Exact proposed pointer relation only.
 */
export function matchesManagedBirthPointers(identity: ManagedBirthIdentity, root: unknown, create: unknown): boolean {
  const note = row(root), activity = row(create);
  if (!note || !activity || identity.mode !== 'managed-container-v2' ||
      identity.managedHistory !== `${identity.root}/context/managed-history` ||
      identity.ordinaryHistory !== `${identity.root}/context/history` ||
      identity.posts !== `${identity.root}/context` || identity.replies!==`${identity.root}/replies` || identity.storageRoot!==identity.root.slice(0,identity.root.lastIndexOf('/')) ||
      identity.storageRoot!==identity.create.slice(0,identity.create.lastIndexOf('/'))) return false;
  const scopeHash=digest(['managed-container-v2',identity.owner,identity.root,identity.managedHistory]);
  const birthHash=digest(['managed-birth-v2',identity.owner,identity.root,identity.managedHistory,identity.create]);
  if(identity.scopeId!==`${NS}scope:${scopeHash}`||identity.birthReceiptId!==`${NS}birth:${birthHash}`||
     identity.rootAddId!==`${identity.storageRoot}/managed-add-${birthHash}`||
     identity.draftRoot!==`${identity.storageRoot}/managed-draft-note-${birthHash}`||
     identity.draftCreate!==`${identity.storageRoot}/managed-draft-create-${birthHash}`)return false;
  // Only compact internal prewrite maps without a caller-provided JSON-LD
  // context; the emitted context mapping remains a separate protocol gate.
  if(Object.hasOwn(note,'@context')||Object.hasOwn(activity,'@context'))return false;
  // Reject alternate expanded/aliased authority edges for this compact-only
  // planned birth contract, not ordinary ActivityPub processing.
  const as = 'https://www.w3.org/ns/activitystreams#';
  const ambiguous = (value: Json, names: string[]) => names.some(name =>
    Object.hasOwn(value,`as:${name}`) || Object.hasOwn(value,as+name));
  if (ambiguous(note,['type','attributedTo','context','contextHistory','inReplyTo']) ||
      ambiguous(activity,['type','actor','object','context']) ||
      ['@id','@type','https://w3id.org/fep/f228#contextHistory','https://w3id.org/fep/171b#contextHistory','https://w3id.org/fep/171b/contextHistory'].some(name => Object.hasOwn(note,name)) ||
      ['@id','@type'].some(name => Object.hasOwn(activity,name))) return false;
  return note.id === identity.root && note.type === 'Note' && reference(note.attributedTo) === identity.owner &&
    note.inReplyTo === undefined && reference(note.context) === identity.posts && reference(note.contextHistory) === identity.managedHistory &&
    activity.id === identity.create && activity.type === 'Create' && reference(activity.actor) === identity.owner &&
    reference(activity.object) === identity.root && reference(activity.context) === identity.managedHistory;
}
