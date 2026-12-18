/**
 * The activities a device posts to its outbox for end-to-end encrypted DMs, in the shapes of the "MLS in
 * ActivityPub" spec, and the plaintext that travels inside an MLS application message.
 *
 * - A KeyPackage is published with Create, addressed to the public (anyone may start a conversation with this
 *   device), and withdrawn with Delete once a Welcome used it. The Pod adds a created KeyPackage to the actor's
 *   keyPackages collection by itself; keyPackageAdd and keyPackageRemove are the spec's explicit forms.
 * - An MLS message is a Create addressed to the member actors one by one: never the public, never a collection.
 * - The plaintext is an ActivityStreams object or activity, serialised as JSON. Its id is a urn:uuid, not an
 *   https URL: it lives only inside the conversation and must never be confused with a fetchable object.
 */
import type { MLSMessage } from 'ts-mls';
import { AS_CONTEXT, AS_PUBLIC, MLS_CONTEXT, idOf, isHttpsUri, toApObject, typesOf } from './codec.ts';
import type { ApObject } from './codec.ts';

export const MLS_ACTIVITY_CONTEXT = [AS_CONTEXT, MLS_CONTEXT];
export const MAX_PLAINTEXT_BYTES = 256 * 1024;

/** The plaintext types the spec lists for application messages. */
export const PLAINTEXT_TYPES = new Set([
  'Note',
  'Article',
  'Image',
  'Audio',
  'Video',
  'Create',
  'Update',
  'Delete',
  'Like',
  'Announce',
  'Undo',
  'Read',
  'Listen',
  'View',
  'IntransitiveActivity'
]);

export interface Generator {
  type?: string;
  name: string;
  id?: string;
}

export class MlsActivityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'MlsActivityError';
  }
}

export function keyPackageCreate(
  actor: string,
  keyPackage: MLSMessage,
  options: { ciphersuite: string; generator?: Generator }
): ApObject {
  if (!isHttpsUri(actor)) throw new MlsActivityError('actor must be an https URI');
  const extra: ApObject = { attributedTo: actor, ciphersuite: options.ciphersuite };
  if (options.generator) extra.generator = { type: 'Application', ...options.generator };
  return {
    '@context': MLS_ACTIVITY_CONTEXT,
    type: 'Create',
    actor,
    to: [AS_PUBLIC],
    object: toApObject(keyPackage, extra)
  };
}

export function keyPackageAdd(actor: string, keyPackageUri: string, keyPackagesUri: string): ApObject {
  return {
    '@context': MLS_ACTIVITY_CONTEXT,
    type: 'Add',
    actor,
    to: [AS_PUBLIC],
    object: keyPackageUri,
    target: keyPackagesUri
  };
}

export function keyPackageRemove(actor: string, keyPackageUri: string, keyPackagesUri: string): ApObject {
  return {
    '@context': MLS_ACTIVITY_CONTEXT,
    type: 'Remove',
    actor,
    to: [AS_PUBLIC],
    object: keyPackageUri,
    target: keyPackagesUri
  };
}

export function keyPackageDelete(actor: string, keyPackageUri: string): ApObject {
  return { '@context': MLS_ACTIVITY_CONTEXT, type: 'Delete', actor, to: [AS_PUBLIC], object: keyPackageUri };
}

/**
 * The recipients of an MLS message: each member actor once, never the sender (the Pod keeps a copy of what it
 * sends in the sender's own messages collection, which the sender's other devices read). A conversation that holds
 * only the sender's own devices is addressed to the sender, since an activity must name someone.
 */
export function recipientsOf(actor: string, members: Iterable<string>): string[] {
  const out = new Set<string>();
  for (const member of members) {
    if (member === AS_PUBLIC || member === 'as:Public' || member === 'Public') {
      throw new MlsActivityError('an MLS message is never public');
    }
    if (!isHttpsUri(member)) throw new MlsActivityError(`recipient ${member} is not an https actor URI`);
    if (member !== actor) out.add(member);
  }
  return out.size ? [...out] : [actor];
}

export function mlsMessageCreate(
  actor: string,
  message: MLSMessage,
  members: Iterable<string>,
  options: { conversation?: string; topology?: string } = {}
): ApObject {
  if (!isHttpsUri(actor)) throw new MlsActivityError('actor must be an https URI');
  const to = recipientsOf(actor, members);
  const extra: ApObject = { attributedTo: actor, to };
  if (options.conversation) extra.conversation = options.conversation;
  if (options.topology) extra.topology = options.topology;
  return { '@context': MLS_ACTIVITY_CONTEXT, type: 'Create', actor, to, object: toApObject(message, extra) };
}

function newUrn(): string {
  return `urn:uuid:${globalThis.crypto.randomUUID()}`;
}

function checkPlaintextIds(value: unknown, depth = 0): void {
  if (depth > 4 || !value || typeof value !== 'object') return;
  const o = value as ApObject;
  if (typeof o.id === 'string' && /^https?:/i.test(o.id)) {
    throw new MlsActivityError('a plaintext id must not be a web URL');
  }
  if (o.object && typeof o.object === 'object') checkPlaintextIds(o.object, depth + 1);
}

/**
 * The plaintext of an application message. Adds a urn:uuid id (and the object's) when missing, sets the actor,
 * drops any addressing, and refuses types the spec does not list, web URLs as ids, and an actor other than the
 * sender.
 */
/** Addressing properties: in a conversation the members are the audience, so plaintext carries none of these. */
export const ADDRESSING_KEYS = ['to', 'cc', 'bto', 'bcc', 'audience'] as const;

function withoutAddressing(value: ApObject, depth = 0): ApObject {
  const out: ApObject = { ...value };
  for (const key of ADDRESSING_KEYS) delete out[key];
  if (depth < 4 && out.object && typeof out.object === 'object' && !Array.isArray(out.object)) {
    out.object = withoutAddressing(out.object as ApObject, depth + 1);
  }
  return out;
}

export function encodePlaintext(actor: string, activity: ApObject): Uint8Array {
  const type = typesOf(activity).find(t => PLAINTEXT_TYPES.has(t));
  if (!type) throw new MlsActivityError('plaintext type is not one the spec lists');
  // to/cc/bto/bcc/audience are dropped: who receives it is the conversation, never what the content says.
  const out: ApObject = { '@context': AS_CONTEXT, ...withoutAddressing(activity) };
  if (out.id === undefined) out.id = newUrn();
  const isActivity = !['Note', 'Article', 'Image', 'Audio', 'Video'].includes(type);
  const owner = isActivity ? 'actor' : 'attributedTo';
  if (out[owner] !== undefined && idOf(out[owner]) !== actor) throw new MlsActivityError(`${owner} is not the sender`);
  out[owner] = actor;
  if (isActivity && out.object && typeof out.object === 'object' && (out.object as ApObject).id === undefined) {
    out.object = { ...(out.object as ApObject), id: newUrn() };
  }
  checkPlaintextIds(out);
  const bytes = new TextEncoder().encode(JSON.stringify(out));
  if (bytes.length > MAX_PLAINTEXT_BYTES) throw new MlsActivityError('plaintext is too large');
  return bytes;
}

/**
 * The plaintext a member sent, checked: JSON, a listed type, no web URL ids, and actor (or attributedTo) equal to
 * the sender that MLS authenticated. Anything else is refused, so one member cannot speak as another.
 */
export function decodePlaintext(sender: string, bytes: Uint8Array): ApObject {
  if (bytes.length > MAX_PLAINTEXT_BYTES) throw new MlsActivityError('plaintext is too large');
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    throw new MlsActivityError('plaintext is not JSON');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed))
    throw new MlsActivityError('plaintext is not an object');
  const activity = parsed as ApObject;
  const type = typesOf(activity).find(t => PLAINTEXT_TYPES.has(t));
  if (!type) throw new MlsActivityError('plaintext type is not one the spec lists');
  checkPlaintextIds(activity);
  for (const key of ['actor', 'attributedTo']) {
    if (activity[key] !== undefined && idOf(activity[key]) !== sender)
      throw new MlsActivityError(`${key} is not the sender`);
  }
  // A sender's own to/cc must not make the app show an audience other than the conversation's members.
  return withoutAddressing(activity);
}
