/**
 * Shared rules for the W3C SocialCG "MLS in ActivityPub" spec
 * (https://swicg.github.io/activitypub-e2ee/), the end-to-end encrypted direct
 * messages that Bonfire and Emissary implement.
 *
 * The server never sees what a message says: an MLS message is opaque bytes
 * (`content`, base64) that only the members' devices can read. What the server
 * does is keep two collections on each actor:
 *  - `keyPackages`: the public KeyPackages the actor's devices published, which
 *    others read to add the actor to a group. Public.
 *  - `messages`: every MLS activity the actor sent or received, newest first.
 *    Owner only.
 *
 * These helpers are pure (no Moleculer, no store) so they are tested alone.
 */
import { MLS_NS } from '../utils/mls-jsonld-terms.mts';

export const MLS_MESSAGE_TYPES = ['PrivateMessage', 'PublicMessage', 'Welcome', 'GroupInfo'] as const;
export const MLS_KEY_PACKAGE_TYPE = 'KeyPackage';
export const MLS_MEDIA_TYPE = 'message/mls';
export const MLS_ENCODING = 'base64';

/** A KeyPackage is a few hundred bytes; a message carries one user message or commit. */
export const MAX_KEY_PACKAGE_BYTES = 16 * 1024;
export const MAX_MESSAGE_BYTES = 1024 * 1024;

const AS_PUBLIC = new Set(['https://www.w3.org/ns/activitystreams#Public', 'as:Public', 'Public']);
const BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const SHORT_NAMES = new Set<string>([...MLS_MESSAGE_TYPES, MLS_KEY_PACKAGE_TYPE]);

type ApObject = Record<string, unknown>;

/** The values of `type` (or `@type`), always as a list. */
export function typesOf(value: unknown): string[] {
  if (!value || typeof value !== 'object') return [];
  const raw = (value as ApObject).type ?? (value as ApObject)['@type'];
  if (Array.isArray(raw)) return raw.filter((t): t is string => typeof t === 'string');
  return typeof raw === 'string' ? [raw] : [];
}

/**
 * The spec name of an MLS type ("PrivateMessage", "KeyPackage"...), whichever way the document spells it: the
 * short term, the mls: prefixed name or the full IRI. Null when none of its types is an MLS type.
 */
export function mlsTypeOf(value: unknown): string | null {
  for (const type of typesOf(value)) {
    let name = type;
    if (name.startsWith(MLS_NS)) name = name.slice(MLS_NS.length);
    else if (name.startsWith('mls:')) name = name.slice(4);
    if (SHORT_NAMES.has(name)) return name;
  }
  return null;
}

export function isMlsMessage(value: unknown): boolean {
  const type = mlsTypeOf(value);
  return type !== null && type !== MLS_KEY_PACKAGE_TYPE;
}

export function isKeyPackage(value: unknown): boolean {
  return mlsTypeOf(value) === MLS_KEY_PACKAGE_TYPE;
}

/** The URI of an object or a link to it. */
export function idOf(value: unknown): string | null {
  if (typeof value === 'string') return value || null;
  if (value && typeof value === 'object') {
    const id = (value as ApObject).id ?? (value as ApObject)['@id'];
    if (typeof id === 'string' && id) return id;
  }
  return null;
}

function listOf(value: unknown): unknown[] {
  if (value === undefined || value === null) return [];
  return Array.isArray(value) ? value : [value];
}

/** Every address on an activity (to, cc, bto, bcc, audience), as URIs. */
export function addressesOf(activity: unknown): string[] {
  if (!activity || typeof activity !== 'object') return [];
  const out: string[] = [];
  for (const key of ['to', 'cc', 'bto', 'bcc', 'audience']) {
    for (const entry of listOf((activity as ApObject)[key])) {
      const id = idOf(entry);
      if (id) out.push(id);
    }
  }
  return out;
}

/**
 * Whether `actorUri` is named directly among the activity's recipients. MLS messages must name every recipient
 * (the spec forbids addressing a collection such as followers), so a copy that reached an actor any other way is
 * not one of their messages.
 */
export function isAddressedTo(activity: unknown, actorUri: string): boolean {
  return addressesOf(activity).includes(actorUri);
}

export function isPublicAddress(uri: string): boolean {
  return AS_PUBLIC.has(uri);
}

/** Bytes that a base64 string decodes to, or -1 when it is not valid base64. */
export function base64Length(value: string): number {
  const compact = value.replace(/\s+/g, '');
  if (!compact || !BASE64_RE.test(compact)) return -1;
  const padding = compact.endsWith('==') ? 2 : compact.endsWith('=') ? 1 : 0;
  return (compact.length / 4) * 3 - padding;
}

export interface MlsCheck {
  ok: boolean;
  reason?: string;
}

/**
 * Checks what the server can check of an MLS object without reading it: the media type and encoding the spec
 * fixes, and that the content is base64 of a sane size. Nothing about the MLS bytes themselves.
 */
export function checkMlsObject(object: unknown): MlsCheck {
  const type = mlsTypeOf(object);
  if (!type) return { ok: false, reason: 'not an MLS object' };
  const o = object as ApObject;
  if (o.mediaType !== MLS_MEDIA_TYPE) return { ok: false, reason: `mediaType must be ${MLS_MEDIA_TYPE}` };
  if (o.encoding !== MLS_ENCODING) return { ok: false, reason: `encoding must be ${MLS_ENCODING}` };
  if (typeof o.content !== 'string') return { ok: false, reason: 'content must be a base64 string' };
  const bytes = base64Length(o.content);
  if (bytes <= 0) return { ok: false, reason: 'content must be non-empty base64' };
  const max = type === MLS_KEY_PACKAGE_TYPE ? MAX_KEY_PACKAGE_BYTES : MAX_MESSAGE_BYTES;
  if (bytes > max) return { ok: false, reason: `content is larger than ${max} bytes` };
  if (type === MLS_KEY_PACKAGE_TYPE && (typeof o.ciphersuite !== 'string' || !o.ciphersuite.trim())) {
    return { ok: false, reason: 'a KeyPackage needs its ciphersuite' };
  }
  return { ok: true };
}

/** The `to` of an activity or object, as a set of URIs. */
function toSet(value: unknown): Set<string> {
  const out = new Set<string>();
  if (!value || typeof value !== 'object') return out;
  for (const entry of listOf((value as ApObject).to)) {
    const id = idOf(entry);
    if (id) out.add(id);
  }
  return out;
}

/**
 * Checks the addressing of an MLS message the actor is sending: only actors, named one by one in `to`. The public
 * address and the sender's own followers collection are refused; other collections cannot be told apart from
 * actors without a fetch, so the client's own check (the spec's MUST NOT) covers them.
 *
 * cc, bto, bcc and audience are refused, so every recipient is in plain view, none hidden; and the Create and its
 * object must name the same people, so what is delivered and what the message says it is for never differ.
 */
export function checkMlsMessageAddressing(activity: unknown, actor?: ApObject | null): MlsCheck {
  if (activity && typeof activity === 'object') {
    const candidates = [activity as ApObject, (activity as ApObject).object as ApObject | undefined];
    for (const node of candidates) {
      if (!node || typeof node !== 'object') continue;
      for (const key of ['cc', 'bto', 'bcc', 'audience']) {
        if (listOf(node[key]).length > 0) {
          return { ok: false, reason: `an MLS message names its recipients in to only, not ${key}` };
        }
      }
    }
    const object = (activity as ApObject).object;
    if (object && typeof object === 'object' && (object as ApObject).to !== undefined) {
      const outer = toSet(activity);
      const inner = toSet(object);
      if (outer.size !== inner.size || [...outer].some(uri => !inner.has(uri))) {
        return { ok: false, reason: 'the Create and its MLS object must name the same recipients' };
      }
    }
  }
  const addresses = addressesOf(activity);
  if (addresses.length === 0) return { ok: false, reason: 'an MLS message must name its recipients' };
  const followers = idOf(actor?.followers);
  const following = idOf(actor?.following);
  for (const address of addresses) {
    if (isPublicAddress(address)) return { ok: false, reason: 'an MLS message cannot be public' };
    if (address === followers || address === following) {
      return { ok: false, reason: 'an MLS message must name actors, not a collection' };
    }
  }
  return { ok: true };
}
