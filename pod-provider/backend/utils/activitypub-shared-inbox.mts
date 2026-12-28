// Who on this provider an activity sent to the shared inbox is for.
//
// A server that sees `endpoints.sharedInbox` on our actors sends an activity once per provider instead
// of once per Pod. The provider then works out, once, which Pods it is for, and each of those Pods still
// gets its own write (apdm.inbound-batch.deliver). An activity is for:
//   - every local actor it addresses (to, cc, audience, on the activity or on the object it carries);
//   - every local follower of the sender, when it addresses the sender's followers collection, or when
//     it is the sender's own Update, Delete or Move of itself (Mastodon sends those to Public only);
//   - the local actor a Follow, Block, Undo or similar is about, and the owner of a local post a Like,
//     Announce or reply is about, when the activity names it.
// A public post addressed to no local actor and sent by someone no local Pod follows is for nobody.

type JsonObject = Record<string, unknown>;

const AS_PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';
const PUBLIC_ALIASES = new Set([AS_PUBLIC, 'as:Public', 'Public']);
const ADDRESSING_KEYS = ['to', 'cc', 'audience'];
const ACTOR_SELF_TYPES = new Set(['Update', 'Delete', 'Move']);

export const SHARED_INBOX_ENV = 'APDM_SHARED_INBOX';

export function isSharedInboxEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  const raw = String(env[SHARED_INBOX_ENV] ?? '')
    .trim()
    .toLowerCase();
  return !['0', 'false', 'off', 'no'].includes(raw);
}

export const SHARED_INBOX_URL_ENV = 'APDM_SHARED_INBOX_URL';

/**
 * Where the provider's actors say their shared inbox is, when it is not the Pod's own `/inbox`: the
 * federation sidecar's `/sharedInbox`, which verifies each delivery once and passes it to this provider's
 * shared inbox over the internal bridge, so each Pod still gets its own write. Unset, empty or not a clean
 * https URL (http only for loopback) whose path ends in /inbox or /sharedInbox: the Pod's own `/inbox`.
 */
export function sharedInboxUrlOverride(env: NodeJS.ProcessEnv = process.env): string | null {
  const raw = String(env[SHARED_INBOX_URL_ENV] ?? '').trim();
  if (!raw) return null;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) return null;
  if (url.username || url.password || url.search || url.hash) return null;
  if (!/\/(inbox|sharedInbox)$/.test(url.pathname)) return null;
  return url.toString();
}

function isPlainObject(value: unknown): value is JsonObject {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

/** The id of a value that is an id or an object with one. */
export function idOf(value: unknown): string | null {
  if (typeof value === 'string' && value.length > 0) return value;
  if (isPlainObject(value) && typeof value.id === 'string' && value.id.length > 0) return value.id;
  return null;
}

function addressesOf(node: unknown): string[] {
  if (!isPlainObject(node)) return [];
  const out: string[] = [];
  for (const key of ADDRESSING_KEYS) {
    const value = node[key];
    for (const entry of Array.isArray(value) ? value : [value]) {
      const id = idOf(entry);
      if (id && !PUBLIC_ALIASES.has(id)) out.push(id);
    }
  }
  return out;
}

function sameOrigin(uri: string, origin: string): boolean {
  try {
    return new URL(uri).origin === origin;
  } catch {
    return false;
  }
}

/** The actor that owns a local resource: the provider origin and the resource's first path segment. */
export function localOwnerOf(uri: string, origin: string): string | null {
  try {
    const url = new URL(uri);
    if (url.origin !== origin) return null;
    const first = url.pathname.split('/').filter(Boolean)[0];
    return first ? `${origin}/${first}` : null;
  } catch {
    return null;
  }
}

export interface SharedInboxPlan {
  /** Local URIs the activity names that may be actors (their inboxes still have to be looked up). */
  candidateActors: string[];
  /** True when the sender's local followers are recipients too. */
  includeSenderFollowers: boolean;
}

/**
 * What the activity itself says about its recipients, before any lookup. `senderFollowers` is the
 * followers collection the sender's actor document names, if it could be read.
 */
export function planSharedInboxRecipients(
  activity: JsonObject,
  senderUri: string,
  senderFollowers: string | null,
  origin: string
): SharedInboxPlan {
  const object = activity.object;
  const addressed = [...addressesOf(activity), ...addressesOf(object)];
  const candidates = new Set<string>();

  for (const uri of addressed) {
    if (sameOrigin(uri, origin)) {
      const owner = localOwnerOf(uri, origin);
      if (owner) candidates.add(owner);
    }
  }

  // What the activity is about: a local actor (Follow, Block, Undo of those) or a local post (Like,
  // Announce, a reply's inReplyTo). Its owner hears about it, as a personal-inbox delivery would tell it.
  const about = [idOf(object), isPlainObject(object) ? idOf(object.object) : null];
  if (isPlainObject(object)) about.push(idOf(object.inReplyTo));
  for (const uri of about) {
    if (!uri) continue;
    const owner = localOwnerOf(uri, origin);
    if (owner) candidates.add(owner);
  }

  const followersAddressed =
    (senderFollowers !== null && addressed.includes(senderFollowers)) || addressed.includes(`${senderUri}/followers`);
  const type = typeof activity.type === 'string' ? activity.type : '';
  const aboutSelf = ACTOR_SELF_TYPES.has(type) && idOf(object) === senderUri;
  // Mastodon addresses the Delete of a post to the public only, and sends it to each follower's server:
  // without this, a post its author deleted stayed in the Pods that follow them. Only a Delete of an
  // object on the sender's own server counts (no one can delete someone else's post).
  const objectId = idOf(object);
  const deletesOwnObject =
    type === 'Delete' && objectId !== null && objectId !== senderUri && sameOrigin(objectId, new URL(senderUri).origin);

  return {
    candidateActors: [...candidates],
    includeSenderFollowers: followersAddressed || aboutSelf || deletesOwnObject
  };
}

/**
 * What a refused delivery's signature looked like, for the log: never the signature itself, the body or
 * any header value but the public key id's host, the algorithm and which headers were signed.
 */
export function describeSignature(headers: Record<string, string | undefined>, activity: JsonObject) {
  const get = (name: string) => {
    const found = Object.keys(headers || {}).find(key => key.toLowerCase() === name);
    return found ? headers[found] : undefined;
  };
  const signatureInput = get('signature-input') || '';
  const rfc9421 = Boolean(signatureInput);
  const cavage = rfc9421 ? '' : get('signature') || '';
  const param = (name: string) =>
    rfc9421
      ? (new RegExp(`;\\s*${name.toLowerCase()}="([^"]*)"`, 'u').exec(signatureInput)?.[1] ?? null)
      : (new RegExp(`${name}="([^"]*)"`, 'u').exec(cavage)?.[1] ?? null);
  const hostOf = (value: unknown) => {
    try {
      return typeof value === 'string' ? new URL(value).host : null;
    } catch {
      return null;
    }
  };
  const algorithm = rfc9421 ? param('alg') : param('algorithm');
  // RFC 9421 lists its signed components as an inner list: ("@method" "@target-uri" "content-digest").
  const signedHeaders = rfc9421
    ? (/=\(([^)]*)\)/u.exec(signatureInput)?.[1]?.replace(/"/gu, '') ?? null)
    : param('headers');
  return {
    scheme: rfc9421 ? 'rfc9421' : cavage ? 'cavage' : 'none',
    keyIdHost: hostOf(param('keyId')),
    senderHost: hostOf(idOf(activity.actor)),
    activityType: typeof activity.type === 'string' ? activity.type : null,
    algorithm: algorithm && /^[\w-]{1,40}$/u.test(algorithm) ? algorithm : null,
    signedHeaders: signedHeaders && /^[\w()@ -]{1,200}$/u.test(signedHeaders) ? signedHeaders : null,
    hasDigest: Boolean(get('digest')),
    hasContentDigest: Boolean(get('content-digest')),
    forwardedHost: Boolean(get('x-forwarded-host'))
  };
}
