/**
 * Mastodon-style actor key presentation.
 *
 * SemApps keeps each Pod's RSA public key as its own resource (`…/keys/main`)
 * and links it from the WebID as `sec:publicKey`. Mastodon, and every server
 * that copied it, publishes the key inside the actor document under
 * `<actor>#main-key` and signs with that keyId. Some servers only understand
 * that form: Bonfire turns a keyId into an actor address by dropping the
 * fragment (or a `/main-key` or `/publickey` suffix) and never follows a key
 * document's `owner`, so it rejected every signature made with `…/keys/main`.
 *
 * The Pod therefore presents its one attached RSA key to remote servers as
 * `<actor>#main-key` (same PEM, same owner), and the signer uses that keyId.
 * The `…/keys/main` resource stays as SemApps' own record of the key.
 */
import { orderAttachments } from './actor-attachment-order.mts';
import { presentProfileFields, presentProfileUrl } from './actor-profile-fields.mts';
import { isSharedInboxEnabled, sharedInboxUrlOverride } from './activitypub-shared-inbox.mts';

type JsonRecord = Record<string, unknown>;

export const MAIN_KEY_FRAGMENT = 'main-key';

const ACTOR_TYPES = new Set([
  'Person',
  'Service',
  'Application',
  'Group',
  'Organization',
  'as:Person',
  'as:Service',
  'as:Application',
  'as:Group',
  'as:Organization',
  'https://www.w3.org/ns/activitystreams#Person',
  'https://www.w3.org/ns/activitystreams#Service',
  'https://www.w3.org/ns/activitystreams#Application',
  'https://www.w3.org/ns/activitystreams#Group',
  'https://www.w3.org/ns/activitystreams#Organization'
]);

const asArray = (value: unknown): unknown[] => (value == null ? [] : Array.isArray(value) ? value : [value]);

const idOf = (value: unknown): string | null => {
  if (typeof value === 'string') return value;
  if (value && typeof value === 'object') {
    const record = value as JsonRecord;
    const id = record.id ?? record['@id'];
    return typeof id === 'string' ? id : null;
  }
  return null;
};

const isHttpUrlWithoutFragment = (value: string): boolean => {
  try {
    const url = new URL(value);
    return (url.protocol === 'https:' || url.protocol === 'http:') && url.hash === '' && !url.username && !url.password;
  } catch {
    return false;
  }
};

/** The keyId a Pod signs with: `<actor>#main-key`. Null for anything but a plain http(s) actor URI. */
export const mainKeyIdFor = (actorUri: unknown): string | null => {
  if (typeof actorUri !== 'string' || !isHttpUrlWithoutFragment(actorUri)) return null;
  return `${actorUri}#${MAIN_KEY_FRAGMENT}`;
};

/**
 * Present an actor document the Mastodon way. Applies only to an actor whose
 * `publicKey` holds exactly one embedded key with a PEM, owned by the actor
 * itself (as SemApps dereferences it); anything else is returned unchanged.
 */
export function presentMainKey<T>(actor: T): T {
  if (!actor || typeof actor !== 'object' || Array.isArray(actor)) return actor;
  const record = actor as unknown as JsonRecord;
  const types = asArray(record.type ?? record['@type']);
  if (!types.some(type => typeof type === 'string' && ACTOR_TYPES.has(type))) return actor;

  const actorUri = idOf(record);
  const mainKeyId = mainKeyIdFor(actorUri);
  if (!actorUri || !mainKeyId) return actor;

  const keys = asArray(record.publicKey);
  if (keys.length !== 1) return actor;
  const [key] = keys;
  if (!key || typeof key !== 'object' || Array.isArray(key)) return actor;
  const keyRecord = key as JsonRecord;
  if (typeof keyRecord.publicKeyPem !== 'string' || keyRecord.publicKeyPem.length === 0) return actor;
  if (idOf(keyRecord.owner) !== actorUri) return actor;
  if (idOf(keyRecord) === mainKeyId) return actor;

  const presentedKey: JsonRecord = { ...keyRecord, id: mainKeyId, owner: actorUri };
  delete presentedKey['@id'];
  return { ...record, publicKey: presentedKey } as unknown as T;
}

const SECURITY_CONTEXT = 'https://w3id.org/security/v1';
// The security context above does not know the Multikey type, and neither does the Pod's own context.
const MULTIKEY_TERM = { Multikey: 'https://w3id.org/security#Multikey' };
const MULTIKEY_TYPES = new Set(['Multikey', 'sec:Multikey', 'https://w3id.org/security#Multikey']);
const AS_PREFIXES = ['https://www.w3.org/ns/activitystreams#', 'as:'];
const shortActorType = (type: unknown): string | null => {
  if (typeof type !== 'string' || !ACTOR_TYPES.has(type)) return null;
  const prefix = AS_PREFIXES.find(candidate => type.startsWith(candidate));
  return prefix ? type.slice(prefix.length) : type;
};

/**
 * The actor's Ed25519 keys as FEP-521a asks: always a list, each key with the one type `Multikey`. SemApps gives a
 * single key as a bare object typed `["urn:ed25519-key", "sec:Multikey", "sec:VerificationMethod"]`; Mitra refuses
 * the whole actor over that, and with it every activity the actor signs. Null when there is nothing to change: no
 * keys, or an entry that is only a link or some other kind of key (those are left as they are).
 */
function presentAssertionKeys(value: unknown): unknown[] | null {
  let changed = value != null && !Array.isArray(value);
  const keys = asArray(value).map(key => {
    if (!key || typeof key !== 'object') return key;
    const { '@type': ldType, type = ldType, ...rest } = key as JsonRecord;
    if (type === 'Multikey' && ldType === undefined) return key;
    if (!asArray(type).some(one => typeof one === 'string' && MULTIKEY_TYPES.has(one))) return key;
    changed = true;
    const { id, ...others } = rest;
    return { ...(id === undefined ? {} : { id }), type: 'Multikey', ...others };
  });
  return changed ? keys : null;
}

/**
 * Present an actor document as plain ActivityStreams JSON, for an
 * `application/activity+json` read. SemApps types a Pod's actor
 * `["Person", "foaf:Person"]`, and many servers (Akkoma among them) only
 * recognise an actor whose `type` is one ActivityStreams actor type string;
 * they also look for the `publicKey` terms in the security context. So the
 * one ActivityStreams actor type stands alone, the security context is
 * listed, and the Ed25519 keys take their FEP-521a form. JSON-LD and Turtle reads (Solid clients) keep the full document.
 */
export function presentActivityStreamsActor<T>(actor: T): T {
  if (!actor || typeof actor !== 'object' || Array.isArray(actor)) return actor;
  const record = actor as unknown as JsonRecord;
  const typeKey = record.type !== undefined ? 'type' : '@type';
  const actorTypes = [
    ...new Set(
      asArray(record[typeKey])
        .map(shortActorType)
        .filter((t): t is string => t !== null)
    )
  ];
  if (actorTypes.length !== 1) return actor;

  let changed = false;
  const presented: JsonRecord = { ...record };
  if (presented[typeKey] !== actorTypes[0]) {
    presented[typeKey] = actorTypes[0];
    changed = true;
  }
  if (record['@context'] !== undefined) {
    const contexts = asArray(record['@context']);
    if (!contexts.includes(SECURITY_CONTEXT)) {
      presented['@context'] = [...contexts, SECURITY_CONTEXT];
      changed = true;
    }
  }
  const assertionKeys = presentAssertionKeys(record.assertionMethod);
  if (assertionKeys) {
    presented.assertionMethod = assertionKeys;
    changed = true;
    if (
      presented['@context'] !== undefined &&
      assertionKeys.some(key => (key as JsonRecord | null)?.type === 'Multikey')
    ) {
      presented['@context'] = [...asArray(presented['@context']), MULTIKEY_TERM];
    }
  }
  const sharedInbox = sharedInboxFor(record);
  if (sharedInbox) {
    const endpoints =
      record.endpoints && typeof record.endpoints === 'object' && !Array.isArray(record.endpoints)
        ? (record.endpoints as JsonRecord)
        : {};
    if (endpoints.sharedInbox === undefined) {
      presented.endpoints = { ...endpoints, sharedInbox };
      changed = true;
    }
  }
  return presentProfileFields(presentProfileUrl(orderAttachments(changed ? (presented as unknown as T) : actor)));
}

/**
 * The provider's shared inbox (services/activitypub-shared-inbox.service.mts), for one of the provider's
 * own actors whose inbox is on the provider: other servers then send an activity once per provider, not
 * once per Pod. APDM_SHARED_INBOX_URL points it at the federation sidecar's /sharedInbox instead, which
 * verifies the delivery once and hands it to this provider's shared inbox. APDM_SHARED_INBOX=false stops
 * advertising it.
 */
function sharedInboxFor(record: JsonRecord): string | null {
  if (!isSharedInboxEnabled()) return null;
  let origin: string;
  try {
    origin = new URL(String(process.env.SEMAPPS_HOME_URL || '')).origin;
  } catch {
    return null;
  }
  const id = typeof record.id === 'string' ? record.id : typeof record['@id'] === 'string' ? record['@id'] : null;
  const inbox = record.inbox;
  if (!id || typeof inbox !== 'string') return null;
  try {
    if (new URL(id).origin !== origin || new URL(inbox).origin !== origin) return null;
  } catch {
    return null;
  }
  return sharedInboxUrlOverride() ?? `${origin}/inbox`;
}
