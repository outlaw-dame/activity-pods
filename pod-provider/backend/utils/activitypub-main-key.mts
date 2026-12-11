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
