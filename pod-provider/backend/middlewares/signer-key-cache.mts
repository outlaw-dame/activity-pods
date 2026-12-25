/**
 * Keeps the public keys of remote signers for a while, instead of fetching the signer's actor on every
 * signed request.
 *
 * SemApps' keys.getRemotePublicKeys fetches the signer's actor (and its key document) each time a signed
 * request comes in, so every delivery to a Pod costs an outgoing GET to the sender. Besides the waste, it
 * deadlocks with a server that delivers synchronously on a single worker: Castopod answers a Pod's Follow by
 * POSTing its Accept from inside the Follow's own request, the Pod then asks Castopod for its key, and
 * Castopod has no worker left to answer until the Pod's request times out. Mastodon, Akkoma and others keep
 * the keys of the actors they know for the same reason.
 *
 * Keys are kept per key document and key type, for a limited time, and only when the fetch returned at least
 * one key. A remote actor that the Pod fetches anyway (before following it, say) fills the cache with the
 * keys it carries, so its first delivery needs no fetch. A key the remote server rotated is found again: when
 * a signature fails to verify with kept keys, those keys are dropped and the signature is checked once more
 * with freshly fetched ones, so a kept key never refuses a valid request.
 *
 * Switched off with APDM_SIGNER_KEY_CACHE=false. APDM_SIGNER_KEY_CACHE_TTL_MS sets how long keys are kept
 * (default 30 minutes).
 */
interface ActionContext {
  params?: Record<string, unknown> | null;
  meta?: Record<string, unknown> | null;
}
type ActionHandler = (ctx: ActionContext) => unknown;

const KEYS_ACTION = 'keys.getRemotePublicKeys';
const VERIFY_ACTION = 'signature.verifyHttpSignature';
const ACTOR_ACTION = 'activitypub.actor.get';
const RSA_KEY_TYPE = 'https://www.w3.org/ns/auth/rsa#RSAKey';
const DEFAULT_TTL_MS = 30 * 60 * 1000;
const MAX_ENTRIES = 10000;

interface Entry {
  keys: unknown[];
  expires: number;
}

const enabled = () => process.env.APDM_SIGNER_KEY_CACHE !== 'false';
function ttl() {
  const value = Number(process.env.APDM_SIGNER_KEY_CACHE_TTL_MS);
  return Number.isFinite(value) && value > 0 ? value : DEFAULT_TTL_MS;
}

const cacheKey = (webId: string, keyType: unknown) => `${typeof keyType === 'string' ? keyType : ''}\u0000${webId}`;

/**
 * The keyId of a request's signature, if it has one: the keyId of a draft-cavage Signature (or
 * `Authorization: Signature`) header, or the keyid parameter of an RFC 9421 Signature-Input header.
 */
export function signatureKeyId(headers: unknown): string | null {
  if (!headers || typeof headers !== 'object') return null;
  const record = headers as Record<string, unknown>;
  const names = Object.keys(record);
  const signatureInput = names.find(name => name.toLowerCase() === 'signature-input');
  if (signatureInput) {
    const value = record[signatureInput];
    const match = typeof value === 'string' ? /;\s*keyid="([^"\\]+)"/u.exec(value) : null;
    return match?.[1] ?? null;
  }
  for (const name of names) {
    const lower = name.toLowerCase();
    if (lower !== 'signature' && lower !== 'authorization') continue;
    const value = record[name];
    if (typeof value !== 'string') continue;
    const match = /keyId="([^"]+)"/u.exec(value);
    if (match?.[1]) return match[1];
  }
  return null;
}

function keyDocumentOf(keyId: string) {
  return keyId.split('#')[0] ?? keyId;
}

/** The inline public keys of an actor document whose id is the URI it was fetched as. */
function inlineKeys(actor: unknown, actorUri: string): unknown[] {
  if (!actor || typeof actor !== 'object' || Array.isArray(actor)) return [];
  const record = actor as Record<string, unknown>;
  if ((record.id ?? record['@id']) !== actorUri) return [];
  const keys = ([] as unknown[]).concat(record.publicKey ?? [], record.assertionMethod ?? []);
  if (keys.length === 0) return [];
  // Only a document whose every key is inline with its PEM: a key named by its id alone is fetched as usual.
  const complete = keys.every(
    key =>
      !!key &&
      typeof key === 'object' &&
      typeof (key as Record<string, unknown>).publicKeyPem === 'string' &&
      typeof ((key as Record<string, unknown>).controller ?? (key as Record<string, unknown>).owner) === 'string'
  );
  return complete ? keys : [];
}

export function createSignerKeyCache({ now = () => Date.now() } = {}) {
  const entries = new Map<string, Entry>();

  const get = (webId: string, keyType: unknown) => {
    const key = cacheKey(webId, keyType);
    const entry = entries.get(key);
    if (!entry) return undefined;
    if (entry.expires <= now()) {
      entries.delete(key);
      return undefined;
    }
    return entry.keys;
  };

  const set = (webId: string, keyType: unknown, keys: unknown[]) => {
    const key = cacheKey(webId, keyType);
    entries.delete(key);
    entries.set(key, { keys, expires: now() + ttl() });
    while (entries.size > MAX_ENTRIES) {
      const oldest = entries.keys().next().value;
      if (oldest === undefined) break;
      entries.delete(oldest);
    }
  };

  const dropDocument = (webId: string) => {
    let dropped = false;
    for (const key of [...entries.keys()]) {
      if (key.endsWith(`\u0000${webId}`)) {
        entries.delete(key);
        dropped = true;
      }
    }
    return dropped;
  };

  return { get, set, dropDocument, size: () => entries.size };
}

export const SignerKeyCacheMiddleware = ({ cache = createSignerKeyCache() } = {}) => ({
  name: 'SignerKeyCacheMiddleware',
  localAction(next: ActionHandler, action: { name: string }) {
    if (action.name === KEYS_ACTION) {
      return async (ctx: ActionContext) => {
        const webId = ctx.params?.webId;
        if (!enabled() || typeof webId !== 'string') return next(ctx);
        const keyType = ctx.params?.keyType === undefined ? RSA_KEY_TYPE : ctx.params.keyType;
        const kept = cache.get(webId, keyType);
        if (kept) return kept;
        const keys = await next(ctx);
        if (Array.isArray(keys) && keys.length > 0) cache.set(webId, keyType, keys);
        return keys;
      };
    }
    if (action.name === VERIFY_ACTION) {
      return async (ctx: ActionContext) => {
        const result = (await next(ctx)) as { isValid?: boolean } | null | undefined;
        if (!enabled() || result?.isValid) return result;
        // A kept key that no longer verifies may have been rotated: check once more with fresh keys.
        const keyId = signatureKeyId(ctx.params?.headers);
        if (!keyId || !cache.dropDocument(keyDocumentOf(keyId))) return result;
        return next(ctx);
      };
    }
    if (action.name === ACTOR_ACTION) {
      return async (ctx: ActionContext) => {
        const actor = await next(ctx);
        const actorUri = ctx.params?.actorUri;
        if (enabled() && typeof actorUri === 'string' && /^https?:\/\//u.test(actorUri)) {
          const keys = inlineKeys(actor, actorUri);
          if (keys.length > 0 && cache.get(actorUri, RSA_KEY_TYPE) === undefined) {
            cache.set(actorUri, RSA_KEY_TYPE, keys);
          }
        }
        return actor;
      };
    }
    return next;
  }
});
