import { createRequire } from 'node:module';
import { hasActorType } from '../utils/actor-metadata.mts';
import { numberAttachments, orderAttachments } from '../utils/actor-attachment-order.mts';
import { profileDocumentOf, withoutPresentedProfile } from '../utils/actor-profile-fields.mts';
import { mainKeyIdFor, presentActivityStreamsActor, presentMainKey } from '../utils/activitypub-main-key.mts';

interface RdfDataModel {
  namedNode(value: string): unknown;
  quad(subject: unknown, predicate: unknown, object: unknown): unknown;
}
// @rdfjs/data-model is read with require(): under Jest, an .mts file's default import of an ES module package
// gets the whole module instead of its default export.
const require = createRequire(import.meta.url);
const dataModel = (require('@rdfjs/data-model').default || require('@rdfjs/data-model')) as RdfDataModel;

type ActionHandler = (ctx: unknown) => unknown;

// An ActivityPub server asks for application/activity+json, or for JSON-LD with the ActivityStreams profile.
const ACTIVITY_STREAMS_ACCEPT =
  /application\/activity\+json|profile\s*=\s*"?https:\/\/www\.w3\.org\/ns\/activitystreams/iu;

// SemApps' negotiateAccept rewrites meta.headers.accept to application/ld+json for any JSON flavour, so the
// request's own Accept is read from meta.originalHeaders (kept by parseHeader).
export const wantsActivityStreams = (ctx: unknown): boolean => {
  const meta = (ctx as { meta?: { originalHeaders?: { accept?: unknown }; headers?: { accept?: unknown } } } | null)
    ?.meta;
  const accept = meta?.originalHeaders?.accept ?? meta?.headers?.accept;
  return typeof accept === 'string' && ACTIVITY_STREAMS_ACCEPT.test(accept);
};

export const varyOnAccept = (ctx: unknown): void => {
  const meta = (ctx as { meta?: Record<string, unknown> } | null)?.meta;
  if (!meta || typeof meta !== 'object') return;
  const headers = (
    meta.$responseHeaders && typeof meta.$responseHeaders === 'object' ? meta.$responseHeaders : {}
  ) as Record<string, unknown>;
  const existingKey = Object.keys(headers).find(key => key.toLowerCase() === 'vary') ?? 'Vary';
  const existing = typeof headers[existingKey] === 'string' ? (headers[existingKey] as string) : '';
  const values = existing
    .split(',')
    .map(value => value.trim())
    .filter(Boolean);
  if (values.includes('*') || values.some(value => value.toLowerCase() === 'accept')) return;
  meta.$responseHeaders = { ...headers, [existingKey]: [...values, 'Accept'].join(', ') };
};

const presentResult = (result: unknown, activityStreams: boolean): unknown => {
  if (typeof result === 'string') {
    const trimmed = result.trimStart();
    if (!trimmed.startsWith('{')) return result;
    let parsed: unknown;
    try {
      parsed = JSON.parse(result);
    } catch {
      return result;
    }
    // A JSON string is itself an application/activity+json read.
    const presented = presentActivityStreamsActor(presentMainKey(parsed));
    return presented === parsed ? result : JSON.stringify(presented);
  }
  if (!result || typeof result !== 'object' || Buffer.isBuffer(result)) return result;
  const presented = orderAttachments(presentMainKey(result));
  return activityStreams ? presentActivityStreamsActor(presented) : presented;
};

const RSA_KEY_TYPE = 'https://www.w3.org/ns/auth/rsa#RSAKey';
const SEC_PUBLIC_KEY = 'https://w3id.org/security#publicKey';
const PUBLIC_KEY_TERMS = ['publicKey', 'sec:publicKey', 'https://w3id.org/security#publicKey'];

type JsonRecord = Record<string, unknown>;
interface WriteContext {
  params?: { resource?: unknown; body?: unknown; webId?: unknown } | null;
  meta?: Record<string, unknown> | null;
  call(action: string, params: Record<string, unknown>, opts?: object): Promise<unknown>;
}
interface Logger {
  warn?: (message: string, meta?: Record<string, unknown>) => void;
}

const asArray = (value: unknown): unknown[] => (value == null ? [] : Array.isArray(value) ? value : [value]);
const idOf = (value: unknown): string | null => {
  if (typeof value === 'string') return value;
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    const id = (value as JsonRecord).id ?? (value as JsonRecord)['@id'];
    return typeof id === 'string' ? id : null;
  }
  return null;
};

/**
 * The key references SemApps keeps for an actor: what its stored WebID names, or, when that only names the
 * presented `<actor>#main-key` (a document saved before this guard existed), the public key each of the actor's
 * RSA key pairs points to with rdfs:seeAlso.
 */
async function storedKeyRefs(ctx: WriteContext, actorUri: string, mainKeyId: string): Promise<string[]> {
  const stored = (await ctx.call('ldp.resource.get', {
    resourceUri: actorUri,
    accept: 'application/ld+json',
    webId: 'system'
  })) as JsonRecord | null;
  const fromStore = PUBLIC_KEY_TERMS.flatMap(term => asArray(stored?.[term]).map(idOf)).filter(
    (id): id is string => !!id && id !== mainKeyId
  );
  if (fromStore.length > 0) return [...new Set(fromStore)];
  const keyPairs = asArray(await ctx.call('keys.getByType', { keyType: RSA_KEY_TYPE, webId: actorUri }));
  const fromKeys = keyPairs
    .flatMap(pair => asArray((pair as JsonRecord | null)?.['rdfs:seeAlso']).map(idOf))
    .filter((id): id is string => !!id && id !== mainKeyId);
  return [...new Set(fromKeys)];
}

/**
 * Puts back the stored key reference when a written actor document names the presented `<actor>#main-key`.
 * Returns the document unchanged when it does not.
 */
async function restoreKeyRefs(ctx: WriteContext, resource: JsonRecord): Promise<JsonRecord> {
  const actorUri = idOf(resource);
  const mainKeyId = mainKeyIdFor(actorUri);
  if (!actorUri || !mainKeyId) return resource;
  const terms = PUBLIC_KEY_TERMS.filter(term => asArray(resource[term]).some(key => idOf(key) === mainKeyId));
  if (terms.length === 0) return resource;

  const refs = await storedKeyRefs(ctx, actorUri, mainKeyId);
  const restored: JsonRecord = { ...resource };
  for (const term of terms) {
    const kept = asArray(resource[term]).filter(key => idOf(key) !== mainKeyId);
    // A node reference, so the value stays an IRI whatever context (or none) the client sent.
    const value = [...kept, ...refs.filter(ref => !kept.some(key => idOf(key) === ref)).map(ref => ({ '@id': ref }))];
    if (value.length === 0) delete restored[term];
    else restored[term] = value.length === 1 ? value[0] : value;
  }
  return restored;
}

/** A written profile without what is only shown to other servers, its links and facts numbered for the store. */
async function asStored(ctx: WriteContext, written: JsonRecord): Promise<JsonRecord> {
  if (!hasActorType(written)) return written;
  let own = withoutPresentedProfile(written);
  const actorUri = idOf(own);
  if (actorUri && own.url !== undefined && idOf(own.url) === actorUri) {
    const stored = (await ctx.call('ldp.resource.get', {
      resourceUri: actorUri,
      accept: 'application/ld+json',
      webId: 'system'
    })) as JsonRecord | null;
    const url = idOf(stored?.url);
    if (url?.startsWith(`${actorUri}/`)) own = { ...own, url };
  }
  return numberAttachments(own);
}

/**
 * Repairs a stored WebID that names the presented `<actor>#main-key` (saved by a profile page before the write
 * guard existed): swaps that triple for the actor's real key references. Returns true when it changed the store.
 */
async function repairStoredWebId(ctx: WriteContext, webIdDoc: JsonRecord): Promise<JsonRecord | null> {
  const actorUri = idOf(webIdDoc);
  const mainKeyId = mainKeyIdFor(actorUri);
  if (!actorUri || !mainKeyId) return null;
  const terms = PUBLIC_KEY_TERMS.filter(term => asArray(webIdDoc[term]).some(key => idOf(key) === mainKeyId));
  if (terms.length === 0) return null;
  const refs = await storedKeyRefs(ctx, actorUri, mainKeyId);
  if (refs.length === 0) return null;
  const actor = dataModel.namedNode(actorUri);
  const predicate = dataModel.namedNode(SEC_PUBLIC_KEY);
  await ctx.call('ldp.resource.patch', {
    resourceUri: actorUri,
    triplesToRemove: [dataModel.quad(actor, predicate, dataModel.namedNode(mainKeyId))],
    triplesToAdd: refs.map(ref => dataModel.quad(actor, predicate, dataModel.namedNode(ref))),
    webId: 'system'
  });
  // The repaired document, in the shape the read returned (the cache is cleared by SemApps' patched event).
  const repaired: JsonRecord = { ...webIdDoc };
  for (const term of terms) {
    const entries = asArray(webIdDoc[term]);
    const kept = entries.filter(key => idOf(key) !== mainKeyId);
    const sample = entries.find(key => idOf(key) === mainKeyId);
    const asEntry = (ref: string): unknown =>
      typeof sample === 'string'
        ? ref
        : sample && typeof sample === 'object' && 'id' in sample
          ? { id: ref }
          : { '@id': ref };
    const value = [...kept, ...refs.filter(ref => !kept.some(key => idOf(key) === ref)).map(asEntry)];
    repaired[term] = value.length === 1 ? value[0] : value;
  }
  return repaired;
}

/**
 * Presents a Pod's actor document to other servers with its key at
 * `<actor>#main-key`, as Mastodon does (see utils/activitypub-main-key.mts),
 * and undoes that presentation when the document is written back.
 *
 * Read: only `ldp.api.get`, the HTTP read of a resource, is rewritten: internal
 * callers (webid.get, keys.*, the signer) keep seeing SemApps' own key
 * resource, which they match against `rdfs:seeAlso`. For an
 * `application/activity+json` request, ldp.api.get returns the document as a
 * JSON string (SemApps frames only `application/ld+json` into an object), so
 * both forms are handled. A read that asks for ActivityStreams (activity+json,
 * or JSON-LD with the ActivityStreams profile), as other ActivityPub servers
 * do, also gets a single ActivityStreams actor type and the security context
 * (presentActivityStreamsActor); a plain JSON-LD or Turtle read, as Solid
 * clients make, keeps its full typing.
 *
 * Every JSON read has the profile's links in the order they were saved
 * (utils/actor-attachment-order.mts), which the write numbers them for.
 *
 * Write: a client that reads the actor over HTTP and saves it back (the profile
 * pages do: they PUT the whole document) would otherwise store
 * `sec:publicKey <actor>#main-key`. SemApps keeps only the actor's own triples
 * on a PUT, so the key's PEM is dropped and the WebID ends up naming a key that
 * does not exist: every signature for that actor then fails, and each failed key
 * read is retried. So `ldp.resource.put` turns `<actor>#main-key` back into the
 * stored key reference before SemApps writes. A document already saved that way
 * is repaired on its next save, from the actor's key pairs.
 */
export const ActorMainKeyMiddleware = (options: { logger?: Logger } = {}) => {
  const repairing = new Set<string>();
  return {
    name: 'ActorMainKeyMiddleware',
    created(broker: { getLogger?: (name: string) => Logger }) {
      if (!options.logger) options.logger = broker?.getLogger?.('ActorMainKey');
    },
    localAction(next: ActionHandler, action: { name: string }) {
      if (action.name === 'ldp.resource.put') {
        return async (rawCtx: unknown) => {
          const ctx = rawCtx as WriteContext;
          const params = ctx.params;
          if (params && params.resource && typeof params.resource === 'object' && !Array.isArray(params.resource)) {
            const restored = await restoreKeyRefs(ctx, params.resource as JsonRecord);
            const numbered = await asStored(ctx, restored);
            if (numbered !== params.resource) ctx.params = { ...params, resource: numbered };
            if (restored !== params.resource) {
              options.logger?.warn?.(
                'Restored the stored key reference on an actor write that named <actor>#main-key',
                {
                  actorUri: idOf(restored)
                }
              );
            }
          } else if (params && typeof params.body === 'string' && params.body.trimStart().startsWith('{')) {
            let parsed: unknown;
            try {
              parsed = JSON.parse(params.body);
            } catch {
              parsed = null;
            }
            if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
              const restored = await restoreKeyRefs(ctx, parsed as JsonRecord);
              const numbered = await asStored(ctx, restored);
              if (numbered !== parsed) ctx.params = { ...params, body: JSON.stringify(numbered) };
            }
          }
          return next(rawCtx);
        };
      }
      if (action.name === 'webid.get') {
        // A stored WebID that names <actor>#main-key sends every signature for that actor into a failing key read,
        // so it is repaired the first time it is read, once per actor at a time.
        return async (rawCtx: unknown) => {
          const result = await next(rawCtx);
          if (!result || typeof result !== 'object' || Array.isArray(result)) return result;
          const actorUri = idOf(result);
          if (!actorUri || repairing.has(actorUri)) return result;
          repairing.add(actorUri);
          try {
            const repaired = await repairStoredWebId(rawCtx as WriteContext, result as JsonRecord);
            if (!repaired) return result;
            options.logger?.warn?.('Repaired a stored WebID that named <actor>#main-key', { actorUri });
            return repaired;
          } catch (error) {
            options.logger?.warn?.('Could not repair a stored WebID that names <actor>#main-key', {
              actorUri,
              error: (error as Error)?.message
            });
            return result;
          } finally {
            repairing.delete(actorUri);
          }
        };
      }
      if (action.name === 'activitypub.actor.getProfile') {
        // SemApps follows the actor's `url` to the profile document. What other servers read names the profile's web
        // page there, so the document is taken from where such an actor names it.
        return async (rawCtx: unknown) => {
          const ctx = rawCtx as WriteContext;
          const { actorUri, webId } = (ctx.params ?? {}) as { actorUri?: unknown; webId?: unknown };
          const actor = await ctx.call('activitypub.actor.get', { actorUri, webId });
          const resourceUri = profileDocumentOf(actor);
          if (!resourceUri) return next(rawCtx);
          return ctx.call('ldp.resource.get', { resourceUri, accept: 'application/ld+json', webId });
        };
      }
      if (action.name !== 'ldp.api.get') return next;
      return async (ctx: unknown) => {
        const result = await next(ctx);
        const presented = presentResult(result, wantsActivityStreams(ctx));
        // The actor document now differs by Accept, so a cache in front of the provider must key on it.
        if (presented !== result) varyOnAccept(ctx);
        return presented;
      };
    }
  };
};

export default ActorMainKeyMiddleware;
