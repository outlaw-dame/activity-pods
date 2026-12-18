/**
 * Finding someone's devices: the KeyPackages in their actor's `keyPackages` collection, as the spec describes.
 *
 * The spec ties a KeyPackage to its actor by where it is listed, not by anything inside it, so every step stays on
 * the actor's own origin: the collection must be on the actor's origin, and so must each KeyPackage. One that
 * names another attributedTo is dropped. The MLS checks (signature, identity, ciphersuite, lifetime) are the
 * client's, when it adds the KeyPackage to a conversation.
 */
import { MLS_NS, idOf, isHttpsUri, mlsTypeOf } from './codec.ts';
import type { ApObject } from './codec.ts';

export type FetchJson = (uri: string) => Promise<unknown>;

export interface FetchKeyPackagesOptions {
  fetchJson: FetchJson;
  maxPages?: number;
  maxItems?: number;
}

function sameOrigin(a: string, b: string): boolean {
  return new URL(a).origin === new URL(b).origin;
}

function itemsOf(page: ApObject): unknown[] {
  const raw = page.orderedItems ?? page.items;
  if (raw === undefined) return [];
  return Array.isArray(raw) ? raw : [raw];
}

export async function fetchKeyPackages(actorUri: string, options: FetchKeyPackagesOptions): Promise<ApObject[]> {
  const { fetchJson, maxPages = 3, maxItems = 10 } = options;
  if (!isHttpsUri(actorUri)) throw new Error('actor must be an https URI');
  const actor = (await fetchJson(actorUri)) as ApObject | null;
  if (!actor || typeof actor !== 'object' || idOf(actor) !== actorUri) throw new Error('actor document does not match');
  const collectionUri = idOf(actor.keyPackages ?? actor[`${MLS_NS}keyPackages`] ?? actor['mls:keyPackages']);
  if (!collectionUri) return [];
  if (!isHttpsUri(collectionUri) || !sameOrigin(collectionUri, actorUri))
    throw new Error('keyPackages is not on the actor origin');

  const out: ApObject[] = [];
  const seen = new Set<string>();
  let page = (await fetchJson(collectionUri)) as ApObject | null;
  if (page && typeof page === 'object' && page.first !== undefined && !page.orderedItems && !page.items) {
    page = (typeof page.first === 'string' ? await fetchJson(page.first) : page.first) as ApObject | null;
  }
  for (let pages = 0; page && typeof page === 'object' && pages < maxPages && out.length < maxItems; pages += 1) {
    for (const item of itemsOf(page)) {
      if (out.length >= maxItems) break;
      const uri = idOf(item);
      if (!uri || seen.has(uri) || !isHttpsUri(uri) || !sameOrigin(uri, actorUri)) continue;
      seen.add(uri);
      const object = (
        typeof item === 'object' && item !== null && (item as ApObject).content !== undefined
          ? item
          : await fetchJson(uri)
      ) as ApObject | null;
      if (!object || idOf(object) !== uri || mlsTypeOf(object) !== 'KeyPackage') continue;
      const attributedTo = idOf(object.attributedTo);
      if (attributedTo !== null && attributedTo !== actorUri) continue;
      out.push(object);
    }
    const next = idOf(page.next);
    if (!next || !isHttpsUri(next) || !sameOrigin(next, actorUri)) break;
    page = (await fetchJson(next)) as ApObject | null;
  }
  return out;
}
