import { parseProviderBaseUrl } from './activitypub-provider-uri.mts';

const ACTOR_NAME = '[A-Za-z0-9._-]{1,128}';
/** First path segment of the older `/users/<name>` actor addresses; a reserved username, so never an account. */
const USERS_SEGMENT = 'users';

/**
 * The actor whose own list (`/muted` or `/blocked`) an address names, or null when it names no such list.
 *
 * Two address forms are accepted:
 * - `/users/<name>/<list>`, on any host. Callers still look the owner up among the accounts here.
 * - `/<name>/<list>`, the form of the Pods this provider creates, only directly under this provider's base URL.
 *   Elsewhere it is ambiguous: `https://remote.example/users/muted` is an account called "muted", and taking it
 *   for a list would stop anyone here from following it.
 *
 * Deeper addresses (`/alice/data/muted`, `/alice/muted/followers`) and addresses with credentials, a query, a
 * fragment or an unnormalized path never match, so the owner is always the address minus its last segment.
 */
export function actorListCollectionOwner(uri: unknown, list: 'muted' | 'blocked', baseUrl: unknown): string | null {
  if (typeof uri !== 'string' || uri.length === 0) return null;

  let parsed: URL;
  try {
    parsed = new URL(uri);
  } catch {
    return null;
  }
  if (!['http:', 'https:'].includes(parsed.protocol)) return null;
  if (uri !== `${parsed.origin}${parsed.pathname}`) return null;

  const owner = uri.slice(0, -(list.length + 1));
  if (new RegExp(`^/${USERS_SEGMENT}/${ACTOR_NAME}/${list}$`).test(parsed.pathname)) return owner;

  let base;
  try {
    base = parseProviderBaseUrl(baseUrl);
  } catch {
    return null;
  }
  const prefix = base.path === '/' ? '/' : `${base.path}/`;
  if (parsed.origin !== base.origin || !parsed.pathname.startsWith(prefix)) return null;

  const match = new RegExp(`^(${ACTOR_NAME})/${list}$`).exec(parsed.pathname.slice(prefix.length));
  return match && match[1] !== USERS_SEGMENT ? owner : null;
}

/**
 * Whether a collection address taken from an actor's profile is under that actor's own address. The owner can edit
 * the profile, so a link in it to another Pod's collection must not be read or written on the actor's behalf.
 */
export function isActorOwnCollection(uri: unknown, actorUri: unknown): uri is string {
  if (typeof uri !== 'string' || typeof actorUri !== 'string' || !actorUri) return false;
  try {
    // An unnormalized address (`/alice/../bob/blocks`) could name something else once resolved
    return new URL(uri).href === uri && uri.startsWith(`${actorUri.replace(/\/+$/, '')}/`);
  } catch {
    return false;
  }
}
