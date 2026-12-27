/**
 * What an app may do with the files and collections it adds to a Pod, and nothing else there.
 *
 * Before this, every approved app got read and write on the whole files container and the whole collections
 * container of the Pod (inherited WebACL default rights). That covered the owner's own uploads, every other app's
 * uploads, and every collection: followers, following, bookmarks, and those other apps made. Removing the app left
 * its write on the files container in place.
 *
 * Now an app gets acl:Append on those two containers (to add a file, or a collection when it holds
 * apods:CreateCollection), and read and write only on what it adds. Those rights go to WebACL groups of the Pod and
 * app, not to the app itself: the app is a member while the owner keeps it installed, so removing the app takes away
 * every one of those rights at once, and approving it again gives back access to what it made (and to nothing else).
 * Rights given to the app itself stay for what the owner approved on the consent screen (data grants). The owner
 * keeps full control over all of it, as on the rest of the Pod.
 *
 * The groups live at <base>/_groups/_apps/<username>/<hash of the app URI>[-collections]. Apps can create WebACL
 * groups through the provider's API, but only under <base>/_groups/<username>/, so they cannot create, take over or
 * join these.
 */
import { createHash } from 'node:crypto';

const HTTP_URL = /^https?:\/\//i;

// No url-join here: the dependency-free node tests load this module with no node_modules.
const join = (base: string, ...parts: string[]) =>
  [base.replace(/\/+$/, ''), ...parts.map(p => p.replace(/^\/+|\/+$/g, ''))].join('/');

/** True for a caller that may be an app: an http(s) URI, not 'system' or 'anon'. */
export function isAgentUri(webId: unknown): webId is string {
  return typeof webId === 'string' && HTTP_URL.test(webId);
}

/**
 * The Pod owner's WebID for a URI on this provider (<base>/<username>, the same form as getWebIdFromUri), or null when
 * the URI is not on this provider or has no username segment.
 */
export function podOwnerOfUri(baseUrl: string, uri: unknown): string | null {
  if (typeof uri !== 'string') return null;
  let base: URL;
  let target: URL;
  try {
    base = new URL(baseUrl);
    target = new URL(uri);
  } catch {
    return null;
  }
  if (target.origin !== base.origin) return null;
  const basePath = base.pathname.replace(/\/+$/, '');
  if (basePath && !target.pathname.startsWith(`${basePath}/`)) return null;
  const [username] = target.pathname.slice(basePath.length).split('/').filter(Boolean);
  if (!username) return null;
  return join(baseUrl, username);
}

/** True when the caller is the Pod owner, or one of the owner's own URIs. */
export function isPodOwner(webId: string, podOwner: string) {
  return webId === podOwner || webId.startsWith(`${podOwner}/`) || webId.startsWith(`${podOwner}#`);
}

/**
 * The group that holds an app's rights on what it added to one Pod. Built from the owner's WebID (<base>/<username>)
 * so the service that grants and the middleware that applies always name the same group.
 */
export function appCreatorGroupUri(podOwner: string, appUri: string): string {
  const { base, username } = splitPodOwner(podOwner);
  const appKey = createHash('sha256').update(appUri).digest('hex').slice(0, 32);
  return join(base, '_groups', '_apps', username, appKey);
}

/**
 * The group of an app that may make collections in one Pod (apods:CreateCollection): it gets append on the collections
 * container. Separate from the creator group, as an app may lose that right and keep its others.
 */
export function appCollectionsGroupUri(podOwner: string, appUri: string): string {
  return `${appCreatorGroupUri(podOwner, appUri)}-collections`;
}

/** The Pod's username, which is also the name of its dataset. */
export function podUsername(podOwner: string): string {
  return splitPodOwner(podOwner).username;
}

function splitPodOwner(podOwner: string) {
  const owner = new URL(podOwner);
  const segments = owner.pathname.split('/').filter(Boolean);
  const username = segments.pop();
  if (!username) throw new Error(`Not a Pod owner WebID: ${podOwner}`);
  return { base: `${owner.origin}${segments.length ? `/${segments.join('/')}` : ''}`, username };
}

/** The rights an app's group gets on a file or collection the app added: read and write, never control. */
export function appCreatorRights(groupUri: string) {
  return { group: { uri: groupUri, read: true, write: true } };
}
