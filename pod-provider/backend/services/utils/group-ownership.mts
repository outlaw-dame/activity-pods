/**
 * Guards for the legacy group accounts of services/groups.mts.
 *
 * An account's `owns` list is not evidence that its subject controls any actor it names. Only a group account
 * that this provider created, with an exact owner binding, may be attached to its owner's account.
 *
 * This is intentionally scoped to the legacy groups.claim and groups.create actions. Collective, multi-owner
 * governance needs its own provider-authoritative grants and must not widen this account-linking API.
 */

/** A group account, as auth.account.findByWebId answers it. Every field is checked before it is trusted. */
interface GroupAccountShape {
  webId?: unknown;
  group?: unknown;
  owner?: unknown;
  disabled?: unknown;
  deletedAt?: unknown;
}

const MAX_GROUP_WEBID_LENGTH = 2048;

/**
 * Whether a value is an unambiguous absolute http(s) URL that can name a group WebID: no whitespace, control
 * characters or backslashes (which WHATWG URL parsing would silently normalize), no credentials, query or
 * fragment, and a path other than the root.
 */
export function isGroupWebIdSyntax(value: unknown): value is string {
  if (typeof value !== 'string' || value.length === 0 || value.length > MAX_GROUP_WEBID_LENGTH) return false;
  if (value.includes('\\')) return false;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f) return false;
  }
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    return false;
  }
  return (
    (parsed.protocol === 'https:' || parsed.protocol === 'http:') &&
    parsed.hostname !== '' &&
    parsed.username === '' &&
    parsed.password === '' &&
    parsed.hash === '' &&
    parsed.search === '' &&
    parsed.pathname !== '/'
  );
}

/**
 * Whether groupAccount is a live group account registered for exactly groupWebId and owned by exactly
 * ownerWebId. A trusted provider call (webId 'system') skips only the owner binding: the group must still exist.
 */
/**
 * Whether an account flag is set. The account store does not keep booleans' type: SemApps'
 * updateById (used by every migration) writes each field back as a plain string, and JSON-LD
 * may return a typed value object, so `true`, `"true"` and `{ "@value": true | "true" }` all count.
 */
export function isFlagSet(value: unknown): boolean {
  if (value === true || value === 'true') return true;
  if (value && typeof value === 'object' && !Array.isArray(value) && '@value' in value) {
    const inner = (value as { '@value': unknown })['@value'];
    return inner === true || inner === 'true';
  }
  return false;
}

export function isClaimableGroup({
  groupWebId,
  groupAccount,
  ownerWebId,
  trustedProviderCall = false
}: {
  groupWebId: unknown;
  groupAccount: unknown;
  ownerWebId?: unknown;
  trustedProviderCall?: boolean;
}): boolean {
  if (!isGroupWebIdSyntax(groupWebId)) return false;
  if (!groupAccount || typeof groupAccount !== 'object' || Array.isArray(groupAccount)) return false;
  const account = groupAccount as GroupAccountShape;
  if (
    account.webId !== groupWebId ||
    !isFlagSet(account.group) ||
    isFlagSet(account.disabled) ||
    (account.deletedAt !== undefined && account.deletedAt !== null)
  ) {
    return false;
  }
  if (trustedProviderCall) return true;
  return typeof ownerWebId === 'string' && ownerWebId !== '' && account.owner === ownerWebId;
}

/** Whether a value is a safe group identifier: lowercase ASCII letters, digits, '-' and '_', 1 to 64 long. */
export function isSafeGroupSlug(value: unknown): value is string {
  return typeof value === 'string' && /^[a-z0-9][a-z0-9_-]{0,63}$/.test(value);
}
