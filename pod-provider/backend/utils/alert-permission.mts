/**
 * Who may get alerts about a person's posts, as each network says it.
 *
 * Bluesky: the poster's `app.bsky.notification.declaration` record (rkey `self`) says `followers` (the default,
 * also when there is no record), `mutuals` (followers they follow back) or `none`.
 * Mastodon: anyone who follows (it has no setting).
 * Our own accounts keep the same three choices on their Pod and publish them as that Bluesky record.
 *
 * Pure apart from the reads it is handed, so the rules can be tested without a network.
 */
import fetch from 'node-fetch';
import { assertSafeTarget, guardedAgent, requestDeadline } from './oauth-http.mts';
import { resolvePlcDirectory } from './atproto-plc-directory-policy.mts';

export const ALERT_ALLOWS = ['followers', 'mutuals', 'none'] as const;
export type AlertAllow = (typeof ALERT_ALLOWS)[number];

const DECLARATION = 'app.bsky.notification.declaration';
const FETCH_TIMEOUT_MS = 5000;
/** A DID document or a declaration record is small; anything bigger is refused. */
const MAX_BODY_BYTES = 64 * 1024;

/**
 * GET a small JSON document from a public https address: private addresses refused (checked again on connect),
 * no redirects, 5 s, 64 KiB. DID documents come as application/did+ld+json, so any JSON type is taken.
 */
export async function fetchPublicJson(url: string): Promise<unknown> {
  await assertSafeTarget(url, false);
  const deadline = requestDeadline(FETCH_TIMEOUT_MS);
  let response: Awaited<ReturnType<typeof fetch>> | null = null;
  try {
    response = await fetch(url, {
      method: 'GET',
      redirect: 'manual',
      agent: guardedAgent,
      signal: deadline.signal as never,
      headers: { Accept: 'application/json, application/did+ld+json' },
      size: MAX_BODY_BYTES
    } as never);
    if (!response.ok) throw new Error(`upstream responded ${response.status}`);
    const type = String(response.headers.get('content-type') || '').toLowerCase();
    if (!/\bjson\b|\+json/.test(type)) throw new Error('upstream content type must be JSON');
    return await response.json();
  } finally {
    deadline.release(response as never);
  }
}

/** A declaration record's value: unknown values read as the default, as Bluesky's own app does. */
export function allowOf(record: unknown): AlertAllow {
  const value =
    record && typeof record === 'object' ? (record as Record<string, unknown>).allowSubscriptions : undefined;
  return value === 'mutuals' || value === 'none' ? value : 'followers';
}

export function parseAllow(value: unknown): AlertAllow | null {
  return value === 'followers' || value === 'mutuals' || value === 'none' ? value : null;
}

/** The https PDS a DID document names, or null. */
export function pdsOf(doc: unknown): string | null {
  const services = doc && typeof doc === 'object' ? (doc as Record<string, unknown>).service : null;
  if (!Array.isArray(services)) return null;
  for (const service of services) {
    if (!service || typeof service !== 'object') continue;
    const s = service as Record<string, unknown>;
    const id = typeof s.id === 'string' ? s.id : '';
    if ((id === '#atproto_pds' || id.endsWith('#atproto_pds')) && s.type === 'AtprotoPersonalDataServer') {
      try {
        const url = new URL(String(s.serviceEndpoint));
        if (url.protocol === 'https:' && !url.username && !url.password) return url.origin;
      } catch {
        return null;
      }
    }
  }
  return null;
}

/** The DID document's address for a did:plc or did:web. */
export function didDocumentUrl(did: string, plcDirectory = resolvePlcDirectory()): string | null {
  if (/^did:plc:[a-z2-7]{24}$/.test(did)) return `${plcDirectory.replace(/\/$/, '')}/${did}`;
  const web = /^did:web:([a-zA-Z0-9.-]{1,253})$/.exec(did);
  return web ? `https://${web[1]}/.well-known/did.json` : null;
}

/**
 * A remote account's Bluesky choice, read from its own PDS. `null` when it can't be read now (no PDS, a
 * failed read): the caller sends no alert rather than guess past the poster's choice. A record that isn't there
 * is the default, `followers`.
 */
export async function remoteAllow(
  did: string,
  fetchJson: (url: string) => Promise<unknown> = fetchPublicJson
): Promise<AlertAllow | null> {
  const docUrl = didDocumentUrl(did);
  if (!docUrl) return null;
  let doc: unknown;
  try {
    doc = await fetchJson(docUrl);
  } catch {
    return null;
  }
  if (!doc || typeof doc !== 'object' || (doc as Record<string, unknown>).id !== did) return null;
  const pds = pdsOf(doc);
  if (!pds) return null;
  const url = `${pds}/xrpc/com.atproto.repo.getRecord?repo=${encodeURIComponent(did)}&collection=${DECLARATION}&rkey=self`;
  try {
    const answer = (await fetchJson(url)) as Record<string, unknown> | null;
    return allowOf(answer?.value);
  } catch (error) {
    // A PDS answers 400 RecordNotFound when there is no record: that is the default.
    return /\b400\b/.test(String((error as Error | null | undefined)?.message)) ? 'followers' : null;
  }
}

/**
 * Whether an account may get alerts about a person, given what is known:
 *  - `allow`: the person's choice (null when it can't be read now: no alert);
 *  - `follows`: the account follows the person on the network the post came from;
 *  - `followedBack`: the person follows the account (needed for `mutuals`; null when it can't be checked).
 */
export function mayAlert(input: { allow: AlertAllow | null; follows: boolean; followedBack: boolean | null }): boolean {
  if (!input.follows || input.allow === null || input.allow === 'none') return false;
  if (input.allow === 'mutuals') return input.followedBack === true;
  return true;
}

export const DECLARATION_COLLECTION = DECLARATION;
