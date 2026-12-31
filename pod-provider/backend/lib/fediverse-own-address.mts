/**
 * Fediverse addresses on a domain of the person's own: `@alice@alice.com` for an account whose permanent address is on
 * this server.
 *
 * Other servers find an account by asking the domain (WebFinger, RFC 7033). So the domain counts once it answers for
 * `alice@alice.com` with exactly this account, by itself or by sending the question on to this server, which is what
 * other servers will see too. Followers, posts and signatures hang on the account's permanent address and don't change.
 */
import fetch from 'node-fetch';
import type { RequestInit } from 'node-fetch';
import { guardedAgent } from '../utils/oauth-http.mts';

const TIMEOUT_MS = 10_000;
const MAX_HOPS = 4;
const MAX_BYTES = 64 * 1024;
/** Development only, the same switch as services/fediverse-move.service.mts: a domain on a private network. */
const privateTargets = () => process.env.FEDIVERSE_MOVE_ALLOW_INSECURE_TARGETS === 'true';
const ACTIVITY_TYPES = [
  'application/activity+json',
  'application/ld+json; profile="https://www.w3.org/ns/activitystreams"'
];

export type AddressProblem =
  /** Not a domain that can be used. */
  | 'invalid'
  /** The domain answers no such question. */
  | 'not-found'
  /** It answers with another account. */
  | 'another-account'
  /** It could not be asked right now. */
  | 'unreachable';

export interface AddressParts {
  user: string;
  domain: string;
}

/** `acct:Alice@Alice.com` as its parts, the domain in lower case. */
export function parseAcct(resource: unknown): AddressParts | null {
  const match = typeof resource === 'string' ? /^acct:@?([\w.-]{1,128})@([a-z0-9.:-]{1,260})$/i.exec(resource) : null;
  return match ? { user: match[1]!, domain: match[2]!.toLowerCase() } : null;
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  Boolean(value) && typeof value === 'object' && !Array.isArray(value);

/** Null when the domain answers for `user@domain` with this account; otherwise why it can't be used. */
export async function ownAddressProblem(user: string, domain: string, webId: string): Promise<AddressProblem | null> {
  const wanted = `acct:${user}@${domain}`;
  let url = `https://${domain}/.well-known/webfinger?resource=${encodeURIComponent(wanted)}`;
  const signal = AbortSignal.timeout(TIMEOUT_MS) as RequestInit['signal'];
  try {
    for (let hop = 0; hop <= MAX_HOPS; hop += 1) {
      const response = await fetch(url, {
        headers: { Accept: 'application/jrd+json, application/json' },
        size: MAX_BYTES,
        redirect: 'manual',
        ...(privateTargets() ? {} : { agent: guardedAgent }),
        signal
      });
      const next = response.status >= 300 && response.status < 400 ? response.headers.get('location') : null;
      if (next) {
        url = new URL(next, url).toString();
        continue;
      }
      if (response.status === 429 || response.status >= 500) return 'unreachable';
      if (!response.ok) return 'not-found';
      let answer: unknown;
      try {
        answer = JSON.parse(await response.text());
      } catch {
        // A page made for people, as many sites give for any address.
        return 'not-found';
      }
      if (!isRecord(answer) || !Array.isArray(answer.links)) return 'not-found';
      const self = answer.links.find(
        link => isRecord(link) && link.rel === 'self' && ACTIVITY_TYPES.includes(String(link.type))
      ) as Record<string, unknown> | undefined;
      if (!self) return 'not-found';
      if (self.href !== webId) return 'another-account';
      // An answer that names another address would send other servers there instead.
      return String(answer.subject).toLowerCase() === wanted.toLowerCase() ? null : 'not-found';
    }
    return 'not-found';
  } catch {
    // The domain has no site, or not one with a valid certificate; or our guard refused where it leads.
    return 'unreachable';
  }
}
