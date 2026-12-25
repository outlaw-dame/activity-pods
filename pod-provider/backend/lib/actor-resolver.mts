// Resolve what a person typed to name an ActivityPub account (a user@host handle or a URI) to that actor's
// own `id`, for blocks made in Settings (see services/activitypub-block-enforcement.service.mts).
//
// Every request goes out over https only, to a host that does not resolve to a private address
// (utils/oauth-http.mts assertSafeTarget, checked again on each redirect), with one deadline for the whole
// resolution (default 8 s) and a size cap on each answer. Upstream webfinger.getRemoteUri is not used: it
// fetches over plain http, with no address check and no timeout.
import fetch from 'node-fetch';
import { assertSafeTarget } from '../utils/oauth-http.mts';
import { ACTOR_TYPES, idOf, isHttpUri, normalizeUri, sameOrigin, typesOf } from './block-enforcement.mts';

type JsonRecord = Record<string, unknown>;
/** The parts of a fetch response the resolver reads (node-fetch's, or a test double's). */
export interface ResolverResponse {
  status: number;
  ok: boolean;
  headers?: { get?: (name: string) => string | null } | null;
  json(): Promise<unknown>;
}
export type ResolverFetch = (
  url: string,
  init: {
    method: string;
    redirect: 'manual';
    signal: AbortSignal | undefined;
    size: number;
    headers: Record<string, string>;
  }
) => Promise<ResolverResponse>;
export type AssertTarget = (url: string, allowLocalhostHttp: boolean) => Promise<unknown>;
export interface GuardedGetOptions {
  accept: string;
  signal?: AbortSignal;
  fetchImpl?: ResolverFetch;
  assertTarget?: AssertTarget;
}
export interface ResolveActorOptions {
  localOrigin?: string;
  timeoutMs?: number;
  fetchImpl?: ResolverFetch;
  assertTarget?: AssertTarget;
}
export type ResolvedActor =
  | { actorUri: string | null; verified: true; local?: true }
  | { actorUri: string | null; verified: false; error: unknown };

export const DEFAULT_TIMEOUT_MS = 8000;
const MAX_REDIRECTS = 3;
const MAX_BODY_BYTES = 1024 * 1024;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const ACCOUNT_HANDLE_RE = /^@?([^@\s/:?#]+)@([^@\s/:?#]+\.[^@\s/:?#]+)$/u;
const AP_ACCEPT = 'application/activity+json, application/ld+json; profile="https://www.w3.org/ns/activitystreams"';
const JRD_ACCEPT = 'application/jrd+json, application/json';
const AP_LINK_TYPES = new Set([
  'application/activity+json',
  'application/ld+json; profile="https://www.w3.org/ns/activitystreams"'
]);

export class ResolveError extends Error {
  // Declared only: the constructor sets it after `name`, which keeps their order.
  declare code: string;

  constructor(message: string, code: string) {
    super(message);
    this.name = 'ResolveError';
    this.code = code;
  }
}

export function parseHandle(value: unknown): { user: string; host: string } | null {
  const match = ACCOUNT_HANDLE_RE.exec(String(value || '').trim());
  return match ? { user: match[1]!, host: match[2]!.toLowerCase() } : null;
}

function withDeadline<T>(promise: Promise<T>, signal: AbortSignal | undefined): Promise<T> {
  if (!signal) return promise;
  if (signal.aborted) return Promise.reject(new ResolveError('timed out', 'TIMEOUT'));
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(new ResolveError('timed out', 'TIMEOUT'));
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      value => {
        signal.removeEventListener('abort', onAbort);
        resolve(value);
      },
      error => {
        signal.removeEventListener('abort', onAbort);
        reject(error);
      }
    );
  });
}

/**
 * GET a JSON document over https from a public host, following at most MAX_REDIRECTS redirects, each one
 * checked like the first. Returns { url, json } where url is the address the document was served from.
 */
export async function guardedGetJson(
  url: unknown,
  { accept, signal, fetchImpl = fetch, assertTarget = assertSafeTarget }: GuardedGetOptions
): Promise<{ url: string; json: JsonRecord }> {
  let current: unknown = url;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    let parsed: URL;
    try {
      parsed = new URL(current as string);
    } catch {
      throw new ResolveError('invalid url', 'INVALID_URL');
    }
    if (parsed.protocol !== 'https:' || parsed.username || parsed.password) {
      throw new ResolveError('only https urls without credentials are fetched', 'INVALID_URL');
    }
    // eslint-disable-next-line no-await-in-loop
    await withDeadline(assertTarget(parsed.href, false), signal);
    // eslint-disable-next-line no-await-in-loop
    const response = await withDeadline(
      fetchImpl(parsed.href, {
        method: 'GET',
        redirect: 'manual',
        signal,
        size: MAX_BODY_BYTES,
        headers: { Accept: accept }
      }),
      signal
    );
    if (REDIRECT_STATUSES.has(response.status)) {
      const location = response.headers && response.headers.get ? response.headers.get('location') : null;
      if (!location) throw new ResolveError(`redirect without a location from ${parsed.origin}`, 'BAD_REDIRECT');
      current = new URL(location, parsed.href).href;
      // eslint-disable-next-line no-continue
      continue;
    }
    if (!response.ok) throw new ResolveError(`${parsed.origin} answered ${response.status}`, 'UPSTREAM_STATUS');
    // eslint-disable-next-line no-await-in-loop
    const json = (await withDeadline(response.json(), signal)) as JsonRecord | null;
    if (!json || typeof json !== 'object' || Array.isArray(json)) {
      throw new ResolveError(`${parsed.origin} did not answer a JSON object`, 'BAD_DOCUMENT');
    }
    return { url: parsed.href, json };
  }
  throw new ResolveError('too many redirects', 'BAD_REDIRECT');
}

function selfLinkOf(jrd: JsonRecord): unknown {
  const links: ({ rel?: unknown; href?: unknown; type?: unknown } | null | undefined)[] = Array.isArray(jrd.links)
    ? jrd.links
    : [];
  const link = links.find(
    item =>
      item &&
      item.rel === 'self' &&
      typeof item.href === 'string' &&
      AP_LINK_TYPES.has(
        String(item.type || '')
          .replace(/\s+/gu, ' ')
          .trim()
      )
  );
  return link ? link.href : null;
}

/** The actor document at actorUrl, and its own id (same origin as where it was served from). */
async function fetchActorId(actorUrl: unknown, options: Omit<GuardedGetOptions, 'accept'>): Promise<string> {
  const { url, json } = await guardedGetJson(actorUrl, { ...options, accept: AP_ACCEPT });
  const id = idOf(json);
  if (!isHttpUri(id) || !sameOrigin(id, url)) {
    throw new ResolveError('the actor document names an id on another server', 'ID_MISMATCH');
  }
  if (!typesOf(json).some(type => ACTOR_TYPES.has(type))) {
    throw new ResolveError('the document is not an actor', 'NOT_AN_ACTOR');
  }
  // Kept exactly as the actor publishes it: remote servers compare a Block's object with it as is.
  return id;
}

/**
 * Resolve a Settings subject to an actor URI.
 *   { actorUri, verified: true }   the actor's own id, read from its document
 *   { actorUri, verified: false }  a URI that could not be fetched (kept as typed, normalised), with `error`
 *   null                          neither a URI nor a handle, or a handle that did not resolve (throws then)
 * Local accounts (on localOrigin) are not fetched: <origin>/<user> for a handle, the URI itself otherwise.
 */
export async function resolveActorUri(
  subject: unknown,
  { localOrigin, timeoutMs = DEFAULT_TIMEOUT_MS, fetchImpl, assertTarget }: ResolveActorOptions = {}
): Promise<ResolvedActor | null> {
  const value = String(subject || '').trim();
  const signal = AbortSignal.timeout(timeoutMs);
  const options = { signal, fetchImpl, assertTarget };

  if (isHttpUri(value)) {
    const normalized = normalizeUri(value);
    if (localOrigin && sameOrigin(normalized, localOrigin))
      return { actorUri: normalized, verified: true, local: true };
    try {
      return { actorUri: await fetchActorId(normalized, options), verified: true };
    } catch (error) {
      return { actorUri: normalized, verified: false, error };
    }
  }

  const handle = parseHandle(value);
  if (!handle) return null;
  if (localOrigin) {
    const local = new URL(localOrigin);
    if (local.host.toLowerCase() === handle.host) {
      return {
        actorUri: normalizeUri(`${local.origin}/${encodeURIComponent(handle.user)}`),
        verified: true,
        local: true
      };
    }
  }
  const resource = `acct:${handle.user}@${handle.host}`;
  const webfingerUrl = `https://${handle.host}/.well-known/webfinger?resource=${encodeURIComponent(resource)}`;
  const { json: jrd } = await guardedGetJson(webfingerUrl, { ...options, accept: JRD_ACCEPT });
  const href = selfLinkOf(jrd);
  if (!isHttpUri(href)) throw new ResolveError('no ActivityPub actor link in the WebFinger answer', 'NO_ACTOR_LINK');
  return { actorUri: await fetchActorId(href, options), verified: true };
}
