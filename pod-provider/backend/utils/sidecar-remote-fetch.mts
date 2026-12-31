/**
 * Client for the sidecar's guarded remote reads (POST /internal/ap/fetch,
 * mastopod-federation-architecture#244). The sidecar applies the egress
 * policy, domain blocks, subject rules, rate limits, size and time caps, and
 * signs through this pod's signing API.
 */

export type RemoteFetchMode = 'direct' | 'shadow' | 'sidecar';

const MODES: ReadonlySet<string> = new Set<RemoteFetchMode>(['direct', 'shadow', 'sidecar']);

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface RemoteFetchSettings {
  mode: RemoteFetchMode;
  endpoint: string;
  token: string;
  timeoutMs: number;
}

export interface RemoteFetchRequest {
  url: string;
  signAs?: string;
  accept?: string;
  jsonLdContext?: unknown;
}

export type RemoteFetchResult =
  | { ok: false; status: number; statusText: string; unavailable: boolean }
  | {
      ok: true;
      status: 200;
      statusText: 'OK';
      body: unknown;
      isText: boolean;
      headers: { 'content-type': string };
    };

/**
 * Inactive managed-conversation proof reader. Actor and verification-method
 * identities determine the document URL; arbitrary URLs and a generic cache
 * bypass are not accepted. The existing authenticated sidecar route must
 * explicitly qualify this request shape before any production caller is added.
 */
export interface ManagedAssertionRead {
  actorUri: string;
  verificationMethodUri?: string;
}
export interface ManagedAssertionDocument {
  body: Record<string, unknown>;
  finalUrl: string;
  cached: false;
}
const MAX_ASSERTION_BYTES = 256 * 1024;
function exactHttpsIdentity(value: unknown, fragment = false): URL | null {
  if (typeof value !== 'string' || value.length > 2048) return null;
  try {
    const url = new URL(value);
    return url.href === value && url.protocol === 'https:' && !url.username && !url.password &&
      !url.search && (fragment || !url.hash) ? url : null;
  } catch { return null; }
}
function record(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : null;
}

const isMode = (value: unknown): value is RemoteFetchMode => typeof value === 'string' && MODES.has(value);

export const readRemoteFetchSettings = (env: NodeJS.ProcessEnv = process.env): RemoteFetchSettings => {
  const mode = isMode(env.POD_REMOTE_FETCH) ? env.POD_REMOTE_FETCH : 'direct';
  const explicit = (env.SIDECAR_REMOTE_FETCH_URL || '').trim();
  let endpoint = explicit;
  if (!endpoint) {
    // Same sidecar that takes delivery hand-offs.
    try {
      const handoff = new URL(env.SIDECAR_DELIVERY_HANDOFF_URL || 'http://fedify-sidecar:8080/webhook/outbox');
      endpoint = `${handoff.origin}/internal/ap/fetch`;
    } catch {
      endpoint = '';
    }
  }
  return {
    mode,
    endpoint,
    token: env.SIDECAR_TOKEN || '',
    timeoutMs: Math.max(1000, Number(env.SIDECAR_REMOTE_FETCH_TIMEOUT_MS) || 15000)
  };
};

export class SidecarRemoteFetch {
  endpoint: string;
  token: string;
  timeoutMs: number;
  fetchImpl: FetchLike;

  constructor({
    endpoint,
    token,
    timeoutMs = 15000,
    fetchImpl = globalThis.fetch
  }: { endpoint: string; token: string; timeoutMs?: number; fetchImpl?: FetchLike }) {
    this.endpoint = endpoint;
    this.token = token;
    this.timeoutMs = timeoutMs;
    this.fetchImpl = fetchImpl;
  }

  /**
   * Internal, currently unused; rejects old route responses, cache hits,
   * changed URLs and malformed/oversized documents. No fallback to direct
   * network reads or to a stale ordinary response. The actual JCS verification
   * and current owner-root admission check remain distinct later steps.
   * @param {ManagedAssertionRead} input - Exact remote actor and optional verification-method identity.
   * @returns {Promise<ManagedAssertionDocument | null>} Fresh document provenance, or null on any refusal.
   */
  async fetchManagedAssertionDocument(input: ManagedAssertionRead): Promise<ManagedAssertionDocument | null> {
    try {
      if (!this.endpoint || !this.token || !input || !record(input) || !Object.hasOwn(input, 'actorUri') ||
        !Object.keys(input).every(key => key === 'actorUri' || key === 'verificationMethodUri')) return null;
      const actor = exactHttpsIdentity(input.actorUri);
      const verificationMethod = input.verificationMethodUri === undefined ? null : exactHttpsIdentity(input.verificationMethodUri, true);
      if (!actor || (input.verificationMethodUri !== undefined && (!verificationMethod || verificationMethod.origin !== actor.origin))) return null;
      const url = new URL(verificationMethod?.href ?? actor.href);
      url.hash = '';
      const selector = { actorUri: actor.href, verificationMethodUri: verificationMethod?.href ?? null };
      const response = await this.fetchImpl(this.endpoint, {
        method: 'POST', redirect: 'error',
        headers: { authorization: `Bearer ${this.token}`, 'content-type': 'application/json' },
        body: JSON.stringify({
          url: url.href, accept: 'application/activity+json', managedAssertionRead: selector
        }),
        signal: AbortSignal.timeout(this.timeoutMs)
      });
      if (response.status !== 200 || !response.ok || response.redirected) return null;
      // Bound the actual body before JSON parsing, including responses without
      // content-length. No raw payload, key data or token appears in logs.
      const reader = response.body?.getReader();
      if (!reader) return null;
      const chunks: Uint8Array[] = [];
      let bytes = 0;
      try {
        for (;;) {
          // eslint-disable-next-line no-await-in-loop -- a stream has sequential chunks.
          const read = await reader.read();
          if (read.done) break;
          bytes += read.value.byteLength;
          if (bytes > MAX_ASSERTION_BYTES) {
            // eslint-disable-next-line no-await-in-loop -- close the capped stream.
            await reader.cancel(); return null;
          }
          chunks.push(read.value);
        }
      } finally { reader.releaseLock(); }
      const payload = record(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, bytes))));
      const returnedSelector = record(payload?.managedAssertionRead);
      const body = record(payload?.body);
      if (!payload || !body || Object.hasOwn(payload, 'text') || payload.cached !== false || payload.finalUrl !== url.href ||
        !returnedSelector || Object.keys(returnedSelector).length !== 2 ||
        returnedSelector.actorUri !== selector.actorUri || returnedSelector.verificationMethodUri !== selector.verificationMethodUri ||
        typeof payload.contentType !== 'string' ||
        !['application/activity+json', 'application/ld+json'].includes(payload.contentType.split(';')[0]!.trim().toLowerCase())) return null;
      return { body, finalUrl: url.href, cached: false };
    } catch { return null; }
  }

  /**
   * Resolves to the shape SemApps' signature.proxy.query returns:
   * { ok, status, statusText, body?, headers? }: `body` is the parsed JSON
   * object, or the text of an RDF document (Turtle and the like), as SemApps
   * returns a body it can't parse as JSON. Network failures and an
   * unreachable sidecar resolve to { ok: false, status: 502 } with
   * `unavailable: true`; nothing is thrown.
   */
  async fetch({ url, signAs, accept, jsonLdContext }: RemoteFetchRequest): Promise<RemoteFetchResult> {
    let response: Response;
    try {
      response = await this.fetchImpl(this.endpoint, {
        method: 'POST',
        headers: { authorization: `Bearer ${this.token}`, 'content-type': 'application/json' },
        body: JSON.stringify({
          url,
          ...(signAs ? { signAs } : {}),
          ...(accept ? { accept } : {}),
          ...(jsonLdContext ? { jsonLdContext } : {})
        }),
        signal: AbortSignal.timeout(this.timeoutMs)
      });
    } catch {
      return { ok: false, status: 502, statusText: 'remote-fetch-unavailable', unavailable: true };
    }
    let payload: Record<string, unknown> | null = null;
    try {
      payload = (await response.json()) as Record<string, unknown> | null;
    } catch {
      payload = null;
    }
    if (!response.ok) {
      const reason = typeof payload?.error === 'string' ? payload.error : `sidecar-${response.status}`;
      // 401 from the sidecar itself means our token is wrong: an outage, not a remote answer.
      const unavailable = response.status === 401 && reason === 'unauthorized';
      return { ok: false, status: unavailable ? 502 : response.status, statusText: reason, unavailable };
    }
    // A 200 whose body broke off or isn't our JSON is an outage, never an empty success.
    if (!payload || typeof payload !== 'object' || (typeof payload.text !== 'string' && !('body' in payload))) {
      return { ok: false, status: 502, statusText: 'remote-fetch-unavailable', unavailable: true };
    }
    const isText = typeof payload.text === 'string';
    const contentType = payload.contentType;
    return {
      ok: true,
      status: 200,
      statusText: 'OK',
      body: isText ? payload.text : payload.body,
      isText,
      headers: { 'content-type': (contentType as string | undefined) || 'application/activity+json' }
    };
  }
}
