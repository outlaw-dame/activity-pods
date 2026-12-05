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
