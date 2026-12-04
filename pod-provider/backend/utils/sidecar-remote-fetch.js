/**
 * Client for the sidecar's guarded remote reads (POST /internal/ap/fetch,
 * mastopod-federation-architecture#244). The sidecar applies the egress
 * policy, domain blocks, subject rules, rate limits, size and time caps, and
 * signs through this pod's signing API.
 */

const MODES = new Set(['direct', 'shadow', 'sidecar']);

const readRemoteFetchSettings = (env = process.env) => {
  const mode = MODES.has(env.POD_REMOTE_FETCH) ? env.POD_REMOTE_FETCH : 'direct';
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

class SidecarRemoteFetch {
  constructor({ endpoint, token, timeoutMs = 15000, fetchImpl = globalThis.fetch }) {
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
  async fetch({ url, signAs, accept, jsonLdContext }) {
    let response;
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
    } catch (error) {
      return { ok: false, status: 502, statusText: 'remote-fetch-unavailable', unavailable: true };
    }
    let payload = null;
    try {
      payload = await response.json();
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
    return {
      ok: true,
      status: 200,
      statusText: 'OK',
      body: isText ? payload.text : payload.body,
      isText,
      headers: { 'content-type': payload.contentType || 'application/activity+json' }
    };
  }
}

module.exports = { SidecarRemoteFetch, readRemoteFetchSettings };
