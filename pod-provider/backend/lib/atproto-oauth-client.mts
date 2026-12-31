/**
 * Signing in to someone's ATProto server as an app (https://atproto.com/specs/oauth), for an account that moves here:
 * the person approves on their own server's page, and this server never sees their password there.
 *
 * A small client of our own: `@atproto/oauth-client-node` is written for zod 3, and this backend holds every zod at 4.
 * It does what the specification asks of a client, no more: discovery from the account's own server, a pushed
 * authorization request with PKCE, tokens bound to a key (DPoP, ES256) with the servers' nonces, and refresh. It is a
 * public client (no secret), which servers allow sessions of up to two weeks.
 *
 * Every request goes through `fetch` given by the caller, which guards against private addresses. Answers of the
 * other server are data: they are checked, and never put into an error message.
 */
import { createHash, createPrivateKey, generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';
import type { JsonWebKey } from 'node:crypto';

/** The part of a fetch answer used here (node-fetch's and the platform's both have it). */
export interface OAuthResponse {
  status: number;
  ok: boolean;
  headers: { get(name: string): string | null };
  text(): Promise<string>;
}
export interface OAuthRequestInit {
  method: string;
  headers: Record<string, string>;
  body?: string;
}
export type OAuthFetch<R extends OAuthResponse = OAuthResponse> = (url: string, init: OAuthRequestInit) => Promise<R>;

/** What discovery found about the server that signs the account in. */
export interface AuthorizationServer {
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  parEndpoint: string;
  revocationEndpoint: string | null;
}

/** A sign-in that waits for the person to come back from their server. Holds secrets: keep it encrypted. */
export interface PendingSignIn {
  did: string;
  pdsUrl: string;
  server: AuthorizationServer;
  verifier: string;
  key: JsonWebKey;
}

/** A signed-in session at the old server. Holds secrets: keep it encrypted. */
export interface OAuthSession {
  did: string;
  pdsUrl: string;
  server: AuthorizationServer;
  key: JsonWebKey;
  accessToken: string;
  refreshToken: string | null;
  expiresAt: number;
  scope: string;
}

export interface OAuthClientConfig<R extends OAuthResponse = OAuthResponse> {
  clientId: string;
  redirectUri: string;
  scope: string;
  fetch: OAuthFetch<R>;
  now?: () => number;
}

export type OAuthErrorCode = 'unsupported' | 'unavailable' | 'refused' | 'expired';

/** `refused`: the server said no. `expired`: the session is over, and the person has to sign in again. */
export class AtprotoOAuthError extends Error {
  code: OAuthErrorCode;

  constructor(code: OAuthErrorCode, message: string) {
    super(message);
    this.name = 'AtprotoOAuthError';
    this.code = code;
  }
}

const MAX_ANSWER_CHARS = 256 * 1024;
/** Refresh this long before the access token ends, so a request never starts with one about to. */
const REFRESH_MARGIN_MS = 60_000;

const base64url = (value: Buffer | string): string => Buffer.from(value).toString('base64url');
const sha256url = (value: string): string => createHash('sha256').update(value).digest('base64url');
const originOf = (url: string): string => new URL(url).origin;

function requireHttpsUrl(value: unknown, what: string): string {
  if (typeof value !== 'string' || !URL.canParse(value) || new URL(value).protocol !== 'https:') {
    throw new AtprotoOAuthError('unsupported', `The server gives no usable ${what}`);
  }
  return value;
}

function listOf(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : [];
}

async function jsonOf(response: OAuthResponse): Promise<Record<string, unknown>> {
  try {
    const text = await response.text();
    if (text.length > MAX_ANSWER_CHARS) return {};
    const value: unknown = JSON.parse(text);
    return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

export class AtprotoOAuthClient<R extends OAuthResponse = OAuthResponse> {
  private readonly config: OAuthClientConfig<R>;
  private readonly now: () => number;
  /** The newest DPoP nonce of each origin; losing one costs a retry. */
  private readonly nonces = new Map<string, string>();

  constructor(config: OAuthClientConfig<R>) {
    this.config = config;
    this.now = config.now ?? Date.now;
  }

  /** The document that `clientId` has to serve. */
  metadata(clientName: string): Record<string, unknown> {
    return {
      client_id: this.config.clientId,
      client_name: clientName,
      client_uri: originOf(this.config.clientId),
      redirect_uris: [this.config.redirectUri],
      scope: this.config.scope,
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
      application_type: 'web',
      dpop_bound_access_tokens: true
    };
  }

  /** The server that signs in the accounts of `pdsUrl` (for bsky.social's many servers, that is bsky.social). */
  async discover(pdsUrl: string): Promise<AuthorizationServer> {
    const pds = originOf(pdsUrl);
    const resource = await this.document(`${pds}/.well-known/oauth-protected-resource`);
    const issuer = requireHttpsUrl(listOf(resource.authorization_servers)[0], 'sign-in server');
    if (resource.resource !== pds || issuer !== originOf(issuer)) {
      throw new AtprotoOAuthError('unsupported', 'The server describes its sign-in wrongly');
    }
    const meta = await this.document(`${issuer}/.well-known/oauth-authorization-server`);
    if (
      meta.issuer !== issuer ||
      meta.client_id_metadata_document_supported !== true ||
      !listOf(meta.dpop_signing_alg_values_supported).includes('ES256') ||
      !listOf(meta.code_challenge_methods_supported).includes('S256') ||
      !listOf(meta.scopes_supported).includes('atproto')
    ) {
      throw new AtprotoOAuthError('unsupported', 'The server does not offer ATProto sign-in for apps');
    }
    return {
      issuer,
      authorizationEndpoint: requireHttpsUrl(meta.authorization_endpoint, 'sign-in page'),
      tokenEndpoint: requireHttpsUrl(meta.token_endpoint, 'token address'),
      parEndpoint: requireHttpsUrl(meta.pushed_authorization_request_endpoint, 'request address'),
      revocationEndpoint: typeof meta.revocation_endpoint === 'string' ? meta.revocation_endpoint : null
    };
  }

  /** Start signing in: the page to send the person to, and what `finish` needs when they come back with `state`. */
  async start(input: { did: string; pdsUrl: string; loginHint: string; state: string }) {
    const pdsUrl = originOf(input.pdsUrl);
    const server = await this.discover(pdsUrl);
    const verifier = randomBytes(32).toString('base64url');
    const key = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ format: 'jwk' });
    const { response, body } = await this.form(server.parEndpoint, key, {
      client_id: this.config.clientId,
      redirect_uri: this.config.redirectUri,
      response_type: 'code',
      response_mode: 'query',
      scope: this.config.scope,
      state: input.state,
      code_challenge: sha256url(verifier),
      code_challenge_method: 'S256',
      login_hint: input.loginHint
    });
    if (!response.ok || typeof body.request_uri !== 'string') this.fail(response, 'The server refused the sign-in');
    const url = new URL(server.authorizationEndpoint);
    url.searchParams.set('client_id', this.config.clientId);
    url.searchParams.set('request_uri', body.request_uri as string);
    const pending: PendingSignIn = { did: input.did, pdsUrl, server, verifier, key };
    return { url: url.toString(), pending };
  }

  /** The person is back with `code`. The session is for the account the sign-in was started for, or it is refused. */
  async finish(pending: PendingSignIn, answer: { code: string; iss?: string | null }): Promise<OAuthSession> {
    // Without this check another server's answer could be used here (RFC 9207).
    if (answer.iss !== pending.server.issuer) {
      throw new AtprotoOAuthError('refused', 'The answer comes from another server');
    }
    const { response, body } = await this.form(pending.server.tokenEndpoint, pending.key, {
      grant_type: 'authorization_code',
      client_id: this.config.clientId,
      redirect_uri: this.config.redirectUri,
      code: answer.code,
      code_verifier: pending.verifier
    });
    if (!response.ok) this.fail(response, 'The server did not finish the sign-in');
    const { did, pdsUrl, server, key } = pending;
    return this.sessionOf(body, { did, pdsUrl, server, key, refreshToken: null });
  }

  /** The session itself while it lasts, or a new one in its place (keep it: the old refresh token is used up). */
  async refreshed(session: OAuthSession, { force = false } = {}): Promise<OAuthSession> {
    if (!force && session.expiresAt - REFRESH_MARGIN_MS > this.now()) return session;
    if (!session.refreshToken) throw new AtprotoOAuthError('expired', 'The sign-in at the old server has ended');
    const { response, body } = await this.form(session.server.tokenEndpoint, session.key, {
      grant_type: 'refresh_token',
      client_id: this.config.clientId,
      refresh_token: session.refreshToken
    });
    if (response.status === 400 || response.status === 401) {
      throw new AtprotoOAuthError('expired', 'The sign-in at the old server has ended');
    }
    if (!response.ok) this.fail(response, 'The sign-in at the old server could not be renewed');
    return this.sessionOf(body, session);
  }

  /** A request to the old server as the account. The caller refreshes the session first (`refreshed`). */
  async request(session: OAuthSession, path: string, init: { method: string; json?: unknown }): Promise<R> {
    const url = new URL(path, session.pdsUrl);
    if (url.origin !== session.pdsUrl) throw new AtprotoOAuthError('refused', 'Not an address of the old server');
    return this.withNonce(
      url.toString(),
      session.key,
      init.method,
      session.accessToken,
      {
        accept: 'application/json',
        ...(init.json === undefined ? {} : { 'content-type': 'application/json' })
      },
      init.json === undefined ? undefined : JSON.stringify(init.json)
    );
  }

  /** End the session at the server. Never throws: the tokens end by themselves too. */
  async signOut(session: OAuthSession): Promise<void> {
    if (!session.server.revocationEndpoint) return;
    try {
      await this.form(session.server.revocationEndpoint, session.key, {
        client_id: this.config.clientId,
        token: session.refreshToken ?? session.accessToken
      });
    } catch {
      // It ends by itself.
    }
  }

  private sessionOf(
    body: Record<string, unknown>,
    base: Pick<OAuthSession, 'did' | 'pdsUrl' | 'server' | 'key' | 'refreshToken'>
  ): OAuthSession {
    const { access_token: accessToken, refresh_token: refreshToken, scope, sub, token_type: type } = body;
    if (typeof accessToken !== 'string' || typeof scope !== 'string' || String(type).toLowerCase() !== 'dpop') {
      throw new AtprotoOAuthError('refused', 'The server gave no usable session');
    }
    // The session has to be for the account whose identity named this server: anyone else's proves nothing.
    if (sub !== base.did) throw new AtprotoOAuthError('refused', 'Another account signed in');
    if (!scope.split(' ').includes('atproto')) throw new AtprotoOAuthError('refused', 'The account was not approved');
    const seconds = Number(body.expires_in);
    return {
      did: base.did,
      pdsUrl: base.pdsUrl,
      server: base.server,
      key: base.key,
      accessToken,
      refreshToken: typeof refreshToken === 'string' ? refreshToken : base.refreshToken,
      expiresAt: this.now() + (Number.isFinite(seconds) && seconds > 0 ? seconds : 300) * 1000,
      scope
    };
  }

  private fail(response: OAuthResponse, message: string): never {
    const busy = response.status >= 500 || response.status === 429;
    throw new AtprotoOAuthError(busy ? 'unavailable' : 'refused', message);
  }

  private async document(url: string): Promise<Record<string, unknown>> {
    const response = await this.config.fetch(url, { method: 'GET', headers: { accept: 'application/json' } });
    if (response.status >= 500 || response.status === 429) {
      throw new AtprotoOAuthError('unavailable', 'The old server is not answering right now');
    }
    // A server without the document (an old one) offers no sign-in for apps.
    return response.ok ? jsonOf(response) : {};
  }

  private async form(url: string, key: JsonWebKey, fields: Record<string, string>) {
    const headers = { accept: 'application/json', 'content-type': 'application/x-www-form-urlencoded' };
    const encoded = new URLSearchParams(fields).toString();
    let response = await this.withProof(url, key, 'POST', null, headers, encoded);
    let body = await jsonOf(response);
    if (response.status === 400 && body.error === 'use_dpop_nonce') {
      response = await this.withProof(url, key, 'POST', null, headers, encoded);
      body = await jsonOf(response);
    }
    return { response, body };
  }

  private async withNonce(
    url: string,
    key: JsonWebKey,
    method: string,
    accessToken: string,
    headers: Record<string, string>,
    body?: string
  ): Promise<R> {
    const response = await this.withProof(url, key, method, accessToken, headers, body);
    const wantsNonce =
      response.status === 401 && (response.headers.get('www-authenticate') ?? '').includes('use_dpop_nonce');
    if (!wantsNonce) return response;
    await response.text().catch(() => '');
    return this.withProof(url, key, method, accessToken, headers, body);
  }

  private async withProof(
    url: string,
    key: JsonWebKey,
    method: string,
    accessToken: string | null,
    headers: Record<string, string>,
    body?: string
  ): Promise<R> {
    const { origin, pathname } = new URL(url);
    const nonce = this.nonces.get(origin);
    const { kty, crv, x, y } = key;
    const header = { typ: 'dpop+jwt', alg: 'ES256', jwk: { kty, crv, x, y } };
    const claims = {
      jti: randomUUID(),
      htm: method,
      htu: `${origin}${pathname}`,
      iat: Math.floor(this.now() / 1000),
      ...(nonce ? { nonce } : {}),
      ...(accessToken ? { ath: sha256url(accessToken) } : {})
    };
    const input = `${base64url(JSON.stringify(header))}.${base64url(JSON.stringify(claims))}`;
    const signature = sign('sha256', Buffer.from(input), {
      key: createPrivateKey({ key, format: 'jwk' }),
      dsaEncoding: 'ieee-p1363'
    });
    const response = await this.config.fetch(url, {
      method,
      headers: {
        ...headers,
        dpop: `${input}.${base64url(signature)}`,
        ...(accessToken ? { authorization: `DPoP ${accessToken}` } : {})
      },
      ...(body === undefined ? {} : { body })
    });
    const next = response.headers.get('dpop-nonce');
    if (next) {
      if (this.nonces.size > 1000) this.nonces.clear();
      this.nonces.set(origin, next);
    }
    return response;
  }
}
