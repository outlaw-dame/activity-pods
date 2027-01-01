// Signs in to apps through a real oidc-provider with a remembered browser session, for
// tests/oidc-app-approval.test.ts. A separate Node process because oidc-provider is ES-module-only.
//
//   node oidc-app-approval-run.mts
//
// Uses config/oidc.js with the built-in memory adapter, the credential fence and the app approval check the
// Solid-OIDC service installs, and solid-oidc.mts' own browserInteraction for the login prompt; the browser below
// stands in for the login page and its "Continue as" button. Prints one JSON line with the outcome of each step.
import crypto from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import Provider, { interactionPolicy } from 'oidc-provider';
import { SignJWT, decodeJwt, exportJWK, generateKeyPair } from 'jose';
import type { JWK, KeyLike } from 'jose';
import { SolidOidcService } from '../../services/solid/solid-oidc.mts';
import { installOidcCredentialFence } from '../../utils/oidc-credential-fence.mts';
import { installOidcAppApproval } from '../../utils/oidc-app-approval.mts';

const require = createRequire(import.meta.url);
const backend = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const baseConfig = require(path.join(backend, 'config', 'oidc.js')) as (
  settings: Record<string, string>,
  privateJwk: unknown
) => Record<string, unknown>;

const WEB_ID = 'https://pod.example/alice';
// Another identity of the same person, chosen on the login page.
const SECOND_ID = 'https://pod.example/second';
const APPROVED = 'https://paper.example/app';
const OTHER = 'https://other.example/app';
const redirectOf = (clientId: string): string => new URL('/callback', clientId).href;

const { privateKey } = await generateKeyPair('ES256', { extractable: true });
const privateJwk = { ...(await exportJWK(privateKey)), alg: 'ES256', use: 'sig', kid: 'test' };
const server = http.createServer();
await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
const issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

const config = baseConfig(
  { baseUrl: issuer, frontendUrl: 'https://pod.example', cookieSecret: crypto.randomBytes(32).toString('hex') },
  privateJwk
);
config.clients = [APPROVED, OTHER].map(clientId => ({
  client_id: clientId,
  token_endpoint_auth_method: 'none',
  redirect_uris: [redirectOf(clientId)],
  grant_types: ['authorization_code', 'refresh_token'],
  response_types: ['code']
}));

// With OIDC_RUN_REDIS_URL, tokens and grants go to the Pod's own Redis adapter (config/oidc-adapter.js), as on the
// server, under a prefix of this run's own; otherwise to oidc-provider's memory adapter. The Redis adapter has limits
// the memory one doesn't (a grant's tokens may live at most MAX_GRANT_TTL_SECONDS), which only this catches.
const redisUrl = process.env.OIDC_RUN_REDIS_URL;
const redisPrefix = `oidc-run-${crypto.randomUUID()}:`;
interface RedisClient {
  quit(): Promise<unknown>;
  scan(...args: unknown[]): Promise<[string, string[]]>;
  del(...keys: string[]): Promise<unknown>;
}
type RedisCtor = new (url: string, options?: Record<string, unknown>) => RedisClient;
let redisClient: RedisClient | undefined;
if (redisUrl) {
  const Redis = require('ioredis') as RedisCtor;
  const RedisAdapter = require(path.join(backend, 'config', 'oidc-adapter.js')) as new (
    name: string,
    client: RedisClient
  ) => unknown;
  const client = new Redis(redisUrl, { keyPrefix: redisPrefix, maxRetriesPerRequest: 1 });
  redisClient = client;
  config.adapter = (name: string) => new RedisAdapter(name, client);
}

// The account's app registrations, and whether reading them fails.
const registered = new Set([APPROVED]);
let registryDown = false;
interface Params {
  podOwner?: string;
  appUri?: string;
}
const asked: Params[] = [];
const broker = {
  call: async (action: string, params: Params): Promise<unknown> => {
    if (action === 'app-registrations.isRegistered') {
      asked.push(params);
      if (registryDown) throw new Error('registry unavailable');
      return [WEB_ID, SECOND_ID].includes(params.podOwner ?? '') && registered.has(params.appUri ?? '');
    }
    // The credential fence's reads: no reset, no passkey.
    return [];
  }
};
installOidcCredentialFence(config, {
  interactionPolicy,
  call: broker.call as unknown as Parameters<typeof installOidcCredentialFence>[1]['call']
});
// When each app was last removed (solid-oidc.fenceAppSignIns), in milliseconds.
const removedAt = new Map<string, number>();
const removeApp = (appUri: string) => {
  registered.delete(appUri);
  removedAt.set(appUri, Date.now());
};
installOidcAppApproval(config, {
  Check: interactionPolicy.Check,
  isApproved: (podOwner: string, appUri: string) => broker.call('app-registrations.isRegistered', { appUri, podOwner }),
  fencedAt: async (_podOwner: string, appUri: string) => removedAt.get(appUri)
});
const provider = new Provider(issuer, config);

// Makes the next save of a refresh token fail once, as a refused or interrupted store write would.
let failNextRefreshTokenSave = false;
{
  const RefreshToken = (provider as unknown as { RefreshToken: { prototype: { save(...args: unknown[]): unknown } } })
    .RefreshToken;
  const save = RefreshToken.prototype.save;
  RefreshToken.prototype.save = async function (this: unknown, ...args: unknown[]) {
    if (failNextRefreshTokenSave) {
      failNextRefreshTokenSave = false;
      throw new Error('store write failed');
    }
    return save.apply(this, args);
  };
}
// Who continues on the login page.
let signingIn = WEB_ID;
const callback = provider.callback();
const service = {
  oidc: provider,
  broker,
  dpopRedis: { set: async () => 'OK' },
  settings: { baseUrl: issuer, frontendUrl: 'https://pod.example' }
};
type Req = http.IncomingMessage & { url: string; $params?: Record<string, string>; $ctx?: unknown };
const browserInteraction = SolidOidcService.methods.browserInteraction as unknown as (
  this: unknown,
  req: Req,
  res: http.ServerResponse,
  submit: boolean
) => Promise<void>;
server.on('request', (req: Req, res: http.ServerResponse) => {
  if (!req.url.startsWith('/.oidc/login-completed')) return callback(req, res);
  const { searchParams } = new URL(req.url, issuer);
  req.$params = Object.fromEntries(searchParams);
  req.$ctx = { meta: { webId: signingIn, user: { webId: signingIn, iat: Math.floor(Date.now() / 1000) } } };
  browserInteraction.call(service, req, res, req.method === 'POST').catch((error: { code?: number }) => {
    res.statusCode = error.code || 500;
    res.end(String(error));
  });
});

/** One browser's cookies. */
interface Authorized {
  prompted: boolean;
  appHost?: string | null;
  code: string | null;
  error?: string | null;
  verifier?: string;
  clientId?: string;
  refused?: number;
}
class Browser {
  cookies = new Map<string, string>();
  async get(url: string, method = 'GET', form?: URLSearchParams): Promise<Response> {
    const response = await fetch(url, {
      method,
      body: form,
      redirect: 'manual',
      headers: { cookie: [...this.cookies].map(([name, value]) => `${name}=${value}`).join('; ') }
    });
    for (const line of response.headers.getSetCookie()) {
      const [name = '', value] = (line.split(';')[0] ?? '').split(/=(.*)/s);
      if (value) this.cookies.set(name, value);
      else this.cookies.delete(name);
    }
    return response;
  }
  /**
   * Follows an authorization request to the app. `prompted` when it went to the login page, with the `appHost` that
   * page was given; `click` false stops there, as when the person does not continue.
   */
  async authorize(clientId: string, extra: Record<string, string> = {}, { click = true } = {}): Promise<Authorized> {
    const redirectUri = redirectOf(clientId);
    const verifier = crypto.randomBytes(32).toString('base64url');
    let url = `${issuer}/auth?${new URLSearchParams({
      client_id: clientId,
      redirect_uri: redirectUri,
      response_type: 'code',
      scope: 'openid offline_access webid',
      code_challenge: crypto.createHash('sha256').update(verifier).digest('base64url'),
      code_challenge_method: 'S256',
      ...extra
    })}`;
    let prompted = false;
    let appHost: string | null | undefined;
    for (let hop = 0; hop < 8; hop += 1) {
      let response = await this.get(url);
      if (response.status === 200) {
        // A page that sends its form at once: the Pod leaves the session of the identity before.
        const page = await response.text();
        const action = /<form method="post" action="([^"]+)"/.exec(page)?.[1];
        if (!action) throw new Error(`stopped at ${url}: ${page}`);
        const fields = new URLSearchParams();
        for (const [, name = '', value = ''] of page.matchAll(/name="([^"]+)" value="([^"]*)"/g))
          fields.append(name, value);
        response = await this.get(action, 'POST', fields);
      }
      const location = response.headers.get('location');
      if (!location) throw new Error(`stopped at ${url} with ${response.status}: ${await response.text()}`);
      if (location.startsWith(redirectUri)) {
        const params = new URL(location).searchParams;
        return { prompted, appHost, code: params.get('code'), error: params.get('error'), verifier, clientId };
      }
      url = new URL(location, url).href;
      if (url.startsWith('https://pod.example/login')) {
        prompted = true;
        const page = new URL(url).searchParams;
        appHost = page.get('app_host');
        if (!click) return { prompted, appHost, code: null };
        const login = await this.get(
          `${issuer}/.oidc/login-completed?${new URLSearchParams({
            interactionId: page.get('interaction_id') ?? ''
          })}`,
          'POST'
        );
        if (login.status !== 200) return { prompted, appHost, code: null, refused: login.status };
        url = ((await login.json()) as { returnTo: string }).returnTo;
      }
    }
    throw new Error('too many redirects');
  }
}

/** An app's DPoP key (RFC 9449), and a proof for one token request. */
interface DpopKey {
  privateKey: KeyLike;
  jwk: JWK;
}
async function dpopKey(): Promise<DpopKey> {
  const { privateKey, publicKey } = await generateKeyPair('ES256');
  return { privateKey, jwk: await exportJWK(publicKey) };
}
async function dpopHeader(key: DpopKey | undefined): Promise<Record<string, string>> {
  if (!key) return {};
  const proof = await new SignJWT({ htm: 'POST', htu: `${issuer}/token`, jti: crypto.randomUUID() })
    .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: key.jwk })
    .setIssuedAt()
    .sign(key.privateKey);
  return { DPoP: proof };
}

async function redeem(
  { code, verifier, clientId }: Authorized,
  key?: DpopKey
): Promise<{ status: number; webid?: unknown; refreshToken?: string; idTokenSeconds?: number }> {
  if (!code || !verifier || !clientId) throw new Error('no code to redeem');
  const response = await fetch(`${issuer}/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', ...(await dpopHeader(key)) },
    body: new URLSearchParams({
      client_id: clientId,
      grant_type: 'authorization_code',
      code,
      redirect_uri: redirectOf(clientId),
      code_verifier: verifier
    })
  });
  const body = (await response.json()) as { id_token?: string; refresh_token?: string };
  const claims = body.id_token ? decodeJwt(body.id_token) : undefined;
  return {
    status: response.status,
    webid: claims?.webid,
    refreshToken: body.refresh_token,
    idTokenSeconds: claims?.exp && claims.iat ? claims.exp - claims.iat : undefined
  };
}

async function refresh(
  clientId: string,
  refreshToken: string,
  key?: DpopKey
): Promise<{ status: number; error?: string; refreshToken?: string; idTokenSeconds?: number }> {
  const response = await fetch(`${issuer}/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', ...(await dpopHeader(key)) },
    body: new URLSearchParams({ client_id: clientId, grant_type: 'refresh_token', refresh_token: refreshToken })
  });
  const body = (await response.json()) as { error?: string; refresh_token?: string; id_token?: string };
  const claims = body.id_token ? decodeJwt(body.id_token) : undefined;
  return {
    status: response.status,
    error: body.error,
    refreshToken: body.refresh_token,
    idTokenSeconds: claims?.exp && claims.iat ? claims.exp - claims.iat : undefined
  };
}

/** How long a refresh token was saved for, in seconds. */
async function refreshTokenLifetime(refreshToken: string): Promise<number> {
  const models = provider as unknown as {
    RefreshToken: { find(id: string): Promise<{ exp: number; iat: number } | undefined> };
  };
  const token = await models.RefreshToken.find(refreshToken);
  return token ? token.exp - token.iat : 0;
}

/** Moves a refresh token's issue time back by `fraction` of its lifetime, as if that much time had passed. */
async function ageRefreshToken(refreshToken: string, fraction: number): Promise<void> {
  const models = provider as unknown as {
    RefreshToken: {
      find(id: string): Promise<{ exp: number; iat: number; iiat: number; save(): Promise<unknown> } | undefined>;
    };
  };
  const token = await models.RefreshToken.find(refreshToken);
  if (!token) throw new Error('No such refresh token');
  const shift = Math.ceil((token.exp - token.iat) * fraction);
  token.iat -= shift;
  token.iiat -= shift;
  token.exp -= shift;
  await token.save();
}

/** How long the grant behind a refresh token was saved for, in seconds. */
async function grantLifetime(refreshToken: string): Promise<number> {
  // types/oidc-provider.d.ts declares only what the backend uses; these two models are read only here.
  const models = provider as unknown as {
    RefreshToken: { find(id: string): Promise<{ grantId: string } | undefined> };
    Grant: { find(id: string): Promise<{ exp: number; iat: number } | undefined> };
  };
  const token = await models.RefreshToken.find(refreshToken);
  const grant = token && (await models.Grant.find(token.grantId));
  return grant ? grant.exp - grant.iat : 0;
}

try {
  const out: Record<string, unknown> = {};
  const browser = new Browser();
  // First sign-in: no session yet, so the person signs in on the login page.
  const first = await browser.authorize(APPROVED);
  out.first = { prompted: first.prompted, appHost: first.appHost, redeemed: (await redeem(first)).status };
  // The approved app, with the remembered session: no page.
  const silent = await browser.authorize(APPROVED);
  out.approvedRemembered = { prompted: silent.prompted, webid: (await redeem(silent)).webid };
  out.approvedNone = Boolean((await browser.authorize(APPROVED, { prompt: 'none' })).code);

  // Another site sends the same browser to the Pod.
  out.otherNone = (await browser.authorize(OTHER, { prompt: 'none' })).error;
  const stopped = await browser.authorize(OTHER, {}, { click: false });
  out.otherNoClick = { prompted: stopped.prompted, appHost: stopped.appHost, code: stopped.code };
  const clicked = await browser.authorize(OTHER);
  out.otherClicked = { prompted: clicked.prompted, redeemed: (await redeem(clicked)).status };
  // Clicking once does not approve the app: the next sign-in asks again.
  out.otherAgain = (await browser.authorize(OTHER, {}, { click: false })).prompted;

  // Approving it, then removing it.
  registered.add(OTHER);
  out.otherApproved = (await browser.authorize(OTHER)).prompted;
  removeApp(OTHER);
  out.otherRemoved = (await browser.authorize(OTHER, { prompt: 'none' })).error;

  // Renewals. The app's own DPoP key; a refresh token is issued only to a code exchange that proves it.
  const key = await dpopKey();
  // Without prompt=consent, offline_access is dropped: no refresh token.
  const plain = await redeem(await browser.authorize(APPROVED), key);
  out.plainRefreshToken = Boolean(plain.refreshToken);
  // An app that can't renew keeps a year-long ID token, or it would be signed out every hour.
  out.plainIdTokenSeconds = plain.idTokenSeconds;
  // Without a DPoP proof, no refresh token either: it would work for anyone who copied it.
  out.consentNoDpopRefreshToken = Boolean(
    (await redeem(await browser.authorize(APPROVED, { prompt: 'consent' }))).refreshToken
  );
  // With both, the login page asks (the click is the consent), and the app gets a refresh token whose grant
  // outlives the 30 seconds that broke every renewal.
  const consented = await browser.authorize(APPROVED, { prompt: 'consent' });
  const offline = await redeem(consented, key);
  out.consent = { prompted: consented.prompted, refreshToken: Boolean(offline.refreshToken) };
  out.offlineGrantSeconds = await grantLifetime(offline.refreshToken ?? '');
  out.refreshTokenSeconds = await refreshTokenLifetime(offline.refreshToken ?? '');
  const renewed = await refresh(APPROVED, offline.refreshToken ?? '', key);
  out.renewed = renewed.status;
  // An app that renews gets an hour, from the code exchange and from every renewal.
  out.idTokenSeconds = { signIn: offline.idTokenSeconds, renewed: renewed.idTokenSeconds };
  // A renewal right away keeps the same token, so an app that lost the answer can simply ask again.
  out.renewedKeepsFreshToken = renewed.refreshToken === offline.refreshToken;
  out.retriedRenewal = (await refresh(APPROVED, offline.refreshToken ?? '', key)).status;
  // Once a tenth of its life has passed, a renewal replaces it with a fresh two weeks.
  await ageRefreshToken(offline.refreshToken ?? '', 0.11);
  const later = await refresh(APPROVED, offline.refreshToken ?? '', key);
  out.renewedLaterReplaces = Boolean(later.refreshToken) && later.refreshToken !== offline.refreshToken;
  out.renewedTokenSeconds = await refreshTokenLifetime(later.refreshToken ?? '');
  const again = await refresh(APPROVED, later.refreshToken ?? '', key);
  out.renewedAgain = again.status;
  const current = again.refreshToken ?? later.refreshToken ?? '';
  // The refresh token is bound to the key: without it, or with another, nothing; and the token still works after.
  out.renewedWithoutKey = (await refresh(APPROVED, current)).error;
  out.renewedWithOtherKey = (await refresh(APPROVED, current, await dpopKey())).error;
  // Another app, even an approved one, can't use it.
  registered.add(OTHER);
  out.renewedByOtherApp = (await refresh(OTHER, current, key)).error;
  registered.delete(OTHER);
  // While the registrations can't be read, the renewal is refused as one to retry, and works once they can.
  registryDown = true;
  const outage = await refresh(APPROVED, current, key);
  registryDown = false;
  out.renewedDuringOutage = { status: outage.status, error: outage.error };
  const resumed = await refresh(APPROVED, current, key);
  out.renewedAfterOutage = resumed.status;
  // A replaced token used again ends the whole sign-in: the newest token stops working too.
  out.spentTokenReused = (await refresh(APPROVED, offline.refreshToken ?? '', key)).error;
  out.newestAfterReuse = (await refresh(APPROVED, resumed.refreshToken ?? current, key)).error;

  // Removing the app ends its renewals, and registering it again does not bring them back. A new sign-in renews.
  const before = await redeem(await browser.authorize(APPROVED, { prompt: 'consent' }), key);
  // A code from before the removal, not yet exchanged.
  const pendingCode = await browser.authorize(APPROVED, { prompt: 'consent' });
  removeApp(APPROVED);
  out.renewedAfterRemoval = (await refresh(APPROVED, before.refreshToken ?? '', key)).error;
  await new Promise(resolve => setTimeout(resolve, 1100));
  registered.add(APPROVED);
  out.renewedAfterReapproval = (await refresh(APPROVED, before.refreshToken ?? '', key)).error;
  out.oldCodeAfterReapproval = (await redeem(pendingCode, key)).status;
  const after = await redeem(await browser.authorize(APPROVED, { prompt: 'consent' }), key);
  out.newSignInRenews = (await refresh(APPROVED, after.refreshToken ?? '', key)).status;

  // An app that shows several identities of one person (Paper) signs in once for each, in the same browser. The Pod's own
  // session moves to the last one; the app goes on renewing for both.
  const firstIdentity = await redeem(await browser.authorize(APPROVED, { prompt: 'consent' }), key);
  signingIn = SECOND_ID;
  const secondIdentity = await redeem(await browser.authorize(APPROVED, { prompt: 'consent' }), key);
  signingIn = WEB_ID;
  out.identities = {
    signedIn: [firstIdentity.webid, secondIdentity.webid],
    renewed: [
      (await refresh(APPROVED, firstIdentity.refreshToken ?? '', key)).status,
      (await refresh(APPROVED, secondIdentity.refreshToken ?? '', key)).status
    ]
  };

  // A replacement token that can't be saved leaves the app's token working, so its retry renews. Before
  // (scripts/patch-oidc-provider-rotate-order.js): the old token was already marked used, the retry looked like
  // reuse, and the whole sign-in was revoked.
  await ageRefreshToken(after.refreshToken ?? '', 0.11);
  failNextRefreshTokenSave = true;
  const failedSave = await refresh(APPROVED, after.refreshToken ?? '', key);
  out.failedReplacement = { status: failedSave.status, error: failedSave.error };
  out.retryAfterFailedReplacement = (await refresh(APPROVED, after.refreshToken ?? '', key)).status;

  // When the registrations cannot be read, the person is asked, even for the approved app.
  registryDown = true;
  out.registryDown = (await browser.authorize(APPROVED, {}, { click: false })).prompted;
  registryDown = false;

  out.askedFor = [...new Set(asked.map(params => `${params.podOwner} ${params.appUri}`))].sort();
  process.stdout.write(`${JSON.stringify(out)}\n`);
} finally {
  server.closeAllConnections();
  server.close();
  if (redisUrl && redisClient) {
    // Remove only this run's keys.
    const Redis = require('ioredis') as RedisCtor;
    const plain = new Redis(redisUrl, { maxRetriesPerRequest: 1 });
    let cursor = '0';
    do {
      const [next, keys] = await plain.scan(cursor, 'MATCH', `${redisPrefix}*`, 'COUNT', 500);
      if (keys.length > 0) await plain.del(...keys);
      cursor = next;
    } while (cursor !== '0');
    await plain.quit();
    await redisClient.quit();
  }
}
