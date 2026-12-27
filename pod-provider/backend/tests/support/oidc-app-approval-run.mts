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
import { decodeJwt, exportJWK, generateKeyPair } from 'jose';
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
      return params.podOwner === WEB_ID && registered.has(params.appUri ?? '');
    }
    // The credential fence's reads: no reset, no passkey.
    return [];
  }
};
installOidcCredentialFence(config, {
  interactionPolicy,
  call: broker.call as unknown as Parameters<typeof installOidcCredentialFence>[1]['call']
});
installOidcAppApproval(config, {
  Check: interactionPolicy.Check,
  isApproved: (podOwner: string, appUri: string) => broker.call('app-registrations.isRegistered', { appUri, podOwner })
});
const provider = new Provider(issuer, config);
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
  req.$ctx = { meta: { webId: WEB_ID, user: { webId: WEB_ID, iat: Math.floor(Date.now() / 1000) } } };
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
  async get(url: string, method = 'GET'): Promise<Response> {
    const response = await fetch(url, {
      method,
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
      const response = await this.get(url);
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

async function redeem({
  code,
  verifier,
  clientId
}: Authorized): Promise<{ status: number; webid?: unknown; refreshToken?: string }> {
  if (!code || !verifier || !clientId) throw new Error('no code to redeem');
  const response = await fetch(`${issuer}/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      client_id: clientId,
      grant_type: 'authorization_code',
      code,
      redirect_uri: redirectOf(clientId),
      code_verifier: verifier
    })
  });
  const body = (await response.json()) as { id_token?: string; refresh_token?: string };
  return {
    status: response.status,
    webid: body.id_token ? decodeJwt(body.id_token).webid : undefined,
    refreshToken: body.refresh_token
  };
}

async function refresh(clientId: string, refreshToken: string): Promise<{ status: number; error?: string }> {
  const response = await fetch(`${issuer}/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ client_id: clientId, grant_type: 'refresh_token', refresh_token: refreshToken })
  });
  const body = (await response.json()) as { error?: string };
  return { status: response.status, error: body.error };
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
  registered.delete(OTHER);
  out.otherRemoved = (await browser.authorize(OTHER, { prompt: 'none' })).error;

  // Renewals. Without prompt=consent, offline_access is dropped: no refresh token, a grant for the code exchange only.
  const plain = await redeem(await browser.authorize(APPROVED));
  out.plainRefreshToken = Boolean(plain.refreshToken);
  // With it, the login page asks (the click is the consent), and the app gets a refresh token whose grant outlives
  // the 30 seconds that broke every renewal.
  const consented = await browser.authorize(APPROVED, { prompt: 'consent' });
  const offline = await redeem(consented);
  out.consent = { prompted: consented.prompted, refreshToken: Boolean(offline.refreshToken) };
  out.offlineGrantSeconds = await grantLifetime(offline.refreshToken ?? '');
  const renewed = await refresh(APPROVED, offline.refreshToken ?? '');
  out.renewed = renewed.status;
  // Removing the app ends its renewals; approving it again lets a new sign-in renew.
  const second = await redeem(await browser.authorize(APPROVED, { prompt: 'consent' }));
  registered.delete(APPROVED);
  out.renewedAfterRemoval = (await refresh(APPROVED, second.refreshToken ?? '')).error;
  registered.add(APPROVED);

  // When the registrations cannot be read, the person is asked, even for the approved app.
  registryDown = true;
  out.registryDown = (await browser.authorize(APPROVED, {}, { click: false })).prompted;
  registryDown = false;

  out.askedFor = [...new Set(asked.map(params => `${params.podOwner} ${params.appUri}`))].sort();
  process.stdout.write(`${JSON.stringify(out)}\n`);
} finally {
  server.closeAllConnections();
  server.close();
}
