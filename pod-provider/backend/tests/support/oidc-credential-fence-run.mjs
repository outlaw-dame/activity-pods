// Signs in to a real oidc-provider, resets the password (raises the fence) and signs in again, for
// tests/oidc-credential-fence.test.js. A separate Node process because oidc-provider is ES-module-only.
//
//   node oidc-credential-fence-run.mjs
//
// Uses master's config/oidc.js with the built-in memory adapter. The login form is replaced by a handler that
// completes the login prompt at once. Prints one JSON line with the outcome of each step.
import crypto from 'node:crypto';
import http from 'node:http';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import Provider, { interactionPolicy } from 'oidc-provider';
import { exportJWK, generateKeyPair } from 'jose';
import { installOidcCredentialFence } from '../../utils/oidc-credential-fence.mts';

const require = createRequire(import.meta.url);
const backend = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const baseConfig = require(path.join(backend, 'config', 'oidc.js'));

const WEB_ID = 'https://pod.example/alice';
const CLIENT_ID = 'https://app.example/client.jsonld';
const REDIRECT_URI = 'https://app.example/callback';

const { privateKey } = await generateKeyPair('ES256', { extractable: true });
const privateJwk = { ...(await exportJWK(privateKey)), alg: 'ES256', use: 'sig', kid: 'test' };
const server = http.createServer();
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const issuer = `http://127.0.0.1:${server.address().port}`;

const config = baseConfig(
  { baseUrl: issuer, frontendUrl: 'https://pod.example', cookieSecret: crypto.randomBytes(32).toString('hex') },
  privateJwk
);
config.clients = [{
  client_id: CLIENT_ID, token_endpoint_auth_method: 'none', redirect_uris: [REDIRECT_URI],
  grant_types: ['authorization_code', 'refresh_token'], response_types: ['code']
}];
let fence = 0;
installOidcCredentialFence(config, {
  interactionPolicy,
  fenceAt: async webId => (webId === WEB_ID ? fence : 0)
});
const provider = new Provider(issuer, config);
const callback = provider.callback();
server.on('request', (req, res) => {
  if (!req.url.startsWith('/.oidc/login-completed')) return callback(req, res);
  provider.interactionFinished(req, res, { login: { accountId: WEB_ID, remember: true } }).catch(error => {
    res.statusCode = 500;
    res.end(String(error));
  });
});

/** One browser's cookies. */
class Browser {
  cookies = new Map();
  async get(url) {
    const response = await fetch(url, {
      redirect: 'manual',
      headers: { cookie: [...this.cookies].map(([name, value]) => `${name}=${value}`).join('; ') }
    });
    for (const line of response.headers.getSetCookie()) {
      const [name, value] = line.split(';')[0].split(/=(.*)/s);
      if (value) this.cookies.set(name, value);
      else this.cookies.delete(name);
    }
    return response;
  }
  /** Follows an authorization request to the app; `prompted` when it went through the login form. */
  async authorize(extra = {}) {
    const verifier = crypto.randomBytes(32).toString('base64url');
    let url = `${issuer}/auth?${new URLSearchParams({
      client_id: CLIENT_ID, redirect_uri: REDIRECT_URI, response_type: 'code', scope: 'openid offline_access webid',
      code_challenge: crypto.createHash('sha256').update(verifier).digest('base64url'),
      code_challenge_method: 'S256', ...extra
    })}`;
    let prompted = false;
    for (let hop = 0; hop < 6; hop += 1) {
      const response = await this.get(url);
      const location = response.headers.get('location');
      if (!location) throw new Error(`stopped at ${url} with ${response.status}: ${await response.text()}`);
      if (location.startsWith(REDIRECT_URI)) {
        const params = new URL(location).searchParams;
        return { prompted, code: params.get('code'), error: params.get('error'), verifier };
      }
      if (location.includes('/.oidc/login-completed')) prompted = true;
      url = new URL(location, url).href;
    }
    throw new Error('too many redirects');
  }
}

async function token(params) {
  const response = await fetch(`${issuer}/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ client_id: CLIENT_ID, ...params })
  });
  const body = await response.json();
  return { status: response.status, error: body.error, refreshToken: body.refresh_token };
}
const redeem = ({ code, verifier }) =>
  token({ grant_type: 'authorization_code', code, redirect_uri: REDIRECT_URI, code_verifier: verifier });
/** Refresh tokens from a sign-in at `authTime`, by redeeming a saved code (the login is not under test here). */
async function offlineTokens(authTime) {
  const scope = 'openid offline_access webid';
  const grant = new provider.Grant({ clientId: CLIENT_ID, accountId: WEB_ID });
  grant.addOIDCScope(scope);
  const verifier = crypto.randomBytes(32).toString('base64url');
  const code = await new provider.AuthorizationCode({
    accountId: WEB_ID, client: await provider.Client.find(CLIENT_ID), grantId: await grant.save(),
    redirectUri: REDIRECT_URI, scope, authTime, codeChallengeMethod: 'S256',
    codeChallenge: crypto.createHash('sha256').update(verifier).digest('base64url')
  }).save();
  return redeem({ code, verifier });
}
const refresh = refreshToken => token({ grant_type: 'refresh_token', refresh_token: refreshToken });

try {
  const browser = new Browser();
  const out = {};
  const first = await browser.authorize();
  out.firstPrompted = first.prompted;
  out.redeemBefore = (await redeem(first)).status;
  const tokens = await offlineTokens(Math.floor(Date.now() / 1000));
  const refreshed = await refresh(tokens.refreshToken);
  out.refreshBefore = refreshed.status;
  const remembered = await browser.authorize();
  out.rememberedPrompted = remembered.prompted;

  fence = Date.now();
  out.refreshAfter = await refresh(refreshed.refreshToken ?? tokens.refreshToken);
  out.codeAfter = await redeem(remembered);
  out.silentAfter = (await browser.authorize({ prompt: 'none' })).error;
  // Session times are whole seconds: sign in again in a later one.
  await new Promise(resolve => setTimeout(resolve, 1100));
  const again = await browser.authorize();
  out.againPrompted = again.prompted;
  out.redeemAgain = (await redeem(again)).status;
  const newTokens = await offlineTokens(Math.floor(Date.now() / 1000));
  out.refreshAgain = (await refresh(newTokens.refreshToken)).status;
  out.rememberedAgainPrompted = (await browser.authorize()).prompted;
  process.stdout.write(`${JSON.stringify(out)}\n`);
} finally {
  server.closeAllConnections();
  server.close();
}
