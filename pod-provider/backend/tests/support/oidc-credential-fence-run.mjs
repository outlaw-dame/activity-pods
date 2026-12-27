// Signs in to a real oidc-provider, resets the password (raises the fence) and signs in again, for
// tests/oidc-credential-fence.test.ts. A separate Node process because oidc-provider is ES-module-only.
//
//   node oidc-credential-fence-run.mjs
//
// Uses config/oidc.js with the built-in memory adapter, and solid-oidc.mts' own browserInteraction for the login
// prompt; the browser below stands in for the login form. Prints one JSON line with the outcome of each step.
import crypto from 'node:crypto';
import http from 'node:http';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import Provider, { interactionPolicy } from 'oidc-provider';
import { SignJWT, decodeJwt, exportJWK, generateKeyPair } from 'jose';
import { SolidOidcService } from '../../services/solid/solid-oidc.mts';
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
const PASSKEY = 'a'.repeat(64);
let passkeyStored = true;
const broker = {
  call: async (action, params) => {
    if (action === 'passkeys-api.isCredentialActive') {
      return passkeyStored && params.webId === WEB_ID && params.cid === PASSKEY;
    }
    return fence ? [{ fencedAt: { value: new Date(fence).toISOString() } }] : [];
  }
};
installOidcCredentialFence(config, {
  interactionPolicy,
  call: broker.call
});
const provider = new Provider(issuer, config);
const callback = provider.callback();
server.on('request', (req, res) => {
  if (!req.url.startsWith('/.oidc/login-completed')) return callback(req, res);
  const { searchParams } = new URL(req.url, issuer);
  req.$params = Object.fromEntries(searchParams);
  req.$ctx = { meta: { webId: WEB_ID, user: { webId: WEB_ID, iat: Number(searchParams.get('iat')), cid: searchParams.get('cid') ?? undefined } } };
  const service = {
    oidc: provider, broker, dpopRedis: { set: async () => 'OK' },
    settings: { baseUrl: issuer, frontendUrl: 'https://pod.example' }
  };
  SolidOidcService.methods.browserInteraction.call(service, req, res, req.method === 'POST').catch(error => {
    res.statusCode = error.code || 500;
    res.end(String(error));
  });
});

/** One browser's cookies. */
class Browser {
  cookies = new Map();
  async get(url, method = 'GET') {
    const response = await fetch(url, {
      method,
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
  /**
   * Follows an authorization request to the app; `prompted` when it went through the login form, `refused` when
   * the login was not accepted. `cid` is the passkey used; `iat` is when the provider session used there signed in; `beforeResume` runs
   * between the login and opening its return URL.
   */
  async authorize(extra = {}, { cid, iat = Math.floor(Date.now() / 1000), beforeResume = async () => {} } = {}) {
    const verifier = crypto.randomBytes(32).toString('base64url');
    let url = `${issuer}/auth?${new URLSearchParams({
      client_id: CLIENT_ID, redirect_uri: REDIRECT_URI, response_type: 'code', scope: 'openid offline_access webid',
      code_challenge: crypto.createHash('sha256').update(verifier).digest('base64url'),
      code_challenge_method: 'S256', ...extra
    })}`;
    let prompted = false;
    for (let hop = 0; hop < 8; hop += 1) {
      const response = await this.get(url);
      const location = response.headers.get('location');
      if (!location) throw new Error(`stopped at ${url} with ${response.status}: ${await response.text()}`);
      if (location.startsWith(REDIRECT_URI)) {
        const params = new URL(location).searchParams;
        return { prompted, code: params.get('code'), error: params.get('error'), verifier };
      }
      url = new URL(location, url).href;
      if (url.startsWith('https://pod.example/login')) {
        prompted = true;
        const interactionId = new URL(url).searchParams.get('interaction_id');
        const login = await this.get(`${issuer}/.oidc/login-completed?${new URLSearchParams({ interactionId, iat, ...(cid ? { cid } : {}) })}`, 'POST');
        if (login.status !== 200) return { prompted, refused: login.status };
        url = (await login.json()).returnTo;
        await beforeResume();
      }
    }
    throw new Error('too many redirects');
  }
}

// The app's DPoP key: config/oidc.js issues a public client's refresh token only to a code exchange with a proof.
const dpop = await generateKeyPair('ES256');
const dpopJwk = await exportJWK(dpop.publicKey);
const dpopProof = () =>
  new SignJWT({ htm: 'POST', htu: `${issuer}/token`, jti: crypto.randomUUID() })
    .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: dpopJwk })
    .setIssuedAt()
    .sign(dpop.privateKey);

async function token(params) {
  const response = await fetch(`${issuer}/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', dpop: await dpopProof() },
    body: new URLSearchParams({ client_id: CLIENT_ID, ...params })
  });
  const body = await response.json();
  return { status: response.status, error: body.error, refreshToken: body.refresh_token, idToken: body.id_token };
}
const redeem = ({ code, verifier }) =>
  token({ grant_type: 'authorization_code', code, redirect_uri: REDIRECT_URI, code_verifier: verifier });
/** Refresh tokens from a sign-in at `authTime`, by redeeming a saved code (the login is not under test here). */
async function offlineTokens(authTime, amr) {
  const scope = 'openid offline_access webid';
  const grant = new provider.Grant({ clientId: CLIENT_ID, accountId: WEB_ID });
  grant.addOIDCScope(scope);
  const verifier = crypto.randomBytes(32).toString('base64url');
  const code = await new provider.AuthorizationCode({
    accountId: WEB_ID, client: await provider.Client.find(CLIENT_ID), grantId: await grant.save(),
    redirectUri: REDIRECT_URI, scope, authTime, amr, codeChallengeMethod: 'S256',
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
  const firstTokens = await redeem(first);
  out.redeemBefore = firstTokens.status;
  out.idTokenAuthTime = typeof decodeJwt(firstTokens.idToken).auth_time;
  const tokens = await offlineTokens(Math.floor(Date.now() / 1000));
  const refreshed = await refresh(tokens.refreshToken);
  out.refreshBefore = refreshed.status;
  const remembered = await browser.authorize();
  out.rememberedPrompted = remembered.prompted;

  fence = Date.now();
  out.refreshAfter = await refresh(refreshed.refreshToken ?? tokens.refreshToken);
  out.codeAfter = await redeem(remembered);
  out.silentAfter = (await browser.authorize({ prompt: 'none' })).error;
  // Session times are whole seconds: go on in a later one.
  await new Promise(resolve => setTimeout(resolve, 1100));
  out.oldSessionRefused = (await new Browser().authorize({}, { iat: Math.floor(fence / 1000) - 60 })).refused;
  const again = await browser.authorize();
  out.againPrompted = again.prompted;
  out.redeemAgain = (await redeem(again)).status;
  const newTokens = await offlineTokens(Math.floor(Date.now() / 1000));
  out.refreshAgain = (await refresh(newTokens.refreshToken)).status;
  out.rememberedAgainPrompted = (await browser.authorize()).prompted;

  // One browser signs in with a passkey, another with the password; then the passkey is removed.
  const [byPasskey, byPassword] = [new Browser(), new Browser()];
  const passkeyTokens = await redeem(await byPasskey.authorize({}, { cid: PASSKEY }));
  await redeem(await byPassword.authorize());
  const { amr } = decodeJwt(passkeyTokens.idToken);
  const { amr: secondAmr } = decodeJwt((await redeem(await new Browser().authorize({}, { cid: PASSKEY }))).idToken);
  // What the app learns: that a passkey was used, not which one, nor that both sign-ins used the same one.
  out.passkeyAmr = {
    count: amr.length, method: amr[0].split(':')[0], differs: amr[0] !== secondAmr[0],
    namesPasskey: JSON.stringify(decodeJwt(passkeyTokens.idToken)).includes(PASSKEY)
  };
  const passkeyOffline = await refresh((await offlineTokens(Math.floor(Date.now() / 1000), amr)).refreshToken);
  const passkeyCode = await byPasskey.authorize();
  out.passkeyRemembered = !passkeyCode.prompted;
  passkeyStored = false;
  out.passkeyRemoved = {
    prompted: (await byPasskey.authorize({ prompt: 'none' })).error,
    code: (await redeem(passkeyCode)).error,
    refresh: (await refresh(passkeyOffline.refreshToken)).error,
    passwordBrowserPrompted: (await byPassword.authorize()).prompted
  };
  // Signing in with the password in the same browser is not tied to the removed passkey.
  out.passkeyThenPassword = (await redeem(await byPasskey.authorize())).status;

  // Another browser completes the login, and opens the return URL only after the next reset.
  const heldBack = await new Browser().authorize({ prompt: 'login' }, {
    beforeResume: async () => {
      fence = Date.now();
      await new Promise(resolve => setTimeout(resolve, 1100));
    }
  }).then(result => (result.code ? redeem(result) : result), error => ({ stopped: error.message }));
  out.heldBackTokens = Boolean(heldBack.idToken);
  process.stdout.write(`${JSON.stringify(out)}\n`);
} finally {
  server.closeAllConnections();
  server.close();
}
