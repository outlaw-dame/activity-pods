'use strict';

/**
 * Actual disposable Solid-OIDC authorization-code interaction.
 *
 * Exercises real native provider discovery, OIDC client registration,
 * browser-style cookies/redirects, existing user authentication through
 * /.oidc/login-completed, PKCE exchange and JOSE signature verification.
 * No synthetic issuer, mocked JWT service, or passkey-based step-up.
 *
 * The HTTP client emulates navigation to the existing frontend login screen.
 * It does not assert a Playwright-rendered user interface or Group API release.
 */
const assert: typeof import('node:assert/strict') = require('node:assert/strict');
const crypto: typeof import('node:crypto') = require('node:crypto');
const {
  proveNativeMembershipHttp,
  proveNativeScopedEndpoint,
  proveHostedScopedConsentHttp,
  proveNativeScopedUnregister
} = require('./proof-native-membership-http.cts');
const appCredentials = require('./lib/proof-app-credentials.mts');
const { SignJWT, generateKeyPair, exportJWK, createRemoteJWKSet, jwtVerify, calculateJwkThumbprint } = require('jose');

const base = require('./fixtures/g1-provider-origin.cts').providerOrigin();
const app = 'https://app-e2e.test:3443';
const callback = app + '/callback';
const timeoutMs = 30000;

/** The JSON fields this proof reads from the provider's discovery, signup and token responses. */
interface JsonBody {
  issuer?: string;
  authorization_endpoint?: string;
  token_endpoint?: string;
  jwks_uri?: string;
  webId?: string;
  token?: string;
  type?: string;
  nonce?: string;
  id_token?: string;
  text?: string;
  [field: string]: unknown;
}
/** The app's DPoP key pair, with its public JWK once exported. */
interface DpopKeyPair {
  privateKey: import('node:crypto').webcrypto.CryptoKey;
  publicKey: import('node:crypto').webcrypto.CryptoKey;
  publicJwk?: Record<string, unknown>;
}
/** A signed-up disposable Pod owner. */
interface Person {
  webId: string;
  token: string;
}
/** SPARQL JSON result rows: one term per projected variable. */
type Bindings = Partial<Record<string, Term>>[];
interface Term {
  value: string;
}
type RequestOptions = Omit<RequestInit, 'headers'> & { headers?: Record<string, string> };

function random(size = 24) {
  return crypto.randomBytes(size).toString('base64url');
}
function challenge(value: string) {
  return crypto.createHash('sha256').update(value).digest('base64url');
}
// eslint-disable-next-line @typescript-eslint/no-unused-vars -- unused, as it was in the JavaScript
const delay = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

async function response(url: string, options: RequestOptions = {}) {
  return fetch(url, {
    ...options,
    redirect: 'manual',
    signal: AbortSignal.timeout(timeoutMs)
  });
}
async function json(res: Response): Promise<JsonBody | null> {
  const raw = await res.text();
  try {
    return raw ? JSON.parse(raw) : null;
  } catch {
    return { text: raw.slice(0, 500) };
  }
}
function ensure(res: Response, body: unknown, expected: number[], label: string) {
  if (!expected.includes(res.status)) {
    throw new Error(label + ': HTTP ' + res.status + ' ' + JSON.stringify(body).slice(0, 700));
  }
}
class CookieJar {
  declare cookies: Map<string, string>;
  constructor() {
    this.cookies = new Map();
  }
  capture(res: Response) {
    for (const header of res.headers.getSetCookie()) {
      const first = header.split(';', 1)[0]!;
      const at = first.indexOf('=');
      if (at > 0) {
        const name = first.slice(0, at);
        const val = first.slice(at + 1);
        if (!val) this.cookies.delete(name);
        else this.cookies.set(name, val);
      }
    }
  }
  async request(url: string, options: RequestOptions = {}) {
    const cookie = [...this.cookies].map(([k, v]) => k + '=' + v).join('; ');
    const res = await response(url, {
      ...options,
      headers: { ...options.headers, ...(cookie ? { cookie } : {}) }
    });
    this.capture(res);
    return res;
  }
}
async function signup(): Promise<Person> {
  const password = 'G1OIDC!' + random(16);
  for (let attempt = 0; attempt < 12; attempt++) {
    const seed = crypto.randomBytes(16).toString('hex');
    const digest = crypto.createHash('sha256').update(seed).digest('hex');
    const numeric = (BigInt('0x' + digest.slice(0, 16)) % 10000000000000000n).toString().padStart(16, '0');
    const username = 'p8ms' + numeric;
    const res = await response(base + '/auth/signup', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username, email: username + '@example.invalid', password })
    });
    const data = await json(res);
    if ([200, 201].includes(res.status)) {
      assert(data?.webId && data?.token, 'Signup did not return native WebID and session');
      return { webId: data!.webId!, token: data!.token! };
    }
    // Non-idempotent signup may only be retried after explicit moderation denial.
    if (res.status !== 422 || data?.type !== 'USERNAME_NOT_ALLOWED') {
      throw new Error('Native OIDC signup failed: HTTP ' + res.status + ' ' + JSON.stringify(data).slice(0, 400));
    }
  }
  throw new Error('Moderation rejected all bounded username candidates');
}
async function proof(keyPair: DpopKeyPair, method: string, uri: string, nonce: string | null | undefined) {
  const claims: { htm: string; htu: string; jti: string; nonce?: string } = {
    htm: method,
    htu: uri,
    jti: crypto.randomUUID()
  };
  if (nonce) claims.nonce = nonce;
  return new SignJWT(claims)
    .setProtectedHeader({ typ: 'dpop+jwt', alg: 'ES256', jwk: keyPair.publicJwk })
    .setIssuedAt(Math.floor(Date.now() / 1000))
    .sign(keyPair.privateKey);
}

async function providerDatasetRequest(
  dataset: string,
  body: string,
  kind: 'query' | 'update'
): Promise<Bindings | undefined> {
  const triplestore = require('../utils/triplestore-config.mts').resolveTriplestoreSettings();
  const origin = (process.env.FUSEKI_URL || triplestore.url || 'http://fuseki_test:3030/').replace(/\/+$/u, '');
  const credentials =
    'Basic ' +
    Buffer.from(
      (process.env.FUSEKI_USER || triplestore.user || 'admin') +
        ':' +
        (process.env.FUSEKI_PASSWORD || triplestore.password || 'admin')
    ).toString('base64');
  assert.equal(process.env.NODE_ENV, 'test');
  assert.equal(process.env.APODS_ATPROTO_TEST_STORAGE_DISPOSABLE, 'confirmed');
  if (kind === 'update') assert.match(dataset, /^p8ms[0-9]{16}$/u);
  const res = await fetch(origin + '/' + encodeURIComponent(dataset) + '/' + kind, {
    method: 'POST',
    headers: {
      authorization: credentials,
      'content-type': 'application/sparql-' + kind,
      accept: 'application/sparql-results+json'
    },
    body,
    signal: AbortSignal.timeout(20000)
  });
  if (!res.ok) throw new Error('Native Pod RDF assertion ' + kind + ' failed: HTTP ' + res.status);
  if (kind === 'update') {
    await res.body?.cancel();
    return;
  }
  return ((await res.json()) as { results: { bindings: Bindings } }).results.bindings;
}
const providerDatasetQuery = <Row = Bindings[number]>(dataset: string, query: string) =>
  providerDatasetRequest(dataset, query, 'query') as Promise<Row[]>;
const providerDatasetUpdate = (dataset: string, update: string) => providerDatasetRequest(dataset, update, 'update');

// Run against real native HTTP routes with the very same issuer-signed app
// credential and owner session. This disposable provider uses its existing
// legacy Solid ID-token profile, not strict hosted DPoP admission.
async function proveNativeApplicationAcl({
  person,
  token,
  evidence,
  dataset
}: {
  person: Person;
  token: string;
  evidence: { authorization: string; authorizationRegistry: string; registration: string };
  dataset: string;
}) {
  assert.equal(process.env.NODE_ENV, 'test');
  assert.equal(process.env.APODS_ATPROTO_TEST_STORAGE_DISPOSABLE, 'confirmed');
  assert.equal(process.env.APODS_SOLID_OIDC_DPOP_ENFORCE_ENABLED, 'false');
  assert.match(dataset, /^p8ms[0-9]{16}$/u);
  assert.equal(person.webId, base + '/' + dataset);
  const privateTargets = [evidence.authorization, evidence.authorizationRegistry];
  const publicTarget = evidence.registration;
  const targets = [...privateTargets, publicTarget];
  assert.equal(new Set(targets).size, 3);
  for (const target of targets) {
    const u = new URL(target);
    assert.equal(u.origin, base);
    assert.equal(u.href, target);
    assert(target.startsWith(person.webId + '/'));
    assert(!u.hash && !u.search && !u.username && !u.password);
  }
  const request = async (uri: string, bearer: string | null, method = 'GET', body?: string) => {
    const res = await response(uri, {
      method,
      headers: {
        accept: 'application/ld+json',
        ...(await appCredentials.headers(bearer, method, uri)),
        ...(body === undefined ? {} : { 'content-type': 'application/sparql-update' })
      },
      ...(body === undefined ? {} : { body })
    });
    // Never print tokens, resource bodies, or private RDF in diagnostics.
    await res.body?.cancel();
    return res.status;
  };
  // Public registration is intentionally readable. A valid app ID token
  // must get through native authentication; an invalid signature must not.
  assert.equal(await request(publicTarget, person.token), 200, 'Owner public registration read failed');
  assert.equal(await request(publicTarget, token), 200, 'App public registration read failed');
  // The same bound token without a proof is refused: whoever copies it can't use it without the app's key.
  const unproven = await response(publicTarget, {
    headers: { accept: 'application/ld+json', authorization: 'Bearer ' + token }
  });
  await unproven.body?.cancel();
  assert.equal(unproven.status, 401, 'Bound app ID token worked without a DPoP proof');
  const parts = token.split('.');
  assert.equal(parts.length, 3);
  // Corrupt the first signature character (not the base64url padding bits).
  parts[2] = (parts[2]![0] === 'A' ? 'B' : 'A') + parts[2]!.slice(1);
  assert.equal(await request(publicTarget, parts.join('.')), 401, 'Forged signed ID token was not rejected');
  const marker = 'urn:paper:disposable-acl-probe:' + crypto.randomUUID();
  for (const target of privateTargets) {
    assert.equal(await request(target, person.token), 200, 'Owner private native resource read failed');
    const anonymous = await request(target, null);
    assert([401, 403, 404].includes(anonymous), 'Anonymous private native resource was readable');
    const denied = await request(target, token);
    assert(
      [403, 404].includes(denied),
      'Authenticated app private native resource was readable or authentication failed'
    );
    // Both append-style and write-style PATCH require effective rights.
    // Use a new harmless predicate only in the disposable Pod.
    const add = 'INSERT DATA { <' + target + '> <' + marker + '> "probe" . }';
    const remove = 'DELETE DATA { <' + target + '> <' + marker + '> "probe" . }';
    for (const update of [add, remove]) {
      const status = await request(target, token, 'PATCH', update);
      assert.equal(status, 403, 'Application PATCH was not refused by the authorization boundary');
    }
    assert.equal(
      (
        await providerDatasetQuery(
          dataset,
          'SELECT ?value WHERE { { <' +
            target +
            '> <' +
            marker +
            '> ?value } UNION { GRAPH ?g { <' +
            target +
            '> <' +
            marker +
            '> ?value } } } LIMIT 1'
        )
      ).length,
      0
    );
  }
  // Full effective ACL over every Pod resource is not claimed by this test.
}
async function main() {
  const discoveryRes = await response(base + '/.well-known/openid-configuration');
  const discovery = (await json(discoveryRes))!;
  ensure(discoveryRes, discovery, [200], 'OIDC discovery');
  for (const field of ['issuer', 'authorization_endpoint', 'token_endpoint', 'registration_endpoint', 'jwks_uri']) {
    assert(typeof discovery[field] === 'string', 'Missing OIDC ' + field);
  }
  const person = await signup();
  // The existing Solid-OIDC adapter recognizes dereferenceable HTTPS Client
  // ID Documents. Use the very same URI registered through native SAI.
  // Never substitute an unrelated dynamically assigned opaque client ID.
  const canonicalClientId = app + '/app';
  const hostedProof = await require('./proof-hosted-sai-native-readback.cts').prepareHostedSaiProof({
    appUri: canonicalClientId,
    returnUri: callback,
    owner: person.webId,
    query: providerDatasetQuery
  });
  await hostedProof.assertNoDirectAcl();

  const verifier = random(48);
  const state = random(20);
  const nonce = random(20);
  const authorization = new URL(discovery.authorization_endpoint!);
  for (const [k, v] of Object.entries({
    client_id: canonicalClientId,
    redirect_uri: callback,
    response_type: 'code',
    scope: 'openid profile webid',
    state,
    nonce,
    code_challenge: challenge(verifier),
    code_challenge_method: 'S256'
  }))
    authorization.searchParams.set(k, v);

  const browser = new CookieJar();
  let current = authorization.href;
  let loginInteraction: string | null | undefined, resume: string | null | undefined;
  for (let step = 0; step < 12; step++) {
    const u = new URL(current);
    if (u.pathname === '/login') {
      loginInteraction = u.searchParams.get('interaction_id');
      resume = u.searchParams.get('redirect');
      break;
    }
    const res = await browser.request(current);
    if (![301, 302, 303, 307, 308].includes(res.status)) {
      throw new Error(
        'OIDC authorization did not redirect to native login screen: HTTP ' +
          res.status +
          ' ' +
          JSON.stringify(await json(res)).slice(0, 600)
      );
    }
    const location = res.headers.get('location');
    if (!location) throw new Error('OIDC redirect missing Location');
    current = new URL(location, current).href;
  }
  if (!loginInteraction || !resume) {
    throw new Error('Native OIDC login interaction not reached through browser redirects');
  }

  // Existing frontend submits the authenticated local user's token to this
  // native service; there is no new Group credential issuer.
  const logged = await browser.request(base + '/.oidc/login-completed', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      authorization: 'Bearer ' + person.token
    },
    body: JSON.stringify({ interactionId: loginInteraction })
  });
  const loggedBody = await json(logged);
  ensure(logged, loggedBody, [200, 201, 204], 'Native Solid-OIDC login-completed');

  current = new URL(resume, base).href;
  let code: string | null | undefined;
  for (let step = 0; step < 16; step++) {
    const u = new URL(current);
    if (u.origin === app && u.pathname === '/callback') {
      assert.equal(u.searchParams.get('state'), state, 'OIDC state mismatch');
      code = u.searchParams.get('code');
      if (!code) throw new Error('OIDC callback missing authorization code');
      break;
    }
    const res = await browser.request(current);
    if (![301, 302, 303, 307, 308].includes(res.status)) {
      throw new Error(
        'OIDC resume did not redirect to callback: HTTP ' +
          res.status +
          ' ' +
          JSON.stringify(await json(res)).slice(0, 550)
      );
    }
    current = new URL(res.headers.get('location')!, current).href;
  }
  if (!code) throw new Error('OIDC interaction did not generate an authorization code');

  const keyPair: DpopKeyPair = await generateKeyPair('ES256', { extractable: true });
  keyPair.publicJwk = await exportJWK(keyPair.publicKey);
  const tokenRequest = new URLSearchParams({
    grant_type: 'authorization_code',
    client_id: canonicalClientId,
    code,
    redirect_uri: callback,
    code_verifier: verifier
  });
  let tokens: JsonBody | null | undefined;
  for (let attempt = 0; attempt < 2; attempt++) {
    const suppliedNonce = attempt ? tokens?.nonce : null;
    const res = await response(discovery.token_endpoint!, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        DPoP: await proof(keyPair, 'POST', discovery.token_endpoint!, suppliedNonce)
      },
      body: tokenRequest.toString()
    });
    const data = await json(res);
    if (res.ok) {
      tokens = data;
      break;
    }
    const challengeNonce = res.headers.get('dpop-nonce');
    if (attempt === 0 && res.status === 401 && challengeNonce) {
      tokens = { nonce: challengeNonce };
      continue;
    }
    throw new Error('Native Solid-OIDC code exchange: HTTP ' + res.status + ' ' + JSON.stringify(data).slice(0, 600));
  }
  assert(tokens?.id_token, 'Native Solid-OIDC did not issue an ID token');
  const keySet = createRemoteJWKSet(new URL(discovery.jwks_uri!));
  const verified = await jwtVerify(tokens.id_token, keySet, {
    issuer: discovery.issuer,
    audience: canonicalClientId
  });
  assert.equal(verified.payload.webid, person.webId, 'OIDC token WebID does not match authenticated user');
  assert.equal(verified.payload.sub, person.webId, 'OIDC signed subject does not match authenticated user');
  assert.equal(
    verified.payload.azp,
    canonicalClientId,
    'OIDC authorized app does not match its registered client identifier'
  );
  // Signed in with a DPoP proof, so the ID token is bound to the app's key and the Pod accepts it only with a fresh
  // proof from that key on each request (utils/solid-dpop-policy.mts).
  assert.equal(
    verified.payload.cnf?.jkt,
    await calculateJwkThumbprint(keyPair.publicJwk),
    'OIDC ID token is not bound to the app key that signed in'
  );
  appCredentials.register(tokens.id_token, keyPair);
  assert.equal(canonicalClientId, app + '/app', 'Solid-OIDC and SAI must share one exact app URI');
  // An unregistered browser Origin must never receive an ACAO wildcard or
  // an attacker-origin echo from the mounted native token endpoint. Use an
  // invalid code so this probe cannot issue a credential.
  const hostileOrigin = 'https://unregistered-e2e.example';
  const hostile = await response(discovery.token_endpoint!, {
    method: 'POST',
    headers: {
      origin: hostileOrigin,
      'content-type': 'application/x-www-form-urlencoded'
    },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      client_id: canonicalClientId,
      code: 'nonexistent-probe-code',
      redirect_uri: callback,
      code_verifier: verifier
    }).toString()
  });
  const allowOrigin = hostile.headers.get('access-control-allow-origin');
  assert(
    allowOrigin !== '*' && allowOrigin !== hostileOrigin,
    'Unregistered OIDC token browser Origin received permissive CORS'
  );

  // Do not accept disjoint success from two unrelated test users: the very
  // WebID in the signed native OIDC token must grant the same canonical
  // app URI through the existing native SAI registration endpoint.
  const consent = await response(base + '/.auth-agent/register-app', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      authorization: 'Bearer ' + person.token
    },
    body: JSON.stringify({
      appUri: canonicalClientId,
      acceptedAccessNeeds: [],
      acceptedSpecialRights: hostedProof.requiredRights
    })
  });
  ensure(consent, await json(consent), [200, 201], 'Same-user SAI consent');
  const dataset = new URL(person.webId).pathname.split('/').filter(Boolean)[0]!;
  assert(/^p8ms[0-9]{16}$/u.test(dataset), 'Unexpected disposable Pod dataset');
  const nativeEvidence = await hostedProof.verifyPersisted();
  await proveNativeApplicationAcl({ person, token: tokens.id_token, evidence: nativeEvidence, dataset });
  await proveNativeMembershipHttp({
    owner: person.webId,
    token: person.token,
    appToken: tokens.id_token,
    query: providerDatasetQuery
  });
  const scoped = await proveNativeScopedEndpoint({
    owner: person.webId,
    token: person.token,
    appToken: tokens.id_token,
    app: canonicalClientId,
    query: providerDatasetQuery,
    update: providerDatasetUpdate
  });
  // A valid registered application credential may read public registration
  // metadata but can never create, upgrade, or revoke an owner's consent.
  for (const route of ['register-app', 'upgrade-app', 'remove-app']) {
    const res = await response(base + '/.auth-agent/' + route, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...(await appCredentials.headers(tokens.id_token, 'POST', base + '/.auth-agent/' + route))
      },
      body: JSON.stringify(
        route === 'remove-app'
          ? { appUri: canonicalClientId }
          : { appUri: canonicalClientId, acceptedAccessNeeds: [], acceptedSpecialRights: hostedProof.requiredRights }
      )
    });
    assert.equal(res.status, 403, 'Registered application reached owner-only lifecycle: ' + route);
    assert.equal(res.headers.get('cache-control'), 'no-store');
    await res.body?.cancel();
  }
  const afterAcl = await hostedProof.verifyPersisted();
  assert.deepEqual(afterAcl.digest, nativeEvidence.digest, 'Native registration evidence changed during ACL probes');
  const authRows = await providerDatasetQuery<{ right: Term }>(
    dataset,
    'SELECT ?right WHERE { ?authorization ' +
      '<http://www.w3.org/ns/solid/interop#grantedBy> ?principal ; ' +
      '<http://www.w3.org/ns/solid/interop#grantee> ?app ; ' +
      '<http://activitypods.org/ns/core#hasSpecialRights> ?right . ' +
      'FILTER(STR(?principal) = ' +
      JSON.stringify(person.webId) +
      ' && ' +
      'STR(?app) = ' +
      JSON.stringify(canonicalClientId) +
      ') }'
  );
  assert(
    authRows.some(row => row.right.value === 'http://activitypods.org/ns/core#CreateGroup'),
    'Native same-user SAI Group capability not persisted on the user Pod'
  );
  assert(
    authRows.some(row => row.right.value === 'http://activitypods.org/ns/core#ManageMembers'),
    'Native same-user SAI ManageMembers right not persisted on the user Pod'
  );
  const subjectHash = crypto
    .createHash('sha256')
    .update(JSON.stringify([person.webId, canonicalClientId, 'apods:CreateGroup']))
    .digest('hex');
  const ledgerRows = await providerDatasetQuery<{ revision: Term; status: Term; pending?: Term }>(
    'settings',
    'PREFIX apods: <http://activitypods.org/ns/core#> ' +
      'SELECT ?revision ?status ?pending WHERE { ' +
      '<urn:apods:collective-consent:' +
      subjectHash +
      '> ' +
      'apods:collectiveConsentRevision ?revision ; ' +
      'apods:collectiveConsentStatus ?status . ' +
      'OPTIONAL { <urn:apods:collective-consent:' +
      subjectHash +
      '> ' +
      'apods:collectivePendingMutation ?pending . } } LIMIT 2'
  );
  assert.equal(ledgerRows.length, 1, 'Same-user provider consent ledger absent/ambiguous');
  assert.equal(ledgerRows[0]!.status.value, 'stable');
  assert(!ledgerRows[0]!.pending, 'Same-user SAI mutation did not finish');
  assert(Number(ledgerRows[0]!.revision.value) >= 2, 'Same-user SAI registration did not advance consent revision');

  // The same owner's registered application credential cannot perform
  // direct-owner lifecycle mutations. No signup or PDS code is changed.
  for (const route of ['register-app', 'upgrade-app', 'remove-app']) {
    const uri = base + '/.auth-agent/' + route;
    const dpop = await new SignJWT({ htm: 'POST', htu: uri, jti: crypto.randomUUID(), ath: challenge(tokens.id_token) })
      .setProtectedHeader({ typ: 'dpop+jwt', alg: 'ES256', jwk: keyPair.publicJwk })
      .setIssuedAt(Math.floor(Date.now() / 1000))
      .sign(keyPair.privateKey);
    const denied = await response(uri, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'DPoP ' + tokens.id_token, DPoP: dpop },
      body: JSON.stringify(
        route === 'remove-app'
          ? { appUri: canonicalClientId }
          : {
              appUri: canonicalClientId,
              acceptedAccessNeeds: [],
              acceptedSpecialRights: ['apods:CreateGroup', 'apods:ReadGroups', 'apods:ManageMembers']
            }
      )
    });
    const deniedBody = await json(denied);
    assert.equal(
      denied.status,
      403,
      'App reached owner-only lifecycle: ' + route + ' ' + JSON.stringify(deniedBody).slice(0, 300)
    );
    assert.equal(deniedBody?.type, 'SAI_REGISTRATION_REFUSED');
    assert.equal(denied.headers.get('cache-control'), 'no-store');
  }
  const afterRows = await providerDatasetQuery<{ right: Term }>(
    dataset,
    'SELECT ?right WHERE { ?authorization ' +
      '<http://www.w3.org/ns/solid/interop#grantedBy> ?principal ; ' +
      '<http://www.w3.org/ns/solid/interop#grantee> ?app ; ' +
      '<http://activitypods.org/ns/core#hasSpecialRights> ?right . ' +
      'FILTER(STR(?principal) = ' +
      JSON.stringify(person.webId) +
      ' && ' +
      'STR(?app) = ' +
      JSON.stringify(canonicalClientId) +
      ') }'
  );
  assert.deepEqual(afterRows.map(r => r.right.value).sort(), authRows.map(r => r.right.value).sort());
  const afterLedger = await providerDatasetQuery(
    'settings',
    'PREFIX apods: <http://activitypods.org/ns/core#> ' +
      'SELECT ?revision ?status ?pending WHERE { ' +
      '<urn:apods:collective-consent:' +
      subjectHash +
      '> ' +
      'apods:collectiveConsentRevision ?revision ; apods:collectiveConsentStatus ?status . ' +
      'OPTIONAL { <urn:apods:collective-consent:' +
      subjectHash +
      '> apods:collectivePendingMutation ?pending . } } LIMIT 2'
  );
  assert.deepEqual(afterLedger, ledgerRows, 'Denied lifecycle must leave authorization ledger unchanged');
  await proveHostedScopedConsentHttp({
    scoped,
    ownerToken: person.token,
    appToken: tokens.id_token,
    app: canonicalClientId
  });
  await proveNativeScopedUnregister({
    scoped,
    ownerToken: person.token,
    appToken: tokens.id_token,
    app: canonicalClientId
  });
  console.log(
    JSON.stringify({
      ok: true,
      proof: 'real-provider-solid-oidc-authorization-code',
      ownerOnlyNativeLifecycle: true,
      deniedAppMutationPreservedRightsAndLedger: true,
      webId: person.webId,
      issuer: discovery.issuer,
      clientIdType: 'https-url',
      guardedHttpsManifestAndNativeGrantReadback: true,
      directOwnerPodAclAbsent: true,
      actualNativePrivateAuthorizationReadsDenied: true,
      actualNativePrivateAuthorizationPatchesDenied: true,
      actualNativeApplicationLifecycleMutationDenied: true,
      actualNativeOwnerAndPublicReadControls: true,
      actualNativeMembershipOwnerAndAppBoundary: true,
      legacySolidIdTokenProfile: true,
      flow: 'native interaction cookie, PKCE, issuer JWKS verified, same-user SAI consent for exact client URI',
      caveat: 'This automates native HTTP browser interactions, not a rendered frontend/Playwright UI'
    })
  );
}
main().catch((error: Error) => {
  console.error('[G1 native Solid-OIDC acceptance] ' + error.message);
  process.exitCode = 1;
});
