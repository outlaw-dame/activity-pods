// node --test scripts/deploy/smoke-pod-provider.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { smoke, expectedSignup } from './smoke-pod-provider.mjs';

function provider(overrides = {}) {
  const server = createServer((req, res) => {
    const origin = `http://127.0.0.1:${server.address().port}`;
    const url = new URL(req.url, origin);
    const send = (status, body, type = 'application/json', headers = {}) => {
      res.writeHead(status, { 'content-type': type, ...headers });
      res.end(typeof body === 'string' ? body : JSON.stringify(body));
    };
    const routes = {
      '/.well-known/nodeinfo': () => send(200, { links: [{ rel: 'http://nodeinfo.diaspora.software/ns/schema/2.1', href: `${origin}/nodeinfo/2.1` }] }),
      '/nodeinfo/2.1': () => send(200, { software: { name: 'activitypods' }, protocols: ['activitypub'], openRegistrations: false }),
      '/.well-known/provider-capabilities': () => send(200, { capabilities: [{ id: 'provider.account.provisioning', status: 'disabled' }], security: { failClosed: true } }, 'application/json', { 'cache-control': 'no-store' }),
      '/.well-known/openid-configuration': () =>
        send(200, {
          issuer: `${origin}/`,
          authorization_endpoint: `${origin}/.oidc/auth`,
          token_endpoint: `${origin}/.oidc/token`,
          jwks_uri: `${origin}/.oidc/jwks`
        }),
      '/.oidc/jwks': () => send(200, { keys: [{ kty: 'RSA', n: 'x', e: 'AQAB' }] }),
      '/.well-known/config.js': () => send(200, `window.CONFIG = { BACKEND_URL: '${origin}/' };`, 'text/javascript'),
      '/.well-known/webfinger': () => send(404, { message: 'not found' }),
      '/': () => send(200, '<html><body><div id="root"></div></body></html>', 'text/html')
    };
    (overrides[url.pathname] ? () => overrides[url.pathname](send, origin) : routes[url.pathname] ?? (() => send(404, {})))();
  });
  return new Promise(resolve => server.listen(0, '127.0.0.1', () => resolve(server)));
}

const run = async (server, extra = {}) => {
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    return await smoke({ base, frontend: base, allowHttp: true, readyTimeoutMs: 2000, log: () => {}, ...extra });
  } finally {
    server.close();
  }
};

test('passes against a healthy provider', async () => {
  assert.equal((await run(await provider())).length, 5);
});

test('fails when JWKS leaks a private key', async () => {
  const server = await provider({ '/.oidc/jwks': send => send(200, { keys: [{ kty: 'RSA', n: 'x', e: 'AQAB', d: 'secret' }] }) });
  await assert.rejects(run(server), /private key material/);
});

test('fails when OIDC points at another origin', async () => {
  const server = await provider({
    '/.well-known/openid-configuration': (send, origin) =>
      send(200, { issuer: `${origin}/`, authorization_endpoint: 'https://evil.example/auth', token_endpoint: `${origin}/t`, jwks_uri: `${origin}/.oidc/jwks` })
  });
  await assert.rejects(run(server), /authorization_endpoint must stay/);
});

test('fails when WebFinger lookups break with a 5xx', async () => {
  const server = await provider({ '/.well-known/webfinger': send => send(500, { message: 'triple store down' }) });
  await assert.rejects(run(server), /WebFinger: HTTP 500/);
});

test('fails when the backend never becomes ready', async () => {
  const server = await provider({ '/.well-known/nodeinfo': send => send(503, {}) });
  await assert.rejects(run(server, { readyTimeoutMs: 100 }), /not ready/);
});

test('refuses plain http outside tests', async () => {
  await assert.rejects(smoke({ base: 'http://pods.example.org', log: () => {} }), /must use https/);
});

const closed = { requireClosedSignup: true };
test('closed-signup read-only smoke includes both advertisements', async () => {
  assert.equal((await run(await provider(), closed)).length, 6);
});
test('closed-signup smoke rejects open or missing NodeInfo registration policy', async () => {
  for (const openRegistrations of [true, undefined]) {
    await assert.rejects(run(await provider({ '/nodeinfo/2.1': send => send(200, { software: { name: 'activitypods' }, protocols: ['activitypub'], openRegistrations }) }), closed), /closed registrations/);
  }
});
test('closed-signup smoke rejects misleading, missing or duplicate capability', async () => {
  for (const capabilities of [[], [{ id: 'provider.account.provisioning', status: 'enabled' }], Array(2).fill({ id: 'provider.account.provisioning', status: 'disabled' })]) {
    await assert.rejects(run(await provider({ '/.well-known/provider-capabilities': send => send(200, { capabilities, security: { failClosed: true } }, 'application/json', { 'cache-control': 'no-store' }) }), closed), /account provisioning/);
  }
});
test('closed-signup smoke rejects stale-cacheable capability advertisement', async () => {
  await assert.rejects(run(await provider({ '/.well-known/provider-capabilities': send => send(200, { capabilities: [{ id: 'provider.account.provisioning', status: 'disabled' }], security: { failClosed: true } }) }), closed), /must not be cached/);
});

// The verified hosted-staging provider opens /auth/signup: NodeInfo must say
// so, while the separate app-driven provisioning capability stays disabled.
const open = { expectSignup: 'open' };
const nodeinfo = openRegistrations => ({
  '/nodeinfo/2.1': send => send(200, { software: { name: 'activitypods' }, protocols: ['activitypub'], openRegistrations })
});
test('open-signup smoke passes against a hosted-staging provider advertising open registrations', async () => {
  assert.equal((await run(await provider(nodeinfo(true)), open)).length, 6);
});
test('open-signup smoke rejects closed or missing NodeInfo registration policy', async () => {
  for (const openRegistrations of [false, undefined, 'true']) {
    await assert.rejects(run(await provider(nodeinfo(openRegistrations)), open), /open registrations/);
  }
});
test('open-signup smoke still requires the app-driven provisioning capability to stay disabled', async () => {
  for (const capabilities of [[], [{ id: 'provider.account.provisioning', status: 'enabled' }]]) {
    await assert.rejects(run(await provider({ ...nodeinfo(true), '/.well-known/provider-capabilities': send => send(200, { capabilities, security: { failClosed: true } }, 'application/json', { 'cache-control': 'no-store' }) }), open), /account provisioning/);
  }
});
test('closed-signup smoke rejects a provider advertising open registrations', async () => {
  await assert.rejects(run(await provider(nodeinfo(true)), { expectSignup: 'closed' }), /closed registrations/);
  await assert.rejects(run(await provider(nodeinfo(true)), closed), /closed registrations/);
});
test('signup expectation comes from EXPECT_SIGNUP or the older REQUIRE_CLOSED_SIGNUP', async () => {
  assert.equal(expectedSignup({}), '');
  assert.equal(expectedSignup({ EXPECT_SIGNUP: 'open' }), 'open');
  assert.equal(expectedSignup({ EXPECT_SIGNUP: 'closed' }), 'closed');
  assert.equal(expectedSignup({ REQUIRE_CLOSED_SIGNUP: 'true' }), 'closed');
  assert.equal(expectedSignup({ REQUIRE_CLOSED_SIGNUP: 'false' }), '');
  assert.throws(() => expectedSignup({ EXPECT_SIGNUP: 'yes' }), /EXPECT_SIGNUP/);
  assert.throws(() => expectedSignup({ EXPECT_SIGNUP: 'open', REQUIRE_CLOSED_SIGNUP: 'true' }), /contradicts/);
  await assert.rejects(smoke({ base: 'https://pods.example.org', log: () => {}, expectSignup: 'maybe' }), /expectSignup/);
});

test('waits for the NodeInfo backing service and OIDC routes, not just discovery', async () => {
  let documents = 0;
  let oidc = 0;
  const server = await provider({
    '/nodeinfo/2.1': send => ++documents === 1 ? send(500, {}) : send(200, { software: { name: 'activitypods' }, protocols: ['activitypub'], openRegistrations: false }),
    '/.well-known/openid-configuration': (send, origin) => ++oidc === 1 ? send(404, {}) : send(200, { issuer: `${origin}/`, authorization_endpoint: `${origin}/a`, token_endpoint: `${origin}/t`, jwks_uri: `${origin}/.oidc/jwks` })
  });
  assert.equal((await run(server, { readyTimeoutMs: 2000, requireClosedSignup: true })).length, 6);
  assert.equal(documents, 2);
  assert.equal(oidc, 2);
});

test('never accepts a permanently failing NodeInfo document', async () => {
  await assert.rejects(run(await provider({ '/nodeinfo/2.1': send => send(500, {}) }), { readyTimeoutMs: 100 }), /not ready/);
});

test('does not retry a successful response with an unsafe schema or key', async () => {
  let calls = 0;
  const server = await provider({ '/.oidc/jwks': send => { calls++; send(200, { keys: [{ kty: 'RSA', d: 'secret' }] }); } });
  await assert.rejects(run(server, { readyTimeoutMs: 2000 }), /private key material/);
  assert.equal(calls, 1);
});
