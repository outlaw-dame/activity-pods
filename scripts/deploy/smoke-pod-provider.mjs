#!/usr/bin/env node
/**
 * Read-only smoke test for a deployed pod provider. Creates no account, writes
 * nothing, sends no credentials.
 *
 *   POD_BASE_URL=https://pods.example.org FRONTEND_URL=https://login.example.org \
 *     node scripts/deploy/smoke-pod-provider.mjs
 *
 * Checks, after waiting up to READY_TIMEOUT_MS (default 5 min) for the backend:
 *   1. NodeInfo discovery and document (the Moleculer API and triple store answer)
 *   2. OIDC discovery stays on this origin; JWKS has public keys only (Redis-backed provider)
 *   3. /.well-known/config.js names this origin
 *   4. WebFinger for an account that can't exist answers 404 (or 400), never 5xx
 *   5. Frontend serves its app shell (when FRONTEND_URL is set)
 *
 * EXPECT_SIGNUP states what the deployment must advertise about new accounts:
 *   closed  NodeInfo openRegistrations is false (every production deployment
 *           that is not a verified hosted-staging provider)
 *   open    NodeInfo openRegistrations is true: the ordinary provider on a
 *           verified hosted-staging deployment, whose /auth/signup is open
 * Both also require the app-driven account provisioning capability (the
 * separate, non-activated candidate path) to stay disabled and fail-closed.
 * REQUIRE_CLOSED_SIGNUP=true is the older spelling of EXPECT_SIGNUP=closed.
 */

import assert from 'node:assert/strict';
import { appendFile } from 'node:fs/promises';
import { setTimeout as sleep } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';

const MAX_BYTES = 256 * 1024;

function originOf(value, name, allowHttp = false) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${name} must be an absolute URL`);
  }
  assert.ok(url.protocol === 'https:' || (allowHttp && url.protocol === 'http:'), `${name} must use https`);
  return url.origin;
}

async function get(url, { accept = 'application/json', timeoutMs = 10_000 } = {}) {
  const response = await fetch(url, { redirect: 'manual', headers: { accept }, signal: AbortSignal.timeout(timeoutMs) });
  const chunks = [];
  let bytes = 0;
  if (response.body) {
    for await (const chunk of response.body) {
      bytes += chunk.length;
      if (bytes > MAX_BYTES) throw new Error(`${url}: response larger than ${MAX_BYTES} bytes`);
      chunks.push(chunk);
    }
  }
  return { status: response.status, headers: response.headers, text: Buffer.concat(chunks).toString('utf8') };
}

const json = (res, label) => {
  assert.equal(res.status, 200, `${label}: HTTP ${res.status}`);
  try {
    return JSON.parse(res.text);
  } catch {
    throw new Error(`${label}: body is not JSON`);
  }
};

const SIGNUP_EXPECTATIONS = ['open', 'closed'];

/** EXPECT_SIGNUP, or the older REQUIRE_CLOSED_SIGNUP=true; '' when neither is set. */
export function expectedSignup(env = process.env) {
  const expected = env.EXPECT_SIGNUP || '';
  if (expected && !SIGNUP_EXPECTATIONS.includes(expected)) throw new Error('EXPECT_SIGNUP must be open, closed or empty');
  if (env.REQUIRE_CLOSED_SIGNUP === 'true') {
    if (expected === 'open') throw new Error('EXPECT_SIGNUP=open contradicts REQUIRE_CLOSED_SIGNUP=true');
    return 'closed';
  }
  return expected;
}

export async function smoke({ base, frontend, readyTimeoutMs = 300_000, log = console.log, allowHttp = false, expectSignup: requested = '', requireClosedSignup = false }) {
  const origin = originOf(base, 'POD_BASE_URL', allowHttp);
  assert.ok(!(requireClosedSignup && requested === 'open'), 'expectSignup=open contradicts requireClosedSignup');
  const expectSignup = requireClosedSignup ? 'closed' : requested;
  assert.ok(expectSignup === '' || SIGNUP_EXPECTATIONS.includes(expectSignup), 'expectSignup must be open, closed or empty');
  const results = [];
  const check = async (name, fn) => {
    await fn();
    results.push(name);
    log(`ok - ${name}`);
  };

  // Dynamic routes can register before their backing services finish startup.
  // Share one bounded budget across discovery and the document itself. Retry
  // transport failures and transient startup statuses only; schema, origin
  // and security assertions are never retried or converted into success.
  const deadline = Date.now() + readyTimeoutMs;
  const readinessJson = async (url, label) => {
    let delay = 250;
    for (;;) {
      let res;
      let reason;
      try {
        res = await get(url, { timeoutMs: Math.max(1, Math.min(10_000, deadline - Date.now())) });
      } catch (error) {
        // Fetch/stream transport errors are transient; the explicit byte cap
        // or another unexpected local failure is not.
        if (!(error instanceof TypeError) && !["TimeoutError", "AbortError"].includes(error?.name)) throw error;
        reason = error.message;
      }
      if (res && ![404, 408, 429, 500, 502, 503, 504].includes(res.status)) return json(res, label);
      if (res) reason = `${label}: HTTP ${res.status}`;
      const remaining = deadline - Date.now();
      if (remaining <= 0) throw new Error(`backend not ready: ${reason}`);
      await sleep(Math.min(remaining, delay));
      delay = Math.min(5000, delay * 2);
    }
  };
  const discovery = await readinessJson(`${origin}/.well-known/nodeinfo`, 'NodeInfo discovery');

  await check('NodeInfo discovery and document', async () => {
    const link = discovery?.links?.find(l => typeof l?.href === 'string' && /nodeinfo\.diaspora\.software\/ns\/schema\//.test(l.rel));
    assert.ok(link, 'NodeInfo discovery lists no schema link');
    assert.equal(new URL(link.href).origin, origin, 'NodeInfo document must be on this origin');
    const doc = await readinessJson(link.href, 'NodeInfo document');
    assert.equal(typeof doc?.software?.name, 'string', 'NodeInfo has no software name');
    assert.ok(doc?.protocols?.includes?.('activitypub'), 'NodeInfo does not list activitypub');
    if (expectSignup === 'closed') assert.equal(doc.openRegistrations, false, 'NodeInfo must advertise closed registrations');
    if (expectSignup === 'open') assert.equal(doc.openRegistrations, true, 'NodeInfo must advertise open registrations');
  });

  if (expectSignup) {
    // The ordinary /auth/signup is what opens on hosted staging; the
    // app-driven account provisioning capability stays disabled either way.
    await check('provider advertises closed account provisioning', async () => {
      const res = await get(`${origin}/.well-known/provider-capabilities`);
      const document = json(res, 'provider capabilities');
      const capabilities = Array.isArray(document?.capabilities) ? document.capabilities.filter(c => c?.id === 'provider.account.provisioning') : [];
      assert.equal(capabilities.length, 1, 'exactly one account provisioning capability required');
      assert.equal(capabilities[0].status, 'disabled', 'account provisioning must be disabled');
      assert.equal(document?.security?.failClosed, true, 'provider must advertise fail-closed security');
      assert.match(res.headers.get('cache-control') || '', /(?:^|,)\s*no-store\s*(?:,|$)/i, 'capability response must not be cached');
    });
  }

  await check('OIDC discovery and public signing keys', async () => {
    const oidc = await readinessJson(`${origin}/.well-known/openid-configuration`, 'OIDC discovery');
    assert.equal(oidc.issuer, `${origin}/`, 'OIDC issuer must be this origin');
    for (const key of ['authorization_endpoint', 'token_endpoint', 'jwks_uri']) {
      assert.equal(new URL(oidc[key]).origin, origin, `OIDC ${key} must stay on this origin`);
    }
    const jwks = await readinessJson(oidc.jwks_uri, 'JWKS');
    assert.ok(Array.isArray(jwks.keys) && jwks.keys.length > 0, 'JWKS has no keys');
    for (const key of jwks.keys) {
      for (const field of ['d', 'p', 'q', 'dp', 'dq', 'qi', 'k']) {
        assert.equal(Object.hasOwn(key, field), false, 'JWKS discloses private key material');
      }
    }
  });

  await check('frontend config names this origin', async () => {
    const res = await get(`${origin}/.well-known/config.js`, { accept: '*/*' });
    assert.equal(res.status, 200, `config.js: HTTP ${res.status}`);
    assert.ok(res.text.includes(origin), 'config.js does not name this origin');
  });

  await check('WebFinger answers 404 for an account that cannot exist', async () => {
    const host = new URL(origin).host;
    const res = await get(`${origin}/.well-known/webfinger?resource=${encodeURIComponent(`acct:smoke-${Date.now()}-absent@${host}`)}`);
    // 404 is SemApps' answer for an unknown account; anything 5xx means the lookup itself broke.
    assert.ok(res.status === 404 || res.status === 400, `WebFinger: HTTP ${res.status} (expected 404)`);
  });

  if (frontend) {
    const frontOrigin = originOf(frontend, 'FRONTEND_URL', allowHttp);
    await check('frontend serves the app shell', async () => {
      const res = await get(`${frontOrigin}/`, { accept: 'text/html' });
      assert.equal(res.status, 200, `frontend: HTTP ${res.status}`);
      assert.match(res.text, /<div id="root"><\/div>/, 'frontend app shell missing');
    });
  }
  return results;
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) {
  Promise.resolve()
    .then(() => smoke({
      base: process.env.POD_BASE_URL,
      frontend: process.env.FRONTEND_URL || '',
      readyTimeoutMs: Number(process.env.READY_TIMEOUT_MS) || 300_000,
      expectSignup: expectedSignup()
    }))
    .then(async results => {
      if (process.env.GITHUB_STEP_SUMMARY) {
        await appendFile(process.env.GITHUB_STEP_SUMMARY, `Smoke: ${results.length} checks passed\n`);
      }
    })
    .catch(error => {
      console.error(`::error::smoke test failed: ${error.message}`);
      process.exit(1);
    });
}
