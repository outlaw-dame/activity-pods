#!/usr/bin/env node
/**
 * Probe for a provider booted from the real backend image in production mode
 * WITHOUT a hosted-staging authorization (the closed release). Read-only apart
 * from one signup attempt that must be refused before any account effect.
 *
 *   POD_BASE_URL=http://127.0.0.1:3000 node scripts/deploy/closed-release-boot-probe.mjs
 *
 * 1. The deploy smoke test with EXPECT_SIGNUP=closed (NodeInfo, capabilities,
 *    OIDC discovery and public JWKS, config.js, WebFinger).
 * 2. POST /auth/signup answers 503 ATPROTO_PDS_REPOSITORY_NOT_READY.
 * 3. Prints JWKS_SHA256=<hex>, a canonical hash of the public JWKS, so the
 *    workflow can compare it across restarts of the backend and its stores.
 *
 * Plain HTTP is accepted only for a loopback POD_BASE_URL.
 */
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { smoke } from './smoke-pod-provider.mjs';

const base = process.env.POD_BASE_URL || '';
const url = new URL(base);
assert.ok(url.protocol === 'https:' || ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname),
  'plain HTTP only on loopback');
const origin = url.origin;

await smoke({
  base: origin,
  readyTimeoutMs: Number(process.env.READY_TIMEOUT_MS) || 300_000,
  allowHttp: url.protocol === 'http:',
  expectSignup: 'closed'
});

async function bounded(response, max = 65536) {
  const chunks = [];
  let bytes = 0;
  for await (const chunk of response.body ?? []) {
    bytes += chunk.length;
    assert.ok(bytes <= max, 'response exceeds bound');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

// Synthetic, never-valid identity: the gate must refuse before username
// registration, dataset, key, DID or PLC effects.
const signup = await fetch(`${origin}/auth/signup`, {
  method: 'POST',
  redirect: 'manual',
  signal: AbortSignal.timeout(15_000),
  headers: { 'content-type': 'application/json', accept: 'application/json', origin },
  body: JSON.stringify({
    username: `closedprobe${Date.now()}`,
    email: 'closed-release-probe@example.invalid',
    password: createHash('sha256').update(String(Math.random())).digest('hex')
  })
});
const signupText = await bounded(signup);
assert.equal(signup.status, 503, `closed signup must answer 503, got ${signup.status}`);
assert.match(signupText, /ATPROTO_PDS_REPOSITORY_NOT_READY/u, 'closed signup must name the release gate');
console.log('ok - signup refused by the closed release gate');

const discovery = JSON.parse(await bounded(await fetch(`${origin}/.well-known/openid-configuration`, {
  redirect: 'error', signal: AbortSignal.timeout(10_000), headers: { accept: 'application/json' }
})));
const jwks = JSON.parse(await bounded(await fetch(discovery.jwks_uri, {
  redirect: 'error', signal: AbortSignal.timeout(10_000), headers: { accept: 'application/json' }
})));
assert.ok(Array.isArray(jwks.keys) && jwks.keys.length > 0 && jwks.keys.length <= 16);
const canonical = jwks.keys
  .map(key => JSON.stringify(Object.fromEntries(Object.keys(key).sort().map(k => [k, key[k]]))))
  .sort();
console.log(`JWKS_SHA256=${createHash('sha256').update(JSON.stringify(canonical)).digest('hex')}`);
