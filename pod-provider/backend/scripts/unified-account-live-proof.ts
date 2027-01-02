'use strict';

// Disposable loopback-only acceptance. No Redis/SQL writes, identity repair,
// live credentials, automatic mutation retries, or production release override.
const assert = require('node:assert/strict');
const { readOwnerOnlyFile } = require('../utils/paper-release-mode.mts');

/** The approved synthetic enrollment; run() checks each field before use. */
interface Enrollment {
  appClientId: string;
  redirectUri: string;
  bearer: string;
  origin: string;
  idempotencyKey: string;
  verification: object;
}
/** The fields of the account-creation answer that validateIdentity() checks. */
interface CreatedAccount {
  provisioning?: { state?: string };
  canonicalAccountId?: string;
  webId: string;
  solid?: { webId?: string };
  activitypub: { actorId?: string; handle?: string; inbox?: string; outbox?: string };
  atproto: { did: string; repoInitialized?: boolean; atprotoPdsUrl: string; handle: string };
}

function origin(value: string) {
  const u = new URL(value);
  assert.ok(
    ['http:', 'https:'].includes(u.protocol) &&
      ['127.0.0.1', '[::1]'].includes(u.hostname) &&
      !u.username &&
      !u.password &&
      !u.search &&
      !u.hash &&
      u.pathname === '/',
    'disposable loopback origin required'
  );
  return u.origin;
}
function sameOrigin(value: string | URL, base: string, allowFragment = false) {
  const u = new URL(value);
  assert.equal(u.origin, base, 'unexpected protocol endpoint origin');
  assert.ok(!u.username && !u.password && (allowFragment || !u.hash), 'invalid endpoint');
  return u;
}
async function request(
  base: string,
  path: string,
  {
    method = 'GET',
    body,
    headers = {},
    timeout = 15000
  }: { method?: string; body?: unknown; headers?: Record<string, string>; timeout?: number } = {}
) {
  const url = sameOrigin(new URL(path, base), base);
  let response;
  try {
    response = await fetch(url, {
      method,
      redirect: 'error',
      signal: AbortSignal.timeout(timeout),
      headers: { Accept: 'application/json', ...(body ? { 'Content-Type': 'application/json' } : {}), ...headers },
      body: body ? JSON.stringify(body) : undefined
    });
  } catch {
    throw Error(method + ' ' + url.pathname + ' transport outcome uncertain; do not replay a mutation');
  }
  if (!response.ok) {
    await response.body?.cancel();
    throw Error(method + ' ' + url.pathname + ' HTTP ' + response.status + '; acceptance incomplete');
  }
  const reader = response.body?.getReader();
  assert.ok(reader, 'missing response body');
  const chunks: Buffer[] = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader!.read();
      if (done) break;
      size += value.byteLength;
      if (size > 1024 * 1024) throw Error('response exceeds acceptance byte limit');
      chunks.push(Buffer.from(value));
    }
  } finally {
    // eslint-disable-next-line @typescript-eslint/no-empty-function -- a failed cancel is ignored
    await reader!.cancel().catch(() => {});
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw Error('invalid acceptance JSON');
  }
}
function validateIdentity(created: CreatedAccount, username: string, base: string) {
  assert.equal(created.provisioning?.state, 'completed', 'account not durably complete');
  assert.equal(created.canonicalAccountId, created.webId, 'canonical WebID mismatch');
  assert.equal(created.solid?.webId, created.webId, 'Solid WebID mismatch');
  assert.equal(created.activitypub?.actorId, created.webId, 'AP actor mismatch');
  const webId = sameOrigin(created.webId, base, true);
  assert.equal(webId.pathname.split('/').filter(Boolean)[0], username);
  assert.equal(created.activitypub.handle, '@' + username + '@' + webId.hostname);
  assert.match(created.atproto?.did || '', /^did:plc:[a-z2-7]{24}$/);
  assert.equal(created.atproto.repoInitialized, true);
  assert.equal(new URL(created.atproto.atprotoPdsUrl).origin, base, 'PDS must be Pod-bound');
  assert.ok(typeof created.atproto.handle === 'string' && created.atproto.handle.startsWith(username + '.'));
  return { webId: created.webId, did: created.atproto.did, handle: created.atproto.handle };
}
async function run({
  base: rawBase,
  enrollment,
  password,
  username,
  email,
  confirmed
}: {
  base: string;
  enrollment: Enrollment;
  password: string;
  username: string;
  email: string;
  confirmed: string | undefined;
}) {
  assert.equal(confirmed, 'confirmed-disposable', 'explicit disposable acceptance required');
  const base = origin(rawBase);
  assert.match(username, /^proof-[a-z0-9]{12,40}$/);
  assert.match(email, /^[^@\s]+@example\.test$/);
  assert.ok(typeof password === 'string' && password.length >= 24, 'strong synthetic password required');
  assert.ok(
    enrollment &&
      typeof enrollment.appClientId === 'string' &&
      typeof enrollment.redirectUri === 'string' &&
      typeof enrollment.bearer === 'string' &&
      enrollment.bearer.length > 0 &&
      typeof enrollment.origin === 'string' &&
      typeof enrollment.idempotencyKey === 'string' &&
      enrollment.idempotencyKey.length >= 16 &&
      enrollment.verification &&
      typeof enrollment.verification === 'object',
    'approved enrollment scope required'
  );
  const created = await request(base, '/api/accounts/create', {
    method: 'POST',
    timeout: 300000,
    headers: {
      Authorization: 'Bearer ' + enrollment.bearer,
      Origin: enrollment.origin,
      'Idempotency-Key': enrollment.idempotencyKey
    },
    body: {
      username,
      email,
      password,
      appClientId: enrollment.appClientId,
      redirectUri: enrollment.redirectUri,
      idempotencyKey: enrollment.idempotencyKey,
      verification: enrollment.verification,
      profile: { displayName: username, summary: 'Disposable unified account acceptance' },
      solid: { enabled: true },
      activitypub: { enabled: true },
      atproto: { enabled: true, didMethod: 'plc' }
    }
  });
  const identity = validateIdentity(created, username, base);
  const actor = await request(base, identity.webId.split('#')[0]!, {
    headers: { Accept: 'application/activity+json' }
  });
  assert.equal(actor.id || actor['@id'], identity.webId);
  assert.equal(actor.preferredUsername, username);
  for (const field of ['inbox', 'outbox'] as const) {
    assert.equal(actor[field], created.activitypub[field]);
    sameOrigin(actor[field], base);
  }
  const wf = await request(
    base,
    '/.well-known/webfinger?resource=' + encodeURIComponent('acct:' + username + '@' + new URL(base).hostname)
  );
  assert.ok(
    wf.links?.some((link: { rel?: string; href?: string }) => link.rel === 'self' && link.href === identity.webId),
    'WebFinger self actor mismatch'
  );
  const resolved = await request(
    base,
    '/xrpc/com.atproto.identity.resolveHandle?handle=' + encodeURIComponent(identity.handle)
  );
  assert.equal(resolved.did, identity.did, 'ATProto handle resolution mismatch');
  const session = await request(base, '/xrpc/com.atproto.server.createSession', {
    method: 'POST',
    body: { identifier: identity.did, password }
  });
  assert.equal(session.did, identity.did);
  assert.equal(session.handle, identity.handle);
  assert.ok(typeof session.accessJwt === 'string' && session.accessJwt.length > 0, 'missing ATProto access token');
  const record = {
    $type: 'app.bsky.feed.post',
    text: 'Disposable unified account acceptance',
    createdAt: new Date().toISOString()
  };
  const posted = await request(base, '/xrpc/com.atproto.repo.createRecord', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + session.accessJwt },
    body: { repo: identity.did, collection: 'app.bsky.feed.post', record }
  });
  assert.ok(typeof posted.uri === 'string' && posted.uri.startsWith('at://' + identity.did + '/app.bsky.feed.post/'));
  const rkey = posted.uri.split('/').pop();
  assert.match(rkey, /^[a-zA-Z0-9._~:-]{1,512}$/);
  assert.ok(typeof posted.cid === 'string' && posted.cid.length > 0);
  const read = await request(
    base,
    '/xrpc/com.atproto.repo.getRecord?' +
      new URLSearchParams({ repo: identity.did, collection: 'app.bsky.feed.post', rkey })
  );
  assert.equal(read.uri, posted.uri);
  assert.equal(read.cid, posted.cid);
  assert.deepEqual(read.value, record);
  // This is a partial protocol usability proof, not hosted release certification.
  return {
    ok: true,
    scope: 'disposable-loopback',
    accountCompletion: true,
    apActorAndWebFinger: true,
    atHandleSessionAndRecord: true,
    apWriteAndRemoteFederation: false
  };
}
// Reuse the bounded, owner-only, no-follow runtime file reader. The approved
// synthetic challenge and bearer are credentials even in a disposable proof.
function readEnrollmentFile(filename: string) {
  const value = JSON.parse(readOwnerOnlyFile(filename));
  assert.ok(
    value &&
      Object.getPrototypeOf(value) === Object.prototype &&
      Object.keys(value).sort().join(',') === 'email,enrollment,password,username',
    'invalid enrollment file'
  );
  return value;
}
module.exports = { run, validateIdentity, origin, readEnrollmentFile };
if (require.main === module) {
  (async () => {
    const env = process.env;
    assert.equal(env.UNIFIED_DISPOSABLE_CONFIRMATION, 'confirmed-disposable');
    assert.ok(!env.UNIFIED_SEED_REDIS || env.UNIFIED_SEED_REDIS === 'false', 'Redis seeding forbidden');
    assert.ok(env.UNIFIED_ENROLLMENT_FILE, 'approved synthetic enrollment file required');
    const config = readEnrollmentFile(env.UNIFIED_ENROLLMENT_FILE!);
    // The challenge is request-bound; the operator must prepare a matching
    // disposable enrollment rather than silently minting a new identity.
    const result = await run({
      base: env.UNIFIED_BACKEND_BASE!,
      confirmed: env.UNIFIED_DISPOSABLE_CONFIRMATION,
      enrollment: config.enrollment,
      username: config.username,
      email: config.email,
      password: config.password
    });
    console.log(JSON.stringify(result));
  })().catch(() => {
    console.error('Unified acceptance failed; reconcile before retrying. No response bodies or credentials logged.');
    process.exitCode = 1;
  });
}
