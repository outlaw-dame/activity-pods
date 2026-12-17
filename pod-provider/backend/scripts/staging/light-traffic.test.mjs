import test from 'node:test';
import assert from 'node:assert/strict';
import { derivePassword, readConfig, readRemoteReads, remoteReadFor, round, signup, main, DEFAULT_REMOTE_READS } from './light-traffic.mjs';

const seed = 'x'.repeat(40);
const env = { STAGING_BASE_URL: 'https://staging.example', STAGING_TRAFFIC_SEED: seed, STAGING_TRAFFIC_USERS: 'oxa,oxb' };

test('passwords are stable per user, differ between users and never equal the seed', () => {
  assert.equal(derivePassword(seed, 'oxa'), derivePassword(seed, 'oxa'));
  assert.notEqual(derivePassword(seed, 'oxa'), derivePassword(seed, 'oxb'));
  assert.ok(!derivePassword(seed, 'oxa').includes(seed));
  assert.throws(() => derivePassword('short', 'oxa'));
});

test('config refuses plain http, paths, bad names and duplicates', () => {
  assert.deepEqual(readConfig(env).users, ['oxa', 'oxb']);
  assert.throws(() => readConfig({ ...env, STAGING_BASE_URL: 'http://staging.example' }));
  assert.throws(() => readConfig({ ...env, STAGING_BASE_URL: 'https://staging.example/x' }));
  assert.throws(() => readConfig({ ...env, STAGING_TRAFFIC_USERS: 'oxa' }));
  assert.throws(() => readConfig({ ...env, STAGING_TRAFFIC_USERS: 'oxa,Ox-B' }));
  assert.throws(() => readConfig({ ...env, STAGING_TRAFFIC_USERS: 'oxa,oxa' }));
});

function fakeFetch(calls, { loginStatus = 200 } = {}) {
  return async (url, init) => {
    const form = init.body instanceof FormData ? Object.fromEntries(init.body) : null;
    calls.push({ url, method: init.method, body: init.body && !form ? JSON.parse(init.body) : null, form, auth: init.headers.authorization, contentType: init.headers['content-type'] });
    const json = (status, data) => new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json' } });
    if (url.endsWith('/auth/login')) return json(loginStatus, loginStatus === 200 ? { token: 't0k' } : { error: 'no' });
    if (url.endsWith('/auth/signup')) return json(200, { token: 't', webId: 'w' });
    if (url.endsWith('/proxy')) return json(200, { type: 'Person' });
    if (init.method === 'POST') return new Response(null, { status: 201, headers: { location: 'https://staging.example/x/data/1' } });
    if (url.endsWith('/outbox')) {
      return json(200, { type: 'OrderedCollection', first: { orderedItems: [{ type: 'Create', object: 'https://staging.example/oxb/data/n1' }] } });
    }
    return json(200, {});
  };
}

test('a round posts, likes the peer\'s latest note and reads, and logs no secrets', async () => {
  const calls = [];
  const lines = [];
  const tally = await round(readConfig(env), { fetchImpl: fakeFetch(calls), log: l => lines.push(l) });
  assert.deepEqual(tally, { posts: 2, likes: 2, reads: 8, failed: 0, remoteReads: 2, remoteFailed: 0 });
  const like = calls.find(c => c.body?.type === 'Like');
  assert.equal(like.body.object, 'https://staging.example/oxb/data/n1');
  assert.ok(calls.filter(c => c.url.endsWith('/outbox') && c.method === 'POST').every(c => c.auth === 'Bearer t0k'));
  const logged = lines.join('\n');
  for (const secret of ['t0k', seed, derivePassword(seed, 'oxa')]) assert.ok(!logged.includes(secret));
});

test('a paged outbox is followed to its first page before liking', async () => {
  const calls = [];
  const base = fakeFetch(calls);
  const paged = async (url, init) => {
    if (init.method !== 'POST' && url.endsWith('/outbox')) {
      calls.push({ url, method: init.method });
      return new Response(JSON.stringify({ type: 'OrderedCollection', first: `${url}?page=1` }), { status: 200 });
    }
    if (url.endsWith('/outbox?page=1')) {
      calls.push({ url, method: init.method });
      return new Response(JSON.stringify({ orderedItems: [{ type: ['Create'], object: { type: 'Note', current: 'https://staging.example/oxb/data/n2' } }] }), { status: 200 });
    }
    return base(url, init);
  };
  const tally = await round(readConfig(env), { fetchImpl: paged, log: () => {} });
  assert.deepEqual(tally, { posts: 2, likes: 2, reads: 10, failed: 0, remoteReads: 2, remoteFailed: 0 });
  assert.ok(calls.some(c => c.body?.type === 'Like' && c.body.object === 'https://staging.example/oxb/data/n2'));
});

test('an outbox page on another host is not followed', async () => {
  const calls = [];
  const base = fakeFetch(calls);
  const offsite = async (url, init) => {
    if (init.method !== 'POST' && url.endsWith('/outbox')) {
      return new Response(JSON.stringify({ type: 'OrderedCollection', first: 'https://elsewhere.example/page' }), { status: 200 });
    }
    if (url.startsWith('https://elsewhere')) throw new Error('left staging');
    return base(url, init);
  };
  const tally = await round(readConfig(env), { fetchImpl: offsite, log: () => {} });
  assert.equal(tally.likes, 0);
  assert.equal(tally.failed, 0);
});

test('a failed login counts as a failure and skips that account', async () => {
  const tally = await round(readConfig(env), { fetchImpl: fakeFetch([], { loginStatus: 401 }), log: () => {} });
  assert.equal(tally.failed, 2);
  assert.equal(tally.posts, 0);
});

test('signup needs an invitation and never logs it', async () => {
  await assert.rejects(signup(readConfig(env), ''));
  const calls = [];
  const lines = [];
  assert.equal(await signup(readConfig(env), 'INV-SECRET', { fetchImpl: fakeFetch(calls), log: l => lines.push(l) }), 0);
  assert.equal(calls.length, 2);
  assert.ok(calls.every(c => c.body.invitationCode === 'INV-SECRET'));
  assert.ok(!lines.join('\n').includes('INV-SECRET'));
});

test('main rejects unknown commands and bad config with status 2', async () => {
  assert.equal(await main(['nope'], env, { err: () => {} }), 2);
  assert.equal(await main(['run'], { ...env, STAGING_TRAFFIC_SEED: '' }, { err: () => {} }), 2);
});


test('maintenance hold does not read credentials or make network requests', async () => {
  const lines = [];
  const guarded = new Proxy({}, { get() { throw new Error('environment must not be read'); } });
  const result = await main(['hold'], guarded, {
    log: line => lines.push(line),
    fetchImpl: async () => { throw new Error('network must not be used'); }
  });
  assert.equal(result, 0);
  assert.deepEqual(lines, ['staging-light-traffic: MAINTENANCE HOLD; no requests attempted']);
  assert.equal(await main(['hold','extra'], env, {err: () => {}}), 2);
});

test('forbidden synthetic logins remain a real failure and cannot create writes', async () => {
  const calls = [];
  const lines = [];
  const result = await main(['run'], env, { fetchImpl: fakeFetch(calls, { loginStatus: 403 }), log: line => lines.push(line) });
  assert.equal(result, 1);
  assert.equal(calls.length, 2);
  assert.ok(calls.every(call => call.url.endsWith('/auth/login')));
  assert.ok(lines.includes('round: 0 posts, 0 likes, 0 reads, 2 failed; 0 remote reads, 0 remote not read'));
});

test('remote reads default to the public list, can be turned off, and refuse unsafe entries', () => {
  assert.deepEqual(readConfig(env).remote, DEFAULT_REMOTE_READS);
  assert.ok(DEFAULT_REMOTE_READS.every(u => u.startsWith('https://')));
  assert.deepEqual(readRemoteReads(DEFAULT_REMOTE_READS.join(','), 'https://staging.example'), DEFAULT_REMOTE_READS);
  assert.deepEqual(readConfig({ ...env, STAGING_REMOTE_READS: 'off' }).remote, []);
  assert.deepEqual(readRemoteReads('https://a.social/users/x, https://b.social/users/y', 'https://staging.example'),
    ['https://a.social/users/x', 'https://b.social/users/y']);
  for (const bad of ['http://a.example/users/x', 'https://u:p@a.example/users/x', 'https://a.example/x#f',
    'https://staging.example/oxa', 'not a url', 'https://a.social/x,https://a.social/x', 'https://a.social',
    'https://127.0.0.1/x', 'https://[::1]/x', 'https://pod-backend.railway.internal/x', 'https://localhost/x', 'https://intranet/x']) {
    assert.throws(() => readRemoteReads(bad, 'https://staging.example'), undefined, bad);
  }
  assert.throws(() => readRemoteReads(Array.from({ length: 21 }, (_, i) => `https://a.social/${i}`).join(','), 'https://staging.example'));
});

test('each account reads a different remote URL, and the hour moves the window', () => {
  const list = ['https://a.example/1', 'https://b.example/2', 'https://c.example/3'];
  const at = hour => new Date(hour * 3_600_000);
  assert.deepEqual([0, 1].map(i => remoteReadFor(list, 2, i, at(0))), ['https://a.example/1', 'https://b.example/2']);
  assert.deepEqual([0, 1].map(i => remoteReadFor(list, 2, i, at(1))), ['https://c.example/3', 'https://a.example/1']);
  assert.equal(remoteReadFor([], 2, 0, at(0)), null);
  const seen = new Set();
  for (let h = 0; h < 4; h += 1) for (let i = 0; i < 5; i += 1) seen.add(remoteReadFor(DEFAULT_REMOTE_READS, 5, i, at(h)));
  assert.equal(seen.size, DEFAULT_REMOTE_READS.length);
});

test('a remote read goes through the account\'s own proxy as a signed GET form and logs only host and status', async () => {
  const calls = [];
  const lines = [];
  const tally = await round(readConfig({ ...env, STAGING_REMOTE_READS: 'https://remote.social/users/r' }),
    { fetchImpl: fakeFetch(calls), log: l => lines.push(l), now: () => new Date(0) });
  const proxied = calls.filter(c => c.url.endsWith('/proxy'));
  assert.deepEqual(proxied.map(c => c.url), ['https://staging.example/oxa/proxy', 'https://staging.example/oxb/proxy']);
  for (const c of proxied) {
    assert.equal(c.method, 'POST');
    assert.equal(c.auth, 'Bearer t0k');
    assert.equal(c.contentType, undefined);
    assert.deepEqual(c.form, { id: 'https://remote.social/users/r', method: 'GET', headers: '{"accept":"application/activity+json"}' });
  }
  assert.equal(tally.remoteReads, 2);
  assert.equal(lines.filter(l => l === 'remote read remote.social: HTTP 200').length, 2);
  assert.ok(!lines.join('\n').includes('Person'));
});

test('a remote server failing is logged but does not fail the round', async () => {
  const calls = [];
  const base = fakeFetch(calls);
  const lines = [];
  let n = 0;
  const flaky = async (url, init) => {
    if (url.endsWith('/proxy')) { n += 1; if (n === 1) return new Response('', { status: 502 }); throw new TypeError('fetch failed'); }
    return base(url, init);
  };
  const result = await main(['run'], { ...env, STAGING_REMOTE_READS: 'https://remote.social/users/r' }, { fetchImpl: flaky, log: l => lines.push(l) });
  assert.equal(result, 0);
  assert.ok(lines.includes('remote read remote.social: HTTP 502'));
  assert.ok(lines.includes('remote read remote.social: TypeError'));
  assert.ok(lines.at(-1).endsWith('0 remote reads, 2 remote not read'));
});

test('with remote reads off, no proxy request is made', async () => {
  const calls = [];
  const tally = await round(readConfig({ ...env, STAGING_REMOTE_READS: 'off' }), { fetchImpl: fakeFetch(calls), log: () => {} });
  assert.equal(calls.filter(c => c.url.endsWith('/proxy')).length, 0);
  assert.equal(tally.remoteReads + tally.remoteFailed, 0);
});
