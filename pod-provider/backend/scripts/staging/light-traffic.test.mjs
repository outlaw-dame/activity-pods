import test from 'node:test';
import assert from 'node:assert/strict';
import { derivePassword, readConfig, round, signup, main } from './light-traffic.mjs';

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
    calls.push({ url, method: init.method, body: init.body ? JSON.parse(init.body) : null, auth: init.headers.authorization });
    const json = (status, data) => new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json' } });
    if (url.endsWith('/auth/login')) return json(loginStatus, loginStatus === 200 ? { token: 't0k' } : { error: 'no' });
    if (url.endsWith('/auth/signup')) return json(200, { token: 't', webId: 'w' });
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
  assert.deepEqual(tally, { posts: 2, likes: 2, reads: 8, failed: 0 });
  const like = calls.find(c => c.body?.type === 'Like');
  assert.equal(like.body.object, 'https://staging.example/oxb/data/n1');
  assert.ok(calls.filter(c => c.url.endsWith('/outbox') && c.method === 'POST').every(c => c.auth === 'Bearer t0k'));
  const logged = lines.join('\n');
  for (const secret of ['t0k', seed, derivePassword(seed, 'oxa')]) assert.ok(!logged.includes(secret));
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
