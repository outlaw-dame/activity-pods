'use strict';
const assert = require('node:assert/strict');
const { ServiceBroker } = require('moleculer');
const { UsernameCaseMiddleware, normalizeUsername } = require('../middlewares/username-case.mts');

test('usernames reach signup, login and account lookups trimmed and in lowercase', async () => {
  const seen = [];
  const record = name => ({ handler(ctx) { seen.push([name, ctx.params.username]); return true; } });
  const broker = new ServiceBroker({ logger: false, middlewares: [UsernameCaseMiddleware()] });
  broker.createService({ name: 'auth', actions: { signup: record('signup'), login: record('login') } });
  broker.createService({ name: 'auth.account', actions: {
    verify: record('verify'), usernameExists: record('usernameExists'),
    findByUsername: record('findByUsername'), other: record('other')
  } });
  try {
    await broker.start();
    await broker.call('auth.signup', { username: ' Testr1 ', email: 'x@example.org' });
    await broker.call('auth.login', { username: 'TESTR1', password: 'p' });
    await broker.call('auth.account.verify', { username: 'Someone@Example.org', password: 'p' });
    await broker.call('auth.account.usernameExists', { username: 'MiXeD' });
    await broker.call('auth.account.findByUsername', { username: 'Abc' });
    // Other actions keep their params as given.
    await broker.call('auth.account.other', { username: 'KeepMe' });
    assert.deepEqual(seen, [
      ['signup', 'testr1'], ['login', 'testr1'], ['verify', 'someone@example.org'],
      ['usernameExists', 'mixed'], ['findByUsername', 'abc'], ['other', 'KeepMe']
    ]);
  } finally { await broker.stop(); }
  assert.equal(normalizeUsername(undefined), undefined);
  assert.equal(normalizeUsername(42), 42);
});
