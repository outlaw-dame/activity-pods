'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const mode = require('../utils/paper-release-mode.mts').default;
const { normalizeHostedManifest, HOSTED_GROUP_RIGHTS: rights } = require('../candidates/hosted-sai-manifest');
const { makeHostedNativeSaiRegistration } = require('../candidates/hosted-native-sai-registration.cjs');
const provider = 'https://provider.example', app = 'https://app.example/app';
const dataset = 'claimtest-abcd1234', owner = provider + '/' + dataset;
const reservationId = '11111111-1111-4111-8111-111111111111';
const callback = 'https://app.example/callback', group = 'https://app.example/required';
const authUri = owner + '/data/auth/1', grantUri = owner + '/data/grants/1', regUri = owner + '/data/regs/1';
const approvedManifest = normalizeHostedManifest({ appUri: app, clientId: app, callbackUri: callback,
  redirectUris: [callback], groups: [{ uri: group, necessity: 'required', rights, needs: [] }] });
function fixture(t, options = {}) {
  t.mock.method(mode, 'hostedStagingAuthorization', () => ({ origins: { provider, callback: new URL(app).origin } }));
  const calls = []; let auth, grant, registration, closed = 0, opened = 0, blocked = false;
  const fenceToken = '22222222-2222-4222-8222-222222222222';
  const register = makeHostedNativeSaiRegistration({ providerOrigin: provider, appClientId: app,
    async composeNativeSai(binding) {
      opened++;
      assert.deepEqual(binding, { ownerWebId: owner, dataset, reservationId, appUri: app, approvedManifest });
      assert(Object.isFrozen(binding)); assert(Object.isFrozen(binding.approvedManifest.manifest.groups[0].rights));
      return {
        assertCurrent: async () => options.storageCurrent !== false,
        async close() { closed++; if (options.closeFails) throw Error('ambiguous close'); },
        async call(action, params, opts) {
          calls.push(action);
          assert.deepEqual(opts, { meta: { webId: owner, dataset }, timeout: 15000, retries: 0 });
          switch (action) {
            case 'triplestore.query':
              assert.match(params.query, /registeredAgent/); assert.match(params.query, /grantee/);
              assert.match(params.query, /GRAPH/); assert.equal(params.dataset, dataset);
              return options.existing === true;
            case 'app-registrations.getForApp': return registration;
            case 'auth-agent.getResourceUri': return owner + '/data/auth-agent';
            case 'collective-consent-fence.begin':
              assert.deepEqual(params, { principal: owner, app });
              if (options.beginFails) throw Error('ambiguous settings write');
              blocked = true;
              return { token: fenceToken, revision: 1, status: 'blocked' };
            case 'access-authorizations.post':
              assert.equal(blocked, true);
              assert.equal(params.resource['interop:grantedBy'], owner);
              assert.equal(params.resource['interop:grantee'], app);
              assert.equal(params.resource['interop:hasAccessNeedGroup'], group);
              assert.deepEqual(params.resource['apods:hasSpecialRights'], rights);
              assert.deepEqual(params.resource['interop:hasDataAuthorization'], []);
              auth = { ...params.resource, id: authUri };
              grant = { ...auth, id: grantUri, 'interop:hasDataGrant': [] };
              if (options.failWrite) throw Error('lost acknowledgement');
              return authUri;
            case 'access-authorizations.getForApp': return [auth];
            case 'access-grants.getForApp':
              return options.extra ? [grant, { ...grant, id: grantUri + '2' }] :
                [{ ...grant, ...(options.broader ? { 'apods:hasSpecialRights': [...rights, 'apods:UpdateWebId'] } : {}) }];
            case 'app-registrations.post':
              assert.equal(blocked, true);
              assert.deepEqual(params.resource['interop:hasAccessGrant'], [grantUri]);
              registration = { ...params.resource, id: regUri }; return regUri;
            case 'collective-consent-fence.finish':
              assert.deepEqual(params, { principal: owner, app, token: fenceToken, expectedRevision: 3 });
              assert.equal(blocked, true);
              assert.equal(registration?.id, regUri);
              if (options.finishFails) throw Error('ambiguous finish');
              if (options.concurrentMutation) return { status: 'blocked', revision: 4 };
              blocked = false;
              return { status: 'stable', revision: options.wrongRevision ? 4 : 3 };
            default: assert.fail('Unexpected native dispatch ' + action);
          }
        }
      };
    }
  });
  const input = { ownerWebId: owner, dataset, reservationId, appUri: app, acceptedAccessNeeds: [],
    acceptedSpecialRights: [...rights].reverse(), approvedManifest, assertCurrent: async () => {} };
  return { register, input, calls, get closed() { return closed; }, get opened() { return opened; }, get blocked() { return blocked; } };
}
test('uses exact approved group and native posts, no remote permission fetch or upgrade', async t => {
  const f = fixture(t);
  assert.equal(await f.register(f.input), regUri);
  assert.deepEqual(f.calls, ['triplestore.query','app-registrations.getForApp','auth-agent.getResourceUri',
    'collective-consent-fence.begin','access-authorizations.post','access-authorizations.getForApp','access-grants.getForApp',
    'app-registrations.post','app-registrations.getForApp','collective-consent-fence.finish']);
  assert.equal(f.closed, 1);
  assert.equal(f.calls.filter(x => x.endsWith('.post')).length, 2);
  assert.equal(f.blocked, false);
});
test('invalid or broader approval and cross-owner input fail before opening storage', async t => {
  const f = fixture(t);
  for (const delta of [{ ownerWebId: owner + '2' }, { appUri: app + '2' },
    { acceptedSpecialRights: rights.slice(1) }, { acceptedSpecialRights: [...rights, 'apods:UpdateWebId'] },
    { approvedManifest: { ...approvedManifest, requirements: { ...approvedManifest.requirements, revision: '0'.repeat(64) } } },
    { assertCurrent: async () => false }]) await assert.rejects(f.register({ ...f.input, ...delta }));
  assert.equal(f.opened, 0); assert.equal(f.calls.length, 0);
});
for (const [name, options] of Object.entries({
  'existing native record': { existing: true }, 'ambiguous fence begin': { beginFails: true }, 'ambiguous native write': { failWrite: true },
  'duplicate grant': { extra: true }, 'overbroad native grant': { broader: true }, 'storage withdrawal': { storageCurrent: false }
})) test(name + ' fails closed without registration post or cleanup', async t => {
  const f = fixture(t, options);
  await assert.rejects(f.register(f.input), { code: 'HOSTED_NATIVE_SAI_REGISTRATION_REFUSED', retryable: false });
  assert.equal(f.closed, 1); assert(!f.calls.includes('app-registrations.post'));
  assert(!f.calls.some(x => /delete|put|upgrade/.test(x)));
  assert(!f.calls.includes('collective-consent-fence.finish'));
  assert(f.calls.filter(x => x === 'access-authorizations.post').length <= 1);
});
test('withdrawal after first native write prevents further dispatch', async t => {
  const f = fixture(t);
  await assert.rejects(f.register({ ...f.input, assertCurrent: async () => !f.calls.includes('access-authorizations.post') }));
  assert.equal(f.calls.at(-1), 'access-authorizations.post'); assert.equal(f.closed, 1);
  assert.equal(f.blocked, true);
});
test('concurrent same-owner call denied, ambiguous close never returns a receipt', async t => {
  const f = fixture(t, { closeFails: true });
  let unblock, ready;
  const waiting = new Promise(resolve => { unblock = resolve; });
  const started = new Promise(resolve => { ready = resolve; });
  let once = true;
  const first = f.register({ ...f.input, assertCurrent: async () => { if (once) { once = false; ready(); await waiting; } } });
  await started;
  try { await assert.rejects(f.register(f.input)); } finally { unblock(); }
  await assert.rejects(first, { code: 'HOSTED_NATIVE_SAI_REGISTRATION_REFUSED' });
  assert.equal(f.opened, 1); assert.equal(f.closed, 1);
});

for (const [name, options] of Object.entries({ 'lost finish acknowledgement': { finishFails: true },
  'concurrent pending mutation': { concurrentMutation: true }, 'unexpected consent revision': { wrongRevision: true } })) {
  test(name + ' refuses a registration receipt without replay', async t => {
    const f = fixture(t, options);
    await assert.rejects(f.register(f.input), { code: 'HOSTED_NATIVE_SAI_REGISTRATION_REFUSED', retryable: false });
    assert.equal(f.calls.filter(x => x === 'collective-consent-fence.finish').length, 1);
    assert.equal(f.closed, 1);
  });
}
