'use strict';

const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');

class MoleculerError extends Error {
  constructor(message, code, type, data) {
    super(message);
    this.code = code;
    this.type = type;
    this.data = data;
  }
}

const backend = path.join(__dirname, '..');
function load(file, deps) {
  const module = { exports: {} };
  const source = readFileSync(file, 'utf8');
  vm.runInNewContext(source, {
    module, exports: module.exports, process, Buffer, URL, BigInt, Set,
    require(name) {
      if (Object.hasOwn(deps, name)) return deps[name];
      throw new Error('Unexpected dependency ' + name + ' in ' + file);
    }
  }, { filename: file, timeout: 3000 });
  return module.exports;
}
const account = require('../candidates/atproto-signed-repo-proof/pod-account-lookup.cjs');
const consent = require('../candidates/atproto-signed-repo-proof/pod-consent-fence.cjs');
let getPgAuthority = async () => { throw Error('Canonical PostgreSQL unavailable'); };
const native = load(path.join(backend, 'services/utils/atproto-sai-native-fence.js'), {
  moleculer: { Errors: { MoleculerError } },
  '../../candidates/atproto-signed-repo-proof/pod-account-lookup.cjs': account,
  '../../candidates/atproto-signed-repo-proof/pod-consent-fence.cjs': consent,
  '../../utils/atproto-canonical-pg-authority.mts': {
    getProviderAtprotoPgAuthority: (...args) => getPgAuthority(...args)
  }
});

const origin = 'https://paper.example.org';
const owner = origin + '/alice';
const app = origin + '/clients/paper';
const grant = owner + '/data/access-grants/ag1';
const resource = {
  'interop:grantedBy': owner,
  'interop:dataOwner': owner,
  'interop:grantee': app
};
const datasetRow = [{
  account: { value: 'urn:AuthAccount:alice' },
  username: { value: 'alice' }
}];

function setup() {
  const calls = [];
  let status = 'active';
  let revision = '1';
  let skipUpdate = false;
  const ctx = {
    params: { resource, resourceUri: grant },
    meta: { webId: owner },
    call: async (name, params, options) => {
      calls.push({ name, params, options });
      if (name === 'triplestore.query' && params.dataset === 'settings') return datasetRow;
      if (name === 'triplestore.query' && params.dataset === 'alice') {
        return [{
          status: { value: status },
          revision: { value: revision },
          grant: { value: grant }
        }];
      }
      if (name === 'triplestore.update') {
        assert.equal(params.dataset, 'alice');
        assert.match(params.query, /repoConsentRevision/);
        if (!skipUpdate && status === 'active') {
          status = 'blocked'; revision = '2';
        }
        return undefined;
      }
      if (name.endsWith('.getContainerUri')) {
        return owner + '/data/' + name.split('.')[0] + '/';
      }
      if (name === 'webacl.resource.hasRights') {
        assert.equal(params.webId, owner);
        return { append: true, write: true };
      }
      throw Error('Unexpected native service action: ' + name);
    }
  };
  return {
    calls, ctx,
    setSkipUpdate(value) { skipUpdate = value; },
    current() { return { status, revision }; }
  };
}

const oldEnabled = process.env.APODS_ATPROTO_SAI_NATIVE_FENCE_ENABLED;
const oldApps = process.env.APODS_ATPROTO_SAI_FENCED_APPS;
const oldCanonical = process.env.APODS_ATPROTO_CANONICAL_PG_AUTHORITY_ENABLED;
function env(enabled, apps = app) {
  // Each test opts into canonical PG explicitly, preserving the legacy Jena
  // fixture behavior and preventing inherited environment drift.
  delete process.env.APODS_ATPROTO_CANONICAL_PG_AUTHORITY_ENABLED;
  if (enabled) {
    process.env.APODS_ATPROTO_SAI_NATIVE_FENCE_ENABLED = 'true';
    process.env.APODS_ATPROTO_SAI_FENCED_APPS = apps;
  } else {
    delete process.env.APODS_ATPROTO_SAI_NATIVE_FENCE_ENABLED;
    delete process.env.APODS_ATPROTO_SAI_FENCED_APPS;
  }
}
process.on('exit', () => {
  if (oldEnabled === undefined) delete process.env.APODS_ATPROTO_SAI_NATIVE_FENCE_ENABLED;
  else process.env.APODS_ATPROTO_SAI_NATIVE_FENCE_ENABLED = oldEnabled;
  if (oldApps === undefined) delete process.env.APODS_ATPROTO_SAI_FENCED_APPS;
  else process.env.APODS_ATPROTO_SAI_FENCED_APPS = oldApps;
  if (oldCanonical === undefined) delete process.env.APODS_ATPROTO_CANONICAL_PG_AUTHORITY_ENABLED;
  else process.env.APODS_ATPROTO_CANONICAL_PG_AUTHORITY_ENABLED = oldCanonical;
});

test('canonical PG authority is required, never replaced by a writable RDF grant', async () => {
  env(true);
  process.env.APODS_ATPROTO_CANONICAL_PG_AUTHORITY_ENABLED = 'true';
  getPgAuthority = async () => { throw Error('postgres connection unavailable'); };
  const { ctx, calls } = setup();
  await assert.rejects(
    native.beforeSaiMutation(ctx, 'access-grants', resource, 'post'),
    e => e.code === 503 && e.type === 'ATPROTO_SAI_FENCE_UNAVAILABLE'
  );
  assert.equal(calls.filter(x => x.name === 'triplestore.update').length, 0);
  assert.equal(calls.filter(x => x.name === 'triplestore.query' && x.params.dataset === 'alice').length, 0);
  env(false);
});

test('canonical PG revocation is monotonic and makes no privileged Jena write', async () => {
  env(true);
  process.env.APODS_ATPROTO_CANONICAL_PG_AUTHORITY_ENABLED = 'true';
  let state = 'active';
  let epoch = '1';
  const operations = [];
  getPgAuthority = async () => ({
    async getIdentity({ owner: requestedOwner }) {
      assert.equal(requestedOwner, owner);
      return { owner, did:'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa', state:'active' };
    },
    async getConsent({ owner: requestedOwner, app: requestedApp }) {
      assert.equal(requestedOwner, owner);
      assert.equal(requestedApp, app);
      return { owner, app, grantUri: grant, state, revision: epoch };
    },
    async revoke({ owner: requestedOwner, app: requestedApp, grantUri, expectedRevision }) {
      operations.push({requestedOwner, requestedApp, grantUri, expectedRevision});
      assert.equal(requestedOwner,owner);
      assert.equal(requestedApp,app);
      assert.equal(grantUri,grant);
      assert.equal(expectedRevision,'1');
      state='blocked';epoch='2';
      return {state,revision:epoch};
    }
  });
  const { ctx, calls } = setup();
  const result = await native.beforeSaiMutation(ctx, 'access-grants', resource, 'post');
  assert.equal(result.blocked, true);
  assert.equal(operations.length, 1);
  assert.equal(calls.some(x => x.name === 'triplestore.update'), false);
  assert.equal((await native.beforeSaiMutation(ctx, 'access-grants', resource, 'post')).blocked, true);
  assert.equal(operations.length, 1, 'blocked grant cannot re-authorize');
  env(false);
});

test('pending canonical consent permits owner initial POST but irrevocably fences DELETE', async () => {
  env(true);
  process.env.APODS_ATPROTO_CANONICAL_PG_AUTHORITY_ENABLED = 'true';
  let state = 'pending', revision = '1', revokeCalls = 0;
  const placeholder = owner + '/.private/pending-consent/6a45c54c-5b3f-4f42-8fd8-1e4e68a7d21d';
  getPgAuthority = async () => ({
    async getIdentity() { return { owner, state: 'active' }; },
    async getConsent() { return { owner, app, grantUri: placeholder, state, revision }; },
    async revoke({ owner: who, app: client, grantUri: pointer, expectedRevision }) {
      assert.equal(who, owner); assert.equal(client, app);
      assert.equal(pointer, placeholder); assert.equal(expectedRevision, '1');
      revokeCalls++; state = 'blocked'; revision = '2';
      return { state, revision };
    }
  });
  const { ctx, calls } = setup();
  const first = await native.beforeSaiMutation(ctx, 'access-grants', resource, 'post');
  assert.equal(first.checked, true); assert.equal(first.pending, true);
  assert.equal(revokeCalls, 0);
  assert.equal(calls.some(c => c.name === 'triplestore.update'), false);
  const denied = await native.beforeSaiMutation(ctx, 'access-grants', resource, 'delete');
  assert.equal(denied.blocked, true); assert.equal(revokeCalls, 1);
  assert.equal((await native.beforeSaiMutation(ctx, 'access-grants', resource, 'post')).blocked, true);
  assert.equal(revokeCalls, 1, 'a blocked grant must not be activated by a later POST');
  env(false);
});

test('pending consent cannot be created using an impersonated app session', async () => {
  env(true);
  process.env.APODS_ATPROTO_CANONICAL_PG_AUTHORITY_ENABLED = 'true';
  getPgAuthority = async () => ({
    getIdentity: async () => ({ owner, state: 'active' }),
    getConsent: async () => ({ owner, app, grantUri: grant, state: 'pending', revision: '1' })
  });
  const { ctx, calls } = setup();
  ctx.meta.webId = app; ctx.meta.impersonatedUser = owner;
  await assert.rejects(native.beforeSaiMutation(ctx, 'access-grants', resource, 'post'),
    e => e.type === 'ATPROTO_SAI_OWNER_REQUIRED');
  assert.equal(calls.length, 0);
  env(false);
});

test('feature-disabled SAI traffic adds no Moleculer or Jena calls', async () => {
  env(false);
  const { ctx, calls } = setup();
  assert.equal((await native.beforeSaiMutation(ctx, 'access-grants', resource, 'post')).checked, false);
  assert.equal(calls.length, 0);
});

test('unrelated application does not touch the repository consent dataset', async () => {
  env(true, origin + '/clients/another');
  const { ctx, calls } = setup();
  assert.equal((await native.beforeSaiMutation(ctx, 'data-authorizations', resource, 'post')).checked, false);
  assert.equal(calls.length, 0);
});

test('unrelated http, fragment and query apps keep their SAI path while the fence is on', async () => {
  env(true);
  const { ctx, calls } = setup();
  for (const other of [
    'http://localhost:3000/clients/dev-app',
    'https://other.example.org/app#this',
    'https://other.example.org/app?client=1'
  ]) {
    for (const [kind, ownerKey] of [['access-grants', 'interop:grantedBy'], ['data-authorizations', 'interop:dataOwner']]) {
      for (const holder of [owner, 'http://localhost:3000/alice', 'https://paper.example.org/alice#me']) {
        for (const operation of ['post', 'delete']) {
          const unrelated = { [ownerKey]: holder, 'interop:grantee': other };
          assert.equal((await native.beforeSaiMutation(ctx, kind, unrelated, operation)).checked, false);
        }
      }
    }
  }
  assert.equal(calls.length, 0);
  // The managed-repository identity rules still apply to approved apps.
  await assert.rejects(
    native.beforeSaiMutation(ctx, 'access-grants', {
      'interop:grantedBy': 'http://paper.example.org/alice', 'interop:grantee': app
    }, 'post')
  );
  await assert.rejects(
    native.beforeSaiMutation(ctx, 'access-grants', {
      'interop:grantedBy': owner + '#me', 'interop:grantee': app
    }, 'post'),
    e => e.type === 'ATPROTO_SAI_FENCE_IDENTITY_INVALID'
  );
  // A grantee that cannot be classified still fails closed.
  await assert.rejects(
    native.beforeSaiMutation(ctx, 'access-grants', { 'interop:grantedBy': owner }, 'post'),
    e => e.type === 'ATPROTO_SAI_FENCE_IDENTITY_INVALID'
  );
  assert.equal(calls.length, 0);
});

test('native grant mutation first durably blocks the exact per-user consent revision', async () => {
  env(true);
  const { ctx, calls, current } = setup();
  const result = await native.beforeSaiMutation(ctx, 'access-grants', resource, 'post');
  assert.equal(result.blocked, true);
  assert.deepEqual(current(), { status: 'blocked', revision: '2' });
  assert.deepEqual(calls.map(x => x.name), [
    'access-grants.getContainerUri',
    'webacl.resource.hasRights',
    'triplestore.query',
    'triplestore.query',
    'access-grants.getContainerUri',
    'triplestore.update',
    'triplestore.query'
  ]);
  assert.match(calls[2].params.query, /LIMIT 2/);
  assert.ok(calls.every(x => x.options && Number.isInteger(x.options.timeout) &&
    x.options.timeout > 0 && x.options.timeout <= 5000),
  'Each Moleculer call has a bounded timeout inside the shared operation budget');
  assert.ok(!calls.some(x => x.name.startsWith('auth.account') || x.name.includes('.list')));
  assert.ok(calls.filter(x => x.name === 'triplestore.update')
    .every(x => x.params.dataset === 'alice' && x.params.webId === 'system'));
});

test('ambiguous update success must not permit a native LDP mutation', async () => {
  env(true);
  const { ctx, calls, setSkipUpdate } = setup();
  setSkipUpdate(true);
  await assert.rejects(
    native.beforeSaiMutation(ctx, 'data-grants', resource, 'post'),
    e => e.code === 503 && e.type === 'ATPROTO_SAI_FENCE_NOT_DURABLE'
  );
  assert.equal(calls.filter(x => x.name === 'triplestore.update').length, 1);
});

test('blocked permissions remain blocked when a second native mutation arrives', async () => {
  env(true);
  const { ctx, calls } = setup();
  await native.beforeSaiMutation(ctx, 'access-authorizations', resource, 'post');
  const priorUpdates = calls.filter(x => x.name === 'triplestore.update').length;
  assert.equal((await native.beforeSaiMutation(ctx, 'data-authorizations', resource, 'post')).blocked, true);
  assert.equal(calls.filter(x => x.name === 'triplestore.update').length, priorUpdates);
});

test('missing owner, malformed app config and unauthorized grant-kind fail without write', async () => {
  env(true);
  const { ctx, calls } = setup();
  await assert.rejects(native.beforeSaiMutation(ctx, 'access-grants', {
    'interop:grantee': app
  }, 'post'), e => e.type === 'ATPROTO_SAI_FENCE_IDENTITY_INVALID');
  await assert.rejects(native.beforeSaiMutation(ctx, 'unknown', resource, 'post'),
    e => e.type === 'ATPROTO_SAI_FENCE_KIND_INVALID');
  env(true, 'not a URI');
  await assert.rejects(native.beforeSaiMutation(ctx, 'access-grants', resource, 'post'));
  assert.equal(calls.length, 0);
});

test('actual AccessGrant and DataGrant hooks use persisted pre-delete identity', async () => {
  env(true);
  const stubLdp = { ControlledContainerMixin: {} };
  for (const serviceName of ['access-grants', 'data-grants']) {
    const s = load(path.join(backend, 'services/sai/' + serviceName + '.js'), {
      '../utils/sai-scoped-lookup.mts': require('../services/utils/sai-scoped-lookup.mts'),
    '../utils/atproto-sai-native-fence': native,
      '@semapps/ldp': stubLdp
    });
    const { ctx, calls } = setup();
    ctx.params.resourceUri = owner + '/data/' + serviceName + '/r1';
    ctx.params.resource = {
      'interop:grantedBy': origin + '/attacker',
      'interop:dataOwner': origin + '/attacker',
      'interop:grantee': origin + '/attacker'
    };
    const instance = { actions: {
      get: async () => ({ ...resource, '@id': grant })
    }};
    const result = await s.hooks.before.delete.call(instance, ctx);
    assert.equal(result, undefined);
    assert.ok(calls.some(x => x.name === 'triplestore.update'));
  }
});

test('native AccessAuthorization post honors the ATProto fence even when Group bridge is off', async () => {
  env(true);
  const s = load(path.join(backend, 'services/sai/access-authorizations.js'), {
    '../utils/sai-scoped-lookup.mts': require('../services/utils/sai-scoped-lookup.mts'),
    '../utils/atproto-sai-native-fence': native,
    '../utils/sai-native-records.mts': require('../services/utils/sai-native-records.mts'),
    '../utils/collective-special-rights.mts': { isGroupRight: () => false, onlyGroupRights: () => false },
    '../../lib/app-block-permissions.mts': require('../lib/app-block-permissions.mts'),
    '@semapps/ldp': { ControlledContainerMixin: {}, arrayOf: x => Array.isArray(x) ? x : x ? [x] : [] },
    '@semapps/mime-types': { MIME_TYPES: { JSON: 'application/json' } }
  });
  const { ctx, calls } = setup();
  delete process.env.PROVIDER_COLLECTIVES_CONSENT_BRIDGE_ENABLED;
  await s.hooks.before.post(ctx);
  assert.ok(calls.some(x => x.name === 'triplestore.update'));
});


test('an unauthorized caller cannot block consent by triggering a SAI before-hook', async () => {
  env(true);
  const { ctx, calls, current } = setup();
  ctx.meta.webId = origin + '/other-user';
  await assert.rejects(
    native.beforeSaiMutation(ctx, 'access-grants', resource, 'post'),
    e => e.code === 403 && e.type === 'ATPROTO_SAI_OWNER_REQUIRED'
  );
  assert.equal(calls.length, 0);
  assert.equal(current().status, 'active');
});

test('an app token impersonating a Pod owner is not a user approval for repository revocation', async () => {
  env(true);
  const { ctx, calls } = setup();
  ctx.meta.webId = app;
  ctx.meta.impersonatedUser = owner;
  await assert.rejects(
    native.beforeSaiMutation(ctx, 'access-grants', resource, 'delete'),
    e => e.code === 403 && e.type === 'ATPROTO_SAI_OWNER_REQUIRED'
  );
  assert.equal(calls.length, 0);
});

test('a denied WebACL permission never writes a consent revocation', async () => {
  env(true);
  const { ctx, calls } = setup();
  const actualCall = ctx.call;
  ctx.call = async (name, params) => {
    if (name === 'webacl.resource.hasRights') {
      calls.push({ name, params });
      return { write: false, append: false };
    }
    return actualCall(name, params);
  };
  await assert.rejects(
    native.beforeSaiMutation(ctx, 'access-grants', resource, 'post'),
    e => e.code === 403 && e.type === 'ATPROTO_SAI_MUTATION_NOT_ALLOWED'
  );
  assert.equal(calls.filter(x => x.name === 'triplestore.update').length, 0);
  assert.equal(calls.filter(x => x.name === 'triplestore.query').length, 0);
});

test('cross-Pod and incorrectly scoped SAI resource URIs cannot revoke a grant', async () => {
  env(true);
  const { ctx, calls } = setup();
  ctx.params.resourceUri = 'https://attacker.example.org/data/access-grants/other';
  await assert.rejects(
    native.beforeSaiMutation(ctx, 'access-grants', resource, 'delete'),
    e => e.code === 403 && e.type === 'ATPROTO_SAI_TARGET_INVALID'
  );
  assert.equal(calls.some(x => x.name === 'triplestore.update'), false);
});


test('approved app changes are recognized without restarting or retaining old grants', async () => {
  env(true);
  const original = setup();
  assert.equal((await native.beforeSaiMutation(
    original.ctx, 'data-grants', resource, 'post'
  )).blocked, true);

  env(true, origin + '/clients/other');
  const later = setup();
  assert.equal((await native.beforeSaiMutation(
    later.ctx, 'data-grants', resource, 'post'
  )).checked, false);
  assert.equal(later.calls.length, 0);
});

test('duplicate, unbounded and noncanonical app allowlists fail before any broker call', async () => {
  for (const invalid of [
    app + ',' + app,
    app + '#fragment',
    app + '?debug=true',
    'x'.repeat(8200)
  ]) {
    env(true, invalid);
    const { ctx, calls } = setup();
    await assert.rejects(
      native.beforeSaiMutation(ctx, 'access-grants', resource, 'post'),
      e => e.type === 'ATPROTO_SAI_FENCE_CONFIG_INVALID'
    );
    assert.equal(calls.length, 0);
  }
});

test('native SAI grant and authorization lookups require a unique owner, application and need', async () => {
  const { findScopedRecord } = require('../services/utils/sai-scoped-lookup.mts');
  for (const prefix of ['access', 'data']) {
    const group = prefix === 'access';
    const needProperty = group ? 'hasAccessNeedGroup' : 'satisfiesAccessNeed';
    const ownerProperty = group ? 'grantedBy' : 'dataOwner';
    const need = origin + '/needs/read-profile';
    for (const kind of ['grants', 'authorizations']) {
      const schema = load(path.join(backend, 'services/sai/' + prefix + '-' + kind + '.js'), {
        '../utils/sai-scoped-lookup.mts': { findScopedRecord },
        '../utils/atproto-sai-native-fence': native,
        '../utils/sai-native-records.mts': require('../services/utils/sai-native-records.mts'),
        '../utils/collective-special-rights.mts': {},
        '../../lib/app-block-permissions.mts': require('../lib/app-block-permissions.mts'),
        '@semapps/mime-types': { MIME_TYPES: {} },
        '@semapps/ldp': { ControlledContainerMixin: {} }
      });
      const ctx = { params: { podOwner: owner, appUri: app, [group ? 'accessNeedGroupUri' : 'accessNeedUri']: need } };
      const base = { ['interop:' + needProperty]: need, ['interop:' + ownerProperty]: owner };
      const rows = ['https://other.example/app', app].map((grantee, i) => ({
        ...base, 'interop:grantee': grantee, id: owner + '/grant-' + i
      }));
      const service = { actions: { list: async ({ filters, webId }) => {
        assert.equal(webId, owner);
        const matches = rows.filter(row => Object.entries(filters).every(([key, value]) =>
          row['interop:' + key.split('#')[1]] === value));
        return { 'ldp:contains': matches };
      } } };
      const lookup = () => schema.actions[group ? 'getByAccessNeedGroup' : 'getByAccessNeed'].call(service, ctx);
      assert.equal((await lookup()).id, rows[1].id);
      rows.push({ ...rows[1], id: owner + '/duplicate' });
      await assert.rejects(lookup);
      ctx.params.appUri = undefined;
      await assert.rejects(lookup);
    }
  }
});

// Run the ordinary remote-document generator too: a constructor refactor
// must preserve both data authorizations and selected special rights.
test('native access authorization generator forwards actual data grant identifiers', async () => {
  const s = load(path.join(backend, 'services/sai/access-authorizations.js'), {
    '../utils/sai-scoped-lookup.mts': require('../services/utils/sai-scoped-lookup.mts'),
    '../utils/sai-native-records.mts': require('../services/utils/sai-native-records.mts'),
    '../utils/atproto-sai-native-fence': native,
    '../utils/collective-special-rights.mts': {},
    '../../lib/app-block-permissions.mts': require('../lib/app-block-permissions.mts'),
    '@semapps/mime-types': { MIME_TYPES: { JSON: 'application/json' } },
    '@semapps/ldp': { ControlledContainerMixin: {}, arrayOf: x => Array.isArray(x) ? x : x ? [x] : [] }
  });
  const group = app + '/group', need = app + '/need', agent = owner + '/agent', data = owner + '/data/authorization';
  let written;
  const ctx = { params: { accessNeedGroups: [group], acceptedAccessNeeds: [need],
    acceptedSpecialRights: ['apods:ReadGroups'], podOwner: owner, appUri: app },
    async call(action) {
      if (action === 'ldp.remote.get') return { 'interop:hasAccessNeed': [need], 'apods:hasSpecialRights': ['apods:ReadGroups'] };
      if (action === 'data-authorizations.generateFromAccessNeed') return data;
      if (action === 'auth-agent.getResourceUri') return agent;
      assert.fail('Unexpected call ' + action);
    } };
  await s.actions.generateFromAccessNeedGroups.call({ actions: {
    async getByAccessNeedGroup() { return undefined; },
    async post({ resource }) { written = resource; return owner + '/auth'; }
  } }, ctx);
  assert.deepEqual(written['interop:hasDataAuthorization'], [data]);
  assert.deepEqual(written['apods:hasSpecialRights'], ['apods:ReadGroups']);
  assert.equal(written['interop:grantedWith'], agent);
});
