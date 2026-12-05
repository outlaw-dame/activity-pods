'use strict';
/**
 * Dependency-free service handler wiring test. Loads the real service module
 * with small stand-ins for external SemApps/Moleculer packages, so the test
 * verifies guard placement BEFORE any put/post/delete side effect.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');

const servicePath = path.join(__dirname, '..', 'services', 'identitybindings.service.js');
const policy = require('../utils/identitybinding-fence-policy.mts');
const indexQueries = require('../utils/identitybinding-index-query.mts');
class MoleculerError extends Error {
  constructor(message, code, type) {
    super(message);
    this.code = code;
    this.type = type;
  }
}

function loadService() {
  const modules = {
    '../candidates/local-binding-index': { createLocalBindingIndex: () => undefined },
    'url-join': (...parts) => parts.join('/').replace(/\/{2,}/g, '/'),
    '@semapps/ldp': { ControlledContainerMixin: {} },
    '@semapps/mime-types': { MIME_TYPES: { JSON: 'application/json' } },
    '@semapps/triplestore': { sanitizeSparqlQuery: text => text },
    moleculer: { Errors: { MoleculerError } }
  };
  const module = { exports: {} };
  const sandbox = {
    module, exports: module.exports, URL, Buffer, console, process,
    require: name => {
      if (name === 'crypto') return require('node:crypto');
      if (name === '../utils/identitybinding-fence-policy.mts') return policy;
      if (name === '../utils/identitybinding-index-query.mts') return indexQueries;
      if (Object.hasOwn(modules, name)) return modules[name];
      throw new Error('Unexpected runtime dependency: ' + name);
    }
  };
  vm.runInNewContext(fs.readFileSync(servicePath, 'utf8'), sandbox, {
    filename: servicePath, timeout: 1000
  });
  return module.exports;
}

function simulate(binding) {
  const service = loadService();
  const effects = [];
  const ctx = {
    params: { canonicalAccountId: 'https://paper.example.org/users/alice', webId: 'https://paper.example.org/users/alice' },
    call: async name => {
      effects.push(name);
      if (name === 'ldp.resource.exist') return true;
      throw new Error('Side effect or unexpected lookup should never occur: ' + name);
    }
  };
  const thisService = {
    _resolveBindingLocation: async () => ({
      resourceUri: 'https://paper.example.org/users/alice/identity-bindings/atproto-abc',
      bindingWebId: ctx.params.webId,
      slug: 'atproto-abc'
    }),
    _getBindingResourceOrNull: async () => binding,
    _assertUnfencedMutation: service.methods._assertUnfencedMutation,
    _readField: service.methods._readField,
    actions: {
      put: async () => { effects.push('put'); },
      post: async () => { effects.push('post'); },
      delete: async () => { effects.push('delete'); }
    }
  };
  return { service, ctx, thisService, effects };
}

const FENCED = {
  '@id': 'https://paper.example.org/users/alice/identity-bindings/atproto-abc',
  'http://activitypods.org/ns/core#repoProjectionFence': { '@value': '8' }
};

test('real identitybindings.upsert handler rejects fenced resource before any LDP write', async () => {
  const { service, ctx, thisService, effects } = simulate(FENCED);
  await assert.rejects(
    service.actions.upsert.handler.call(thisService, ctx),
    err => err instanceof MoleculerError &&
      err.code === 409 && err.type === 'IDENTITY_BINDING_FENCED_LEGACY_MUTATION_FORBIDDEN'
  );
  assert.deepEqual(effects, []);
});

test('real identitybindings.remove handler rejects fenced resource before deletion', async () => {
  const { service, ctx, thisService, effects } = simulate(FENCED);
  await assert.rejects(
    service.actions.remove.handler.call(thisService, ctx),
    err => err instanceof MoleculerError &&
      err.code === 409 && err.type === 'IDENTITY_BINDING_FENCED_LEGACY_MUTATION_FORBIDDEN'
  );
  assert.deepEqual(effects, ['ldp.resource.exist']);
});

test('real identitybindings.remove handler rejects a missing resource after exist=true', async () => {
  const { service, ctx, thisService, effects } = simulate(null);
  await assert.rejects(
    service.actions.remove.handler.call(thisService, ctx),
    err => err instanceof MoleculerError &&
      err.code === 409 && err.type === 'IDENTITY_BINDING_MUTATION_RACE'
  );
  assert.deepEqual(effects, ['ldp.resource.exist']);
});


test('actual LDP DTO accepts one typed fence and rejects duplicate or malicious epochs', () => {
  const s = loadService();
  const context = {
    ...s.methods,
    _toDto: s.methods._toDto
  };
  const base = {
    '@id': 'https://paper.example.org/alice/data/identity-bindings/atproto-a',
    'apods:canonicalAccountId': 'https://paper.example.org/alice',
    'apods:webId': 'https://paper.example.org/alice'
  };
  const predicate = 'http://activitypods.org/ns/core#repoProjectionFence';
  const safe = { ...base, [predicate]: { '@value': '12', '@type': 'http://www.w3.org/2001/XMLSchema#integer' } };
  assert.equal(s.methods._toDto.call(context, safe).repoProjectionFence, '12');
  for (const bad of [
    { ...base, [predicate]: ['10', '12'] },
    { ...base, [predicate]: '01' },
    { ...base, [predicate]: '0' },
    { ...base, [predicate]: '9223372036854775808' },
    { ...base, [predicate]: { '@value': '12', '@type': 'xsd:string' } },
    { ...base, [predicate]: '10', 'apods:repoProjectionFence': '12' }
  ]) {
    assert.throws(
      () => s.methods._toDto.call(context, bad),
      err => err instanceof MoleculerError && err.code === 409 &&
        err.type === 'IDENTITY_BINDING_FENCE_INCONSISTENT'
    );
  }
});

// ---------------------------------------------------------------------------
// detachExternalAtproto (account-linking retirement), run through the REAL
// handler and the REAL fence policy; only LDP storage and the index write are
// stand-ins.
// ---------------------------------------------------------------------------
const APODS = 'http://activitypods.org/ns/core#';
const ALICE = 'https://paper.example.org/users/alice';
const ALICE_BINDING_URI = ALICE + '/identity-bindings/atproto-abc';

function linkedBinding(extra = {}) {
  return {
    '@id': ALICE_BINDING_URI,
    [APODS + 'canonicalAccountId']: ALICE,
    [APODS + 'webId']: ALICE,
    [APODS + 'activityPubActorId']: ALICE,
    [APODS + 'activityPubHandle']: 'alice@paper.example.org',
    [APODS + 'atprotoDid']: 'did:plc:linkedoutside',
    [APODS + 'atprotoHandle']: 'alice.bsky.social',
    [APODS + 'atprotoSource']: 'external',
    [APODS + 'atprotoManaged']: false,
    [APODS + 'atprotoPdsUrl']: 'https://bsky.social',
    [APODS + 'atSigningKeyRef']: 'key-commit',
    [APODS + 'atRotationKeyRef']: 'key-rotation',
    [APODS + 'status']: 'active',
    [APODS + 'repoInitialized']: true,
    [APODS + 'repoRootCid']: 'bafyreiold',
    [APODS + 'repoRev']: '3old',
    [APODS + 'createdAt']: '2026-01-01T00:00:00.000Z',
    [APODS + 'updatedAt']: '2026-01-02T00:00:00.000Z',
    ...extra
  };
}

// The handler runs in its own vm realm; compare its plain results by value.
const plain = value => JSON.parse(JSON.stringify(value));

function simulateDetach(initial) {
  const service = loadService();
  const effects = [];
  const store = { resource: initial };
  const thisService = {
    ...service.methods,
    _resolveBindingLocation: async () => ({
      resourceUri: ALICE_BINDING_URI,
      bindingWebId: ALICE,
      slug: 'atproto-abc'
    }),
    _getBindingResourceOrNull: async () => store.resource,
    _syncBindingIndex: async (ctx, dto) => {
      effects.push(['index', dto]);
    },
    actions: {
      put: async ({ resource }) => {
        effects.push(['put', resource]);
        store.resource = resource;
      },
      get: async () => store.resource,
      post: async () => {
        effects.push(['post']);
      },
      delete: async () => {
        effects.push(['delete']);
      }
    }
  };
  const ctx = {
    params: { canonicalAccountId: ALICE },
    call: async name => {
      throw new Error('Unexpected call: ' + name);
    }
  };
  const run = () => service.actions.detachExternalAtproto.handler.call(thisService, ctx);
  const dto = resource => service.methods._toDto.call(thisService, resource);
  return { run, effects, store, dto };
}

test('real detachExternalAtproto detaches an external binding to the unprovisioned managed state', async () => {
  const { run, effects, store, dto } = simulateDetach(linkedBinding());
  const result = plain(await run());
  assert.deepEqual(result, {
    detached: true,
    canonicalAccountId: ALICE,
    webId: ALICE,
    previousDid: 'did:plc:linkedoutside'
  });
  assert.deepEqual(
    effects.map(([kind]) => kind),
    ['put', 'index']
  );
  const saved = dto(store.resource);
  // ActivityPub / WebID fields are kept
  assert.equal(saved.canonicalAccountId, ALICE);
  assert.equal(saved.webId, ALICE);
  assert.equal(saved.activityPubActorId, ALICE);
  assert.equal(saved.activityPubHandle, 'alice@paper.example.org');
  assert.equal(saved.createdAt, '2026-01-01T00:00:00.000Z');
  // ATProto identity of the outside account is gone
  for (const field of [
    'atprotoDid',
    'atprotoHandle',
    'atprotoPdsUrl',
    'atSigningKeyRef',
    'atRotationKeyRef',
    'repoRootCid',
    'repoRev',
    'repoProjectionFence'
  ]) {
    assert.equal(saved[field], null, field);
  }
  assert.equal(saved.atprotoSource, 'local');
  assert.equal(saved.atprotoManaged, true);
  assert.equal(saved.repoInitialized, false);
  // "no ATProto identity yet", as the identity projection reports it
  assert.equal(saved.status, 'pending');
  // the index row is rewritten from the saved resource
  assert.equal(effects[1][1].atprotoSource, 'local');
  assert.equal(effects[1][1].atprotoDid, null);
});

test('real detachExternalAtproto keeps a suspended account disabled', async () => {
  const { run, store, dto } = simulateDetach(linkedBinding({ [APODS + 'status']: 'suspended' }));
  assert.equal((await run()).detached, true);
  assert.equal(dto(store.resource).status, 'suspended');
});

test('real detachExternalAtproto also detaches a binding marked only as unmanaged', async () => {
  const { run, store, dto } = simulateDetach(linkedBinding({ [APODS + 'atprotoSource']: 'local' }));
  assert.equal((await run()).detached, true);
  assert.equal(dto(store.resource).atprotoManaged, true);
});

test('real detachExternalAtproto refuses a fenced binding before any write', async () => {
  const { run, effects } = simulateDetach(linkedBinding({ [APODS + 'repoProjectionFence']: { '@value': '8' } }));
  await assert.rejects(
    run(),
    err =>
      err instanceof MoleculerError &&
      err.code === 409 &&
      err.type === 'IDENTITY_BINDING_FENCED_LEGACY_MUTATION_FORBIDDEN'
  );
  assert.deepEqual(effects, []);
});

test('real detachExternalAtproto leaves a locally managed binding alone and repairs its index row', async () => {
  const local = linkedBinding({
    [APODS + 'atprotoSource']: 'local',
    [APODS + 'atprotoManaged']: true,
    [APODS + 'atprotoDid']: 'did:plc:managedhere'
  });
  const { run, effects, store } = simulateDetach(local);
  assert.deepEqual(plain(await run()), { detached: false, reason: 'not_external', canonicalAccountId: ALICE });
  assert.deepEqual(
    effects.map(([kind]) => kind),
    ['index']
  );
  assert.equal(effects[0][1].atprotoSource, 'local');
  assert.equal(effects[0][1].atprotoDid, 'did:plc:managedhere');
  assert.equal(store.resource, local);
});

test('real detachExternalAtproto reports a missing binding without writing', async () => {
  const { run, effects } = simulateDetach(null);
  assert.deepEqual(plain(await run()), { detached: false, reason: 'not_found', canonicalAccountId: ALICE });
  assert.deepEqual(effects, []);
});
