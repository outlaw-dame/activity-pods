'use strict';

// Test support for the APDM SemApps 1.3.6 install-time patches.
//
// tests/fixtures/semapps-1.3.6/*.js.txt are byte-for-byte copies of the pristine published files
// (@semapps/activitypub, @semapps/sync, @semapps/ldp and @semapps/crypto 1.3.6, dist/...), kept as .txt so no tool treats
// them as repository code. pristine() returns them; patchedChain() applies the APDM patches to them in
// postinstall order, exactly as package.json runs them.
//
// loadPatchedModule() turns a patched source into a loadable module for behavioural tests: it writes the
// source to a temporary .mjs file (which the repo's Jest transformer compiles like any SemApps ES module)
// after rewriting its import specifiers to the absolute paths they resolve to from the installed file it
// replaces, so the patched file loads the same dependencies as the installed one would.

const fs = require('fs');
const os = require('os');
const path = require('path');

const FIXTURES = path.join(__dirname, '..', 'fixtures', 'semapps-1.3.6');
const BACKEND = path.join(__dirname, '..', '..');

const FILES = {
  outbox: {
    fixture: 'activitypub-outbox.js.txt',
    pkg: '@semapps/activitypub',
    dist: 'services/activitypub/subservices/outbox.js'
  },
  sideEffects: {
    fixture: 'activitypub-side-effects.js.txt',
    pkg: '@semapps/activitypub',
    dist: 'services/activitypub/subservices/side-effects.js'
  },
  inbox: {
    fixture: 'activitypub-inbox.js.txt',
    pkg: '@semapps/activitypub',
    dist: 'services/activitypub/subservices/inbox.js'
  },
  synchronizer: { fixture: 'sync-synchronizer.js.txt', pkg: '@semapps/sync', dist: 'services/synchronizer.js' },
  ldpCache: { fixture: 'ldp-cache-index.js.txt', pkg: '@semapps/ldp', dist: 'services/cache/index.js' },
  actor: {
    fixture: 'activitypub-actor.js.txt',
    pkg: '@semapps/activitypub',
    dist: 'services/activitypub/subservices/actor.js'
  },
  httpSignatures: {
    fixture: 'crypto-http-signatures.js.txt',
    pkg: '@semapps/crypto',
    dist: 'signature/http-signatures.js'
  },
  keys: { fixture: 'crypto-keys.js.txt', pkg: '@semapps/crypto', dist: 'keys/keys.js' },
  remoteGetNetwork: {
    fixture: 'ldp-remote-get-network.js.txt',
    pkg: '@semapps/ldp',
    dist: 'services/remote/actions/getNetwork.js'
  },
  collectionGet: {
    fixture: 'activitypub-collection-get.js.txt',
    pkg: '@semapps/activitypub',
    dist: 'services/activitypub/subservices/collection/actions/get.js'
  },
  object: {
    fixture: 'activitypub-object.js.txt',
    pkg: '@semapps/activitypub',
    dist: 'services/activitypub/subservices/object.js'
  }
};

function pristine(name) {
  return fs.readFileSync(path.join(FIXTURES, FILES[name].fixture), 'utf8');
}

function scripts() {
  /* eslint-disable global-require */
  return {
    localDelivery: require('../../scripts/patch-semapps-activitypub-local-delivery.ts'),
    phase9: require('../../scripts/patch-semapps-activitypub-local-delivery-phase9.ts'),
    sideEffects: require('../../scripts/patch-semapps-activitypub-inbox-side-effects.ts'),
    syncReuse: require('../../scripts/patch-semapps-sync-create-reuse-dataset.ts'),
    combined: require('../../scripts/patch-semapps-activitypub-combined-local-write.ts'),
    inbound: require('../../scripts/patch-semapps-activitypub-inbound-combined-write.ts'),
    remoteFederation: require('../../scripts/patch-semapps-activitypub-remote-federation.ts'),
    rfc9421: require('../../scripts/patch-semapps-rfc9421-signatures.ts'),
    embedAnsweredFollow: require('../../scripts/patch-semapps-activitypub-embed-answered-follow.ts'),
    collectionUnreadable: require('../../scripts/patch-semapps-activitypub-collection-unreadable-remote-items.ts'),
    keepObjectAudience: require('../../scripts/patch-semapps-activitypub-keep-object-audience.ts')
  };
  /* eslint-enable global-require */
}

// Postinstall order (package.json): local-delivery, phase9, ..., inbox-side-effects, sync-create-reuse,
// combined-local-write, ..., inbound-combined-write, remote-federation, embed-answered-follow,
// collection-unreadable-remote-items, keep-object-audience. `until` stops after the named step.
const STEPS = [
  ['localDelivery', 'outbox', s => s.localDelivery.patchOutboxSource],
  ['phase9', 'outbox', s => s.phase9.patchPhase9OutboxSource],
  ['sideEffects:sideEffects', 'sideEffects', s => s.sideEffects.patchSideEffects],
  ['sideEffects', 'outbox', s => s.sideEffects.patchOutbox],
  ['syncReuse', 'synchronizer', s => s.syncReuse.patchSynchronizer],
  ['combined', 'outbox', s => s.combined.patchOutbox],
  ['combined:synchronizer', 'synchronizer', s => s.combined.patchSynchronizer],
  ['combined:ldpCache', 'ldpCache', s => s.combined.patchCache],
  ['inbound', 'inbox', s => s.inbound.patchInbox],
  ['remoteFederation:actor', 'actor', s => s.remoteFederation.patchActor],
  ['remoteFederation', 'outbox', s => s.remoteFederation.patchOutbox],
  ['remoteFederation:httpSignatures', 'httpSignatures', s => s.remoteFederation.patchSignature],
  ['rfc9421:httpSignatures', 'httpSignatures', s => s.rfc9421.patchSignature],
  ['remoteFederation:keys', 'keys', s => s.remoteFederation.patchKeys],
  ['remoteFederation:remoteGetNetwork', 'remoteGetNetwork', s => s.remoteFederation.patchRemoteGetNetwork],
  ['embedAnsweredFollow', 'outbox', s => s.embedAnsweredFollow.patchOutbox],
  ['collectionUnreadable', 'collectionGet', s => s.collectionUnreadable.patchGet],
  ['keepObjectAudience', 'object', s => s.keepObjectAudience.patchObject]
];

function patchedChain({ until } = {}) {
  const all = scripts();
  const sources = Object.fromEntries(Object.keys(FILES).map(name => [name, pristine(name)]));
  for (const [step, file, patcher] of STEPS) {
    sources[file] = patcher(all)(sources[file]).source;
    if (step === until) break;
  }
  return sources;
}

function installedFile(name) {
  const { pkg, dist } = FILES[name];
  const root = path.dirname(require.resolve(`${pkg}/package.json`, { paths: [BACKEND] }));
  return path.join(root, 'dist', dist);
}

let counter = 0;
function loadPatchedModule(name, source) {
  const installed = installedFile(name);
  const from = path.dirname(installed);
  const rewritten = source.replace(/(\bfrom\s+|\bimport\s+)(['"])([^'"]+)\2/gu, (match, keyword, quote, specifier) => {
    const target = specifier.startsWith('.')
      ? path.resolve(from, specifier)
      : require.resolve(specifier, { paths: [from] });
    return `${keyword}${quote}${target}${quote}`;
  });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'apdm-semapps-'));
  counter += 1;
  const file = path.join(dir, `${name}-${counter}.mjs`);
  fs.writeFileSync(file, rewritten, 'utf8');
  try {
    // Loaded through the Jest ESM transform (tests/support/esm-node-modules-jest-transform.js).
    const loaded = require(file);
    return loaded.default;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const ALICE = 'https://pod.example/alice';
const ACTIVITY_ID = 'https://pod.example/alice/data/as/activity/1';

function slug(uri) {
  return uri.split('/').pop();
}

/**
 * A `this` for the outbox service schema's handlers and methods, with a recording broker. `respond`
 * overrides the default answer of an action: respond[action](params, options).
 */
function createOutboxHarness(schema, { podProvider = true, localWrite = false, recipients = [], respond = {} } = {}) {
  const calls = [];
  const emitted = [];
  const jobs = [];
  const answer = async (action, params, options) => {
    calls.push({ action, params, options });
    if (respond[action]) return respond[action](params, options);
    switch (action) {
      case 'activitypub.collection.exist':
        return true;
      case 'activitypub.collection.getOwner':
        return ALICE;
      case 'activitypub.object.wrap':
      case 'activitypub.object.process':
        return params.activity;
      case 'activitypub.activity.getContainerUri':
        return `${params.webId}/data/as/activity`;
      case 'activitypub.activity.post':
        return ACTIVITY_ID;
      case 'activitypub.activity.get':
        return { id: ACTIVITY_ID, type: 'Create', actor: ALICE, object: `${ALICE}/data/notes/1`, to: recipients };
      case 'activitypub.activity.getRecipients':
        return recipients;
      case 'auth.account.findByWebId':
        return { webId: params.webId, username: slug(params.webId) };
      case 'activitypub.actor.getCollectionUri':
        return `${params.actorUri}/inbox`;
      default:
        return undefined;
    }
  };
  const service = {
    settings: { ...schema.settings, baseUri: 'https://pod.example/', podProvider },
    logger: { info() {}, warn() {}, error() {} },
    broker: {
      call: answer,
      emit: (...args) => emitted.push(args),
      getLocalService: name => (localWrite && name === 'apdm.local-write' ? { name } : undefined)
    },
    createJob: (queue, name, data, options) => {
      jobs.push({ queue, name, data, options });
      return Promise.resolve({ id: jobs.length });
    }
  };
  for (const [name, fn] of Object.entries(schema.methods || {})) service[name] = fn.bind(service);
  const ctx = params => ({
    params,
    meta: {},
    call: answer,
    emit: (...args) => emitted.push(args)
  });
  return { service, calls, emitted, jobs, ctx };
}

// Jest compiles ES modules with esbuild, which reprints code (quotes, layout), so a loaded handler's
// Function.prototype.toString no longer shows the published text. Node's require(esm) in production
// does. For the delivery-strategy source guard, rebuild the post handler from the exact source text.
const AsyncFunction = Object.getPrototypeOf(async () => {}).constructor;
function outboxShapeFromSource(schema, source) {
  const start = source.indexOf('        post: {\n            async handler(ctx) {\n');
  const end = source.indexOf('\n            }\n        },\n        updateCollectionsOptions');
  if (start < 0 || end < 0) throw new Error('outbox post handler not found in source');
  const body = source.slice(source.indexOf('{\n', source.indexOf('async handler(ctx)', start)) + 2, end);
  return { ...schema, actions: { ...schema.actions, post: { handler: new AsyncFunction('ctx', body) } } };
}

const callsTo = (calls, action) => calls.filter(call => call.action === action);

module.exports = {
  ALICE,
  ACTIVITY_ID,
  FILES,
  STEPS,
  pristine,
  scripts,
  patchedChain,
  installedFile,
  loadPatchedModule,
  createOutboxHarness,
  outboxShapeFromSource,
  callsTo
};
