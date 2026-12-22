'use strict';

// A deleted account's Pod data stays for a day and its Solid-OIDC ID tokens last a year, so deleting the account
// must end those sign-ins, and must stop (to be retried) while they cannot be ended. The real file runs in a child
// process, as in tests/management-find-recent-export.test.js; it is stopped at the tombstone.
const { spawnSync } = require('node:child_process');
const path = require('node:path');

const BACKEND_DIR = path.resolve(__dirname, '..');
const RUNNER = `
const path = require('path');
const { requireWithStubs } = require(path.join(process.argv[1], 'tests/support/require-with-stubs.cjs'));
const steps = [];
const { ManagementService } = requireWithStubs(path.join(process.argv[1], 'services/management.mts'), {
  archiver: () => undefined,
  'url-join': (...parts) => parts.join('/'),
  'moleculer-bull': () => ({}),
  '@semapps/middlewares': { throw403: () => undefined, throw404: () => undefined, throw500: () => undefined },
  '@semapps/mime-types': { MIME_TYPES: {} },
  '@semapps/activitypub': { ACTIVITY_TYPES: {}, PUBLIC_URI: '' },
  '@semapps/triplestore': { sanitizeSparqlQuery: value => value },
  '@semapps/ldp': { arrayOf: value => [].concat(value ?? []) },
  '../lib/atproto-repo/repo-router.mts': { deleteAccountRepo: async () => false },
  '../utils/credential-fence.mts': {
    raiseSignInFence: async (_call, webId) => {
      steps.push('fence ' + webId);
      if (process.argv[2] === 'down') throw new Error('triplestore down');
    }
  },
  '../middlewares/shared-remote-store.mts': { fillSharedBodies: async (_call, rows) => rows },
  '@rdfjs/data-model': { namedNode: value => value, quad: () => undefined },
  '../config/config.js': {},
  'readable-stream': { Readable: undefined },
  '@rdfjs/formats': { NTriplesSerializer: undefined }
});
const webId = 'https://pods.example.org/alice';
ManagementService.actions.deleteAccount.handler
  .call({ broker: { registry: { hasService: () => false } } }, {
    params: { username: 'alice' },
    meta: { webId },
    call: async action => {
      if (action === 'auth.account.findByUsername') return { webId };
      steps.push(action);
      throw new Error('stop here');
    }
  })
  .catch(() => console.log(JSON.stringify(steps)));
`;

test.each([
  ['raises the sign-in fence before the tombstone', 'up',
    ['fence https://pods.example.org/alice', 'auth.account.setTombstone']],
  ['keeps the account when the fence cannot be raised', 'down', ['fence https://pods.example.org/alice']]
])('deleteAccount %s', (_what, store, expected) => {
  const run = spawnSync(process.execPath, ['-e', RUNNER, BACKEND_DIR, store], { encoding: 'utf8', timeout: 45000 });
  if (run.status !== 0) throw new Error(`runner failed: ${run.stderr}`);
  expect(JSON.parse(run.stdout.trim().split('\n').pop())).toEqual(expected);
});
