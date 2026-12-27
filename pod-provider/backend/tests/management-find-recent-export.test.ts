'use strict';

// management.findRecentExport must only ever return the asking user's own export. An export file is
// named `<username>_<ISO date>.zip`; a user whose name ends with another user's name ("jacobob" and
// "bob"), or a name with regular-expression characters ("b.b" and "bxb"), must not match.
//
// management.mts imports ES modules at load time (import()), which Jest cannot run without
// --experimental-vm-modules, so the real file runs in a child Node process with its other imports
// stood in for (tests/support/require-with-stubs.cjs) and reports what findRecentExport returned.
const { spawnSync }: typeof import('child_process') = require('child_process');
const fs: typeof import('fs') = require('fs');
const os: typeof import('os') = require('os');
const path: typeof import('path') = require('path');

const BACKEND_DIR = path.resolve(__dirname, '..');

const RUNNER = `
const path = require('path');
const { requireWithStubs } = require(path.join(process.argv[1], 'tests/support/require-with-stubs.cjs'));
const stubs = {
  archiver: () => undefined,
  'url-join': (...parts) => parts.join('/'),
  'moleculer-bull': () => ({}),
  '@semapps/middlewares': { throw403: () => undefined, throw404: () => undefined, throw500: () => undefined },
  '@semapps/mime-types': { MIME_TYPES: {} },
  '@semapps/activitypub': { ACTIVITY_TYPES: {}, PUBLIC_URI: '' },
  '@semapps/triplestore': { sanitizeSparqlQuery: value => value },
  '@semapps/ldp': { arrayOf: value => [].concat(value ?? []) },
  '../lib/atproto-repo/repo-router.mts': { deleteAccountRepo: async () => false },
  '../utils/credential-fence.mts': { raiseSignInFence: async () => undefined },
  '../middlewares/shared-remote-store.mts': { fillSharedBodies: async (_call, rows) => rows },
  '@rdfjs/data-model': { namedNode: value => value, quad: () => undefined },
  '../config/config.js': {},
  'readable-stream': { Readable: undefined },
  '@rdfjs/formats': { NTriplesSerializer: undefined }
};
const { ManagementService } = requireWithStubs(path.join(process.argv[1], 'services/management.mts'), stubs);
const [exportDir, dataset, offsetMs] = process.argv.slice(2);
ManagementService.methods.findRecentExport
  .call({ settings: { exportDir, retainTmpExportsMs: Number(offsetMs) } }, dataset, Number(offsetMs))
  .then(found => console.log(JSON.stringify({ found: found ? path.basename(found) : null })));
`;

describe('management.findRecentExport', () => {
  let exportDir: string;
  const stamp = (ageMs = 0) => new Date(Date.now() - ageMs).toISOString().replace(/:/g, '-');
  const touch = (name: string) => fs.writeFileSync(path.join(exportDir, name), 'zip');
  const find = (dataset: string, offsetMs = 5 * 60 * 1000) => {
    const child = spawnSync(process.execPath, ['-e', RUNNER, BACKEND_DIR, exportDir, dataset, String(offsetMs)], {
      cwd: BACKEND_DIR,
      encoding: 'utf8',
      timeout: 30_000
    });
    const line = child.stdout.trim().split('\n').pop();
    if (!line) throw new Error('runner failed: ' + child.stderr);
    return JSON.parse(line).found;
  };

  beforeEach(() => {
    exportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'management-find-export-'));
  });
  afterEach(() => fs.rmSync(exportDir, { recursive: true, force: true }));

  test("does not return another user's export whose name ends with the username", () => {
    touch(`jacobob_${stamp()}.zip`);
    expect(find('bob')).toBeNull();
  });

  test('treats the username literally, not as a regular expression', () => {
    touch(`bxb_${stamp()}.zip`);
    expect(find('b.b')).toBeNull();
  });

  test('ignores a file that only starts like an export', () => {
    touch(`bob_${stamp()}.zip.partial`);
    expect(find('bob')).toBeNull();
  });

  test("returns the user's own most recent export, not a newer one of another user", () => {
    const own = `bob_${stamp(1000)}.zip`;
    touch(own);
    touch(`jacobob_${stamp()}.zip`);
    expect(find('bob')).toBe(own);
  });

  test('ignores an export older than the offset', () => {
    touch(`bob_${stamp(10 * 60 * 1000)}.zip`);
    expect(find('bob')).toBeNull();
  });
});
