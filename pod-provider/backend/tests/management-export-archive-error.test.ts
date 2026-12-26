// management.exportAccount when the zip archiver emits 'error'.
//
// management.mts loads two ES modules with import() as soon as it is loaded, which Jest cannot do without
// --experimental-vm-modules (the failed import fails the suite). So each case runs in a child Node process that loads
// the real file, with `archiver` (and moleculer-bull, which needs Redis) replaced by stubs through a resolve hook.
const { spawnSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const BACKEND_DIR = path.resolve(__dirname, '..');

const RUNNER = String.raw`
import { register, createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import fs from 'node:fs';
import path from 'node:path';

const [backendDir, exportDir, scenario] = process.argv.slice(2);
const backendRequire = createRequire(path.join(backendDir, 'package.json'));
const example = backendRequire('dotenv-flow').parse(path.join(backendDir, '.env.example'));
for (const [key, value] of Object.entries(example)) if (process.env[key] === undefined) process.env[key] = value;

const archiverStub = [
  "import { EventEmitter } from 'node:events';",
  'export default function archiver() {',
  '  const archive = new EventEmitter();',
  '  archive.pipe = output => { archive.output = output; };',
  '  archive.append = () => undefined;',
  '  archive.file = () => undefined;',
  '  archive.abort = () => undefined;',
  '  archive.finalize = () => globalThis.finalizeArchive(archive);',
  '  return archive;',
  '}'
].join('\n');
const stubs = {
  archiver: 'data:text/javascript,' + encodeURIComponent(archiverStub),
  'moleculer-bull': 'data:text/javascript,' + encodeURIComponent('export default () => ({});')
};
register(
  'data:text/javascript,' +
    encodeURIComponent(
      'const stubs = ' + JSON.stringify(stubs) + ';\n' +
      'export async function resolve(specifier, context, next) {\n' +
      '  if (Object.hasOwn(stubs, specifier)) return { url: stubs[specifier], shortCircuit: true };\n' +
      '  return next(specifier, context);\n' +
      '}'
    )
);

const failure = Object.assign(new Error('disk full'), { code: 'ENOSPC' });
globalThis.finalizeArchive = archive => {
  if (scenario === 'sync-error') {
    archive.emit('error', failure);
    return new Promise(() => undefined);
  }
  if (scenario === 'async-error') {
    setImmediate(() => archive.emit('error', failure));
    return new Promise(() => undefined);
  }
  return new Promise(resolve => archive.output.end('zip', resolve));
};

const { ManagementService } = await import(pathToFileURL(path.join(backendDir, 'services/management.mts')).href);
const logged = [];
const jobs = [];
const svc = {
  settings: { ...ManagementService.settings, exportDir },
  logger: { error: (message, error) => logged.push([message, error && error.message]), warn: () => undefined },
  broker: { registry: { hasService: () => false } },
  createJob: (...args) => jobs.push(args),
  findRecentExport: async () => undefined,
  createRdfDump: async () => '<a> <b> <c> .',
  getFilesInDir: async () => []
};
const ctx = {
  params: { username: 'alice', withBackups: false, withSettings: false },
  meta: { webId: 'system' },
  call: async action => {
    if (action === 'auth.account.findByUsername') return { webId: 'https://pod.example/alice' };
    if (action === 'solid-storage.getUrl') return 'https://pod.example/alice/data';
    throw new Error('unexpected call ' + action);
  }
};
const report = result => {
  process.stdout.write(JSON.stringify({ ...result, logged, jobs: jobs.length, files: fs.readdirSync(exportDir) }) + '\n');
  process.exit(0);
};
const timer = setTimeout(() => report({ outcome: 'pending' }), 5000);
ManagementService.actions.exportAccount.handler.call(svc, ctx).then(
  value => { clearTimeout(timer); report({ outcome: 'resolved', isBuffer: Buffer.isBuffer(value), responseType: ctx.meta.$responseType }); },
  error => { clearTimeout(timer); report({ outcome: 'rejected', name: error.name, code: error.code, message: error.message }); }
);
`;

describe('management.exportAccount: archive errors', () => {
  let workDir: string;
  let exportDir: string;
  let runnerPath: string;
  beforeEach(() => {
    workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'management-export-test-'));
    exportDir = path.join(workDir, 'exports');
    fs.mkdirSync(exportDir);
    runnerPath = path.join(workDir, 'runner.mjs');
    fs.writeFileSync(runnerPath, RUNNER);
  });
  afterEach(() => fs.rmSync(workDir, { recursive: true, force: true }));

  function run(scenario: string) {
    const child = spawnSync(process.execPath, [runnerPath, BACKEND_DIR, exportDir, scenario], {
      cwd: BACKEND_DIR,
      encoding: 'utf8',
      timeout: 30_000,
      env: { ...process.env, NODE_ENV: 'test' }
    });
    const line = child.stdout.trim().split('\n').pop();
    let result = null;
    try {
      result = JSON.parse(line);
    } catch {
      // no report: the child crashed
    }
    return { status: child.status, stderr: child.stderr, result };
  }

  test('an error emitted while finalizing is logged and fails the export', () => {
    const { result, stderr } = run('sync-error');
    expect({ result, stderr: result ? '' : stderr }).toMatchObject({
      result: {
        outcome: 'rejected',
        code: 500,
        message: 'disk full',
        logged: [['Error while exporting pod data ', 'disk full']],
        jobs: 0,
        files: []
      }
    });
  }, 40_000);

  test('an error emitted later, while finalize waits, fails the export instead of crashing', () => {
    const { result, stderr } = run('async-error');
    expect({ result, stderr: result ? '' : stderr }).toMatchObject({
      result: {
        outcome: 'rejected',
        code: 500,
        message: 'disk full',
        logged: [['Error while exporting pod data ', 'disk full']],
        files: []
      }
    });
  }, 40_000);

  test('an export with no archive error still returns the zip', () => {
    const { result, stderr } = run('ok');
    expect({ result, stderr: result ? '' : stderr }).toMatchObject({
      result: { outcome: 'resolved', isBuffer: true, responseType: 'application/zip', logged: [], jobs: 1 }
    });
    expect(result.files).toHaveLength(1);
  }, 40_000);
});
