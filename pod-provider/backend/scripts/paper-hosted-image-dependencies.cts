'use strict';
// Build-time only. Reuse the two existing lockfiles; no new independent
// dependency version source, runtime package installation or provider image.
const fs: typeof import('node:fs') = require('node:fs');
const path: typeof import('node:path') = require('node:path');
const crypto: typeof import('node:crypto') = require('node:crypto');
const { execFileSync }: typeof import('node:child_process') = require('node:child_process');

/** The fields of an npm lockfile (v2/v3) package entry that this script reads. */
interface LockPackage {
  version: string;
  resolved?: string;
  integrity?: string;
  dependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
}
/** An npm lockfile's packages, keyed by install path ('' is the root project). */
interface Lockfile {
  packages: Record<string, LockPackage>;
}
/** The fields of a package.json that this script checks. */
interface PackageManifest {
  name?: string;
  version?: string;
}

const proof: Lockfile = JSON.parse(fs.readFileSync('proof/package-lock.json', 'utf8'));
const backend: Lockfile = JSON.parse(fs.readFileSync('backend-lock.json', 'utf8'));
const target = path.resolve('runtime/node_modules');
function requireThat(condition: unknown): asserts condition {
  if (!condition) throw Error('Hosted helper dependency lock refused');
}
const validName = (name: string): boolean =>
  /^(?:@[a-z0-9._-]+\/)?[a-z0-9._-]+$/.test(name) && !name.split('/').some(x => x === '.' || x === '..');
const visited = new Set<string>();
function include(name: string): void {
  requireThat(validName(name));
  if (visited.has(name)) return;
  const key = 'node_modules/' + name,
    entry = proof.packages[key];
  requireThat(entry && typeof entry.integrity === 'string' && entry.integrity.startsWith('sha512-'));
  // The existing PG closure is flat. Any nested resolution drift must be
  // reviewed rather than silently selecting a different package version.
  requireThat(!Object.keys(proof.packages).some(k => k.startsWith(key + '/node_modules/')));
  const source = path.resolve('proof', key);
  const manifest: PackageManifest = JSON.parse(fs.readFileSync(path.join(source, 'package.json'), 'utf8'));
  requireThat(manifest.name === name && manifest.version === entry.version);
  visited.add(name);
  for (const dep of Object.keys(entry.dependencies || {})) include(dep);
  for (const dep of Object.keys(entry.optionalDependencies || {})) {
    if (fs.existsSync(path.resolve('proof/node_modules', dep))) include(dep);
  }
  const dest = path.resolve(target, name);
  requireThat(dest.startsWith(target + path.sep));
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.cpSync(source, dest, { recursive: true, errorOnExist: true, force: false });
}
requireThat(proof.packages['']!.dependencies!.pg === backend.packages['']!.dependencies!.pg);
requireThat(proof.packages['node_modules/pg']!.version === backend.packages['node_modules/pg']!.version);
include('pg');
const name = '@semapps/triplestore',
  entry = backend.packages['node_modules/' + name];
requireThat(
  entry &&
    entry.version === backend.packages['']!.dependencies![name] &&
    /^\d+\.\d+\.\d+$/.test(entry.version) &&
    entry.resolved === 'https://registry.npmjs.org/@semapps/triplestore/-/triplestore-' + entry.version + '.tgz' &&
    // A missing integrity tests as the string 'undefined', which fails and refuses the lock.
    /^sha512-[A-Za-z0-9+/]{86}==$/.test(entry.integrity as string)
);
const pack: unknown = JSON.parse(
  execFileSync('npm', ['pack', '--ignore-scripts', '--json', '--pack-destination', '/tmp', entry.resolved], {
    encoding: 'utf8',
    timeout: 120000,
    maxBuffer: 1024 * 1024
  })
);
requireThat(
  Array.isArray(pack) && pack.length === 1 && pack[0].filename === 'semapps-triplestore-' + entry.version + '.tgz'
);
const file = path.join('/tmp', pack[0].filename),
  raw = fs.readFileSync(file);
requireThat(
  raw.length <= 8 * 1024 * 1024 &&
    'sha512-' + crypto.createHash('sha512').update(raw).digest('base64') === entry.integrity
);
const dir = path.join(target, name);
fs.mkdirSync(path.join(dir, 'dist/templates'), { recursive: true });
for (const member of ['package.json', 'dist/templates/secure-dataset.ttl.js']) {
  const bytes = execFileSync('tar', ['-xOzf', file, 'package/' + member], { timeout: 10000, maxBuffer: 256 * 1024 });
  requireThat(bytes.length > 0);
  fs.writeFileSync(path.join(dir, member), bytes, { flag: 'wx' });
}
const manifest: PackageManifest = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'));
requireThat(manifest.name === name && manifest.version === entry.version);
// Retain published license/notice files where present.
const members = execFileSync('tar', ['-tzf', file], { encoding: 'utf8', timeout: 10000, maxBuffer: 1024 * 1024 }).split(
  '\n'
);
for (const member of ['LICENSE', 'LICENSE.md', 'LICENSE.txt', 'NOTICE', 'NOTICE.md']) {
  if (members.includes('package/' + member))
    fs.writeFileSync(
      path.join(dir, member),
      execFileSync('tar', ['-xOzf', file, 'package/' + member], { timeout: 10000, maxBuffer: 256 * 1024 }),
      { flag: 'wx' }
    );
}
fs.unlinkSync(file);
process.stdout.write(
  'Hosted helper dependencies verified: ' + visited.size + ' PG packages and locked SemApps template\n'
);
