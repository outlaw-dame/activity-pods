'use strict';

/**
 * Shared helpers for the fail-closed SemApps install-time patches.
 *
 * SemApps 1.2+ ships TypeScript compiled to ESM under dist/ ("type": "module").
 * Every patch script locates the pinned package, reads one compiled file,
 * rewrites exact anchors and refuses to run on any other version or shape.
 */

import type { SemappsDistPatch, PackageManifest, PinnedFileOptions } from './semapps-dist-patch-types.ts';

const fs: typeof import('fs') = require('fs');
const os: typeof import('os') = require('os');
const path: typeof import('path') = require('path');
const { spawnSync }: typeof import('child_process') = require('child_process');

const SEMAPPS_VERSION = '1.3.6';

function locatePackageRoot(
  packageName: string,
  { resolveFrom }: { resolveFrom?: string } = {}
): { root: string; manifest: PackageManifest } {
  const resolveOptions = resolveFrom ? { paths: [resolveFrom] } : undefined;
  let current = path.dirname(require.resolve(`${packageName}/package.json`, resolveOptions));
  while (current !== path.dirname(current)) {
    const manifestPath = path.join(current, 'package.json');
    if (fs.existsSync(manifestPath)) {
      const manifest: PackageManifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
      if (manifest.name === packageName) return { root: current, manifest };
    }
    current = path.dirname(current);
  }
  throw new Error(`Could not locate ${packageName} package root`);
}

function assertPinnedVersion(
  packageName: string,
  manifest: PackageManifest,
  expectedVersion: string = SEMAPPS_VERSION,
  label = '[SemApps patch]'
): void {
  if (manifest.version !== expectedVersion) {
    throw new Error(
      `${label} Refusing to patch ${packageName}@${manifest.version}; expected exactly ${expectedVersion}`
    );
  }
}

function locatePinnedFile(
  packageName: string,
  relativeDistPath: string,
  options: PinnedFileOptions = {}
): { root: string; manifest: PackageManifest; file: string } {
  const { expectedVersion = SEMAPPS_VERSION, label, resolveFrom } = options;
  const { root, manifest } = locatePackageRoot(packageName, { resolveFrom });
  assertPinnedVersion(packageName, manifest, expectedVersion, label);
  const file = path.join(root, 'dist', relativeDistPath);
  if (!fs.existsSync(file)) {
    throw new Error(`${label || '[SemApps patch]'} Missing pinned artifact ${packageName}/dist/${relativeDistPath}`);
  }
  return { root, manifest, file };
}

function countOccurrences(source: string, needle: string): number {
  if (!needle) throw new Error('countOccurrences needs a non-empty needle');
  return source.split(needle).length - 1;
}

function replaceExactlyOnce(source: string, needle: string, replacement: string, label: string): string {
  const count = countOccurrences(source, needle);
  if (count !== 1) {
    throw new Error(`${label} expected exactly 1 occurrence of the pinned anchor, found ${count}`);
  }
  return source.replace(needle, () => replacement);
}

/**
 * Syntax-check compiled ESM output. vm.Script parses scripts, not modules, so
 * it rejects every `import`. `node --check` on a .mjs copy parses as a module.
 */
function assertModuleSyntax(source: string, label = '[SemApps patch]'): void {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'semapps-patch-check-'));
  const file = path.join(dir, 'candidate.mjs');
  try {
    fs.writeFileSync(file, source, 'utf8');
    const result = spawnSync(process.execPath, ['--check', file], { encoding: 'utf8' });
    if (result.status !== 0) {
      const detail = (result.stderr || result.stdout || '').split('\n').slice(0, 6).join('\n');
      throw new Error(`${label} patched artifact is not valid ES module syntax:\n${detail}`);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// Write through a temporary file in the same directory and rename it into place, so a crash or a full
// disk never leaves a truncated module behind.
function writeIfChanged(file: string, original: string, patched: string): boolean {
  if (patched === original) return false;
  const temporary = path.join(path.dirname(file), `.${path.basename(file)}.${process.pid}.apdm-patch.tmp`);
  try {
    fs.writeFileSync(temporary, patched, { encoding: 'utf8', mode: fs.statSync(file).mode });
    fs.renameSync(temporary, file);
  } catch (error) {
    fs.rmSync(temporary, { force: true });
    throw error;
  }
  return true;
}

module.exports = {
  SEMAPPS_VERSION,
  assertModuleSyntax,
  assertPinnedVersion,
  countOccurrences,
  locatePackageRoot,
  locatePinnedFile,
  replaceExactlyOnce,
  writeIfChanged
} satisfies SemappsDistPatch;
