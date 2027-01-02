// Types of what scripts/lib/semapps-dist-patch.ts exports. That helper is CommonJS (module.exports), which the
// TypeScript compiler reads no exports from, so the patch scripts that require it take these types with
// `import type` (erased when Node strips types; nothing loads this file). The helper checks its exports against
// SemappsDistPatch (`satisfies`), so the two cannot drift apart.

/** The fields of a package.json the patch scripts read. */
export interface PackageManifest {
  name?: string;
  version?: string;
  [field: string]: unknown;
}

export interface PinnedFileOptions {
  /** The exact version the package must have (default: SEMAPPS_VERSION). */
  expectedVersion?: string;
  /** Prefix of error messages. */
  label?: string;
  /** Resolve the package from this directory instead of the helper's own. */
  resolveFrom?: string;
}

export interface SemappsDistPatch {
  SEMAPPS_VERSION: string;
  assertModuleSyntax: (source: string, label?: string) => void;
  assertPinnedVersion: (
    packageName: string,
    manifest: PackageManifest,
    expectedVersion?: string,
    label?: string
  ) => void;
  countOccurrences: (source: string, needle: string) => number;
  locatePackageRoot: (
    packageName: string,
    options?: { resolveFrom?: string }
  ) => { root: string; manifest: PackageManifest };
  locatePinnedFile: (
    packageName: string,
    relativeDistPath: string,
    options?: PinnedFileOptions
  ) => { root: string; manifest: PackageManifest; file: string };
  replaceExactlyOnce: (source: string, needle: string, replacement: string, label: string) => string;
  writeIfChanged: (file: string, original: string, patched: string) => boolean;
}
