'use strict';

/**
 * Jest transformer for the repo's unit tests.
 *
 * SemApps 1.2+ ships ES modules ("type": "module", compiled to dist/). Node 22.12+
 * loads them from our CommonJS code natively (require(esm)), but Jest 29 runs
 * tests in its own CommonJS module registry, which cannot. This transformer
 * converts those ES modules to CommonJS for Jest only; production never sees it.
 *
 * - ES module files under node_modules (selected by transformIgnorePatterns in
 *   the root jest.config.js) go through esbuild, format "cjs".
 * - Our own TypeScript files (.ts, .mts, .cts) have their types stripped and are
 *   converted to CommonJS by esbuild, then go through babel-jest like JavaScript.
 *   In production Node strips the types itself (see pod-provider/backend/tsconfig.json).
 * - Everything else goes through babel-jest, which is Jest's default and hoists
 *   jest.mock() calls, exactly as before this transformer existed.
 *
 * Neither esbuild nor babel-jest is a dependency of this repo: CI runs Jest
 * through `npm exec --package=jest@29.7.0 --package=esbuild@0.25.4 ...`, so both
 * are resolved from wherever the running Jest was installed.
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const IMPORT_META_URL = '__esmJestImportMetaUrl';
const TRANSFORM_VERSION = '3';

function resolveFromJest(request) {
  const searchFrom = [];
  if (require.main && require.main.filename) searchFrom.push(path.dirname(require.main.filename));
  if (process.argv[1]) searchFrom.push(path.dirname(fs.realpathSync(process.argv[1])));
  searchFrom.push(process.cwd(), __dirname);
  for (const from of searchFrom) {
    try {
      return require.resolve(request, { paths: [from] });
    } catch (_error) {
      // try the next location
    }
  }
  throw new Error(
    `[esm-jest-transform] Cannot resolve ${request}. Run Jest with it available, e.g. npm exec --package=jest@29.7.0 --package=esbuild@0.25.4 -- jest`
  );
}

let esbuild;
let babelTransformer;

function getEsbuild() {
  if (!esbuild) esbuild = require(resolveFromJest('esbuild'));
  return esbuild;
}

// Use the babel-jest that the running Jest itself would use (jest-config depends on
// its matching version). A hoisted babel-jest of another major can sit next to Jest.
function resolveBabelJest() {
  try {
    const jestConfigDir = path.dirname(resolveFromJest('jest-config/package.json'));
    return require.resolve('babel-jest', { paths: [jestConfigDir] });
  } catch (_error) {
    return resolveFromJest('babel-jest');
  }
}

function getBabelTransformer() {
  if (!babelTransformer) {
    const babelJest = require(resolveBabelJest());
    const factory = babelJest.createTransformer || (babelJest.default && babelJest.default.createTransformer);
    babelTransformer = factory ? factory() : babelJest.default || babelJest;
  }
  return babelTransformer;
}

const packageTypeCache = new Map();

function nearestPackageType(file) {
  let dir = path.dirname(file);
  const visited = [];
  while (dir !== path.dirname(dir)) {
    if (packageTypeCache.has(dir)) {
      const type = packageTypeCache.get(dir);
      for (const d of visited) packageTypeCache.set(d, type);
      return type;
    }
    visited.push(dir);
    const manifest = path.join(dir, 'package.json');
    if (fs.existsSync(manifest)) {
      let type = 'commonjs';
      try {
        type = JSON.parse(fs.readFileSync(manifest, 'utf8')).type || 'commonjs';
      } catch (_error) {
        // unreadable manifest: treat as CommonJS
      }
      for (const d of visited) packageTypeCache.set(d, type);
      return type;
    }
    dir = path.dirname(dir);
  }
  return 'commonjs';
}

function isEsmFile(file) {
  if (file.endsWith('.mjs')) return true;
  if (file.endsWith('.cjs')) return false;
  return file.includes(`${path.sep}node_modules${path.sep}`) && nearestPackageType(file) === 'module';
}

function isOwnTypeScriptFile(file) {
  return /\.[cm]?ts$/.test(file) && !file.includes(`${path.sep}node_modules${path.sep}`);
}

// Strips types and converts ES module syntax to CommonJS.
function stripTypeScript(sourceText, sourcePath) {
  const { code } = getEsbuild().transformSync(sourceText, {
    loader: 'ts',
    format: 'cjs',
    platform: 'node',
    target: 'node22',
    sourcefile: sourcePath,
    sourcemap: 'inline',
    define: {
      'import.meta.url': IMPORT_META_URL,
      'import.meta.dirname': '__dirname',
      'import.meta.filename': '__filename'
    }
  });
  // An .mts file is an ES module, which Node always runs in strict mode; esbuild's CommonJS output doesn't say so,
  // so add the directive (on the first line, so the inline source map's line numbers still hold).
  const strict = sourcePath.endsWith('.mts') ? '"use strict";' : '';
  if (!code.includes(IMPORT_META_URL)) return `${strict}${code}`;
  return `${strict}const ${IMPORT_META_URL} = require('url').pathToFileURL(__filename).href;\n${code}`;
}

function transformEsm(sourceText, sourcePath) {
  const result = getEsbuild().transformSync(sourceText, {
    loader: 'js',
    format: 'cjs',
    platform: 'node',
    target: 'node22',
    sourcefile: sourcePath,
    sourcemap: 'inline',
    define: { 'import.meta.url': IMPORT_META_URL }
  });
  // Wrap in a function so module-level `const __dirname = ...` (used by SemApps to
  // emulate CommonJS) shadows Jest's wrapper parameter instead of redeclaring it.
  const code =
    `(function () {\nconst ${IMPORT_META_URL} = require('url').pathToFileURL(__filename).href;\n` +
    `${result.code}\n}).call(this);\n`;
  return { code };
}

module.exports = {
  canInstrument: false,
  getCacheKey(sourceText, sourcePath, options) {
    if (!isEsmFile(sourcePath) && !isOwnTypeScriptFile(sourcePath)) {
      const babel = getBabelTransformer();
      if (typeof babel.getCacheKey === 'function') return `babel:${babel.getCacheKey(sourceText, sourcePath, options)}`;
    }
    return crypto
      .createHash('sha256')
      .update(TRANSFORM_VERSION)
      .update('\0')
      .update(getEsbuild().version)
      .update('\0')
      .update(sourcePath)
      .update('\0')
      .update(sourceText)
      .digest('hex');
  },
  process(sourceText, sourcePath, options) {
    if (isEsmFile(sourcePath)) return transformEsm(sourceText, sourcePath);
    if (isOwnTypeScriptFile(sourcePath)) {
      // babel-jest then hoists jest.mock() calls, as it does for JavaScript tests.
      return getBabelTransformer().process(stripTypeScript(sourceText, sourcePath), `${sourcePath}.js`, options);
    }
    return getBabelTransformer().process(sourceText, sourcePath, options);
  }
};
