import fs from 'node:fs';
import path from 'node:path';
import {
  globToRegExp,
  isAllowed,
  isJavaScript,
  newJavaScriptFiles,
  parseAllowList
} from '../scripts/check-no-new-javascript.mts';

const allowList = parseAllowList(
  fs.readFileSync(path.join(import.meta.dirname, '../../../.github/javascript-allowlist.txt'), 'utf8')
);

describe('check-no-new-javascript', () => {
  test('knows JavaScript by its extension', () => {
    for (const file of ['a.js', 'a.cjs', 'a.mjs', 'a.jsx', 'dir/A.JS']) expect(isJavaScript(file)).toBe(true);
    for (const file of ['a.mts', 'a.ts', 'a.tsx', 'a.cts', 'a.json', 'a.js.txt', 'a.jsonld']) {
      expect(isJavaScript(file)).toBe(false);
    }
  });

  test('matches globs the way the allow list describes', () => {
    expect(globToRegExp('app-framework/**').test('app-framework/app/services/x.js')).toBe(true);
    expect(globToRegExp('app-framework/**').test('app-frameworks/x.js')).toBe(false);
    expect(globToRegExp('**/dist/**').test('dist/x.js')).toBe(true);
    expect(globToRegExp('**/dist/**').test('app-framework/react/dist/index.js')).toBe(true);
    expect(globToRegExp('**/dist/**').test('src/distance.js')).toBe(false);
    expect(globToRegExp('**/jest.config.{js,cjs,mjs}').test('jest.config.js')).toBe(true);
    expect(globToRegExp('**/jest.config.{js,cjs,mjs}').test('tests/jest.config.mjs')).toBe(true);
    expect(globToRegExp('**/jest.config.{js,cjs,mjs}').test('tests/jest.config.ts')).toBe(false);
    expect(globToRegExp('scripts/*.js').test('scripts/a.js')).toBe(true);
    expect(globToRegExp('scripts/*.js').test('scripts/deep/a.js')).toBe(false);
    expect(globToRegExp('a?.js').test('ab.js')).toBe(true);
    expect(globToRegExp('a?.js').test('a/.js')).toBe(false);
    // Regular-expression characters stand for themselves.
    expect(globToRegExp('a.b(c).js').test('a.b(c).js')).toBe(true);
    expect(globToRegExp('a.b(c).js').test('aXb(c).js')).toBe(false);
    expect(() => globToRegExp('a{b,c.js')).toThrow('Unbalanced braces');
  });

  test('reads the allow list, leaving out comments and blank lines', () => {
    const patterns = parseAllowList('# a comment\n\n  app-framework/**  \n**/dist/**\r\n');
    expect(patterns).toHaveLength(2);
    expect(isAllowed('app-framework/x.js', patterns)).toBe(true);
    expect(isAllowed('# a comment', patterns)).toBe(false);
  });

  test('reports added and TypeScript-to-JavaScript renamed files outside the allow list', () => {
    // git diff -z: each field ends with NUL; a rename has its status, then the old and the new path.
    const nameStatus = [
      ['A', 'pod-provider/backend/utils/new-helper.js'],
      ['A', 'pod-provider/backend/utils/new-helper.mts'],
      ['A', 'pod-provider/frontend/src/NewPage.jsx'],
      ['A', 'app-framework/app/services/upstream.js'],
      ['A', 'pod-provider/frontend/dist/bundle.js'],
      ['A', 'eslint.config.mjs'],
      ['R100', 'pod-provider/backend/old-name.js', 'pod-provider/backend/new-name.js'],
      ['R087', 'pod-provider/backend/utils/converted.mts', 'pod-provider/backend/utils/converted.js'],
      ['R100', 'pod-provider/backend/utils/x.js', 'pod-provider/backend/utils/x.mts'],
      ['A', 'pod-provider/backend/utils/café\ttab "quoted".js']
    ]
      .flat()
      .map(field => `${field}\0`)
      .join('');
    expect(newJavaScriptFiles(nameStatus, allowList)).toEqual([
      'pod-provider/backend/utils/new-helper.js',
      'pod-provider/frontend/src/NewPage.jsx',
      'pod-provider/backend/utils/converted.js',
      'pod-provider/backend/utils/café\ttab "quoted".js'
    ]);
  });

  test('the shipped allow list keeps the backend and frontend source closed to new JavaScript', () => {
    for (const file of [
      'pod-provider/backend/services/new.service.js',
      'pod-provider/backend/tests/new.test.js',
      'pod-provider/backend/candidates/new-proof.mjs',
      'pod-provider/backend/scripts/new-script.cjs',
      'pod-provider/frontend/src/New.jsx',
      'scripts/deploy/new.mjs',
      'tests/new.test.js'
    ]) {
      expect(isAllowed(file, allowList)).toBe(false);
    }
    for (const file of [
      'eslint.config.js',
      'config/eslint/new-rules.js',
      'jest.config.js',
      'app-framework/react/src/x.js',
      'docs/astro.config.mjs',
      'pod-provider/docker/ecosystem.config.js',
      'pod-provider/backend/p1-fixtures/services/x.service.js'
    ]) {
      expect(isAllowed(file, allowList)).toBe(true);
    }
  });
});
