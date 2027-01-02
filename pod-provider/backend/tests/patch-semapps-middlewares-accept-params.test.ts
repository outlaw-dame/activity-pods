'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { assertModuleSyntax } = require('../scripts/lib/semapps-dist-patch.ts');
const contentTypePatch = require('../scripts/patch-semapps-middlewares-content-type-params.ts');
const patch: typeof import('../scripts/patch-semapps-middlewares-accept-params.mts') = require('../scripts/patch-semapps-middlewares-accept-params.mts');

const FIXTURE = path.join(__dirname, 'fixtures/semapps-1.3.6/middlewares-index.js.txt');
const pristine = () => fs.readFileSync(FIXTURE, 'utf8');
const INSTALLED_DIR = path.dirname(require.resolve('@semapps/middlewares', { paths: [path.join(__dirname, '..')] }));

let counter = 0;
// Loads a version of @semapps/middlewares/dist/index.js through the Jest ESM transform, with its imports
// resolved from where the package is installed.
function load(source: string) {
  const rewritten = source.replace(
    /(\bfrom\s+|\bimport\s+)(['"])([^'"]+)\2/gu,
    (match: string, keyword: string, quote: string, specifier: string) => {
      const target = specifier.startsWith('.')
        ? path.resolve(INSTALLED_DIR, specifier)
        : require.resolve(specifier, { paths: [INSTALLED_DIR] });
      return `${keyword}${quote}${target}${quote}`;
    }
  );
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'apdm-middlewares-'));
  counter += 1;
  const file = path.join(dir, `middlewares-${counter}.mjs`);
  fs.writeFileSync(file, rewritten, 'utf8');
  try {
    return require(file);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const AS_PROFILE = 'application/ld+json; profile="https://www.w3.org/ns/activitystreams"';

/** What the middleware makes of an Accept header, or the type of its refusal. */
function negotiate(source: string, accept: string): Promise<string> {
  const { negotiateAccept } = load(source);
  const req = { $ctx: { meta: { headers: { accept }, originalHeaders: { accept } } } };
  return new Promise(resolve => {
    negotiateAccept(req, {}, (error?: { type: string }) => {
      expect(req.$ctx.meta.originalHeaders.accept).toBe(accept);
      resolve(error ? error.type : req.$ctx.meta.headers.accept);
    });
  });
}

describe('answer a request whose Accept carries parameters', () => {
  const ORIGINAL_ENV = process.env[patch.ENV];
  afterEach(() => {
    if (ORIGINAL_ENV === undefined) delete process.env[patch.ENV];
    else process.env[patch.ENV] = ORIGINAL_ENV;
  });

  test('patches the file before or after the Content-Type patch, verifies on a second run and refuses drift', () => {
    const both = patch.patchIndex(contentTypePatch.patchIndex(pristine()).source).source;
    expect(contentTypePatch.patchIndex(patch.patchIndex(pristine()).source).source).toBe(both);
    expect(() => assertModuleSyntax(both)).not.toThrow();
    expect(patch.patchIndex(both)).toEqual({ source: both, changed: false });
    expect(contentTypePatch.patchIndex(both).changed).toBe(false);
    expect(() => patch.patchIndex(both.replace(patch.NEGOTIATE_AFTER, patch.NEGOTIATE_BEFORE))).toThrow(/drifted/u);
    expect(() => patch.patchIndex(pristine().replace(patch.NEGOTIATE_BEFORE, ''))).toThrow(/refusing/u);
  });

  test('the pristine middleware refuses the type the ActivityPub spec requires', async () => {
    expect(await negotiate(pristine(), AS_PROFILE)).toBe('ACCEPT_NOT_SUPPORTED');
  });

  test.each([
    [AS_PROFILE, 'application/ld+json'],
    ['application/ld+json;profile="https://www.w3.org/ns/activitystreams";q=0.9', 'application/ld+json'],
    ['application/ld+json; profile="a, b; q=0"; charset=utf-8', 'application/ld+json'],
    [`text/turtle;q=0.2, ${AS_PROFILE};q=0.9`, 'application/ld+json'],
    [`text/turtle; charset=utf-8;q=0.9, ${AS_PROFILE}; Q=0.2`, 'text/turtle'],
    ['application/activity+json', 'application/ld+json'],
    ['text/plain; charset=utf-8', 'ACCEPT_NOT_SUPPORTED']
  ])('%s gets %s', async (accept, expected) => {
    expect(await negotiate(patch.patchIndex(pristine()).source, accept)).toBe(expected);
  });

  test(`${patch.ENV}=false restores the previous behaviour`, async () => {
    process.env[patch.ENV] = 'false';
    expect(await negotiate(patch.patchIndex(pristine()).source, AS_PROFILE)).toBe('ACCEPT_NOT_SUPPORTED');
  });
});
