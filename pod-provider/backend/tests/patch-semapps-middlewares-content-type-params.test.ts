'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { Readable } = require('stream');
const { assertModuleSyntax } = require('../scripts/lib/semapps-dist-patch.ts');
const patch = require('../scripts/patch-semapps-middlewares-content-type-params.ts');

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
const FOLLOW = {
  '@context': 'https://www.w3.org/ns/activitystreams',
  id: 'https://gotosocial.example/users/interop/follow/1',
  type: 'Follow',
  actor: 'https://gotosocial.example/users/interop',
  object: 'https://pod.example/alice'
};

/** A request as SemApps' middlewares see it: the body stream with moleculer-web's fields on it. */
interface MiddlewareRequest {
  method: string;
  headers: Record<string, string>;
  $params: Record<string, unknown>;
  $ctx: {
    meta: {
      headers: Record<string, string>;
      originalHeaders?: Record<string, string>;
      parser?: string;
      rawBody?: string;
    };
  };
}
type Middleware = (req: MiddlewareRequest, res: object, next: (error?: unknown) => void) => void;

function request(contentType: string, body = JSON.stringify(FOLLOW)): MiddlewareRequest {
  const req = Readable.from([Buffer.from(body)]);
  req.method = 'POST';
  req.headers = { 'content-type': contentType };
  req.$params = { username: 'alice' };
  req.$ctx = { meta: { headers: { 'content-type': contentType } } };
  return req;
}

function run(middleware: Middleware, req: MiddlewareRequest) {
  return new Promise<MiddlewareRequest>((resolve, reject) => {
    middleware(req, {}, error => (error ? reject(error) : resolve(req)));
  });
}

describe('read a request body whose Content-Type carries parameters', () => {
  const ORIGINAL_ENV = process.env[patch.ENV];
  afterEach(() => {
    if (ORIGINAL_ENV === undefined) delete process.env[patch.ENV];
    else process.env[patch.ENV] = ORIGINAL_ENV;
  });

  test('patches the pristine file into a valid module, verifies on a second run and refuses drift', () => {
    const result = patch.patchIndex(pristine());
    expect(result.changed).toBe(true);
    expect(() => assertModuleSyntax(result.source)).not.toThrow();
    expect(patch.patchIndex(result.source)).toEqual({ source: result.source, changed: false });
    expect(() => patch.patchIndex(result.source.replace(patch.PARSE_JSON_AFTER, patch.PARSE_JSON_BEFORE))).toThrow(
      /drifted/u
    );
    expect(() => patch.patchIndex(pristine().replace(patch.NEGOTIATE_BEFORE, ''))).toThrow(/refusing/u);
  });

  test('the pristine middleware leaves the body unread for the type the ActivityPub spec requires', async () => {
    const { parseJson } = load(pristine());
    const req = await run(parseJson, request(AS_PROFILE));
    expect(req.$params.actor).toBeUndefined();
    expect(req.$ctx.meta.parser).toBeUndefined();
  });

  test.each([
    AS_PROFILE,
    'application/activity+json; charset=utf-8',
    'application/ld+json;profile="https://www.w3.org/ns/activitystreams"; charset=UTF-8',
    'application/activity+json',
    'application/ld+json'
  ])('parseJson reads the body sent as %s', async contentType => {
    const { parseJson } = load(patch.patchIndex(pristine()).source);
    const req = await run(parseJson, request(contentType));
    expect(req.$ctx.meta.parser).toBe('json');
    expect(req.$params).toMatchObject({ actor: FOLLOW.actor, type: 'Follow', username: 'alice' });
    expect(req.$ctx.meta.rawBody).toBe(JSON.stringify(FOLLOW));
  });

  test('negotiateContentType names the media type and keeps the original header for signatures', async () => {
    const { negotiateContentType } = load(patch.patchIndex(pristine()).source);
    const req = request(AS_PROFILE);
    req.$ctx.meta.originalHeaders = { 'content-type': AS_PROFILE };
    await run(negotiateContentType, req);
    expect(req.$ctx.meta.headers['content-type']).toBe('application/ld+json');
    expect(req.$ctx.meta.originalHeaders['content-type']).toBe(AS_PROFILE);
  });

  test('a type the server does not handle is still left alone, parameters or not', async () => {
    const { parseJson } = load(patch.patchIndex(pristine()).source);
    const req = await run(parseJson, request('text/plain; charset=utf-8', 'hello'));
    expect(req.$ctx.meta.parser).toBeUndefined();
    expect(req.$params).toEqual({ username: 'alice' });
  });

  test(`${patch.ENV}=false restores the previous behaviour`, async () => {
    process.env[patch.ENV] = 'false';
    const { parseJson } = load(patch.patchIndex(pristine()).source);
    const req = await run(parseJson, request(AS_PROFILE));
    expect(req.$ctx.meta.parser).toBeUndefined();
    expect(req.$params.actor).toBeUndefined();
  });
});
