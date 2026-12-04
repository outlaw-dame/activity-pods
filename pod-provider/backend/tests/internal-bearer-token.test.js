'use strict';

const crypto = require('crypto');
const path = require('path');

const {
  assertUsableInternalTokens,
  internalTokenMatches,
  isRetiredInternalToken,
  readInternalToken
} = require('../lib/internal-bearer-token');

const TOKEN_VARS = ['ACTIVITYPODS_TOKEN', 'INTERNAL_API_TOKEN', 'SIDECAR_TOKEN'];
function freshToken() {
  return crypto.randomBytes(32).toString('hex');
}

// A retired value, built at runtime so the literal never sits in the source:
// the old local-dev SIDECAR_TOKEN default (not a secret, but publicly known).
function withRetiredHash(fn) {
  return fn(['sidecar', 'local', 'token'].join('-'));
}

describe('internal bearer token helper', () => {
  test('reads the first non-empty variable, trimmed', () => {
    expect(readInternalToken(TOKEN_VARS, { SIDECAR_TOKEN: '  s  ' })).toBe('s');
    expect(readInternalToken(TOKEN_VARS, { ACTIVITYPODS_TOKEN: 'a', SIDECAR_TOKEN: 's' })).toBe('a');
    expect(readInternalToken(TOKEN_VARS, { ACTIVITYPODS_TOKEN: '   ' })).toBe('');
    expect(readInternalToken(TOKEN_VARS, {})).toBe('');
  });

  test('matches only the configured token, never an empty one', () => {
    const token = freshToken();
    expect(internalTokenMatches(token, token)).toBe(true);
    expect(internalTokenMatches(`${token}x`, token)).toBe(false);
    expect(internalTokenMatches('', '')).toBe(false);
    expect(internalTokenMatches('anything', '')).toBe(false);
    expect(internalTokenMatches(undefined, token)).toBe(false);
  });

  test('a retired configured token matches nothing', () => {
    withRetiredHash(retired => {
      expect(isRetiredInternalToken(retired)).toBe(true);
      expect(internalTokenMatches(retired, retired)).toBe(false);
    });
  });

  test('refuses to start with a retired token in any token variable, in every environment', () => {
    withRetiredHash(retired => {
      for (const name of TOKEN_VARS) {
        expect(() => assertUsableInternalTokens({ env: { [name]: retired }, production: false })).toThrow(name);
        expect(() => assertUsableInternalTokens({ env: { [name]: retired }, production: true })).toThrow(name);
      }
    });
  });

  test('production requires a token of at least 32 bytes', () => {
    expect(() => assertUsableInternalTokens({ env: {}, production: true })).toThrow('ACTIVITYPODS_TOKEN');
    expect(() => assertUsableInternalTokens({ env: { ACTIVITYPODS_TOKEN: 'short' }, production: true })).toThrow('32 bytes');
    expect(() => assertUsableInternalTokens({ env: { ACTIVITYPODS_TOKEN: freshToken() }, production: true })).not.toThrow();
  });

  test('outside production a missing token is allowed (requests are refused instead)', () => {
    expect(() => assertUsableInternalTokens({ env: {}, production: false })).not.toThrow();
  });
});

describe('signing service bearer auth', () => {
  const SAVED = {};
  beforeEach(() => {
    for (const name of [...TOKEN_VARS, 'NODE_ENV']) SAVED[name] = process.env[name];
  });
  afterEach(() => {
    for (const [name, value] of Object.entries(SAVED)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  });

  function loadSigningService(env) {
    for (const name of TOKEN_VARS) delete process.env[name];
    Object.assign(process.env, env);
    let schema;
    jest.isolateModules(() => {
      // dotenv-flow must not refill the variables this test controls.
      jest.doMock('dotenv-flow', () => ({ config: () => ({}) }));
      schema = require(path.join('..', 'services', 'signing.service'));
    });
    const logger = { warn: jest.fn(), info: jest.fn(), error: jest.fn() };
    const service = { settings: schema.settings, logger, ...schema.methods };
    return { schema, service };
  }

  function authWith(service, header) {
    return () => service._auth({ meta: { $headers: header ? { authorization: header } : {} } });
  }

  test('with no token configured, every request is refused', () => {
    const { schema, service } = loadSigningService({ NODE_ENV: 'test' });
    expect(service.settings.auth.bearerToken).toBe('');
    expect(() => schema.created.call(service)).not.toThrow();
    expect(service.logger.warn).toHaveBeenCalled();
    expect(authWith(service, 'Bearer ')).toThrow();
    expect(authWith(service, `Bearer ${freshToken()}`)).toThrow('Invalid bearer token');
    expect(authWith(service, null)).toThrow('Missing bearer token');
  });

  test('accepts the configured token only', () => {
    const token = freshToken();
    const { schema, service } = loadSigningService({ NODE_ENV: 'test', ACTIVITYPODS_TOKEN: token });
    expect(() => schema.created.call(service)).not.toThrow();
    expect(authWith(service, `Bearer ${token}`)).not.toThrow();
    expect(authWith(service, `Bearer ${freshToken()}`)).toThrow('Invalid bearer token');
  });

  test('falls back to SIDECAR_TOKEN when ACTIVITYPODS_TOKEN is unset', () => {
    const token = freshToken();
    const { service } = loadSigningService({ NODE_ENV: 'test', SIDECAR_TOKEN: token });
    expect(authWith(service, `Bearer ${token}`)).not.toThrow();
  });

  test('refuses to start in production without a token', () => {
    const { schema, service } = loadSigningService({ NODE_ENV: 'production' });
    expect(() => schema.created.call(service)).toThrow('ACTIVITYPODS_TOKEN');
  });
});

describe('no copy of a retired token is left in the source', () => {
  // Scans the backend and repository scripts for any string whose SHA-256 is
  // a retired fingerprint, so a reintroduced literal fails CI.
  const fs = require('fs');
  const { isRetiredInternalToken: isRetired } = require('../lib/internal-bearer-token');
  const roots = [path.join(__dirname, '..'), path.join(__dirname, '..', '..', '..', 'scripts')];
  const skipDirs = new Set(['node_modules', '.git', 'data', 'dist', 'build', 'coverage', 'logs']);
  const exts = new Set(['.js', '.cjs', '.mjs', '.ts', '.sh', '.md', '.json', '.yml', '.yaml', '.env', '.example']);

  function* walk(dir) {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (!skipDirs.has(entry.name)) yield* walk(path.join(dir, entry.name));
      } else if (exts.has(path.extname(entry.name)) || entry.name.startsWith('.env')) {
        yield path.join(dir, entry.name);
      }
    }
  }

  test('no retired token literal appears in tracked source', () => {
    const offenders = [];
    for (const root of roots) {
      for (const file of walk(root)) {
        const text = fs.readFileSync(file, 'utf8');
        if (text.length > 2_000_000) continue;
        for (const run of text.match(/[A-Za-z0-9_-]{8,128}/g) || []) {
          const candidate = run.replace(/^-+|-+$/g, '');
          if (isRetired(candidate)) {
            offenders.push(path.relative(path.join(__dirname, '..', '..', '..'), file));
            break;
          }
        }
      }
    }
    expect(offenders).toEqual([]);
  });
});
