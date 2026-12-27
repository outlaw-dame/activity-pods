'use strict';

const crypto: typeof import('crypto') = require('crypto');
const path: typeof import('path') = require('path');

const {
  assertUsableInternalTokens,
  internalTokenMatches,
  isRetiredInternalToken,
  readInternalToken
}: typeof import('../lib/internal-bearer-token.mts') = require('../lib/internal-bearer-token.mts');

type SigningServiceSchema = typeof import('../services/signing.service.mts').SigningService;
type SigningServiceThis = ThisParameterType<SigningServiceSchema['created']>;

const TOKEN_VARS = ['ACTIVITYPODS_TOKEN', 'INTERNAL_API_TOKEN', 'SIDECAR_TOKEN'];
function freshToken() {
  return crypto.randomBytes(32).toString('hex');
}

// A retired value, built at runtime so the literal never sits in the source:
// the old local-dev SIDECAR_TOKEN default (not a secret, but publicly known).
function withRetiredHash(fn: (retired: string) => void) {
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

  test('ignores surrounding whitespace on both sides', () => {
    const token = freshToken();
    expect(internalTokenMatches(`${token}\n`, token)).toBe(true);
    expect(internalTokenMatches(token, `  ${token}\n`)).toBe(true);
    expect(internalTokenMatches('   ', '   ')).toBe(false);
  });

  test('the old sidecar dev default is retired too', () => {
    expect(isRetiredInternalToken(['local', 'dev', 'token'].join('-'))).toBe(true);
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
    expect(() => assertUsableInternalTokens({ env: { ACTIVITYPODS_TOKEN: 'short' }, production: true })).toThrow(
      '32 bytes'
    );
    expect(() =>
      assertUsableInternalTokens({ env: { ACTIVITYPODS_TOKEN: freshToken() }, production: true })
    ).not.toThrow();
  });

  test('outside production a missing token is allowed (requests are refused instead)', () => {
    expect(() => assertUsableInternalTokens({ env: {}, production: false })).not.toThrow();
  });
});

describe('signing service bearer auth', () => {
  const SAVED: Record<string, string | undefined> = {};
  beforeEach(() => {
    for (const name of [...TOKEN_VARS, 'NODE_ENV']) SAVED[name] = process.env[name];
  });
  afterEach(() => {
    for (const [name, value] of Object.entries(SAVED)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  });

  function loadSigningService(env: Record<string, string>) {
    for (const name of TOKEN_VARS) delete process.env[name];
    Object.assign(process.env, env);
    let schema: SigningServiceSchema | undefined;
    jest.isolateModules(() => {
      // dotenv-flow must not refill the variables this test controls.
      jest.doMock('dotenv-flow', () => ({ config: () => ({}) }));
      ({ SigningService: schema } = require(path.join('..', 'services', 'signing.service.mts')));
    });
    const logger = { warn: jest.fn(), info: jest.fn(), error: jest.fn() };
    // No broker: created() and _auth() do not use it.
    const service = { settings: schema!.settings, logger, ...schema!.methods } as SigningServiceThis & {
      logger: typeof logger;
    };
    return { schema: schema!, service };
  }

  function authWith(service: ReturnType<typeof loadSigningService>['service'], header: string | null) {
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

  test('does not accept SIDECAR_TOKEN (the opposite-direction credential) when ACTIVITYPODS_TOKEN is unset', () => {
    const token = freshToken();
    const { schema, service } = loadSigningService({ NODE_ENV: 'test', SIDECAR_TOKEN: token });
    expect(service.settings.auth.bearerToken).toBe('');
    expect(authWith(service, `Bearer ${token}`)).toThrow('Invalid bearer token');
    expect(() => schema.created.call(service)).not.toThrow();
    expect(service.logger.warn).toHaveBeenCalledWith(expect.stringContaining('SIDECAR_TOKEN'));
  });

  test('refuses to start in production with only SIDECAR_TOKEN set', () => {
    const { schema, service } = loadSigningService({ NODE_ENV: 'production', SIDECAR_TOKEN: freshToken() });
    expect(() => schema.created.call(service)).toThrow('ACTIVITYPODS_TOKEN');
  });

  test('starts in production with a 32+ byte ACTIVITYPODS_TOKEN', () => {
    const { schema, service } = loadSigningService({ NODE_ENV: 'production', ACTIVITYPODS_TOKEN: freshToken() });
    expect(() => schema.created.call(service)).not.toThrow();
  });

  test('refuses to start in production without a token', () => {
    const { schema, service } = loadSigningService({ NODE_ENV: 'production' });
    expect(() => schema.created.call(service)).toThrow('ACTIVITYPODS_TOKEN');
  });
});

describe('no copy of a retired token is left in the repository', () => {
  // Scans every tracked file in the repository for any string whose SHA-256
  // is a retired fingerprint, so a reintroduced literal fails CI. Untracked
  // files (for example an old local .env) are deliberately not read.
  const fs: typeof import('fs') = require('fs');
  const { execFileSync }: typeof import('child_process') = require('child_process');
  const repoRoot = path.join(__dirname, '..', '..', '..');

  function trackedFiles() {
    try {
      return execFileSync('git', ['ls-files', '-z'], { cwd: repoRoot, maxBuffer: 64 * 1024 * 1024 })
        .toString('utf8')
        .split('\0')
        .filter(Boolean);
    } catch {
      return null;
    }
  }

  test('no retired token literal appears in any tracked file', () => {
    const files = trackedFiles();
    if (files === null) {
      // No git checkout (e.g. inside an image build): nothing to scan.
      return;
    }
    expect(files.length).toBeGreaterThan(100);
    const offenders: string[] = [];
    for (const rel of files) {
      const full = path.join(repoRoot, rel);
      let stat;
      try {
        stat = fs.lstatSync(full);
      } catch {
        continue;
      }
      if (!stat.isFile() || stat.size > 2_000_000) continue;
      const text = fs.readFileSync(full).toString('latin1');
      for (const run of text.match(/[A-Za-z0-9_-]{8,128}/g) || []) {
        if (isRetiredInternalToken(run.replace(/^-+|-+$/g, ''))) {
          offenders.push(rel);
          break;
        }
      }
    }
    expect(offenders).toEqual([]);
  });
});
