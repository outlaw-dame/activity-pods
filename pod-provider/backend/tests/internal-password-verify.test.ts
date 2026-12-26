'use strict';

// POST /api/internal/auth/verify (served by both signing.verifyInternalPassword
// and auth-internal.verify) must not tell which accounts exist, and must limit
// password guessing per account with bounded memory.

const signingSchema = require('../services/signing.service.mts').SigningService;
const { AuthInternalService } = require('../services/auth-internal.service.mts');

const { matchAppPassword, newAppPasswordRecord } = require('../utils/app-passwords.mts');

const TOKEN = 'c'.repeat(64);
const APP = newAppPasswordRecord('Graysky', Date.now());
let aliceAppPasswords: unknown[] | 'down' = [APP.record];
let appPasswordLookups = 0;
const ALICE = 'http://localhost:3000/alice';
const PASSWORD = 'correct horse battery staple';
const SAVED: Record<string, string | undefined> = {};
const ENV = {
  ATPROTO_PASSWORD_VERIFY_MAX_FAILURES: '3',
  ATPROTO_PASSWORD_VERIFY_MIN_FAILURE_LATENCY_MS: '0'
};

beforeAll(() => {
  for (const [name, value] of Object.entries(ENV)) {
    SAVED[name] = process.env[name];
    process.env[name] = value;
  }
});
afterAll(() => {
  for (const [name, value] of Object.entries(SAVED)) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
});

const endpoints = [
  ['signing.verifyInternalPassword', signingSchema, signingSchema.actions.verifyInternalPassword],
  ['auth-internal.verify', AuthInternalService, AuthInternalService.actions.verify]
];

/** The action context of an internal request; the action sets meta.$statusCode when it refuses. */
interface VerifyCtx {
  params: { canonicalAccountId: string; password: string };
  meta: { $headers: { authorization: string }; $statusCode?: number };
  call(name: string, input?: any): Promise<unknown>;
}

/** One of the two password-verify actions under test. */
interface VerifyAction {
  handler: (ctx: VerifyCtx) => Promise<unknown>;
}

function makeService(schema: { methods?: object; settings: Record<string, any> }) {
  return {
    ...schema.methods,
    settings: { ...schema.settings, auth: { ...schema.settings.auth, bearerToken: TOKEN } },
    logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn() }
  };
}

async function verify(
  action: VerifyAction,
  service: ReturnType<typeof makeService>,
  canonicalAccountId: string,
  password: string
) {
  const ctx: VerifyCtx = {
    params: { canonicalAccountId, password },
    meta: { $headers: { authorization: `Bearer ${TOKEN}` } },
    async call(name: string, input: any) {
      if (name === 'auth.account.findByWebId') {
        return input.webId === ALICE ? { username: 'alice', webId: ALICE } : null;
      }
      if (name === 'app-passwords-api.matchForWebId') {
        appPasswordLookups += 1;
        if (aliceAppPasswords === 'down') throw new Error('triplestore unavailable');
        const match = input.webId === ALICE ? matchAppPassword(aliceAppPasswords, input.password) : null;
        return match ? { id: match.id } : null;
      }
      if (name === 'auth.account.verify') {
        if (input.username === 'alice' && input.password === PASSWORD) return true;
        throw new Error('Invalid password');
      }
      throw new Error(`unexpected call ${name}`);
    }
  };
  const body = await action.handler.call(service, ctx);
  return { status: ctx.meta.$statusCode || 200, body };
}

describe.each(endpoints)('%s', (_name, schema, action) => {
  test('answers an unknown account exactly as a wrong password', async () => {
    const service = makeService(schema);
    const unknown = await verify(action, service, 'http://localhost:3000/nobody', 'guess');
    const wrong = await verify(action, service, ALICE, 'guess');
    expect(unknown).toEqual({ status: 401, body: { ok: false, reason: 'invalid_credentials' } });
    expect(wrong).toEqual(unknown);
    await expect(verify(action, service, ALICE, PASSWORD)).resolves.toEqual({
      status: 200,
      body: { ok: true, scope: 'full', credential: 'password' }
    });
  });

  test('limits failed attempts per account, for unknown accounts too', async () => {
    const service = makeService(schema);
    for (const account of [ALICE, 'http://localhost:3000/nobody']) {
      for (let i = 0; i < 3; i++) expect((await verify(action, service, account, 'guess')).status).toBe(401);
      expect(await verify(action, service, account, 'guess')).toEqual({
        status: 429,
        body: { ok: false, reason: 'rate_limited' }
      });
    }
    // Even the right password is refused while the account is blocked.
    expect((await verify(action, service, ALICE, PASSWORD)).status).toBe(429);
    // Another account is not affected.
    expect((await verify(action, service, 'http://localhost:3000/carol', 'guess')).status).toBe(401);
  });

  test('a successful login clears the failure count', async () => {
    const service = makeService(schema);
    for (let i = 0; i < 2; i++) await verify(action, service, ALICE, 'guess');
    expect((await verify(action, service, ALICE, PASSWORD)).status).toBe(200);
    for (let i = 0; i < 2; i++) expect((await verify(action, service, ALICE, 'guess')).status).toBe(401);
  });
});

describe.each(endpoints)('%s under parallel requests', (_name, schema, action) => {
  test('parallel guesses cannot all pass the limit check before a failure is recorded', async () => {
    const service = makeService(schema);
    let passwordChecks = 0;
    const attempt = async () => {
      const ctx: VerifyCtx = {
        params: { canonicalAccountId: ALICE, password: 'guess' },
        meta: { $headers: { authorization: `Bearer ${TOKEN}` } },
        async call(name: string) {
          if (name === 'auth.account.findByWebId') return { username: 'alice', webId: ALICE };
          if (name === 'auth.account.verify') {
            passwordChecks += 1;
            throw new Error('Invalid password');
          }
          throw new Error(`unexpected call ${name}`);
        }
      };
      await action.handler.call(service, ctx);
      return ctx.meta.$statusCode;
    };
    const statuses = await Promise.all(Array.from({ length: 20 }, attempt));
    expect(passwordChecks).toBe(3);
    expect(statuses.filter(status => status === 401)).toHaveLength(3);
    expect(statuses.filter(status => status === 429)).toHaveLength(17);
  });
});

describe('failure timing', () => {
  test('a failure takes at least as long as a recent real password check', async () => {
    const { PasswordVerifyLimiter } = require('../lib/internal-password-verify.mts');
    const limiter = new PasswordVerifyLimiter({ minFailureLatencyMs: 0 });
    limiter.observeCheckDuration(150);
    const startedAt = Date.now();
    await limiter.padFailureLatency(startedAt);
    expect(Date.now() - startedAt).toBeGreaterThanOrEqual(145);
  });
});

describe('failure tracking memory', () => {
  test('never tracks more accounts than its bound, and never drops a blocked account', () => {
    const { PasswordVerifyLimiter } = require('../lib/internal-password-verify.mts');
    let now = 1000;
    const limiter = new PasswordVerifyLimiter({
      maxFailures: 2,
      windowMs: 60000,
      maxTrackedAccounts: 5,
      minFailureLatencyMs: 0,
      now: () => now
    });
    const blocked = PasswordVerifyLimiter.keyFor(ALICE);
    limiter.recordFailure(blocked);
    limiter.recordFailure(blocked);
    for (let i = 0; i < 1000; i++) {
      now += 1;
      limiter.recordFailure(PasswordVerifyLimiter.keyFor(`http://localhost:3000/user${i}`));
      expect(limiter.buckets.size).toBeLessThanOrEqual(5);
      expect(limiter.isLimited(blocked)).toBe(true);
    }
    // Once the window ends, the entries expire.
    now += 60000;
    expect(limiter.isLimited(blocked)).toBe(false);
    expect(limiter.buckets.size).toBe(0);
  });
});

describe.each(endpoints)('%s with app passwords', (_name, schema, action) => {
  afterEach(() => {
    aliceAppPasswords = [APP.record];
    appPasswordLookups = 0;
  });

  test('an app password signs in with the restricted scope and names itself', async () => {
    const service = makeService(schema);
    await expect(verify(action, service, ALICE, APP.password)).resolves.toEqual({
      status: 200,
      body: { ok: true, scope: 'app_password_restricted', credential: `app:${APP.record.id}` }
    });
  });

  test('a removed app password, or one in the right format that was never issued, is refused', async () => {
    const service = makeService(schema);
    await expect(verify(action, service, ALICE, 'abcd-efgh-ijkl-mnop')).resolves.toMatchObject({ status: 401 });
    aliceAppPasswords = [];
    await expect(verify(action, service, ALICE, APP.password)).resolves.toMatchObject({ status: 401 });
  });

  test('an ordinary password is never looked up as an app password', async () => {
    const service = makeService(schema);
    await expect(verify(action, service, ALICE, PASSWORD)).resolves.toMatchObject({ status: 200 });
    expect(appPasswordLookups).toBe(0);
  });

  test('when app passwords cannot be read, the check fails rather than answering no', async () => {
    const service = makeService(schema);
    aliceAppPasswords = 'down';
    await expect(verify(action, service, ALICE, APP.password)).rejects.toThrow('triplestore unavailable');
  });

  test("one account's app password does not open another", async () => {
    const service = makeService(schema);
    await expect(verify(action, service, 'http://localhost:3000/nobody', APP.password)).resolves.toMatchObject({
      status: 401
    });
  });
});
