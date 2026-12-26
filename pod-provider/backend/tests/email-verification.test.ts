/**
 * Email verification codes: bound to the account's current address, single-use, a few tries, rate limited
 * per account and per day, and never stored in the clear.
 */
import type { ConfirmCodeDeps, SendCodeDeps, VerificationAccount } from '../utils/email-verification.mts';

const {
  sendVerificationCode,
  confirmVerificationCode,
  verificationStatus,
  parseDailyLimit,
  codeHash,
  maskEmail,
  ATTEMPT_LIMIT,
  SEND_LIMIT,
  DEFAULT_DAILY_LIMIT
} = require('../utils/email-verification.mts');

const WEBID = 'https://pods.example.org/alice';
const EMAIL = 'alice@mail.example.co';

/** An in-memory stand-in for the three Lua scripts. */
function fakeRedis() {
  const store = new Map<string, unknown>();
  return {
    store,
    async eval(script: string, numKeys: number, ...rest: (string | number)[]) {
      const keys = rest.slice(0, numKeys);
      const args = rest.slice(numKeys);
      const num = (key: string) => Number(store.get(key) || 0);
      if (script.includes("redis.call('SET', KEYS[3]")) {
        const [sent, daily, code, attempts] = keys as [string, string, string, string];
        const [, sendLimit, , dailyLimit, hash] = args;
        if (num(sent) >= Number(sendLimit)) return 0;
        if (num(daily) >= Number(dailyLimit)) return -1;
        store.set(sent, num(sent) + 1);
        store.set(daily, num(daily) + 1);
        store.set(code, hash);
        store.delete(attempts);
        return 1;
      }
      if (script.includes('tries')) {
        const [code, attempts] = keys as [string, string];
        const [, limit, given] = args;
        if (!store.has(code)) return -1;
        const tries = num(attempts) + 1;
        store.set(attempts, tries);
        if (tries > Number(limit)) {
          store.delete(code);
          store.delete(attempts);
          return -2;
        }
        if (store.get(code) === given) {
          store.delete(attempts);
          return 1;
        }
        return 0;
      }
      store.delete(keys[0] as string);
      return 1;
    }
  };
}

interface SetupOptions {
  email?: string | null;
  dailyLimit?: number;
  sendFails?: boolean;
}

function setup({ email = EMAIL, dailyLimit = DEFAULT_DAILY_LIMIT, sendFails = false }: SetupOptions = {}) {
  const redis = fakeRedis();
  const account: VerificationAccount & { '@id': string; webId: string; email: string | null } = {
    '@id': 'urn:account:alice',
    webId: WEBID,
    email
  };
  const mails: { to: string; code: string }[] = [];
  let next = 0;
  const codes = ['123456', '654321', '111111', '222222', '333333'];
  const deps: SendCodeDeps & ConfirmCodeDeps = {
    redis: () => redis,
    findAccount: async (webId: string) => (webId === WEBID ? account : null),
    sendEmail: async (to: string, code: string) => {
      if (sendFails) throw new Error('smtp down');
      mails.push({ to, code });
    },
    markVerified: async (acc: VerificationAccount, verifiedEmail: string, at: string) => {
      account.emailVerified = verifiedEmail;
      account.emailVerifiedAt = at;
    },
    dailyLimit,
    makeCode: () => codes[next++ % codes.length]!,
    now: () => new Date('2026-12-19T21:00:00Z')
  };
  return { redis, account, mails, deps };
}

describe('email verification', () => {
  test('sends a code to the account address and stores only its hash', async () => {
    const { redis, mails, deps } = setup();
    const result = await sendVerificationCode(WEBID, deps);
    expect(result).toMatchObject({ sent: true, verified: false, email: 'a***@mail.example.co' });
    expect(mails).toEqual([{ to: EMAIL, code: '123456' }]);
    const values = [...redis.store.values()].map(String);
    expect(values).not.toContain('123456');
    expect(values).toContain(codeHash(WEBID, EMAIL, '123456'));
  });

  test('the right code proves the address once', async () => {
    const { account, deps } = setup();
    await sendVerificationCode(WEBID, deps);
    const status = await confirmVerificationCode(WEBID, '123456', deps);
    expect(status).toMatchObject({ verified: true, verifiedAt: '2026-12-19T21:00:00.000Z' });
    expect(account.emailVerified).toBe(EMAIL);
    // Already verified: no new mail is sent.
    expect(await sendVerificationCode(WEBID, deps)).toMatchObject({ sent: false, verified: true });
  });

  test('a code cannot be used twice', async () => {
    const { account, deps } = setup();
    await sendVerificationCode(WEBID, deps);
    await confirmVerificationCode(WEBID, '123456', deps);
    delete account.emailVerified;
    await expect(confirmVerificationCode(WEBID, '123456', deps)).rejects.toMatchObject({ code: 410 });
  });

  test('a failed save keeps the code, so the same code works on retry', async () => {
    const { account, deps } = setup();
    await sendVerificationCode(WEBID, deps);
    const save = deps.markVerified;
    deps.markVerified = async () => {
      throw new Error('triplestore down');
    };
    await expect(confirmVerificationCode(WEBID, '123456', deps)).rejects.toThrow('triplestore down');
    expect(account.emailVerified).toBeUndefined();
    deps.markVerified = save;
    await expect(confirmVerificationCode(WEBID, '123456', deps)).resolves.toMatchObject({ verified: true });
  });

  test('a wrong code fails, and too many tries delete the code', async () => {
    const { deps } = setup();
    await sendVerificationCode(WEBID, deps);
    for (let i = 0; i < ATTEMPT_LIMIT; i++) {
      await expect(confirmVerificationCode(WEBID, '000000', deps)).rejects.toMatchObject({
        type: 'EMAIL_VERIFICATION_CODE_WRONG'
      });
    }
    // Even the right code no longer works.
    await expect(confirmVerificationCode(WEBID, '123456', deps)).rejects.toMatchObject({
      type: 'EMAIL_VERIFICATION_CODE_EXPIRED'
    });
  });

  test('a new code replaces the old one', async () => {
    const { deps } = setup();
    await sendVerificationCode(WEBID, deps);
    await sendVerificationCode(WEBID, deps);
    await expect(confirmVerificationCode(WEBID, '123456', deps)).rejects.toMatchObject({
      type: 'EMAIL_VERIFICATION_CODE_WRONG'
    });
    await expect(confirmVerificationCode(WEBID, '654321', deps)).resolves.toMatchObject({ verified: true });
  });

  test('a code is bound to the address it was sent to', async () => {
    const { account, deps } = setup();
    await sendVerificationCode(WEBID, deps);
    account.email = 'mallory@mail.example.co';
    await expect(confirmVerificationCode(WEBID, '123456', deps)).rejects.toMatchObject({
      type: 'EMAIL_VERIFICATION_CODE_WRONG'
    });
  });

  test('changing the email makes the account unverified', () => {
    expect(verificationStatus({ email: EMAIL, emailVerified: EMAIL, emailVerifiedAt: 'x' }).verified).toBe(true);
    expect(verificationStatus({ email: 'new@mail.example.co', emailVerified: EMAIL }).verified).toBe(false);
    expect(verificationStatus({ email: 'Alice@Mail.Example.co', emailVerified: EMAIL }).verified).toBe(true);
  });

  test('rejects malformed codes without touching Redis', async () => {
    const { redis, deps } = setup();
    for (const bad of [undefined, '', '12345', '1234567', 'abcdef', 123456]) {
      await expect(confirmVerificationCode(WEBID, bad, deps)).rejects.toMatchObject({
        type: 'EMAIL_VERIFICATION_CODE_INVALID'
      });
    }
    expect(redis.store.size).toBe(0);
  });

  test('one account gets a limited number of codes', async () => {
    const { mails, deps } = setup();
    for (let i = 0; i < SEND_LIMIT; i++) await sendVerificationCode(WEBID, deps);
    await expect(sendVerificationCode(WEBID, deps)).rejects.toMatchObject({
      code: 429,
      type: 'EMAIL_VERIFICATION_RATE_LIMITED'
    });
    expect(mails).toHaveLength(SEND_LIMIT);
  });

  test('the daily cap pauses verification mail for everyone', async () => {
    const { mails, deps } = setup({ dailyLimit: 0 });
    await expect(sendVerificationCode(WEBID, deps)).rejects.toMatchObject({
      code: 503,
      type: 'EMAIL_VERIFICATION_PAUSED'
    });
    expect(mails).toHaveLength(0);
  });

  test('a failed send leaves no code behind', async () => {
    const { redis, deps } = setup({ sendFails: true });
    await expect(sendVerificationCode(WEBID, deps)).rejects.toMatchObject({ code: 502 });
    expect([...redis.store.keys()].some(key => key.includes(':code:'))).toBe(false);
  });

  test('reserved test addresses get no mail', async () => {
    const { mails, deps } = setup({ email: 'bot@pods.test' });
    await expect(sendVerificationCode(WEBID, deps)).rejects.toMatchObject({ code: 422, type: 'EMAIL_UNDELIVERABLE' });
    expect(mails).toHaveLength(0);
  });

  test('an account without an email cannot be verified', async () => {
    const { deps } = setup({ email: null });
    await expect(sendVerificationCode(WEBID, deps)).rejects.toMatchObject({ code: 409 });
  });

  test('daily limit parsing falls back on bad values', () => {
    expect(parseDailyLimit(undefined)).toBe(DEFAULT_DAILY_LIMIT);
    expect(parseDailyLimit('20')).toBe(20);
    expect(parseDailyLimit('0')).toBe(0);
    expect(parseDailyLimit('-3')).toBe(DEFAULT_DAILY_LIMIT);
    expect(parseDailyLimit('lots')).toBe(DEFAULT_DAILY_LIMIT);
  });

  test('masks the address', () => {
    expect(maskEmail('alice@example.org')).toBe('a***@example.org');
  });
});
