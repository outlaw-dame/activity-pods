/**
 * Sign-in sessions that end. Before: SemApps minted { webId, iat } with no exp and verified only the
 * signature, so a token lived forever and survived a password change or reset.
 */
const path = require('path');
const crypto = require('crypto');
const jwt = require(require.resolve('jsonwebtoken', { paths: [path.dirname(require.resolve('@semapps/auth'))] }));
const {
  SessionLifetimeMiddleware,
  sessionFingerprint,
  sessionTtlSeconds,
  DEFAULT_SESSION_TTL_SECONDS
} = require('../middlewares/session-lifetime.mts');

const WEBID = 'https://pods.example.org/alice';
const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });

/** What a token is minted from: usually a session's WebID, and whatever else the caller signs into it. */
interface MintPayload {
  webId?: string;
  [key: string]: unknown;
}

function setup({ ttlSeconds = 3600, cacheMs = 15000 } = {}) {
  let clock = 1_800_000_000_000;
  const accounts = new Map([[WEBID, { webId: WEBID, hashedPassword: '$2b$10$original' }]]);
  let lookups = 0;
  let failLookup = false;
  const activePasskeys = new Set<string>();
  let passkeyLookups = 0;
  const broker = {
    async call(action: string, params: { webId: string; cid?: string }) {
      if (action === 'passkeys-api.isCredentialActive') {
        passkeyLookups += 1;
        if (failLookup) throw new Error('triplestore down');
        return activePasskeys.has(`${params.webId} ${params.cid}`);
      }
      if (action !== 'auth.account.findByWebId') throw new Error(`unexpected ${action}`);
      lookups += 1;
      if (failLookup) throw new Error('triplestore down');
      return accounts.get(params.webId) || null;
    }
  };
  const mw = SessionLifetimeMiddleware({ ttlSeconds, cacheMs, now: () => clock });
  const sign = mw.localAction(
    (ctx: { params: { payload: MintPayload } }) => jwt.sign(ctx.params.payload, privateKey, { algorithm: 'RS256' }),
    { name: 'auth.jwt.generateServerSignedToken' }
  );
  // jsonwebtoken checks exp against the real clock; pass the test clock so expiry follows it.
  const verify = mw.localAction(
    (ctx: { params: { token: string } }) => {
      try {
        return jwt.verify(ctx.params.token, publicKey, {
          algorithms: ['RS256'],
          clockTimestamp: Math.floor(clock / 1000)
        });
      } catch {
        return false;
      }
    },
    { name: 'auth.jwt.verifyServerSignedToken' }
  );
  const setNewPassword = mw.localAction(
    async (ctx: { params: { webId: string; hashedPassword: string } }) => {
      accounts.get(ctx.params.webId)!.hashedPassword = ctx.params.hashedPassword;
      return true;
    },
    { name: 'auth.account.setNewPassword' }
  );
  const removePasskey = mw.localAction(
    async (ctx: { params: { webId: string; cid: string } }) => {
      activePasskeys.delete(`${ctx.params.webId} ${ctx.params.cid}`);
      return { ok: true };
    },
    { name: 'passkeys-api.deleteCredential' }
  );
  return {
    mint: (payload: MintPayload = { webId: WEBID }) => sign({ params: { payload }, broker }),
    addPasskey: (cid: string) => activePasskeys.add(`${WEBID} ${cid}`),
    dropPasskeyElsewhere: (cid: string) => activePasskeys.delete(`${WEBID} ${cid}`),
    removePasskey: (cid: string) => removePasskey({ params: { webId: WEBID, cid }, broker }),
    passkeyLookups: () => passkeyLookups,
    check: (token: string) => verify({ params: { token }, broker }),
    setNewPassword: (hashedPassword: string) => setNewPassword({ params: { webId: WEBID, hashedPassword }, broker }),
    accounts,
    advance: (ms: number) => {
      clock += ms;
    },
    now: () => clock,
    lookups: () => lookups,
    failLookups: (value: boolean) => {
      failLookup = value;
    }
  };
}

test('a minted session carries an expiry and the account fingerprint, and verifies', async () => {
  const s = setup({ ttlSeconds: 3600 });
  const token = await s.mint();
  const payload = jwt.decode(token);
  expect(payload.exp).toBe(Math.floor(s.now() / 1000) + 3600);
  expect(payload.sv).toBe(sessionFingerprint({ webId: WEBID, hashedPassword: '$2b$10$original' }));
  expect(payload.sv).toMatch(/^[A-Za-z0-9_-]{22}$/);
  expect(payload.sv).not.toContain('original');
  await expect(s.check(token)).resolves.toMatchObject({ webId: WEBID });
});

test('a session stops verifying once it expires', async () => {
  const s = setup({ ttlSeconds: 600 });
  const token = await s.mint();
  s.advance(599_000);
  await expect(s.check(token)).resolves.toMatchObject({ webId: WEBID });
  s.advance(2_000);
  await expect(s.check(token)).resolves.toBe(false);
});

test('changing or resetting the password ends every earlier session at once', async () => {
  const s = setup();
  const before = await s.mint();
  await expect(s.check(before)).resolves.toBeTruthy();
  await s.setNewPassword('$2b$10$changed');
  await expect(s.check(before)).resolves.toBe(false);
  const after = await s.mint();
  await expect(s.check(after)).resolves.toMatchObject({ webId: WEBID });
});

test('a change made on another instance is seen once the short cache runs out', async () => {
  const s = setup({ cacheMs: 15000 });
  const token = await s.mint();
  await s.check(token);
  s.accounts.get(WEBID)!.hashedPassword = '$2b$10$elsewhere';
  await expect(s.check(token)).resolves.toBeTruthy();
  s.advance(15_001);
  await expect(s.check(token)).resolves.toBe(false);
});

test('checks within the cache window add no account lookup; minting always looks up fresh', async () => {
  const s = setup();
  const token = await s.mint();
  const afterMint = s.lookups();
  await s.check(token);
  await s.check(token);
  await s.check(token);
  // Minting stored the fresh fingerprint, so these checks were served from it.
  expect(s.lookups()).toBe(afterMint);
  await s.mint();
  expect(s.lookups()).toBe(afterMint + 1);
});

test('tokens signed before this change (no exp or no fingerprint) no longer verify', async () => {
  const s = setup();
  const legacy = jwt.sign({ webId: WEBID }, privateKey, { algorithm: 'RS256' });
  await expect(s.check(legacy)).resolves.toBe(false);
  const noFingerprint = jwt.sign({ webId: WEBID, exp: Math.floor(s.now() / 1000) + 60 }, privateKey, {
    algorithm: 'RS256'
  });
  await expect(s.check(noFingerprint)).resolves.toBe(false);
  const forged = jwt.sign({ webId: WEBID, exp: Math.floor(s.now() / 1000) + 60, sv: 'A'.repeat(22) }, privateKey, {
    algorithm: 'RS256'
  });
  await expect(s.check(forged)).resolves.toBe(false);
});

test('a fingerprint from one account does not open another', async () => {
  const s = setup();
  const bob = 'https://pods.example.org/bob';
  s.accounts.set(bob, { webId: bob, hashedPassword: '$2b$10$original' });
  const aliceToken = jwt.decode(await s.mint());
  const swapped = jwt.sign({ webId: bob, exp: aliceToken.exp, sv: aliceToken.sv }, privateKey, { algorithm: 'RS256' });
  await expect(s.check(swapped)).resolves.toBe(false);
});

test('a deleted account loses its sessions; minting for it is refused', async () => {
  const s = setup({ cacheMs: 0 });
  const token = await s.mint();
  s.accounts.delete(WEBID);
  await expect(s.check(token)).resolves.toBe(false);
  await expect(s.mint()).rejects.toMatchObject({ code: 401, type: 'SESSION_ACCOUNT_MISSING' });
});

test('a failed account lookup refuses: minting answers 503, verifying answers false', async () => {
  const s = setup({ cacheMs: 0 });
  const token = await s.mint();
  s.failLookups(true);
  await expect(s.check(token)).resolves.toBe(false);
  await expect(s.mint()).rejects.toMatchObject({ code: 503, type: 'SESSION_UNAVAILABLE' });
});

test('payloads without a WebID pass through untouched', async () => {
  const s = setup();
  const token = await s.mint({ purpose: 'other' });
  expect(jwt.decode(token)).not.toHaveProperty('sv');
});

test('session length: default 30 days, configurable within 5 minutes to 365 days', () => {
  const warn = jest.fn();
  expect(DEFAULT_SESSION_TTL_SECONDS).toBe(2_592_000);
  expect(sessionTtlSeconds(undefined)).toBe(2_592_000);
  expect(sessionTtlSeconds('')).toBe(2_592_000);
  expect(sessionTtlSeconds('86400')).toBe(86400);
  expect(sessionTtlSeconds('10', { warn })).toBe(2_592_000);
  expect(sessionTtlSeconds('99999999999', { warn })).toBe(2_592_000);
  expect(sessionTtlSeconds('abc', { warn })).toBe(2_592_000);
  expect(warn).toHaveBeenCalledTimes(3);
});

describe('sessions started with a passkey', () => {
  const CID = 'a'.repeat(64);

  test('verify while that passkey is stored for the account', async () => {
    const s = setup();
    s.addPasskey(CID);
    const token = await s.mint({ webId: WEBID, cid: CID });
    await expect(s.check(token)).resolves.toMatchObject({ webId: WEBID, cid: CID });
  });

  test('end at once when that passkey is removed on this instance', async () => {
    const s = setup();
    s.addPasskey(CID);
    const token = await s.mint({ webId: WEBID, cid: CID });
    await expect(s.check(token)).resolves.toMatchObject({ webId: WEBID });
    await s.removePasskey(CID);
    await expect(s.check(token)).resolves.toBe(false);
  });

  test('end within the short cache window when the passkey is removed elsewhere', async () => {
    const s = setup({ cacheMs: 15000 });
    s.addPasskey(CID);
    const token = await s.mint({ webId: WEBID, cid: CID });
    await expect(s.check(token)).resolves.toMatchObject({ webId: WEBID });
    s.dropPasskeyElsewhere(CID);
    s.advance(16_000);
    await expect(s.check(token)).resolves.toBe(false);
  });

  test('a session whose passkey is not stored, or whose cid is malformed, does not verify', async () => {
    const s = setup();
    await expect(s.check(await s.mint({ webId: WEBID, cid: CID }))).resolves.toBe(false);
    s.addPasskey('A'.repeat(64));
    await expect(s.check(await s.mint({ webId: WEBID, cid: 'A'.repeat(64) }))).resolves.toBe(false);
    await expect(s.check(await s.mint({ webId: WEBID, cid: 42 }))).resolves.toBe(false);
  });

  test('a failed passkey lookup refuses the session', async () => {
    const s = setup();
    s.addPasskey(CID);
    const token = await s.mint({ webId: WEBID, cid: CID });
    s.advance(16_000);
    s.failLookups(true);
    await expect(s.check(token)).resolves.toBe(false);
  });

  test('password sessions never look up passkeys', async () => {
    const s = setup();
    await expect(s.check(await s.mint())).resolves.toMatchObject({ webId: WEBID });
    expect(s.passkeyLookups()).toBe(0);
  });
});
