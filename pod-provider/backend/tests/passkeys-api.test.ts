/**
 * Passkey sign-in hardening (Dec 12 design "Passkey sign-in for ActivityPods"). Before:
 * - the signed-in routes read the session with auth.jwt.decodeToken, which does not check the signature, so an
 *   unsigned token naming any WebID could add a passkey to that account;
 * - any session, however old, could add or remove a passkey, and the owner was not told;
 * - a challenge could be replayed until its signed ticket expired;
 * - removing a passkey left the sessions it had started signed in, and a deleted account could still sign in.
 * These tests run real WebAuthn ceremonies against a software authenticator.
 */
process.env.SEMAPPS_AVAILABLE_LOCALES ||= 'en';
process.env.SEMAPPS_AUTH_RESERVED_USER_NAMES ||= 'admin';
process.env.SEMAPPS_BASE_URL ||= 'https://pods.example.org/';
const ORIGIN = 'https://pods.example.org';
process.env.WEBAUTHN_ORIGIN = ORIGIN;
process.env.WEBAUTHN_TICKET_SECRET = 'test-ticket-secret-that-is-long-enough-0123456789';

const { PasskeysApiService } = require('../services/passkeys-api.service.mts');
const { raiseCredentialFence } = require('../utils/credential-fence.mts');
const { createSoftAuthenticator } = require('./support/soft-authenticator');

const ALICE = 'https://pods.example.org/alice';
const MALLORY = 'https://pods.example.org/mallory';
const START = 1_800_000_000_000;

/** The software authenticator in support/soft-authenticator.js. */
interface SoftAuthenticator {
  id: string;
  register(options: unknown): unknown;
  authenticate(options: unknown): unknown;
}
/** A stored passkey record, as the triplestore doubles below keep it. */
interface CredentialRecord {
  credentialId: string;
  webId: string;
  [field: string]: unknown;
}
interface Account {
  webId: string;
  username?: string;
  deletedAt?: string;
}
interface Mail {
  recipientUri: string;
  template: { title: { en: string } };
}
/**
 * The service's methods bound onto a bare object with its settings. The tests put doubles in place of its store
 * methods and call the rest, so the methods stay as loosely typed as the required definition.
 */
interface PasskeysServiceDouble {
  settings: Record<string, unknown>;
  logger: { info(): void; warn(): void; error(): void };
  challengeRedis: () => Promise<unknown>;
  now: () => number;
  [method: string]: any;
}

/** An in-memory stand-in for Valkey that runs the two scripts utils/passkey-challenges.mts sends. */
function fakeValkey() {
  const store = new Map();
  let down = false;
  return {
    store,
    setDown: (value: boolean) => {
      down = value;
    },
    redis: async () => ({
      async eval(script: string, numKeys: number, key: string, binding: string) {
        if (down) throw new Error('connection refused');
        if (script.includes("'NX'")) {
          if (store.has(key)) return 0;
          store.set(key, binding);
          return 1;
        }
        const stored = store.get(key);
        if (stored === undefined) return 0;
        store.delete(key);
        return stored === binding ? 1 : 0;
      }
    })
  };
}

function setup() {
  let clock = START;
  const valkey = fakeValkey();
  const records = new Map<string, CredentialRecord>(); // credential URI -> record
  const accounts = new Map<string, Account>([
    [ALICE, { webId: ALICE, username: 'alice' }],
    [MALLORY, { webId: MALLORY, username: 'mallory' }]
  ]);
  // Tokens the fake jwt service has "signed": token string -> payload.
  const signed = new Map();
  const calls: string[] = [];
  // Pods that open with another account's sign-in.
  const logins = new Map<string, string>();
  const mails: Mail[] = [];

  const svc: PasskeysServiceDouble = {
    settings: { ...PasskeysApiService.settings },
    logger: { info() {}, warn() {}, error() {} },
    challengeRedis: valkey.redis,
    now: () => clock
  };
  for (const [name, fn] of Object.entries<(...args: unknown[]) => unknown>(PasskeysApiService.methods))
    svc[name] = fn.bind(svc);

  // The triplestore, by record URI.
  svc.upsertCredential = async (_ctx: unknown, credential: CredentialRecord) => {
    const record = {
      ...credential,
      createdAt: new Date(clock).toISOString(),
      updatedAt: new Date(clock).toISOString()
    };
    records.set(svc.credentialUri(credential.credentialId), record);
    return record;
  };
  svc.getCredentialByCredentialId = async (_ctx: unknown, credentialId: string) =>
    records.get(svc.credentialUri(credentialId)) || null;
  svc.listCredentialsByWebId = async (_ctx: unknown, webId: string) =>
    [...records.values()].filter(r => r.webId === webId);
  svc.queryCredentials = async (_ctx: unknown, where: string) => {
    const uri = /<([^>]+)>/.exec(where)![1]!;
    return records.has(uri) ? [records.get(uri)] : [];
  };
  svc.triplestoreUpdateWithBackoff = async (_ctx: unknown, { query }: { query: string }) => {
    const touched = /<([^>]+)> a apods:PasskeyCredential/.exec(query);
    if (touched) {
      // touchCredential's conditional update: only a passkey that is still stored changes.
      const record = records.get(touched[1]!);
      if (!record) return;
      for (const key of ['counter', 'lastUsedAt', 'updatedAt']) {
        const m = new RegExp(`apods:${key} ("[^"]*")`).exec(query.slice(query.indexOf('INSERT')));
        if (m) record[key] = key === 'counter' ? Number(JSON.parse(m[1]!)) : JSON.parse(m[1]!);
      }
      return;
    }
    records.delete(/<([^>]+)>/.exec(query)![1]!);
  };
  // Emailed-reset fences (utils/credential-fence.mts), by WebID.
  const fences = new Map();
  const fenceStore = async (action: string, query: string) => {
    const webId = JSON.parse(/apods:webId ("(?:[^"\\]|\\.)*")/.exec(query)![1]!);
    if (action === 'triplestore.update') {
      fences.set(webId, JSON.parse(/apods:fencedAt ("[^"]*")/.exec(query)![1]!));
      return undefined;
    }
    return fences.has(webId) ? [{ fencedAt: { value: fences.get(webId) } }] : [];
  };

  // params are Moleculer call params.
  const call = async (action: string, params: any) => {
    calls.push(action);
    switch (action) {
      case 'auth.jwt.verifyServerSignedToken':
        return signed.get(params.token) || false;
      case 'auth.jwt.decodeToken':
        throw new Error('decodeToken must not be used: it does not check the signature');
      case 'auth.jwt.generateServerSignedToken': {
        const token = `token-${signed.size + 1}`;
        signed.set(token, { ...params.payload, iat: Math.floor(clock / 1000) });
        return token;
      }
      case 'auth.account.findByWebId':
        return accounts.get(params.webId) || null;
      case 'login-identities.loginOf':
        return logins.get(params.webId) ?? null;
      case 'rate-limiter.check':
        return { allowed: true };
      case 'mail-notifications.notify':
        mails.push(params);
        return true;
      case 'triplestore.query':
      case 'triplestore.update':
        if (params.query.includes('_credential-fence/')) return fenceStore(action, params.query);
        throw new Error(`unexpected ${action}`);
      default:
        throw new Error(`unexpected ${action}`);
    }
  };

  const ctx = (params: Record<string, unknown> = {}, token?: string) => ({
    params,
    meta: { $headers: { ...(token ? { authorization: `Bearer ${token}` } : {}), 'x-forwarded-for': '203.0.113.9' } },
    call
  });
  const action = (name: string) => {
    const def = PasskeysApiService.actions[name];
    return (typeof def === 'function' ? def : def.handler).bind(svc);
  };
  const signIn = (webId: string) => {
    const token = `session-${signed.size + 1}`;
    signed.set(token, { webId, iat: Math.floor(clock / 1000) });
    return token;
  };

  async function addPasskey(
    token: string,
    authenticator: SoftAuthenticator = createSoftAuthenticator({ origin: ORIGIN, rpId: 'pods.example.org' })
  ) {
    const { options, ticket } = await action('registrationOptions')(ctx({}, token));
    await action('registrationVerify')(ctx({ ticket, response: authenticator.register(options) }, token));
    return authenticator;
  }

  async function passkeySignIn(authenticator: SoftAuthenticator) {
    const { options, ticket } = await action('authenticationOptions')(ctx());
    const response = authenticator.authenticate(options);
    return { result: await action('authenticationVerify')(ctx({ ticket, response })), ticket, response };
  }

  return {
    svc,
    ctx,
    action,
    signIn,
    addPasskey,
    passkeySignIn,
    records,
    accounts,
    signed,
    calls,
    logins,
    mails,
    valkey,
    raiseFence: (webId: string) => raiseCredentialFence(call, webId, clock),
    advance: (ms: number) => {
      clock += ms;
    }
  };
}

describe('the signed-in passkey routes', () => {
  test('an unsigned or forged token is refused, and decodeToken is never used', async () => {
    const s = setup();
    for (const name of ['registrationOptions', 'listCredentials', 'deleteCredential']) {
      await expect(
        s.action(name)(s.ctx({ credentialId: 'x' }, 'eyJhbGciOiJub25lIn0.eyJ3ZWJJZCI6ImFsaWNlIn0.'))
      ).rejects.toMatchObject({ code: 401, type: 'AUTH_REQUIRED' });
      await expect(s.action(name)(s.ctx({ credentialId: 'x' }))).rejects.toMatchObject({ type: 'AUTH_REQUIRED' });
    }
    expect(s.calls).not.toContain('auth.jwt.decodeToken');
  });

  test('a passkey can be added within 10 minutes of signing in, and the owner is mailed', async () => {
    const s = setup();
    const token = s.signIn(ALICE);
    s.advance(9 * 60 * 1000);
    await s.addPasskey(token);
    expect([...s.records.values()].map(r => r.webId)).toEqual([ALICE]);
    expect(s.mails).toHaveLength(1);
    expect(s.mails[0]).toMatchObject({
      recipientUri: ALICE,
      template: { title: { en: 'A passkey was added to your account' } }
    });
  });

  test('an older session must sign in again to add or remove a passkey', async () => {
    const s = setup();
    const token = s.signIn(ALICE);
    await s.addPasskey(token);
    const [record] = s.records.values();
    s.advance(11 * 60 * 1000);
    await expect(s.action('registrationOptions')(s.ctx({}, token))).rejects.toMatchObject({
      code: 401,
      type: 'PASSKEY_REAUTH_REQUIRED'
    });
    await expect(
      s.action('deleteCredential')(s.ctx({ credentialId: record!.credentialId }, token))
    ).rejects.toMatchObject({ type: 'PASSKEY_REAUTH_REQUIRED' });
    // Reading the list needs only a valid session.
    await expect(s.action('listCredentials')(s.ctx({}, token))).resolves.toHaveLength(1);
  });

  test('a registration challenge works once', async () => {
    const s = setup();
    const token = s.signIn(ALICE);
    const authenticator = createSoftAuthenticator({ origin: ORIGIN, rpId: 'pods.example.org' });
    const { options, ticket } = await s.action('registrationOptions')(s.ctx({}, token));
    const response = authenticator.register(options);
    await s.action('registrationVerify')(s.ctx({ ticket, response }, token));
    s.records.clear();
    await expect(s.action('registrationVerify')(s.ctx({ ticket, response }, token))).rejects.toMatchObject({
      type: 'PASSKEY_TICKET_EXPIRED'
    });
  });

  test("a registration ticket issued to one account can't be used by another", async () => {
    const s = setup();
    const alice = s.signIn(ALICE);
    const mallory = s.signIn(MALLORY);
    const authenticator = createSoftAuthenticator({ origin: ORIGIN, rpId: 'pods.example.org' });
    const { options, ticket } = await s.action('registrationOptions')(s.ctx({}, mallory));
    await expect(
      s.action('registrationVerify')(s.ctx({ ticket, response: authenticator.register(options) }, alice))
    ).rejects.toMatchObject({ type: 'PASSKEY_TICKET_MISMATCH' });
  });

  test('a credential ID that is already stored is refused, not moved to another account', async () => {
    const s = setup();
    const authenticator = await s.addPasskey(s.signIn(ALICE));
    const mallory = s.signIn(MALLORY);
    const { options, ticket } = await s.action('registrationOptions')(s.ctx({}, mallory));
    await expect(
      s.action('registrationVerify')(s.ctx({ ticket, response: authenticator.register(options) }, mallory))
    ).rejects.toMatchObject({ code: 409, type: 'PASSKEY_ALREADY_REGISTERED' });
    expect([...s.records.values()].map(r => r.webId)).toEqual([ALICE]);
  });

  test('a session from before an emailed reset cannot add a passkey, even if the reset starts mid-write', async () => {
    const s = setup();
    const old = s.signIn(ALICE);
    s.advance(2000);
    await s.raiseFence(ALICE);
    await expect(s.addPasskey(old)).rejects.toMatchObject({ type: 'CREDENTIALS_RESET_SIGN_IN_AGAIN' });

    // The reset begins while the write is in flight: the passkey is taken back out.
    const s2 = setup();
    const token = s2.signIn(ALICE);
    s2.advance(2000);
    const upsert = s2.svc.upsertCredential;
    s2.svc.upsertCredential = async (...args: unknown[]) => {
      const record = await upsert(...args);
      await s2.raiseFence(ALICE);
      return record;
    };
    await expect(s2.addPasskey(token)).rejects.toMatchObject({ type: 'CREDENTIALS_RESET_SIGN_IN_AGAIN' });
    expect(s2.records.size).toBe(0);
    expect(s2.mails).toHaveLength(0);

    // Signing in again after the reset works.
    s2.svc.upsertCredential = upsert;
    s2.advance(2000);
    await s2.addPasskey(s2.signIn(ALICE));
    expect(s2.records.size).toBe(1);
  });

  test('an account holds at most 20 passkeys', async () => {
    const s = setup();
    const token = s.signIn(ALICE);
    for (let i = 0; i < 20; i++) await s.addPasskey(token);
    await expect(s.action('registrationOptions')(s.ctx({}, token))).rejects.toMatchObject({
      code: 409,
      type: 'PASSKEY_LIMIT_REACHED'
    });
  });
});

describe('passkey sign-in', () => {
  test('a sign-in mints a session that names the passkey it was started with', async () => {
    const s = setup();
    const authenticator = await s.addPasskey(s.signIn(ALICE));
    const { result } = await s.passkeySignIn(authenticator);
    expect(result).toMatchObject({ ok: true, webId: ALICE });
    const payload = s.signed.get(result.token);
    expect(payload.cid).toBe(s.svc.credentialDigest(authenticator.id));
    await expect(s.action('isCredentialActive')(s.ctx({ webId: ALICE, cid: payload.cid }))).resolves.toBe(true);
    await expect(s.action('isCredentialActive')(s.ctx({ webId: MALLORY, cid: payload.cid }))).resolves.toBe(false);
    // A Pod that opens with this account's sign-in opens with its passkeys (services/login-identities.service.mts).
    s.logins.set(MALLORY, ALICE);
    await expect(s.action('isCredentialActive')(s.ctx({ webId: MALLORY, cid: payload.cid }))).resolves.toBe(true);
  });

  test('a signed assertion cannot be replayed with its ticket', async () => {
    const s = setup();
    const authenticator = await s.addPasskey(s.signIn(ALICE));
    const { ticket, response } = await s.passkeySignIn(authenticator);
    await expect(s.action('authenticationVerify')(s.ctx({ ticket, response }))).rejects.toMatchObject({
      type: 'PASSKEY_TICKET_EXPIRED'
    });
  });

  test('when Valkey is down, passkey sign-in stops rather than accept a challenge it cannot use up', async () => {
    const s = setup();
    const authenticator = await s.addPasskey(s.signIn(ALICE));
    const { options, ticket } = await s.action('authenticationOptions')(s.ctx());
    s.valkey.setDown(true);
    await expect(
      s.action('authenticationVerify')(s.ctx({ ticket, response: authenticator.authenticate(options) }))
    ).rejects.toMatchObject({ code: 503, type: 'PASSKEYS_UNAVAILABLE' });
    await expect(s.action('authenticationOptions')(s.ctx())).rejects.toMatchObject({ code: 503 });
  });

  test('a passkey removed while its sign-in is being checked is not written back, and no session is made', async () => {
    const s = setup();
    const authenticator = await s.addPasskey(s.signIn(ALICE));
    const findByWebId = s.svc.getCredentialByCredentialId;
    let reads = 0;
    s.svc.getCredentialByCredentialId = async (...args: unknown[]) => {
      const record = await findByWebId(...args);
      // The reset removes every passkey right after the sign-in read this one.
      if (++reads === 1) await s.action('removeAllForWebId')(s.ctx({ webId: ALICE }));
      return record;
    };
    await expect(s.passkeySignIn(authenticator)).rejects.toMatchObject({ type: 'PASSKEY_AUTHENTICATION_FAILED' });
    expect(s.records.size).toBe(0);
  });

  test('a deleted account cannot sign in with a passkey', async () => {
    const s = setup();
    const authenticator = await s.addPasskey(s.signIn(ALICE));
    s.accounts.set(ALICE, { webId: ALICE, deletedAt: '2026-12-12T00:00:00Z' });
    await expect(s.passkeySignIn(authenticator)).rejects.toMatchObject({ type: 'PASSKEY_AUTHENTICATION_FAILED' });
  });
});

describe('removing passkeys', () => {
  test('removing a passkey makes isCredentialActive false for its sessions and mails the owner', async () => {
    const s = setup();
    const authenticator = await s.addPasskey(s.signIn(ALICE));
    const { result } = await s.passkeySignIn(authenticator);
    const { cid } = s.signed.get(result.token);
    await s.action('deleteCredential')(s.ctx({ credentialId: authenticator.id }, s.signIn(ALICE)));
    await expect(s.action('isCredentialActive')(s.ctx({ webId: ALICE, cid }))).resolves.toBe(false);
    expect(s.mails.map(m => m.template.title.en)).toContain('A passkey was removed from your account');
  });

  test("one account can't remove another's passkey", async () => {
    const s = setup();
    const authenticator = await s.addPasskey(s.signIn(ALICE));
    await expect(
      s.action('deleteCredential')(s.ctx({ credentialId: authenticator.id }, s.signIn(MALLORY)))
    ).rejects.toMatchObject({ code: 404 });
    expect(s.records.size).toBe(1);
  });

  test('removeAllForWebId removes every passkey of that account and no other', async () => {
    const s = setup();
    const alice = s.signIn(ALICE);
    await s.addPasskey(alice);
    await s.addPasskey(alice);
    await s.addPasskey(s.signIn(MALLORY));
    await expect(s.action('removeAllForWebId')(s.ctx({ webId: ALICE }))).resolves.toEqual({ removed: 2 });
    expect([...s.records.values()].map(r => r.webId)).toEqual([MALLORY]);
  });

  test('the internal actions are not published to the API gateway', () => {
    expect(PasskeysApiService.actions.isCredentialActive.visibility).toBe('public');
    expect(PasskeysApiService.actions.removeAllForWebId.visibility).toBe('public');
  });
});
