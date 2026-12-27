/**
 * App passwords for ATProto apps that sign in with a password. Before there were none, so such an app had to be
 * given the account's real password, with full access and no way to sign just that app out.
 */
process.env.SEMAPPS_AVAILABLE_LOCALES ||= 'en';
process.env.SEMAPPS_AUTH_RESERVED_USER_NAMES ||= 'admin';

const { AppPasswordsApiService } = require('../services/app-passwords-api.service.mts');
const { APP_PASSWORD_PATTERN, generateAppPassword, matchAppPassword } = require('../utils/app-passwords.mts');
const { raiseCredentialFence } = require('../utils/credential-fence.mts');

const ALICE = 'https://pods.example.org/alice';
const START = 1_800_000_000_000;

/** One app password record, as the fake settings dataset keeps it. */
interface StoredAppPassword {
  webId?: string;
  appPasswordId?: string;
  name?: string;
  digest?: string;
  createdAt?: string;
  sessionIssuedAt?: string;
  removedAt?: string;
}

/** The params of a triplestore.query or triplestore.update call. */
interface TriplestoreParams {
  query: string;
  dataset?: string;
  webId?: string;
}

/** A service instance: the schema's settings plus its methods bound to it. */
interface ServiceInstance {
  settings: Record<string, unknown>;
  logger: { info(): void; warn(): void };
  now: () => number;
  fetchImpl: (url: string, init: { headers: { authorization: string }; body: string }) => Promise<{ status: number }>;
  [method: string]: unknown;
}

/**
 * A stand-in for the settings dataset that reads the SPARQL the service writes: INSERT DATA of one record, SELECT
 * by WebID and DELETE of one record bound to its WebID.
 */
function fakeSettingsDataset() {
  const records = new Map<string, StoredAppPassword>(); // uri -> { webId, appPasswordId, name, digest, createdAt }
  const stringOf = (query: string, predicate: string): string | undefined => {
    const m = query.match(new RegExp(`apods:${predicate} ("(?:[^"\\\\]|\\\\.)*")`));
    return m ? JSON.parse(m[1]!) : undefined;
  };
  const calls: { action: string; dataset?: string; webId?: string }[] = [];
  let failing = false;
  const fences = new Map<string | undefined, string | undefined>();
  const run = async (action: string, { query, dataset, webId }: TriplestoreParams) => {
    calls.push({ action, dataset, webId });
    if (failing) throw Object.assign(new Error('Bad request'), { code: 400 });
    if (query.includes('_credential-fence/')) {
      const owner = stringOf(query, 'webId');
      if (action === 'triplestore.update') {
        fences.set(owner, stringOf(query, 'fencedAt'));
        return undefined;
      }
      return fences.has(owner) ? [{ fencedAt: { value: fences.get(owner) } }] : [];
    }
    if (action === 'triplestore.update' && /INSERT DATA/.test(query)) {
      const uri = query.match(/<([^>]+)> a apods:AppPassword/)![1]!;
      records.set(
        uri,
        Object.fromEntries(
          ['webId', 'appPasswordId', 'name', 'digest', 'createdAt', 'sessionIssuedAt'].map(k => [k, stringOf(query, k)])
        )
      );
      return undefined;
    }
    if (action === 'triplestore.update' && /apods:removedAt/.test(query)) {
      const uri = query.match(/INSERT \{ <([^>]+)> apods:removedAt/)![1]!;
      if (records.get(uri)?.webId === stringOf(query, 'webId'))
        records.get(uri)!.removedAt = stringOf(query, 'removedAt');
      return undefined;
    }
    if (action === 'triplestore.update' && /DELETE/.test(query)) {
      const uri = query.match(/DELETE \{ <([^>]+)>/)![1]!;
      if (records.get(uri)?.webId === stringOf(query, 'webId')) records.delete(uri);
      return undefined;
    }
    if (action === 'triplestore.query') {
      const owner = stringOf(query, 'webId');
      return [...records.values()]
        .filter(r => r.webId === owner)
        .map(r => ({
          id: { value: r.appPasswordId },
          name: { value: r.name },
          digest: { value: r.digest },
          createdAt: { value: r.createdAt },
          ...(r.removedAt ? { removedAt: { value: r.removedAt } } : {}),
          ...(r.sessionIssuedAt ? { sessionIssuedAt: { value: r.sessionIssuedAt } } : {})
        }));
    }
    throw new Error(`unexpected ${action}`);
  };
  return {
    records,
    run,
    calls,
    fail: () => {
      failing = true;
    }
  };
}

function setup({
  sidecarStatus = 200,
  duringSignOut
}: { sidecarStatus?: number; duringSignOut?: () => Promise<void> } = {}) {
  let clock = START;
  const accounts = new Map([[ALICE, { '@id': 'urn:account:alice', webId: ALICE, username: 'alice' }]]);
  const dataset = fakeSettingsDataset();
  const signed = new Map();
  const revocations: { url: string; auth: string; body: unknown }[] = [];
  const mails: { template: { title: { en: string } } }[] = [];
  const svc: ServiceInstance = {
    settings: { ...AppPasswordsApiService.settings, token: 'internal-token', sidecarBaseUrl: 'http://sidecar:8080' },
    logger: { info() {}, warn() {} },
    now: () => clock,
    fetchImpl: async (url: string, init: { headers: { authorization: string }; body: string }) => {
      revocations.push({ url, auth: init.headers.authorization, body: JSON.parse(init.body) });
      if (duringSignOut) await duringSignOut();
      return { status: sidecarStatus };
    }
  };
  for (const [name, fn] of Object.entries(
    AppPasswordsApiService.methods as Record<string, (...args: unknown[]) => unknown>
  ))
    svc[name] = fn.bind(svc);
  // Moleculer action params: each action takes its own shape.
  const call = async (action: string, params: any) => {
    switch (action) {
      case 'auth.jwt.verifyServerSignedToken':
        return signed.get(params.token) || false;
      case 'auth.account.findByWebId':
        return accounts.get(params.webId) || null;
      case 'triplestore.query':
      case 'triplestore.update':
        return dataset.run(action, params);
      case 'rate-limiter.check':
        return { allowed: true };
      case 'mail-notifications.notify':
        mails.push(params);
        return true;
      default:
        throw new Error(`unexpected ${action}`);
    }
  };
  const ctx = (params: Record<string, unknown> = {}, token?: string) => ({
    params,
    meta: { $headers: token ? { authorization: `Bearer ${token}` } : {} },
    call
  });
  const action = (name: string) => {
    const def = AppPasswordsApiService.actions[name];
    return (typeof def === 'function' ? def : def.handler).bind(svc);
  };
  const signIn = () => {
    const token = `session-${signed.size + 1}`;
    signed.set(token, { webId: ALICE, iat: Math.floor(clock / 1000) });
    return token;
  };
  const stored = () =>
    [...dataset.records.values()]
      .filter(r => r.webId === ALICE)
      .map(r => ({ id: r.appPasswordId, name: r.name, digest: r.digest, createdAt: r.createdAt }));
  const raiseFence = () => raiseCredentialFence(call, ALICE, clock);
  return {
    ctx,
    action,
    signIn,
    accounts,
    dataset,
    stored,
    revocations,
    mails,
    raiseFence,
    advance: (ms: number) => {
      clock += ms;
    }
  };
}

test('app passwords have the Bluesky format and are random', () => {
  const a = generateAppPassword();
  expect(a).toMatch(APP_PASSWORD_PATTERN);
  expect(generateAppPassword()).not.toBe(a);
});

test('creating one shows it once, keeps only its digest and mails the owner', async () => {
  const s = setup();
  const created = await s.action('create')(s.ctx({ name: '  Graysky ' }, s.signIn()));
  expect(created).toMatchObject({ name: 'Graysky', password: expect.stringMatching(APP_PASSWORD_PATTERN) });
  expect(JSON.stringify([...s.dataset.records.values()])).not.toContain(created.password);
  expect(s.dataset.calls.every(c => c.dataset === 'settings' && c.webId === 'system')).toBe(true);
  expect(matchAppPassword(s.stored(), created.password)).toMatchObject({ id: created.id });
  await expect(s.action('matchForWebId')(s.ctx({ webId: ALICE, password: created.password }))).resolves.toEqual({
    id: created.id
  });
  await expect(
    s.action('matchForWebId')(s.ctx({ webId: 'https://pods.example.org/bob', password: created.password }))
  ).resolves.toBeNull();
  await expect(s.action('list')(s.ctx({}, s.signIn()))).resolves.toEqual([
    { id: created.id, name: 'Graysky', createdAt: created.createdAt }
  ]);
  expect(s.mails[0]!.template.title.en).toBe('An app password was added to your account');
});

test('an unsigned token is refused, and an old session must sign in again to create one', async () => {
  const s = setup();
  await expect(s.action('list')(s.ctx({}, 'forged'))).rejects.toMatchObject({ type: 'AUTH_REQUIRED' });
  const token = s.signIn();
  s.advance(11 * 60 * 1000);
  await expect(s.action('create')(s.ctx({ name: 'x' }, token))).rejects.toMatchObject({
    code: 401,
    type: 'APP_PASSWORD_REAUTH_REQUIRED'
  });
});

test('names must be unique and present; at most 25 per account', async () => {
  const s = setup();
  const token = s.signIn();
  await s.action('create')(s.ctx({ name: 'One' }, token));
  await expect(s.action('create')(s.ctx({ name: 'one' }, token))).rejects.toMatchObject({
    type: 'APP_PASSWORD_NAME_TAKEN'
  });
  await expect(s.action('create')(s.ctx({ name: '  ' }, token))).rejects.toMatchObject({
    type: 'APP_PASSWORD_INVALID_NAME'
  });
  for (let i = 2; i <= 25; i++) await s.action('create')(s.ctx({ name: `App ${i}` }, token));
  await expect(s.action('create')(s.ctx({ name: 'Too many' }, token))).rejects.toMatchObject({
    type: 'APP_PASSWORD_LIMIT_REACHED'
  });
});

test('removing one signs out its ATProto sessions first, then forgets it', async () => {
  const s = setup();
  const created = await s.action('create')(s.ctx({ name: 'Graysky' }, s.signIn()));
  await s.action('remove')(s.ctx({ id: created.id }, s.signIn()));
  expect(s.revocations).toEqual([
    {
      url: 'http://sidecar:8080/api/internal/atproto/sessions/revoke',
      auth: 'Bearer internal-token',
      body: { canonicalAccountId: ALICE, credential: `app:${created.id}` }
    }
  ]);
  expect(s.stored()).toEqual([]);
});

test('when the sidecar cannot sign the sessions out, the app password stays so the removal can be retried', async () => {
  const s = setup({ sidecarStatus: 503 });
  const created = await s.action('create')(s.ctx({ name: 'Graysky' }, s.signIn()));
  await expect(s.action('remove')(s.ctx({ id: created.id }, s.signIn()))).rejects.toMatchObject({
    code: 503,
    type: 'ATPROTO_SESSIONS_UNAVAILABLE'
  });
  expect(s.stored()).toHaveLength(1);
  // It no longer signs anything in, and it stays listed so the removal can be retried.
  await expect(s.action('matchForWebId')(s.ctx({ webId: ALICE, password: created.password }))).resolves.toBeNull();
  await expect(s.action('list')(s.ctx({}, s.signIn()))).resolves.toEqual([
    expect.objectContaining({ id: created.id, removing: true })
  ]);
});

test('no new sign-in can start while a removal signs the sessions out', async () => {
  const seen: unknown[] = [];
  const s: ReturnType<typeof setup> = setup({
    duringSignOut: async () => {
      for (const password of passwords) seen.push(await s.action('matchForWebId')(s.ctx({ webId: ALICE, password })));
    }
  });
  const passwords: string[] = [];
  const token = s.signIn();
  const a = await s.action('create')(s.ctx({ name: 'A' }, token));
  const b = await s.action('create')(s.ctx({ name: 'B' }, token));
  passwords.push(a.password, b.password);
  await s.action('remove')(s.ctx({ id: a.id }, s.signIn()));
  expect(seen).toEqual([null, { id: b.id }]);
  seen.length = 0;
  await s.action('removeAllForWebId')(s.ctx({ webId: ALICE }));
  expect(seen).toEqual([null, null]);
  expect(s.stored()).toEqual([]);
});

test('an emailed reset signs out every ATProto session and removes every app password', async () => {
  const s = setup();
  const token = s.signIn();
  await s.action('create')(s.ctx({ name: 'A' }, token));
  await s.action('create')(s.ctx({ name: 'B' }, token));
  await s.action('removeAllForWebId')(s.ctx({ webId: ALICE }));
  expect(s.revocations).toEqual([expect.objectContaining({ body: { canonicalAccountId: ALICE } })]);
  expect(s.stored()).toEqual([]);
});

test('when app passwords cannot be read, a reset or deletion stops instead of leaving them behind', async () => {
  const s = setup();
  await s.action('create')(s.ctx({ name: 'A' }, s.signIn()));
  s.dataset.fail();
  await expect(s.action('removeAllForWebId')(s.ctx({ webId: ALICE }))).rejects.toMatchObject({ code: 400 });
  await expect(
    s.action('matchForWebId')(s.ctx({ webId: ALICE, password: 'abcd-efgh-ijkl-mnop' }))
  ).rejects.toMatchObject({ code: 400 });
  expect(s.stored()).toHaveLength(1);
});

test('a session from before an emailed reset cannot add an app password, even if the reset starts mid-write', async () => {
  const s = setup();
  const old = s.signIn();
  s.advance(2000);
  await s.raiseFence();
  await expect(s.action('create')(s.ctx({ name: 'Late' }, old))).rejects.toMatchObject({
    type: 'CREDENTIALS_RESET_SIGN_IN_AGAIN'
  });
  expect(s.stored()).toEqual([]);

  // The reset begins while the write is in flight: the app password is taken back out and never signs in.
  const s2 = setup();
  const token = s2.signIn();
  s2.advance(2000);
  let insertedDigest;
  const create = s2.action('create');
  const original = s2.dataset.run;
  s2.dataset.run = async (action: string, params: TriplestoreParams) => {
    const result = await original(action, params);
    if (/INSERT DATA/.test(params.query)) {
      await s2.raiseFence();
      insertedDigest = JSON.parse(/apods:digest ("[^"]*")/.exec(params.query)![1]!);
    }
    return result;
  };
  await expect(create(s2.ctx({ name: 'Racing' }, token))).rejects.toMatchObject({
    type: 'CREDENTIALS_RESET_SIGN_IN_AGAIN'
  });
  expect(insertedDigest).toMatch(/^[0-9a-f]{64}$/);
  expect(s2.stored()).toEqual([]);

  // After signing in again with the new password, adding one works.
  s2.dataset.run = original;
  s2.advance(2000);
  const fresh = await create(s2.ctx({ name: 'Fresh' }, s2.signIn()));
  await expect(s2.action('matchForWebId')(s2.ctx({ webId: ALICE, password: fresh.password }))).resolves.toEqual({
    id: fresh.id
  });
});

test('an app password a pre-reset session left behind no longer signs in', async () => {
  const s = setup();
  const created = await s.action('create')(s.ctx({ name: 'Old' }, s.signIn()));
  s.advance(2000);
  await s.raiseFence();
  // Suppose its removal never ran: the password check still refuses it.
  await expect(s.action('matchForWebId')(s.ctx({ webId: ALICE, password: created.password }))).resolves.toBeNull();
});

test('nothing is stored on the account record, whose generic update is closed in production', async () => {
  const s = setup();
  await s.action('create')(s.ctx({ name: 'A' }, s.signIn()));
  expect(s.accounts.get(ALICE)).not.toHaveProperty('appPasswords');
});

test('the internal actions are not published to the API gateway', () => {
  expect(AppPasswordsApiService.actions.removeAllForWebId.visibility).toBe('public');
  expect(AppPasswordsApiService.actions.revokeAtprotoSessions.visibility).toBe('public');
  expect(AppPasswordsApiService.actions.matchForWebId.visibility).toBe('public');
});
