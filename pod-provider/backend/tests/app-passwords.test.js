/**
 * App passwords for ATProto apps that sign in with a password. Before there were none, so such an app had to be
 * given the account's real password, with full access and no way to sign just that app out.
 */
process.env.SEMAPPS_AVAILABLE_LOCALES ||= 'en';
process.env.SEMAPPS_AUTH_RESERVED_USER_NAMES ||= 'admin';

const { AppPasswordsApiService } = require('../services/app-passwords-api.service.mts');
const {
  APP_PASSWORD_PATTERN,
  generateAppPassword,
  matchAppPassword,
  readAppPasswords
} = require('../utils/app-passwords.mts');

const ALICE = 'https://pods.example.org/alice';
const START = 1_800_000_000_000;

function setup({ sidecarStatus = 200 } = {}) {
  let clock = START;
  const accounts = new Map([[ALICE, { '@id': 'urn:account:alice', webId: ALICE, username: 'alice' }]]);
  const signed = new Map();
  const revocations = [];
  const mails = [];
  const svc = {
    settings: { ...AppPasswordsApiService.settings, token: 'internal-token', sidecarBaseUrl: 'http://sidecar:8080' },
    logger: { info() {}, warn() {} },
    now: () => clock,
    fetchImpl: async (url, init) => {
      revocations.push({ url, auth: init.headers.authorization, body: JSON.parse(init.body) });
      return { status: sidecarStatus };
    }
  };
  for (const [name, fn] of Object.entries(AppPasswordsApiService.methods)) svc[name] = fn.bind(svc);
  const call = async (action, params) => {
    switch (action) {
      case 'auth.jwt.verifyServerSignedToken': return signed.get(params.token) || false;
      case 'auth.account.findByWebId': return accounts.get(params.webId) || null;
      case 'auth.account.update': {
        const account = [...accounts.values()].find(a => a['@id'] === params.id);
        account.appPasswords = params.appPasswords;
        return account;
      }
      case 'rate-limiter.check': return { allowed: true };
      case 'mail-notifications.notify': mails.push(params); return true;
      default: throw new Error(`unexpected ${action}`);
    }
  };
  const ctx = (params = {}, token) => ({
    params, meta: { $headers: token ? { authorization: `Bearer ${token}` } : {} }, call
  });
  const action = name => {
    const def = AppPasswordsApiService.actions[name];
    return (typeof def === 'function' ? def : def.handler).bind(svc);
  };
  const signIn = () => {
    const token = `session-${signed.size + 1}`;
    signed.set(token, { webId: ALICE, iat: Math.floor(clock / 1000) });
    return token;
  };
  return { ctx, action, signIn, accounts, revocations, mails, advance: ms => { clock += ms; } };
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
  const stored = s.accounts.get(ALICE).appPasswords;
  expect(stored).not.toContain(created.password);
  expect(matchAppPassword(readAppPasswords(stored), created.password)).toMatchObject({ id: created.id });
  await expect(s.action('list')(s.ctx({}, s.signIn()))).resolves.toEqual([
    { id: created.id, name: 'Graysky', createdAt: created.createdAt }
  ]);
  expect(s.mails[0].template.title).toBe('An app password was added to your account');
});

test('an unsigned token is refused, and an old session must sign in again to create one', async () => {
  const s = setup();
  await expect(s.action('list')(s.ctx({}, 'forged'))).rejects.toMatchObject({ type: 'AUTH_REQUIRED' });
  const token = s.signIn();
  s.advance(11 * 60 * 1000);
  await expect(s.action('create')(s.ctx({ name: 'x' }, token)))
    .rejects.toMatchObject({ code: 401, type: 'APP_PASSWORD_REAUTH_REQUIRED' });
});

test('names must be unique and present; at most 25 per account', async () => {
  const s = setup();
  const token = s.signIn();
  await s.action('create')(s.ctx({ name: 'One' }, token));
  await expect(s.action('create')(s.ctx({ name: 'one' }, token))).rejects.toMatchObject({ type: 'APP_PASSWORD_NAME_TAKEN' });
  await expect(s.action('create')(s.ctx({ name: '  ' }, token))).rejects.toMatchObject({ type: 'APP_PASSWORD_INVALID_NAME' });
  for (let i = 2; i <= 25; i++) await s.action('create')(s.ctx({ name: `App ${i}` }, token));
  await expect(s.action('create')(s.ctx({ name: 'Too many' }, token))).rejects.toMatchObject({ type: 'APP_PASSWORD_LIMIT_REACHED' });
});

test('removing one signs out its ATProto sessions first, then forgets it', async () => {
  const s = setup();
  const created = await s.action('create')(s.ctx({ name: 'Graysky' }, s.signIn()));
  await s.action('remove')(s.ctx({ id: created.id }, s.signIn()));
  expect(s.revocations).toEqual([{
    url: 'http://sidecar:8080/api/internal/atproto/sessions/revoke',
    auth: 'Bearer internal-token',
    body: { canonicalAccountId: ALICE, credential: `app:${created.id}` }
  }]);
  expect(readAppPasswords(s.accounts.get(ALICE).appPasswords)).toEqual([]);
});

test('when the sidecar cannot sign the sessions out, the app password stays so the removal can be retried', async () => {
  const s = setup({ sidecarStatus: 503 });
  const created = await s.action('create')(s.ctx({ name: 'Graysky' }, s.signIn()));
  await expect(s.action('remove')(s.ctx({ id: created.id }, s.signIn())))
    .rejects.toMatchObject({ code: 503, type: 'ATPROTO_SESSIONS_UNAVAILABLE' });
  expect(readAppPasswords(s.accounts.get(ALICE).appPasswords)).toHaveLength(1);
});

test('an emailed reset signs out every ATProto session and removes every app password', async () => {
  const s = setup();
  const token = s.signIn();
  await s.action('create')(s.ctx({ name: 'A' }, token));
  await s.action('create')(s.ctx({ name: 'B' }, token));
  await s.action('removeAllForWebId')(s.ctx({ webId: ALICE }));
  expect(s.revocations).toEqual([expect.objectContaining({ body: { canonicalAccountId: ALICE } })]);
  expect(s.accounts.get(ALICE).appPasswords).toBeNull();
});

test('the internal actions are not published to the API gateway', () => {
  expect(AppPasswordsApiService.actions.removeAllForWebId.visibility).toBe('public');
  expect(AppPasswordsApiService.actions.revokeAtprotoSessions.visibility).toBe('public');
});
