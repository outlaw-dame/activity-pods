'use strict';

// The internal signing API signs the Date header it is given. An unparseable
// or non-canonical date must be refused, not signed (it used to pass the skew
// check because Date.parse gave NaN).

const crypto = require('crypto');
const signingSchema = require('../services/signing.service.mts').SigningService;

const ACTOR = 'http://localhost:3000/alice';
const KEY_ID = 'http://localhost:3000/alice#main-key';

function makeService() {
  return { settings: signingSchema.settings, ...signingSchema.methods };
}

const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const PRIVATE_KEY_PEM = privateKey.export({ type: 'pkcs8', format: 'pem' });

function signGet(service: ReturnType<typeof makeService>, date: string | undefined) {
  return service._signOne({}, ACTOR, KEY_ID, PRIVATE_KEY_PEM, {
    requestId: 'r1',
    method: 'GET',
    profile: 'ap_get_v1',
    target: { host: 'remote.example', path: '/users/bob' },
    headers: date === undefined ? {} : { date }
  });
}

describe('signing service Date header check', () => {
  test.each([
    ['an unparseable date', 'not a date'],
    ['an ISO-8601 date', new Date().toISOString()],
    ['an RFC 850 date', 'Sunday, 06-Nov-94 08:49:37 GMT'],
    ['a non-canonical IMF-fixdate', new Date().toUTCString().replace('GMT', 'UTC')]
  ])('refuses %s', async (_label, date) => {
    const service = makeService();
    expect(service._validateDateSkew(date)).toBe(false);
    const result = await signGet(service, date);
    expect(result).toMatchObject({ ok: false, error: { code: 'INVALID_INPUT' } });
  });

  test('refuses a canonical date outside the allowed skew', () => {
    const service = makeService();
    const old = new Date(Date.now() - (service.settings.limits.maxClockSkewSeconds + 60) * 1000).toUTCString();
    expect(service._validateDateSkew(old)).toBe(false);
  });

  test('signs with a current IMF-fixdate, given or generated', async () => {
    const service = makeService();
    const date = new Date().toUTCString();
    expect(service._validateDateSkew(date)).toBe(true);
    await expect(signGet(service, date)).resolves.toMatchObject({ ok: true, outHeaders: { Date: date } });
    await expect(signGet(service, undefined)).resolves.toMatchObject({ ok: true });
  });
});
