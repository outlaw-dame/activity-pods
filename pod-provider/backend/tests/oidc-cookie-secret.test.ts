'use strict';

const makeConfig = require('../config/oidc');

// The OIDC provider signs its session and interaction cookies with this key.
// With no key, every authorization request failed with HTTP 500 while discovery
// kept working (the Collectives Solid-OIDC login check, after the tracked .env
// that used to provide SEMAPPS_COOKIE_SECRET was removed).
describe('OIDC cookie signing key', () => {
  const build = (cookieSecret: unknown) =>
    makeConfig({ frontendUrl: 'https://app.example.test/', cookieSecret }, { alg: 'ES256' });

  test.each([
    ['missing', undefined],
    ['empty', ''],
    ['too short', 'x'.repeat(31)],
    ['only whitespace', ' '.repeat(48)],
    ['too short once padding is ignored', ` ${'x'.repeat(31)} `],
    ['not a string', Buffer.alloc(48, 1)]
  ])('refuses to build the provider configuration when the key is %s', (_label, cookieSecret) => {
    expect(() => build(cookieSecret)).toThrow(/SEMAPPS_COOKIE_SECRET must be set .* at least 32 characters/u);
  });

  test('signs cookies with the configured key', () => {
    const secret = 'k'.repeat(32);
    const config = build(secret);
    expect(config.cookies.keys).toEqual([secret]);
    expect(config.cookies.long.signed).toBe(true);
    expect(config.cookies.short.signed).toBe(true);
  });

  test('the error does not echo the configured value', () => {
    let message = '';
    try {
      build('short-but-private-value');
    } catch (error) {
      message = (error as Error).message;
    }
    expect(message).not.toContain('short-but-private-value');
  });
});
