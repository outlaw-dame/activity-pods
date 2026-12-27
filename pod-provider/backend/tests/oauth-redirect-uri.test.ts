const { assertRedirectUris, redirectUriMatches } = require('../utils/oauth-redirect-uri.mts');
const OauthClientMetadataService = require('../services/oauth/oauth-client-metadata.service.mts').default;

const NATIVE_ID = 'https://app.example.com/oauth/client-metadata.json';

describe('redirect URIs a client may register', () => {
  const ok =
    (uris: string[], type: unknown = 'web') =>
    () =>
      assertRedirectUris(uris, type, NATIVE_ID);

  it('lets web apps use https and refuses http, custom schemes and local hosts', () => {
    expect(ok(['https://app.example.com/callback'])).not.toThrow();
    expect(ok(['http://app.example.com/callback'])).toThrow(/loopback/);
    expect(ok(['com.example.app:/callback'])).toThrow(/native apps/);
    expect(ok(['http://127.0.0.1/callback'])).toThrow(/native apps/);
    expect(ok(['https://intranet/callback'])).toThrow(/local hostname/);
  });

  it('lets native apps use their reverse-domain scheme with a single slash', () => {
    expect(ok(['com.example.app:/callback'], 'native')).not.toThrow();
    expect(ok(['https://app.example.com/callback'], 'native')).not.toThrow();
    expect(ok(['com.example.app://callback'], 'native')).toThrow(/single slash/);
    expect(ok(['com.other.app:/callback'], 'native')).toThrow(/reverse order/);
    expect(ok(['myapp:/callback'], 'native')).toThrow(/scheme/);
    expect(ok(['javascript:alert(1)'], 'native')).toThrow(/scheme/);
  });

  it('lets native apps use loopback IPs but not localhost', () => {
    expect(ok(['http://127.0.0.1/callback', 'http://[::1]:8080/cb'], 'native')).not.toThrow();
    expect(ok(['http://localhost/callback'], 'native')).toThrow(/not localhost/);
    expect(ok(['https://127.0.0.1/callback'], 'native')).toThrow(/must use http/);
    expect(ok(['https://127.0.0.1/callback'])).toThrow(/must use http/);
    expect(ok(['https://user:pw@app.example.com/cb'], 'native')).toThrow(/credentials/);
  });

  it('keeps local development http for web apps only when allowed', () => {
    expect(() =>
      assertRedirectUris(['http://localhost:3000/cb'], 'web', NATIVE_ID, { allowLocalhostHttp: true })
    ).not.toThrow();
    expect(() => assertRedirectUris(['http://localhost:3000/cb'], 'web', NATIVE_ID)).toThrow();
  });
});

describe('matching a requested redirect_uri', () => {
  it('needs an exact match, except a portless loopback URI takes any port', () => {
    expect(redirectUriMatches('com.example.app:/callback', 'com.example.app:/callback')).toBe(true);
    expect(redirectUriMatches('com.example.app:/callback', 'com.example.app:/other')).toBe(false);
    expect(redirectUriMatches('http://127.0.0.1/cb', 'http://127.0.0.1:53121/cb')).toBe(true);
    expect(redirectUriMatches('http://127.0.0.1:8080/cb', 'http://127.0.0.1:53121/cb')).toBe(false);
    expect(redirectUriMatches('http://127.0.0.1/cb', 'http://127.0.0.1:53121/other')).toBe(false);
    expect(redirectUriMatches('https://app.example.com/cb', 'https://app.example.com/cb?x=1')).toBe(false);
    expect(redirectUriMatches('https://127.0.0.1/cb', 'https://127.0.0.1:8443/cb')).toBe(false);
  });
});

describe('client metadata validation', () => {
  const settings = { allowLocalhostHttp: false };
  const validate = (metadata: Record<string, unknown>) =>
    OauthClientMetadataService.methods.validateAndNormalizeMetadata.call({ settings }, metadata, NATIVE_ID);
  const base = {
    client_id: NATIVE_ID,
    grant_types: ['authorization_code', 'refresh_token'],
    response_types: ['code'],
    scope: 'atproto transition:generic',
    dpop_bound_access_tokens: true
  };

  it('accepts a native phone app with its own scheme, as Germ registers', () => {
    const out = validate({ ...base, application_type: 'native', redirect_uris: ['com.example.app:/callback'] });
    expect(out.application_type).toBe('native');
    expect(out.redirect_uris).toEqual(['com.example.app:/callback']);
  });

  it('answers 400 invalid redirect, not a server error', () => {
    expect(() => validate({ ...base, redirect_uris: ['com.example.app:/callback'] })).toThrow(
      expect.objectContaining({ code: 400, type: 'INVALID_REDIRECT_URI' })
    );
  });

  it('refuses a native app that authenticates with a key, and an unknown application_type', () => {
    expect(() =>
      validate({
        ...base,
        application_type: 'native',
        token_endpoint_auth_method: 'private_key_jwt',
        jwks: { keys: [] },
        redirect_uris: ['com.example.app:/callback']
      })
    ).toThrow(/Native clients/);
    expect(() =>
      validate({ ...base, application_type: 'desktop', redirect_uris: ['https://app.example.com/cb'] })
    ).toThrow(/application_type/);
  });
});
