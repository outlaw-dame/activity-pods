// oidc-provider answers an unexpected error with a bare server_error (500) and logs nothing; the Pod logs what failed
// and where, never a token, code or request body (services/solid/solid-oidc.mts logServerError).
jest.mock('../config/config', () => ({
  BASE_URL: 'https://provider.example',
  FRONTEND_URL: 'https://provider.example',
  REDIS_OIDC_PROVIDER_URL: 'redis://127.0.0.1:6379',
  COOKIE_SECRET: 'test-only-solid-oidc-cookie-signing-key'
}));
const { SolidOidcService } = require('../services/solid/solid-oidc.mts');

function logged(ctx: unknown, err: unknown) {
  const lines: unknown[][] = [];
  const self = { logger: { info: () => undefined, error: (...args: unknown[]) => lines.push(args) } };
  SolidOidcService.methods.logServerError.call(self, ctx, err);
  return lines;
}

test('logs the route, grant type, app and error, without the request body', () => {
  const ctx = {
    oidc: {
      route: 'token',
      params: { grant_type: 'refresh_token', refresh_token: 'secret-refresh-token' },
      client: { clientId: 'https://memory.example/app' }
    },
    request: { body: { refresh_token: 'secret-refresh-token' } }
  };
  const lines = logged(ctx, new TypeError('x is not a function'));
  expect(lines).toHaveLength(1);
  expect(lines[0][0]).toBe('[solid-oidc] server_error');
  expect(lines[0][1]).toMatchObject({
    route: 'token',
    grantType: 'refresh_token',
    app: 'https://memory.example/app',
    name: 'TypeError',
    message: 'x is not a function'
  });
  expect(JSON.stringify(lines)).not.toContain('secret-refresh-token');
});

test('never throws, whatever it is given', () => {
  expect(logged(undefined, 'a string')).toEqual([
    ['[solid-oidc] server_error', expect.objectContaining({ message: 'a string' })]
  ]);
  const failing = {
    logger: {
      error: () => {
        throw new Error('down');
      }
    }
  };
  expect(() => SolidOidcService.methods.logServerError.call(failing, {}, null)).not.toThrow();
});
