import type { OauthApiService } from '../services/oauth/oauth-api.service.mts';

jest.mock('../config/config', () => ({ BASE_URL: 'https://pods.example' }));

const { MoleculerError } = require('moleculer').Errors;
const { OauthApiService: serviceDefinition } = require('../services/oauth/oauth-api.service.mts');

type OauthApiMethods = (typeof OauthApiService)['methods'];
/** The service's methods bound to a bare object, as the test calls them. */
type BoundMethods = { [K in keyof OauthApiMethods]: OmitThisParameter<OauthApiMethods[K]> };

function service(): BoundMethods {
  const svc: Record<string, unknown> = {};
  for (const [name, fn] of Object.entries<(...args: unknown[]) => unknown>(serviceDefinition.methods))
    svc[name] = fn.bind(svc);
  return svc as unknown as BoundMethods;
}

describe('oauth-api normalizeError', () => {
  test.each([
    ['null', null],
    ['undefined', undefined]
  ])('an action that rejects with %s becomes a generic 500', (_label, value) => {
    const error = service().normalizeError(value);
    expect(error).toBeInstanceOf(MoleculerError);
    expect(error).toMatchObject({ code: 500, type: 'OAUTH_REQUEST_FAILED', message: 'Request failed' });
  });

  test('runSafely turns a null rejection into the generic 500', async () => {
    const svc = service();
    await expect(svc.runSafely(() => Promise.reject(null))).rejects.toMatchObject({
      code: 500,
      type: 'OAUTH_REQUEST_FAILED'
    });
  });

  test('an unknown error keeps its status, type and sanitized message', () => {
    const error = service().normalizeError({ code: 409, type: 'CONFLICT', message: 'access_token=abc taken' });
    expect(error).toMatchObject({ code: 409, type: 'CONFLICT', message: 'access_token:[redacted] taken' });
    expect(service().normalizeError(new Error('boom'))).toMatchObject({ code: 500, type: 'OAUTH_REQUEST_FAILED' });
  });
});
