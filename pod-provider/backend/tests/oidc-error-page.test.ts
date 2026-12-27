'use strict';

const makeConfig = require('../config/oidc');

// The parts of a Koa context the error page sets.
interface ErrorPageContext {
  type?: string;
  body?: string;
}

test('native OIDC error page escapes client-supplied markup and limits output', async () => {
  const config = makeConfig(
    {
      frontendUrl: 'https://app.example.test/',
      cookieSecret: 'test-only-cookie-secret-'.padEnd(32, 'x')
    },
    { alg: 'ES256' }
  );
  const ctx: ErrorPageContext = {};
  const log = jest.spyOn(console, 'error').mockImplementation(() => {});
  try {
    await config.renderError(
      ctx,
      {
        '<img src=x onerror=alert(1)>': '<script>alert(1)</script>',
        message: 'bad&"quoted" and \'single\'',
        large: 'A'.repeat(5000)
      },
      {
        error: 'invalid_request',
        statusCode: 400,
        // An authorization header must never be emitted into logs.
        authorization: 'private-test-secret'
      }
    );
    expect(ctx.type).toBe('html');
    expect(ctx.body).not.toContain('<img');
    expect(ctx.body).not.toContain('<script>');
    expect(ctx.body).toContain('&lt;img');
    expect(ctx.body).toContain('&lt;script&gt;');
    expect(ctx.body).toContain('&amp;');
    expect(ctx.body).toContain('&quot;');
    expect(ctx.body).toContain('&#39;');
    expect(ctx.body).not.toContain('A'.repeat(2049));
    expect(log).toHaveBeenCalledWith('OIDC error response', {
      errorCode: 'invalid_request',
      statusCode: 400
    });
    expect(JSON.stringify(log.mock.calls)).not.toContain('private-test-secret');
  } finally {
    log.mockRestore();
  }
});

test('unexpected OIDC error metadata fails to a non-sensitive log code', async () => {
  const config = makeConfig(
    { frontendUrl: 'https://app.example.test/', cookieSecret: 'test-only-secret-'.padEnd(32, 'x') },
    { alg: 'ES256' }
  );
  const ctx: ErrorPageContext = {};
  const log = jest.spyOn(console, 'error').mockImplementation(() => {});
  try {
    await config.renderError(ctx, { message: '<b>unsafe</b>' }, { error: 'bad\nforged_header', statusCode: '400' });
    expect(ctx.body).toContain('&lt;b&gt;unsafe&lt;/b&gt;');
    expect(log).toHaveBeenCalledWith('OIDC error response', {
      errorCode: 'unspecified',
      statusCode: null
    });
  } finally {
    log.mockRestore();
  }
});

test('an unexpected exception is logged by its class and Node code, never its message', async () => {
  const config = makeConfig(
    { frontendUrl: 'https://app.example.test/', cookieSecret: 'test-only-secret-'.padEnd(32, 'x') },
    { alg: 'ES256' }
  );
  const ctx: ErrorPageContext = {};
  const log = jest.spyOn(console, 'error').mockImplementation(() => {});
  try {
    const error = new TypeError('The "key" argument must be of type string. Received private-test-value');
    (error as NodeJS.ErrnoException).code = 'ERR_INVALID_ARG_TYPE';
    await config.renderError(ctx, { error: 'server_error' }, error);
    expect(log).toHaveBeenCalledWith('OIDC error response', {
      errorCode: 'unspecified',
      statusCode: null,
      errorName: 'TypeError',
      nodeCode: 'ERR_INVALID_ARG_TYPE'
    });
    expect(JSON.stringify(log.mock.calls)).not.toContain('private-test-value');
  } finally {
    log.mockRestore();
  }
});
