'use strict';

const http = require('http');
const {
  SanitizeStatusMessageMiddleware,
  sanitizeStatusMessage,
  MAX_STATUS_MESSAGE_LENGTH
} = require('../middlewares/sanitize-status-message.mts');

// The multi-line message an overloaded Fuseki returns, which crashed the backend upstream (2b084319).
const FUSEKI_OVERLOAD_MESSAGE =
  'Error 503: Service Unavailable\nSPARQL query failed:\r\n  java.lang.OutOfMemoryError: Java heap space\n\tat org.apache.jena';

interface StatusCtx {
  meta: { $statusMessage?: string };
}

function writeStatus(statusMessage: string | undefined) {
  // Exercise Node's own validation of the status line, which is what threw ERR_INVALID_CHAR.
  const res = new http.ServerResponse(new http.IncomingMessage(null));
  res.writeHead(500, statusMessage);
}

describe('SanitizeStatusMessageMiddleware', () => {
  test('Node refuses the raw Fuseki message (the crash this guards against)', () => {
    expect(() => writeStatus(FUSEKI_OVERLOAD_MESSAGE)).toThrow(/Invalid character|ERR_INVALID_CHAR/);
  });

  test('the sanitized message is accepted by Node', () => {
    const sanitized = sanitizeStatusMessage(FUSEKI_OVERLOAD_MESSAGE);
    expect(sanitized).not.toMatch(/[\r\n]/);
    expect(() => writeStatus(sanitized)).not.toThrow();
  });

  test('keeps tabs, printable ASCII and Latin-1, replaces other characters with spaces', () => {
    expect(sanitizeStatusMessage('Ressource introuvable\t(é)')).toBe('Ressource introuvable\t(é)');
    expect(sanitizeStatusMessage('a\nb\u0000c d😀e')).toBe('a b c d  e');
  });

  test('caps the length so a long SPARQL error is not echoed in the status line', () => {
    const sanitized = sanitizeStatusMessage('x'.repeat(5000));
    expect(sanitized).toHaveLength(MAX_STATUS_MESSAGE_LENGTH);
  });

  test('leaves non-string values alone', () => {
    expect(sanitizeStatusMessage(undefined)).toBeUndefined();
    expect(sanitizeStatusMessage(404)).toBe(404);
  });

  test('sanitizes ctx.meta.$statusMessage after the action resolves', async () => {
    const middleware = SanitizeStatusMessageMiddleware();
    const handler = middleware.localAction(async (ctx: StatusCtx) => {
      ctx.meta.$statusMessage = FUSEKI_OVERLOAD_MESSAGE;
      return 'ok';
    });
    const ctx: StatusCtx = { meta: {} };
    await expect(handler(ctx)).resolves.toBe('ok');
    expect(() => writeStatus(ctx.meta.$statusMessage)).not.toThrow();
  });

  test('sanitizes ctx.meta.$statusMessage when the action throws, and rethrows', async () => {
    const middleware = SanitizeStatusMessageMiddleware();
    const error = new Error('boom');
    const handler = middleware.localAction(async (ctx: StatusCtx) => {
      ctx.meta.$statusMessage = FUSEKI_OVERLOAD_MESSAGE;
      throw error;
    });
    const ctx: StatusCtx = { meta: {} };
    await expect(handler(ctx)).rejects.toBe(error);
    expect(ctx.meta.$statusMessage).not.toMatch(/[\r\n\t]{2}|\n/);
    expect(() => writeStatus(ctx.meta.$statusMessage)).not.toThrow();
  });

  test('is registered on every broker in moleculer.config.js', () => {
    const fs = require('fs');
    const path = require('path');
    const source = fs.readFileSync(path.join(__dirname, '..', 'moleculer.config.js'), 'utf8');
    expect(source).toMatch(/require\('\.\/middlewares\/sanitize-status-message\.mts'\)/);
    // Registered outside createPodCellMiddlewares, so distributed groups get it too.
    const globalSection = source.slice(source.indexOf('const middlewares = fabric.serviceGroup'));
    expect(globalSection).toMatch(/middlewares\.push\(SanitizeStatusMessageMiddleware\(\)\)/);
  });
});
