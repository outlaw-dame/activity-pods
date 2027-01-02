'use strict';

/**
 * Disposable HTTPS front door and remote SAI application documents.
 * Never a production route: this process only runs in GitHub Actions.
 * The backend remains the real Pod-provider instance behind this proxy.
 */
const https: typeof import('node:https') = require('node:https');
const http: typeof import('node:http') = require('node:http');
const fs: typeof import('node:fs') = require('node:fs');
const path: typeof import('node:path') = require('node:path');
const { createScopedConsentFixture } = require('./fixtures/sai-scoped-consent-app.cts');

const { providerOrigin } = require('./fixtures/g1-provider-origin.cts');
const providerHost = new URL(providerOrigin()).hostname;
const port = Number(process.env.G1_E2E_HTTPS_PORT || 3443);
const { createLocalSignupApp } = require('../candidates/local-signup-app');
const { appDocument, needDocument, oidcDocument } = createLocalSignupApp(port);
// This gateway may also be used by other disposable tests on alternate
// ports; only the exact G1 fixture origin supports scoped consent.
const fixture = port === 3443 ? createScopedConsentFixture(port, appDocument) : null;
const fixtureMarker = path.join(path.dirname(process.env.G1_E2E_CERT!), 'scoped-consent-fixture', 'active');
function resource(res: import('node:http').ServerResponse, body: string) {
  res.writeHead(200, {
    'content-type': 'application/ld+json; charset=utf-8',
    'cache-control': 'no-store',
    'access-control-allow-origin': '*',
    vary: 'JsonLdContext',
    'x-content-type-options': 'nosniff'
  });
  res.end(body);
}
const proxy = https.createServer(
  {
    cert: fs.readFileSync(process.env.G1_E2E_CERT!),
    key: fs.readFileSync(process.env.G1_E2E_KEY!)
  },
  (req, res) => {
    const host = String(req.headers.host || '').split(':')[0];
    const pathname = new URL(req.url!, 'https://fixture.invalid').pathname;
    if (host === 'app-e2e.test') {
      if (pathname === '/app') {
        // SemApps requests the SAI Application Linked Data representation.
        // RedisAdapter.find('Client') explicitly requests the official OIDC
        // context via JsonLdContext. Serve two compatible representations of
        // the same canonical HTTPS identity without colliding JSON-LD terms.
        if (req.headers.jsonldcontext === 'https://www.w3.org/ns/solid/oidc-context.jsonld') {
          return resource(res, oidcDocument);
        }
        return resource(res, fixture && fs.existsSync(fixtureMarker) ? fixture.appDocument : appDocument);
      }
      if (pathname === '/access-need') return resource(res, needDocument);
      // The optional Need exists only during the isolated post-enrollment
      // owner-confirmation proof. No network endpoint can enable this fixture.
      if (fixture && fs.existsSync(fixtureMarker) && fixture.documents.has(pathname)) {
        return resource(res, fixture.documents.get(pathname));
      }
      // Only the disposable gateway exposes hostile resolver responses.
      if (pathname === '/resolver-redirect') {
        res.writeHead(302, { location: '/app' });
        return res.end();
      }
      if (pathname === '/resolver-oversize') return resource(res, ' '.repeat(65537));
      if (pathname === '/resolver-context') {
        return resource(
          res,
          JSON.stringify({
            '@context': 'https://app-e2e.test:' + port + '/untrusted-context',
            '@id': 'https://app-e2e.test:' + port + pathname
          })
        );
      }
      if (pathname === '/callback') {
        res.writeHead(200, { 'content-type': 'text/plain', 'cache-control': 'no-store' });
        return res.end('Disposable OAuth callback; no session material logged.');
      }
      res.writeHead(404);
      return res.end();
    }
    if (host !== providerHost) {
      res.writeHead(421);
      return res.end();
    }
    const upstream = http.request(
      {
        host: '127.0.0.1',
        port: 3000,
        method: req.method,
        path: req.url,
        headers: {
          ...req.headers,
          'x-forwarded-proto': 'https',
          'x-forwarded-host': req.headers.host,
          'x-forwarded-port': String(port)
        }
      },
      backend => {
        res.writeHead(backend.statusCode!, backend.headers);
        backend.pipe(res);
      }
    );
    // eslint-disable-next-line @typescript-eslint/no-unused-vars -- the gateway answers 502 whatever the upstream error was
    upstream.on('error', err => {
      if (!res.headersSent) res.writeHead(502);
      res.end('Backend not ready');
    });
    req.pipe(upstream);
  }
);
proxy.listen(port, '0.0.0.0', () => {
  console.log('Disposable G1 HTTPS test gateway listening on port ' + port);
});
const close = () => proxy.close(() => process.exit(0));
process.on('SIGINT', close);
process.on('SIGTERM', close);
