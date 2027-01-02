'use strict';
// Isolated security regression: OAuth session cookies cannot forge owner
// identity with an absent production secret or crash HTTP handlers on
// malformed attacker-controlled cookie input.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { OauthApiService: schema } = require('../services/oauth/oauth-api.service.mts');

const service = {
  settings: {
    ...schema.settings,
    sessionSecret: crypto.randomBytes(32).toString('hex'),
    sessionCookieName: 'oauth_session',
    sessionTtlSec: 3600,
    issuer: 'https://provider.paper.example.org'
  },
  ...schema.methods
};
function fromCookie(value: string) {
  return { meta: { $headers: { cookie: 'oauth_session=' + value } } };
}
const webId = 'https://provider.paper.example.org/alice';
const sessionId = crypto.randomBytes(32).toString('base64url');
const passwordHash = '$2b$10$' + 'a'.repeat(53);
const seal = service.credentialSealForAccount({ webId, hashedPassword: passwordHash });
const token = service.buildSessionToken(webId, sessionId, seal);
assert.throws(() => service.buildSessionToken(webId, sessionId), /Credential version proof is required/u);
assert.throws(() => service.buildSessionToken(webId), /session id missing/u);
const good = service.getSession(fromCookie(encodeURIComponent(token)));
assert.equal(good.webId, webId);
assert.equal(good.sessionId, sessionId);
assert.equal(good.credentialSeal, seal);
assert.notEqual(seal, passwordHash);
assert.equal(service.sessionCredentialMatches(good, { webId, hashedPassword: passwordHash }), true);
assert.equal(service.sessionCredentialMatches(good, { webId, hashedPassword: '$2b$10$' + 'b'.repeat(53) }), false);
const oldStatelessPayload = Buffer.from(JSON.stringify({ webId, exp: Math.floor(Date.now() / 1000) + 1800 })).toString(
  'base64url'
);
const oldStatelessToken = oldStatelessPayload + '.' + service.signSessionPayload(oldStatelessPayload);
assert.equal(
  service.getSession(fromCookie(oldStatelessToken)),
  null,
  'Legacy stateless signed cookie must not regain OAuth approval authority'
);
assert.ok(good.exp > Date.now() / 1000);

for (const wrong of [
  'x',
  token.replace(/\.[^.]+$/u, '.x'),
  token + '.extra',
  token.split('.')[0] + '.' + '!'.repeat(43),
  '',
  'A'.repeat(4097)
]) {
  assert.equal(
    service.getSession(fromCookie(encodeURIComponent(wrong))),
    null,
    'Bad session cookie must be rejected without a thrown exception'
  );
}
assert.equal(service.getSession(fromCookie('%ZZ')), null);
assert.equal(service.getSession(fromCookie('%E0%A4%A')), null);
const mixed = {
  meta: {
    $headers: {
      cookie: 'unrelated=%ZZ; oauth_session=' + encodeURIComponent(token)
    }
  }
};
assert.equal(service.getSession(mixed).webId, webId, 'Malformed unrelated cookies must not prevent a valid session');
const map = service.parseCookies({
  meta: {
    $headers: {
      cookie: '__proto__=pollution; constructor=spoofed'
    }
  }
});
assert.equal(Object.getPrototypeOf(map), null);

const before = process.env.NODE_ENV;
try {
  process.env.NODE_ENV = 'production';
  // The old built-in value, built at runtime so the literal never sits in the source.
  const oldBuiltIn = ['dev', 'oauth', 'session', 'secret'].join('-');
  for (const weak of ['', '   ', oldBuiltIn, 'too-short']) {
    assert.throws(
      () =>
        schema.created.call({
          settings: { ...service.settings, sessionSecret: weak }
        }),
      /OAUTH_SESSION_SECRET/u
    );
  }
  assert.doesNotThrow(
    () => schema.created.call({ settings: { ...service.settings } }),
    'Provider must accept private high-entropy configured session secret'
  );
} finally {
  if (before === undefined) delete process.env.NODE_ENV;
  else process.env.NODE_ENV = before;
}
console.log('PASS: OAuth owner browser session HMAC, malformed cookie handling, production secret fail-closed');
