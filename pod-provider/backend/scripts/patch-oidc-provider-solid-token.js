'use strict';

// Solid-OIDC requires an ID token used as a Solid access credential to be DPoP-bound: it must carry
// cnf.jkt, the RFC 7638 thumbprint of the key that signed the DPoP proof presented at the token
// endpoint, and its aud must include "solid" next to the client id
// (https://solidproject.org/TR/oidc#tokens-id). node-oidc-provider 8.5.1 binds only the access token
// (at.jkt), never the ID token, so master's verifier (utils/solid-dpop-verifier.mts, behind
// APODS_SOLID_OIDC_DPOP_ENFORCE_ENABLED=true) would reject every token the provider issues, and while
// enforcement is off a stolen ID token works as a plain bearer token.
//
// With this patch (default ON, no opt-out: it is the issuer half of a security check):
// - the authorization_code and refresh_token grants set cnf.jkt on the ID token from the validated DPoP
//   proof's thumbprint whenever the webid scope is requested with a DPoP proof;
// - IdToken.issue adds the "solid" audience to an ID token that carries cnf.jkt;
// - when APODS_SOLID_OIDC_DPOP_ENFORCE_ENABLED=true, a webid ID token is refused (invalid_grant) without a
//   DPoP proof, because the resource side would reject it anyway. With enforcement off, clients that send
//   no DPoP proof keep getting the unbound ID token they get today.
// Ported from closed PR #148 (scripts/patch-oidc-provider-solid-token.js) to master's patch conventions.
const fs = require('fs');
const path = require('path');
const {
  assertModuleSyntax,
  assertPinnedVersion,
  countOccurrences,
  locatePackageRoot,
  writeIfChanged
} = require('./lib/semapps-dist-patch');

const LABEL = '[Solid-OIDC]';
const PACKAGE = 'oidc-provider';
const VERSION = '8.5.1';
const MARKER = 'APODS_SOLID_OIDC_DPOP_BOUND_ID_TOKEN_V1';
const ENFORCE_ENV = 'APODS_SOLID_OIDC_DPOP_ENFORCE_ENABLED';
const ID_TOKEN_PATH = 'lib/models/id_token.js';
const AUTHORIZATION_CODE_PATH = 'lib/actions/grants/authorization_code.js';
const REFRESH_TOKEN_PATH = 'lib/actions/grants/refresh_token.js';

const ID_TOKEN_BEFORE = `        case 'idtoken':
          alg = client.idTokenSignedResponseAlg;
          signOptions = {
            audience: client.clientId,
`;

const ID_TOKEN_AFTER = `        case 'idtoken':
          alg = client.idTokenSignedResponseAlg;
          signOptions = {
            // ${MARKER}: a DPoP-bound Solid-OIDC ID token is also addressed to "solid".
            audience: this.extra.cnf && typeof this.extra.cnf.jkt === 'string'
              ? [client.clientId, 'solid']
              : client.clientId,
`;

function grantBinding(scopeExpression, message) {
  return `    // ${MARKER}: bind a Solid-OIDC (webid) ID token to the DPoP proof key, as Solid-OIDC requires.
    if (${scopeExpression}.has('webid')) {
      if (dPoP) {
        if (!at.jkt || at.jkt !== dPoP.thumbprint) {
          throw new InvalidGrant('DPoP proof key thumbprint does not match the access token binding');
        }
        token.set('cnf', { jkt: dPoP.thumbprint });
      } else if (process.env.${ENFORCE_ENV} === 'true') {
        throw new InvalidGrant('${message}');
      }
    }
`;
}

const AUTHORIZATION_CODE_BEFORE = `    token.set('sid', code.sid);

    idToken = await token.issue({ use: 'idtoken' });
`;

const AUTHORIZATION_CODE_AFTER = `    token.set('sid', code.sid);
${grantBinding('code.scopes', 'Solid-OIDC webid ID token requires a DPoP proof')}
    idToken = await token.issue({ use: 'idtoken' });
`;

const REFRESH_TOKEN_BEFORE = `    token.set('sid', refreshToken.sid);

    idToken = await token.issue({ use: 'idtoken' });
`;

const REFRESH_TOKEN_AFTER = `    token.set('sid', refreshToken.sid);
${grantBinding('scope', 'Solid-OIDC webid ID token refresh requires a DPoP proof')}
    idToken = await token.issue({ use: 'idtoken' });
`;

function patchFile(source, before, after, label) {
  if (source.includes(MARKER)) {
    if (source.includes(before) || countOccurrences(source, after) !== 1 || countOccurrences(source, MARKER) !== 1) {
      throw new Error(`${LABEL} Pinned ${label} patch drifted; refusing to continue`);
    }
    assertModuleSyntax(source, `${LABEL} ${label}`);
    return { source, changed: false };
  }
  const found = countOccurrences(source, before);
  if (found !== 1) {
    throw new Error(`${LABEL} Pinned ${label} changed (found ${found} anchors, expected 1); refusing patch`);
  }
  const result = source.replace(before, () => after);
  assertModuleSyntax(result, `${LABEL} ${label}`);
  return { source: result, changed: true };
}

const patchIdToken = source => patchFile(source, ID_TOKEN_BEFORE, ID_TOKEN_AFTER, 'IdToken.issue audience');
const patchAuthorizationCode = source =>
  patchFile(source, AUTHORIZATION_CODE_BEFORE, AUTHORIZATION_CODE_AFTER, 'authorization_code ID token binding');
const patchRefreshToken = source =>
  patchFile(source, REFRESH_TOKEN_BEFORE, REFRESH_TOKEN_AFTER, 'refresh_token ID token binding');

function applyPatch({ root } = {}) {
  let packageRoot = root;
  let manifest;
  if (packageRoot) {
    manifest = JSON.parse(fs.readFileSync(path.join(packageRoot, 'package.json'), 'utf8'));
  } else {
    ({ root: packageRoot, manifest } = locatePackageRoot(PACKAGE, { resolveFrom: path.join(__dirname, '..') }));
  }
  assertPinnedVersion(PACKAGE, manifest, VERSION, LABEL);
  const targets = [
    [ID_TOKEN_PATH, patchIdToken],
    [AUTHORIZATION_CODE_PATH, patchAuthorizationCode],
    [REFRESH_TOKEN_PATH, patchRefreshToken]
  ];
  const results = targets.map(([relative, patch]) => {
    const file = path.join(packageRoot, relative);
    if (!fs.existsSync(file)) throw new Error(`${LABEL} Missing pinned artifact ${PACKAGE}/${relative}`);
    const original = fs.readFileSync(file, 'utf8');
    return { file, original, ...patch(original) };
  });
  // Write only after every file validated, so a refusal never leaves the issuer half patched.
  for (const result of results) writeIfChanged(result.file, result.original, result.source);
  process.stdout.write(
    `${LABEL} ${results.some(r => r.changed) ? 'patched' : 'verified'} DPoP-bound Solid-OIDC ID tokens ` +
      `(cnf.jkt + "solid" audience) in ${PACKAGE}@${VERSION}\n`
  );
  return results.map(({ original, ...rest }) => rest);
}

if (require.main === module) applyPatch();
module.exports = {
  PACKAGE,
  VERSION,
  MARKER,
  ENFORCE_ENV,
  ID_TOKEN_PATH,
  AUTHORIZATION_CODE_PATH,
  REFRESH_TOKEN_PATH,
  ID_TOKEN_BEFORE,
  ID_TOKEN_AFTER,
  AUTHORIZATION_CODE_BEFORE,
  AUTHORIZATION_CODE_AFTER,
  REFRESH_TOKEN_BEFORE,
  REFRESH_TOKEN_AFTER,
  patchIdToken,
  patchAuthorizationCode,
  patchRefreshToken,
  applyPatch
};
