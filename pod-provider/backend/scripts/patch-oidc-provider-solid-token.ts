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
//   no DPoP proof keep getting the unbound ID token they get today;
// - when APODS_SOLID_OIDC_DPOP_ENFORCE_ENABLED=true, a public client's webid refresh is also refused when the
//   refresh token is not DPoP-bound (no jkt), so whoever holds such a token cannot mint a webid ID token bound
//   to a key of their own. Confidential clients are exempt: oidc-provider never sets jkt on their refresh
//   tokens, which are sender-constrained by client authentication instead.
// Both refusals run before the authorization code is consumed and before the refresh token is rotated, so a
// refused request does not burn the code or token (a correct retry still works, and the grant is not revoked
// as for a replay). A code that is already consumed still reaches upstream's revoke-on-reuse.
//
// V2 of the patch. A node_modules that an earlier version (V1) patched is reverted to upstream with V1's exact
// output and patched again; any other shape is refused.
// Ported from closed PR #148 (scripts/patch-oidc-provider-solid-token.ts) to master's patch conventions.

import type { PackageManifest, SemappsDistPatch } from './lib/semapps-dist-patch-types.ts';

const fs: typeof import('fs') = require('fs');
const path: typeof import('path') = require('path');
const { assertModuleSyntax, assertPinnedVersion, countOccurrences, locatePackageRoot, writeIfChanged } =
  require('./lib/semapps-dist-patch.ts') as SemappsDistPatch;

const LABEL = '[Solid-OIDC]';
const PACKAGE = 'oidc-provider';
const VERSION = '8.5.1';
const MARKER = 'APODS_SOLID_OIDC_DPOP_BOUND_ID_TOKEN_V2';
const LEGACY_MARKERS: (keyof typeof LEGACY_EDITS)[] = ['APODS_SOLID_OIDC_DPOP_BOUND_ID_TOKEN_V1'];
const ENFORCE_ENV = 'APODS_SOLID_OIDC_DPOP_ENFORCE_ENABLED';
const ID_TOKEN_PATH = 'lib/models/id_token.js';
const AUTHORIZATION_CODE_PATH = 'lib/actions/grants/authorization_code.js';
const REFRESH_TOKEN_PATH = 'lib/actions/grants/refresh_token.js';

/** A file patched by this script, relative to the package root. */
type TargetPath = typeof ID_TOKEN_PATH | typeof AUTHORIZATION_CODE_PATH | typeof REFRESH_TOKEN_PATH;
/** One exact replacement: `before` (exactly once in the file) becomes `after`. */
interface Edit {
  before: string;
  after: string;
}
interface PatchResult {
  source: string;
  changed: boolean;
  /** The file held a legacy version's output, reverted and patched again. */
  upgraded?: boolean;
}

const ID_TOKEN_BEFORE = `        case 'idtoken':
          alg = client.idTokenSignedResponseAlg;
          signOptions = {
            audience: client.clientId,
`;

function idTokenAfter(marker: string): string {
  return `        case 'idtoken':
          alg = client.idTokenSignedResponseAlg;
          signOptions = {
            // ${marker}: a DPoP-bound Solid-OIDC ID token is also addressed to "solid".
            audience: this.extra.cnf && typeof this.extra.cnf.jkt === 'string'
              ? [client.clientId, 'solid']
              : client.clientId,
`;
}

// Binds the issued ID token. Its enforcement branch is only a fail-closed backstop now: the checks below,
// placed before consumption, refuse the same requests first.
function grantBinding(marker: string, scopeExpression: string, message: string): string {
  return `    // ${marker}: bind a Solid-OIDC (webid) ID token to the DPoP proof key, as Solid-OIDC requires.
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

const CODE_MESSAGE = 'Solid-OIDC webid ID token requires a DPoP proof';
const REFRESH_MESSAGE = 'Solid-OIDC webid ID token refresh requires a DPoP proof';
const REFRESH_UNBOUND_MESSAGE = 'Solid-OIDC webid ID token refresh requires a DPoP-bound refresh token';

const AUTHORIZATION_CODE_BEFORE = `    token.set('sid', code.sid);

    idToken = await token.issue({ use: 'idtoken' });
`;

const authorizationCodeAfter = (marker: string): string => `    token.set('sid', code.sid);
${grantBinding(marker, 'code.scopes', CODE_MESSAGE)}
    idToken = await token.issue({ use: 'idtoken' });
`;

// Upstream 8.5.1 consumes the code right after this replay check.
const AUTHORIZATION_CODE_CONSUME_BEFORE = `  if (code.consumed) {
    await revoke(ctx, code.grantId);
    throw new InvalidGrant('authorization code already consumed');
  }
`;

const AUTHORIZATION_CODE_CONSUME_AFTER = `  // ${MARKER}: refuse a webid ID token that could not be DPoP-bound before
  // the code is consumed, so a refused exchange does not burn the code. A consumed (replayed) code still
  // reaches the revoke below.
  if (
    !code.consumed
    && process.env.${ENFORCE_ENV} === 'true'
    && code.scopes.has('openid')
    && code.scopes.has('webid')
    && !dPoP
  ) {
    throw new InvalidGrant('${CODE_MESSAGE}');
  }

${AUTHORIZATION_CODE_CONSUME_BEFORE}`;

const REFRESH_TOKEN_BEFORE = `    token.set('sid', refreshToken.sid);

    idToken = await token.issue({ use: 'idtoken' });
`;

const refreshTokenAfter = (marker: string): string => `    token.set('sid', refreshToken.sid);
${grantBinding(marker, 'scope', REFRESH_MESSAGE)}
    idToken = await token.issue({ use: 'idtoken' });
`;

// Upstream 8.5.1 rotates (consumes) the refresh token in this block.
const REFRESH_TOKEN_ROTATE_BEFORE = `  if (
    rotateRefreshToken === true
    || (typeof rotateRefreshToken === 'function' && await rotateRefreshToken(ctx))
  ) {
`;

const REFRESH_TOKEN_ROTATE_AFTER = `  // ${MARKER}: refuse a webid ID token refresh that could not be DPoP-bound
  // before the refresh token is rotated, so a refused refresh does not burn it. A public client's refresh
  // token must itself be DPoP-bound (jkt): otherwise its holder could bind a fresh webid ID token to a key of
  // their own. Confidential clients' refresh tokens never carry jkt; client authentication binds them.
  if (process.env.${ENFORCE_ENV} === 'true') {
    const solidOidcScope = ctx.oidc.params.scope ? ctx.oidc.requestParamScopes : refreshToken.scopes;
    if (solidOidcScope.has('openid') && solidOidcScope.has('webid')) {
      if (!dPoP) {
        throw new InvalidGrant('${REFRESH_MESSAGE}');
      }
      if (client.clientAuthMethod === 'none' && !refreshToken.jkt) {
        throw new InvalidGrant('${REFRESH_UNBOUND_MESSAGE}');
      }
    }
  }

${REFRESH_TOKEN_ROTATE_BEFORE}`;

const ID_TOKEN_AFTER = idTokenAfter(MARKER);
const AUTHORIZATION_CODE_AFTER = authorizationCodeAfter(MARKER);
const REFRESH_TOKEN_AFTER = refreshTokenAfter(MARKER);

// Each file's edits, applied in order to the upstream source. LEGACY_EDITS holds the exact output of earlier
// patch versions, so their output can be reverted to upstream and patched again.
const EDITS: Record<TargetPath, Edit[]> = {
  [ID_TOKEN_PATH]: [{ before: ID_TOKEN_BEFORE, after: ID_TOKEN_AFTER }],
  [AUTHORIZATION_CODE_PATH]: [
    { before: AUTHORIZATION_CODE_CONSUME_BEFORE, after: AUTHORIZATION_CODE_CONSUME_AFTER },
    { before: AUTHORIZATION_CODE_BEFORE, after: AUTHORIZATION_CODE_AFTER }
  ],
  [REFRESH_TOKEN_PATH]: [
    { before: REFRESH_TOKEN_ROTATE_BEFORE, after: REFRESH_TOKEN_ROTATE_AFTER },
    { before: REFRESH_TOKEN_BEFORE, after: REFRESH_TOKEN_AFTER }
  ]
};
const LEGACY_EDITS: Record<'APODS_SOLID_OIDC_DPOP_BOUND_ID_TOKEN_V1', Record<TargetPath, Edit[]>> = {
  APODS_SOLID_OIDC_DPOP_BOUND_ID_TOKEN_V1: {
    [ID_TOKEN_PATH]: [{ before: ID_TOKEN_BEFORE, after: idTokenAfter('APODS_SOLID_OIDC_DPOP_BOUND_ID_TOKEN_V1') }],
    [AUTHORIZATION_CODE_PATH]: [
      { before: AUTHORIZATION_CODE_BEFORE, after: authorizationCodeAfter('APODS_SOLID_OIDC_DPOP_BOUND_ID_TOKEN_V1') }
    ],
    [REFRESH_TOKEN_PATH]: [
      { before: REFRESH_TOKEN_BEFORE, after: refreshTokenAfter('APODS_SOLID_OIDC_DPOP_BOUND_ID_TOKEN_V1') }
    ]
  }
};

const ALL_MARKERS = [MARKER, ...LEGACY_MARKERS];
const hasAnyMarker = (source: string): boolean => ALL_MARKERS.some(marker => source.includes(marker));

function applyEdits(source: string, edits: readonly Edit[], label: string): string {
  let result = source;
  for (const { before, after } of edits) {
    const found = countOccurrences(result, before);
    if (found !== 1) {
      throw new Error(`${LABEL} Pinned ${label} changed (found ${found} anchors, expected 1); refusing patch`);
    }
    result = result.replace(before, () => after);
  }
  return result;
}

// Reverts a patch version's exact output. Throws unless every edit's output appears exactly once and the
// result carries no patch marker and patches back to the same bytes.
function revertEdits(source: string, edits: readonly Edit[], label: string): string {
  let result = source;
  for (const { before, after } of [...edits].reverse()) {
    if (countOccurrences(result, after) !== 1) {
      throw new Error(`${LABEL} Pinned ${label} patch drifted; refusing to continue`);
    }
    result = result.replace(after, () => before);
  }
  if (hasAnyMarker(result) || applyEdits(result, edits, label) !== source) {
    throw new Error(`${LABEL} Pinned ${label} patch drifted; refusing to continue`);
  }
  return result;
}

// Returns the upstream 8.5.1 source of a file in any state this script knows: upstream, patched by this
// version, or patched by a legacy version. Anything else throws.
function unpatchSource(relative: TargetPath, source: string, label: string = relative): string {
  if (source.includes(MARKER)) return revertEdits(source, EDITS[relative], label);
  for (const legacy of LEGACY_MARKERS) {
    if (source.includes(legacy)) return revertEdits(source, LEGACY_EDITS[legacy][relative], label);
  }
  return source;
}

function patchFile(relative: TargetPath, source: string, label: string): PatchResult {
  const upstream = unpatchSource(relative, source, label);
  const result = applyEdits(upstream, EDITS[relative], label);
  if (result === source) {
    assertModuleSyntax(source, `${LABEL} ${label}`);
    return { source, changed: false };
  }
  assertModuleSyntax(result, `${LABEL} ${label}`);
  return { source: result, changed: true, upgraded: upstream !== source };
}

const patchIdToken = (source: string): PatchResult => patchFile(ID_TOKEN_PATH, source, 'IdToken.issue audience');
const patchAuthorizationCode = (source: string): PatchResult =>
  patchFile(AUTHORIZATION_CODE_PATH, source, 'authorization_code ID token binding');
const patchRefreshToken = (source: string): PatchResult =>
  patchFile(REFRESH_TOKEN_PATH, source, 'refresh_token ID token binding');

function applyPatch({ root }: { root?: string } = {}) {
  let packageRoot = root;
  let manifest: PackageManifest;
  if (packageRoot) {
    manifest = JSON.parse(fs.readFileSync(path.join(packageRoot, 'package.json'), 'utf8'));
  } else {
    ({ root: packageRoot, manifest } = locatePackageRoot(PACKAGE, { resolveFrom: path.join(__dirname, '..') }));
  }
  assertPinnedVersion(PACKAGE, manifest, VERSION, LABEL);
  const targets: [TargetPath, (source: string) => PatchResult][] = [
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
  const action = results.some(r => r.upgraded) ? 'upgraded' : results.some(r => r.changed) ? 'patched' : 'verified';
  process.stdout.write(
    `${LABEL} ${action} DPoP-bound Solid-OIDC ID tokens ` +
      `(cnf.jkt + "solid" audience, ${MARKER}) in ${PACKAGE}@${VERSION}\n`
  );
  // eslint-disable-next-line @typescript-eslint/no-unused-vars -- the original text is not returned
  return results.map(({ original, ...rest }) => rest);
}

if (require.main === module) applyPatch();
module.exports = {
  PACKAGE,
  VERSION,
  MARKER,
  LEGACY_MARKERS,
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
  AUTHORIZATION_CODE_CONSUME_BEFORE,
  AUTHORIZATION_CODE_CONSUME_AFTER,
  REFRESH_TOKEN_ROTATE_BEFORE,
  REFRESH_TOKEN_ROTATE_AFTER,
  EDITS,
  LEGACY_EDITS,
  unpatchSource,
  patchIdToken,
  patchAuthorizationCode,
  patchRefreshToken,
  applyPatch
};
