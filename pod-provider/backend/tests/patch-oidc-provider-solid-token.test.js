'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { importJWK, jwtVerify, SignJWT } = require('jose');
const { verifySolidDpop } = require('../utils/solid-dpop-verifier.mts');
const patch = require('../scripts/patch-oidc-provider-solid-token');

const backend = path.resolve(__dirname, '..');
const installed = path.join(backend, 'node_modules', 'oidc-provider');
const issueScript = path.join(__dirname, 'support', 'oidc-provider-solid-token-issue.mjs');
const anchors = [
  [patch.ID_TOKEN_PATH, patch.ID_TOKEN_BEFORE, patch.ID_TOKEN_AFTER],
  [patch.AUTHORIZATION_CODE_PATH, patch.AUTHORIZATION_CODE_BEFORE, patch.AUTHORIZATION_CODE_AFTER],
  [patch.REFRESH_TOKEN_PATH, patch.REFRESH_TOKEN_BEFORE, patch.REFRESH_TOKEN_AFTER]
];
const workspaces = [];

jest.setTimeout(60000);

// A private copy of the installed oidc-provider with the three patched files put back to upstream 8.5.1, so
// the test never writes to the shared node_modules and gives the same result whether postinstall ran or not.
// Its node_modules link lets the copy resolve its dependencies (jose, koa, ...) from the backend's.
function pristineCopy() {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'oidc-provider-solid-token-'));
  workspaces.push(workspace);
  fs.symlinkSync(path.join(backend, 'node_modules'), path.join(workspace, 'node_modules'), 'dir');
  const root = path.join(workspace, 'pkg', 'oidc-provider');
  fs.cpSync(installed, root, { recursive: true });
  for (const [relative, before, after] of anchors) {
    const file = path.join(root, relative);
    const source = fs.readFileSync(file, 'utf8');
    if (source.includes(patch.MARKER)) fs.writeFileSync(file, source.replace(after, () => before));
    const restored = fs.readFileSync(file, 'utf8');
    expect(restored).not.toContain(patch.MARKER);
    expect(restored.split(before)).toHaveLength(2);
  }
  return root;
}

function read(root) {
  return Object.fromEntries(anchors.map(([relative]) => [relative, fs.readFileSync(path.join(root, relative), 'utf8')]));
}

function issue(root, scenario, { enforce = false } = {}) {
  const env = { ...process.env };
  delete env[patch.ENFORCE_ENV];
  if (enforce) env[patch.ENFORCE_ENV] = 'true';
  const result = spawnSync(process.execPath, [issueScript, root, scenario], {
    cwd: backend, env, encoding: 'utf8', timeout: 45000
  });
  if (result.status !== 0) throw new Error(`token issuance failed:\n${result.stderr}`);
  return JSON.parse(result.stdout.trim().split('\n').pop());
}

const resourceUrl = 'https://pod.example/alice/data/document';

// Verify an issued ID token exactly as solid-oidc.mts does with enforcement on: the issuer signature
// (jwk.verifyToken), then master's verifySolidDpop with a fresh proof for one resource request.
async function verifyAtResource(run, idToken, signingJwk = run.dpopPrivateJwk) {
  const { payload } = await jwtVerify(idToken, await importJWK(run.publicJwk, 'ES256'));
  const proof = await new SignJWT({
    htm: 'GET',
    htu: resourceUrl,
    jti: crypto.randomUUID(),
    ath: crypto.createHash('sha256').update(idToken, 'ascii').digest('base64url')
  })
    .setProtectedHeader({ typ: 'dpop+jwt', alg: 'ES256', jwk: run.dpopPublicJwk })
    .setIssuedAt()
    .sign(await importJWK(signingJwk, 'ES256'));
  const seen = new Set();
  return verifySolidDpop({
    proof, idToken, verifiedToken: payload, method: 'GET', targetUrl: resourceUrl,
    expectedIssuer: run.issuer,
    reserveReplay: async key => (seen.has(key) ? false : (seen.add(key), true))
  });
}

const claims = token => JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'));

afterAll(() => {
  for (const workspace of workspaces) fs.rmSync(workspace, { recursive: true, force: true });
});

describe('oidc-provider DPoP-bound Solid-OIDC ID token patch', () => {
  test('the lockfile pins the oidc-provider version whose anchors the patch was reviewed against', () => {
    expect(JSON.parse(fs.readFileSync(path.join(installed, 'package.json'), 'utf8')).version).toBe(patch.VERSION);
    const lock = fs.readFileSync(path.join(backend, 'yarn.lock'), 'utf8');
    expect(lock).toMatch(new RegExp(`\\noidc-provider@[^\\n]+:\\n  version "${patch.VERSION.replace(/\./g, '\\.')}"`));
  });

  test('postinstall applies the patch after the existing patch chain', () => {
    const { scripts } = JSON.parse(fs.readFileSync(path.join(backend, 'package.json'), 'utf8'));
    expect(scripts.postinstall.trim()).toMatch(/&& node scripts\/patch-oidc-provider-solid-token\.js$/);
  });

  test('unpatched oidc-provider issues a bearer ID token that the enforcing verifier rejects', async () => {
    const run = issue(pristineCopy(), 'dpop');
    expect(run.authorizationCode.status).toBe(200);
    const idToken = run.authorizationCode.body.id_token;
    expect(claims(idToken).cnf).toBeUndefined();
    expect(claims(idToken).aud).toBe(run.clientId);
    await expect(verifyAtResource(run, idToken)).rejects.toMatchObject({ code: 'SOLID_DPOP_INVALID' });
  });

  describe('patched', () => {
    let root;
    beforeAll(() => {
      root = pristineCopy();
      const results = patch.applyPatch({ root });
      expect(results.map(r => r.changed)).toEqual([true, true, true]);
    });

    test('binds the code and refresh ID tokens to the DPoP proof key and the enforcing verifier accepts them', async () => {
      const run = issue(root, 'dpop');
      for (const response of [run.authorizationCode, run.refresh]) {
        expect(response.status).toBe(200);
        expect(response.body.token_type).toBe('DPoP');
        const idToken = response.body.id_token;
        expect(claims(idToken).cnf).toEqual({ jkt: run.dpopThumbprint });
        expect(claims(idToken).aud).toEqual([run.clientId, 'solid']);
        expect(claims(idToken).webid).toBe(run.webId);
        await expect(verifyAtResource(run, idToken)).resolves.toMatchObject({
          webId: run.webId, appUri: run.clientId, keyThumbprint: run.dpopThumbprint
        });
      }
    });

    test('a bound ID token cannot be used with a proof signed by another key', async () => {
      const run = issue(root, 'dpop');
      const other = issue(root, 'dpop');
      await expect(verifyAtResource(run, run.authorizationCode.body.id_token, other.dpopPrivateJwk))
        .rejects.toMatchObject({ code: 'SOLID_DPOP_INVALID' });
    });

    test('with enforcement off, a client without DPoP still gets an (unbound) ID token', () => {
      const run = issue(root, 'nodpop');
      for (const response of [run.authorizationCode, run.refresh]) {
        expect(response.status).toBe(200);
        expect(claims(response.body.id_token).cnf).toBeUndefined();
        expect(claims(response.body.id_token).aud).toBe(run.clientId);
      }
    });

    test('with enforcement on, a webid ID token is refused without a DPoP proof', () => {
      const run = issue(root, 'nodpop', { enforce: true });
      expect(run.authorizationCode.status).toBe(400);
      expect(run.authorizationCode.body.error).toBe('invalid_grant');
      expect(run.authorizationCode.body.id_token).toBeUndefined();
    });

    test('is idempotent: a second run verifies and leaves every file byte-identical', () => {
      const before = read(root);
      const results = patch.applyPatch({ root });
      expect(results.map(r => r.changed)).toEqual([false, false, false]);
      expect(read(root)).toEqual(before);
      for (const [relative, , after] of anchors) {
        expect(before[relative].split(after)).toHaveLength(2);
        expect(before[relative].split(patch.MARKER)).toHaveLength(2);
      }
    });
  });

  test('refuses another oidc-provider version without writing anything', () => {
    const root = pristineCopy();
    const manifest = path.join(root, 'package.json');
    fs.writeFileSync(manifest, JSON.stringify({ ...JSON.parse(fs.readFileSync(manifest, 'utf8')), version: '8.5.2' }));
    const before = read(root);
    expect(() => patch.applyPatch({ root })).toThrow(/Refusing to patch oidc-provider@8\.5\.2; expected exactly 8\.5\.1/);
    expect(read(root)).toEqual(before);
  });

  test('refuses a changed anchor and leaves the other files unpatched', () => {
    const root = pristineCopy();
    const file = path.join(root, patch.REFRESH_TOKEN_PATH);
    fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace(patch.REFRESH_TOKEN_BEFORE, '    // upstream moved\n'));
    const before = read(root);
    expect(() => patch.applyPatch({ root })).toThrow(/refresh_token ID token binding changed .*refusing patch/);
    expect(read(root)).toEqual(before);
  });

  test('refuses a drifted patched file', () => {
    const upstream = read(pristineCopy())[patch.ID_TOKEN_PATH];
    const { source: patched } = patch.patchIdToken(upstream);
    expect(patch.patchIdToken(patched)).toEqual({ source: patched, changed: false });
    const drifted = patched.replace("? [client.clientId, 'solid']", "? [client.clientId]");
    expect(() => patch.patchIdToken(drifted)).toThrow(/drifted/);
  });
});
