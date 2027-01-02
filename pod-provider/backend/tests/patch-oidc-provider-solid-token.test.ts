'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { importJWK, jwtVerify, SignJWT } = require('jose');
const { verifySolidDpop } = require('../utils/solid-dpop-verifier.mts');
const patch = require('../scripts/patch-oidc-provider-solid-token.ts');

/** The keys and issuer of one run of the issue script, as it prints them (its other fields are read in place). */
interface IssueRun {
  issuer: string;
  publicJwk: Record<string, unknown>;
  dpopPublicJwk: Record<string, unknown>;
  dpopPrivateJwk: Record<string, unknown>;
}
/** One file's result of patch.applyPatch. */
interface PatchResult {
  changed: boolean;
}

const backend = path.resolve(__dirname, '..');
const installed = path.join(backend, 'node_modules', 'oidc-provider');
const issueScript = path.join(__dirname, 'support', 'oidc-provider-solid-token-issue.mjs');
const files = [patch.ID_TOKEN_PATH, patch.AUTHORIZATION_CODE_PATH, patch.REFRESH_TOKEN_PATH];
const [legacyMarker] = patch.LEGACY_MARKERS;
const workspaces: string[] = [];

jest.setTimeout(60000);

// A private copy of the installed oidc-provider with the three patched files put back to upstream 8.5.1, so
// the test never writes to the shared node_modules and gives the same result whether postinstall ran or not
// (or ran an earlier version of the patch).
// Its node_modules link lets the copy resolve its dependencies (jose, koa, ...) from the backend's.
function pristineCopy() {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'oidc-provider-solid-token-'));
  workspaces.push(workspace);
  fs.symlinkSync(path.join(backend, 'node_modules'), path.join(workspace, 'node_modules'), 'dir');
  const root = path.join(workspace, 'pkg', 'oidc-provider');
  fs.cpSync(installed, root, { recursive: true });
  for (const relative of files) {
    const file = path.join(root, relative);
    fs.writeFileSync(file, patch.unpatchSource(relative, fs.readFileSync(file, 'utf8')));
    const restored = fs.readFileSync(file, 'utf8');
    for (const marker of [patch.MARKER, ...patch.LEGACY_MARKERS]) expect(restored).not.toContain(marker);
    for (const { before } of patch.EDITS[relative]) expect(restored.split(before)).toHaveLength(2);
  }
  return root;
}

function read(root: string) {
  return Object.fromEntries(files.map(relative => [relative, fs.readFileSync(path.join(root, relative), 'utf8')]));
}

// scenario: "dpop", "nodpop" or a plan ({ client, steps }) for the issue script; a step's own `enforce`
// overrides the option for that request.
function issue(root: string, scenario: string | Record<string, unknown>, { enforce = false } = {}) {
  const env = { ...process.env };
  delete env[patch.ENFORCE_ENV];
  if (enforce) env[patch.ENFORCE_ENV] = 'true';
  const arg = typeof scenario === 'string' ? scenario : JSON.stringify(scenario);
  const result = spawnSync(process.execPath, [issueScript, root, arg], {
    cwd: backend,
    env,
    encoding: 'utf8',
    timeout: 45000
  });
  if (result.status !== 0) throw new Error(`token issuance failed:\n${result.stderr}`);
  return JSON.parse(result.stdout.trim().split('\n').pop());
}

const resourceUrl = 'https://pod.example/alice/data/document';

// Verify an issued ID token exactly as solid-oidc.mts does with enforcement on: the issuer signature
// (jwk.verifyToken), then master's verifySolidDpop with a fresh proof for one resource request.
async function verifyAtResource(run: IssueRun, idToken: string, signingJwk = run.dpopPrivateJwk) {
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
    proof,
    idToken,
    verifiedToken: payload,
    method: 'GET',
    targetUrl: resourceUrl,
    expectedIssuer: run.issuer,
    reserveReplay: async (key: string) => (seen.has(key) ? false : (seen.add(key), true))
  });
}

const claims = (token: string) => JSON.parse(Buffer.from(token.split('.')[1]!, 'base64url').toString('utf8'));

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
    // Only the refresh token rotation order patch (patch-oidc-provider-rotate-order.ts), which doesn't touch these
    // edits, comes after it.
    expect(scripts.postinstall.trim()).toMatch(
      /&& node scripts\/patch-oidc-provider-solid-token\.ts && node scripts\/patch-oidc-provider-rotate-order\.ts$/
    );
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
    let root: string;
    beforeAll(() => {
      root = pristineCopy();
      const results = patch.applyPatch({ root });
      expect(results.map((r: PatchResult) => r.changed)).toEqual([true, true, true]);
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
          webId: run.webId,
          appUri: run.clientId,
          keyThumbprint: run.dpopThumbprint
        });
      }
    });

    test('a bound ID token cannot be used with a proof signed by another key', async () => {
      const run = issue(root, 'dpop');
      const other = issue(root, 'dpop');
      await expect(
        verifyAtResource(run, run.authorizationCode.body.id_token, other.dpopPrivateJwk)
      ).rejects.toMatchObject({ code: 'SOLID_DPOP_INVALID' });
    });

    test('with enforcement off, a client without DPoP still gets an (unbound) ID token', () => {
      const run = issue(root, 'nodpop');
      expect(run.authorizationCode.status).toBe(200);
      expect(claims(run.authorizationCode.body.id_token).cnf).toBeUndefined();
      expect(claims(run.authorizationCode.body.id_token).aud).toBe(run.clientId);
      // A public client gets no refresh token without DPoP (config/oidc.js issueRefreshToken), so nothing to renew.
      expect(run.authorizationCode.body.refresh_token).toBeUndefined();
      expect(run.refresh).toBeNull();
      // An unbound refresh token issued before that rule still renews into an unbound ID token.
      const legacy = issue(root, { unboundRefresh: true, steps: [{ grant: 'code' }, { grant: 'refresh' }] });
      expect(legacy.refresh.status).toBe(200);
      expect(claims(legacy.refresh.body.id_token).cnf).toBeUndefined();
    });

    test('with enforcement on, a webid ID token is refused without a DPoP proof', () => {
      const run = issue(root, 'nodpop', { enforce: true });
      expect(run.authorizationCode.status).toBe(400);
      expect(run.authorizationCode.body.error).toBe('invalid_grant');
      expect(run.authorizationCode.body.id_token).toBeUndefined();
    });

    test('with enforcement on, a refused code exchange does not burn the code: a retry with DPoP succeeds', async () => {
      const run = issue(root, {
        steps: [
          { grant: 'code', dpop: false, enforce: true },
          { grant: 'code', dpop: true, enforce: true },
          { grant: 'refresh', dpop: true, enforce: true }
        ]
      });
      const [refused, retried, refreshed] = run.steps;
      expect(refused.status).toBe(400);
      expect(refused.body.error).toBe('invalid_grant');
      for (const response of [retried, refreshed]) {
        expect(response.status).toBe(200);
        expect(claims(response.body.id_token).cnf).toEqual({ jkt: run.dpopThumbprint });
        await expect(verifyAtResource(run, response.body.id_token)).resolves.toMatchObject({ webId: run.webId });
      }
    });

    test('with enforcement on, a replayed (consumed) code still revokes the grant', () => {
      const run = issue(root, {
        steps: [
          { grant: 'code', dpop: true, enforce: true },
          { grant: 'code', dpop: false, enforce: true },
          { grant: 'refresh', dpop: true, enforce: true }
        ]
      });
      const [issued, replayed, refreshed] = run.steps;
      expect(issued.status).toBe(200);
      expect(replayed.status).toBe(400);
      expect(replayed.body.error).toBe('invalid_grant');
      expect(refreshed.status).toBe(400);
      expect(refreshed.body.error).toBe('invalid_grant');
    });

    test('with enforcement on, a refused refresh does not burn the refresh token or revoke the grant', () => {
      // A public client's refresh token from a code exchange without DPoP (enforcement off at the time) is
      // unbound, so oidc-provider rotates it on every use.
      const run = issue(root, {
        unboundRefresh: true,
        steps: [
          { grant: 'code', dpop: false, enforce: false },
          { grant: 'refresh', dpop: false, enforce: true },
          { grant: 'refresh', dpop: false, enforce: false }
        ]
      });
      const [issued, refused, retried] = run.steps;
      expect(issued.status).toBe(200);
      expect(refused.status).toBe(400);
      expect(refused.body.error).toBe('invalid_grant');
      expect(retried.status).toBe(200);
      expect(retried.body.id_token).toEqual(expect.any(String));
    });

    test('with enforcement on, a public client cannot bind a webid ID token to a new key with an unbound refresh token', () => {
      const run = issue(root, {
        unboundRefresh: true,
        steps: [
          { grant: 'code', dpop: false, enforce: false },
          { grant: 'refresh', dpop: true, enforce: true },
          { grant: 'refresh', dpop: false, enforce: false }
        ]
      });
      const [issued, refused, retried] = run.steps;
      expect(issued.status).toBe(200);
      expect(refused.status).toBe(400);
      expect(refused.body.error).toBe('invalid_grant');
      expect(refused.body.id_token).toBeUndefined();
      // Refused before rotation: the refresh token still works where enforcement allows unbound ID tokens.
      expect(retried.status).toBe(200);
      expect(claims(retried.body.id_token).cnf).toBeUndefined();
    });

    test('with enforcement on, a public client refreshes a DPoP-bound refresh token into a bound ID token', async () => {
      const run = issue(root, 'dpop', { enforce: true });
      for (const response of [run.authorizationCode, run.refresh]) {
        expect(response.status).toBe(200);
        expect(claims(response.body.id_token).cnf).toEqual({ jkt: run.dpopThumbprint });
        await expect(verifyAtResource(run, response.body.id_token)).resolves.toMatchObject({ webId: run.webId });
      }
    });

    test('with enforcement on, a confidential client refreshes with DPoP (its refresh tokens never carry jkt)', async () => {
      const run = issue(root, {
        client: 'confidential',
        steps: [
          { grant: 'code', dpop: true, enforce: true },
          { grant: 'refresh', dpop: false, enforce: true },
          { grant: 'refresh', dpop: true, enforce: true }
        ]
      });
      const [issued, refused, refreshed] = run.steps;
      expect(issued.status).toBe(200);
      expect(refused.status).toBe(400);
      expect(refused.body.error).toBe('invalid_grant');
      expect(refreshed.status).toBe(200);
      expect(claims(refreshed.body.id_token).cnf).toEqual({ jkt: run.dpopThumbprint });
      await expect(verifyAtResource(run, refreshed.body.id_token)).resolves.toMatchObject({ webId: run.webId });
    });

    test('is idempotent: a second run verifies and leaves every file byte-identical', () => {
      const before = read(root);
      const results = patch.applyPatch({ root });
      expect(results.map((r: PatchResult) => r.changed)).toEqual([false, false, false]);
      expect(read(root)).toEqual(before);
      for (const relative of files) {
        for (const { after } of patch.EDITS[relative]) expect(before[relative].split(after)).toHaveLength(2);
        expect(before[relative].split(patch.MARKER)).toHaveLength(patch.EDITS[relative].length + 1);
      }
    });
  });

  describe('a node_modules patched by an earlier version', () => {
    function legacyPatched() {
      const root = pristineCopy();
      for (const relative of files) {
        const file = path.join(root, relative);
        let source = fs.readFileSync(file, 'utf8');
        for (const { before, after } of patch.LEGACY_EDITS[legacyMarker][relative]) {
          source = source.replace(before, () => after);
        }
        expect(source).toContain(legacyMarker);
        fs.writeFileSync(file, source);
      }
      return root;
    }

    test('is upgraded to exactly the current patch on the next postinstall, then verified', () => {
      const expected = pristineCopy();
      patch.applyPatch({ root: expected });
      const root = legacyPatched();
      expect(patch.applyPatch({ root }).map((r: PatchResult) => r.changed)).toEqual([true, true, true]);
      expect(read(root)).toEqual(read(expected));
      for (const source of Object.values(read(root))) expect(source).not.toContain(legacyMarker);
      expect(patch.applyPatch({ root }).map((r: PatchResult) => r.changed)).toEqual([false, false, false]);
    });

    test('refuses a drifted earlier patch without writing anything', () => {
      const root = legacyPatched();
      const file = path.join(root, patch.REFRESH_TOKEN_PATH);
      fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace("token.set('cnf'", "token.set('cnf2'"));
      const before = read(root);
      expect(() => patch.applyPatch({ root })).toThrow(/refresh_token ID token binding patch drifted/);
      expect(read(root)).toEqual(before);
    });
  });

  test('refuses another oidc-provider version without writing anything', () => {
    const root = pristineCopy();
    const manifest = path.join(root, 'package.json');
    fs.writeFileSync(manifest, JSON.stringify({ ...JSON.parse(fs.readFileSync(manifest, 'utf8')), version: '8.5.2' }));
    const before = read(root);
    expect(() => patch.applyPatch({ root })).toThrow(
      /Refusing to patch oidc-provider@8\.5\.2; expected exactly 8\.5\.1/
    );
    expect(read(root)).toEqual(before);
  });

  test('refuses a changed anchor and leaves the other files unpatched', () => {
    const root = pristineCopy();
    const file = path.join(root, patch.REFRESH_TOKEN_PATH);
    fs.writeFileSync(
      file,
      fs.readFileSync(file, 'utf8').replace(patch.REFRESH_TOKEN_BEFORE, '    // upstream moved\n')
    );
    const before = read(root);
    expect(() => patch.applyPatch({ root })).toThrow(/refresh_token ID token binding changed .*refusing patch/);
    expect(read(root)).toEqual(before);
  });

  test('refuses a drifted patched file', () => {
    const upstream = read(pristineCopy())[patch.ID_TOKEN_PATH];
    const { source: patched } = patch.patchIdToken(upstream);
    expect(patch.patchIdToken(patched)).toEqual({ source: patched, changed: false });
    const drifted = patched.replace("? [client.clientId, 'solid']", '? [client.clientId]');
    expect(() => patch.patchIdToken(drifted)).toThrow(/drifted/);
  });
});
