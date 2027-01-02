// scripts/patch-oidc-provider-rotate-order.ts: a renewal marks the replaced refresh token used only once its
// replacement is saved. The behaviour itself is checked in the sign-in run (tests/oidc-app-approval.test.ts,
// failedReplacement and retryAfterFailedReplacement); this checks the patch's own shape.
const fs = require('node:fs');
const path = require('node:path');
const rotate = require('../scripts/patch-oidc-provider-rotate-order.ts');
const solid = require('../scripts/patch-oidc-provider-solid-token.ts');

const installed = path.join(
  path.dirname(require.resolve('oidc-provider/package.json', { paths: [path.resolve(__dirname, '..')] })),
  rotate.REFRESH_TOKEN_PATH
);
// The file before either patch, whatever postinstall did.
const upstream = solid.unpatchSource(
  solid.REFRESH_TOKEN_PATH,
  rotate.unpatchSource(fs.readFileSync(installed, 'utf8'))
);

test('upstream marks the old token used before it saves the new one', () => {
  expect(upstream.indexOf('await refreshToken.consume();')).toBeGreaterThan(0);
  expect(upstream.indexOf('await refreshToken.consume();')).toBeLessThan(
    upstream.indexOf('refreshTokenValue = await refreshToken.save();')
  );
});

test('patched, the old token is marked used only after the new one is saved, with or without the Solid patch', () => {
  for (const source of [upstream, solid.patchRefreshToken(upstream).source]) {
    const { source: patched, changed } = rotate.patchRefreshToken(source);
    expect(changed).toBe(true);
    expect(patched).toContain(rotate.MARKER);
    expect(patched).not.toContain('await refreshToken.consume();');
    expect(patched.indexOf('await replacedRefreshToken.consume();')).toBeGreaterThan(
      patched.indexOf('refreshTokenValue = await refreshToken.save();')
    );
    // Applying again changes nothing, and it reverts to the exact source.
    expect(rotate.patchRefreshToken(patched)).toEqual({ source: patched, changed: false });
    expect(rotate.unpatchSource(patched)).toBe(source);
  }
});

test('either order of the two patches gives the same file', () => {
  const rotateFirst = solid.patchRefreshToken(rotate.patchRefreshToken(upstream).source).source;
  const solidFirst = rotate.patchRefreshToken(solid.patchRefreshToken(upstream).source).source;
  expect(rotateFirst).toBe(solidFirst);
});

test('a changed upstream or a drifted patch is refused', () => {
  expect(() => rotate.patchRefreshToken(upstream.replace('await refreshToken.consume();', 'await consume();'))).toThrow(
    /changed/
  );
  const patched = rotate.patchRefreshToken(upstream).source;
  expect(() => rotate.patchRefreshToken(patched.replace('await replacedRefreshToken.consume();', ''))).toThrow(
    /drifted/
  );
});
