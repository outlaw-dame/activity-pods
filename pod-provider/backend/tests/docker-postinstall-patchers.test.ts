'use strict';

const fs: typeof import('fs') = require('fs');
const path: typeof import('path') = require('path');

// The production image runs `yarn install` (and so the postinstall patch chain) before it copies the backend
// source, so every script the chain runs, and every local module those scripts require, must be ADDed to the
// image first. A missing one fails the image build, or worse, ships an unpatched dependency.
const backend = path.resolve(__dirname, '..');
const dockerfile = fs.readFileSync(path.resolve(backend, '../docker/backend.dockerfile'), 'utf8');
const { scripts }: { scripts: { postinstall: string } } = JSON.parse(
  fs.readFileSync(path.join(backend, 'package.json'), 'utf8')
);
// The image installs exactly the committed lockfile (--frozen-lockfile).
const INSTALL = 'RUN yarn install --frozen-lockfile --non-interactive && yarn cache clean';

function postinstallScripts(): string[] {
  return scripts.postinstall
    .split('&&')
    .map(command => command.trim())
    .filter(Boolean)
    .map(command => {
      const match = /^node (scripts\/[\w./-]+\.m?[jt]s)$/.exec(command);
      if (!match) throw new Error(`Unexpected postinstall command: ${command}`);
      return match[1]!;
    });
}

// Backend-relative paths of a script and the local (./ or ../) modules it requires, transitively.
function withLocalRequires(relative: string, seen = new Set<string>()): Set<string> {
  if (seen.has(relative)) return seen;
  seen.add(relative);
  const file = path.join(backend, relative);
  const source = fs.readFileSync(file, 'utf8');
  for (const [, request] of source.matchAll(/require\(\s*['"](\.{1,2}\/[^'"]+)['"]\s*\)/g)) {
    const resolved = require.resolve(path.resolve(path.dirname(file), request!));
    const local = path.relative(backend, resolved).split(path.sep).join('/');
    if (local.startsWith('..') || local.includes('node_modules/')) {
      throw new Error(`${relative} requires ${request} from outside the backend`);
    }
    withLocalRequires(local, seen);
  }
  return seen;
}

describe('production backend image and the postinstall patch chain', () => {
  const chain = postinstallScripts();
  const required = [...new Set(chain.flatMap(script => [...withLocalRequires(script)]))].sort();
  const install = dockerfile.indexOf(INSTALL);

  test('the image runs yarn install once', () => {
    expect(install).toBeGreaterThan(-1);
    expect(dockerfile.indexOf(INSTALL, install + 1)).toBe(-1);
  });

  test('every patch script under scripts/ is in the postinstall chain', () => {
    const patchScripts = fs
      .readdirSync(path.join(backend, 'scripts'))
      .filter(name => /^patch-.*\.(?:js|ts|mts)$/.test(name))
      .map(name => `scripts/${name}`)
      .sort();
    expect(patchScripts.length).toBeGreaterThan(0);
    expect([...chain].sort()).toEqual(patchScripts);
  });

  test.each(required)('ADDs %s before yarn install', relative => {
    const add = dockerfile.indexOf(`ADD backend/${relative} /app/backend/${relative}\n`);
    expect(add).toBeGreaterThan(-1);
    expect(add).toBeLessThan(install);
  });

  test('the dependency closure includes the shared patch helper and the Solid-OIDC patcher', () => {
    expect(required).toEqual(
      expect.arrayContaining(['scripts/lib/semapps-dist-patch.ts', 'scripts/patch-oidc-provider-solid-token.ts'])
    );
  });
});
