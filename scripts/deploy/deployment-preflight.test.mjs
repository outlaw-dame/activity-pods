import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, mkdtempSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

// Execute the real reusable workflow preflight, with no Railway credentials
// or network access. Do not substitute an independently implemented guard.
const workflow = readFileSync(new URL('../../.github/workflows/pod-provider-deploy.yml', import.meta.url), 'utf8');
const match = workflow.match(/      - id: cfg\n        name: Check the environment is configured\n        run: \|\n([\s\S]*?)\n        env:/);
assert.ok(match, 'deployment preflight step must be present');
const script = match[1].split('\n').map(line => line.replace(/^ {10}/, '')).join('\n');
const settings = {
  HAS_TOKEN: 'true',
  TARGET: 'staging',
  RAILWAY_ENVIRONMENT_ID: 'ec8fdfe3-31f3-4a77-8ef7-f9c7caa847df',
  SERVICE_BACKEND: 'fa1abf0d-a97a-4eed-89e3-1530bdb3183e',
  POD_BASE_URL: 'https://pods.example.invalid'
};
function run(overrides = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'pod-deploy-preflight-'));
  const output = join(dir, 'output');
  try {
    const result = spawnSync('bash', ['-c', script], {
      encoding: 'utf8',
      env: { PATH: process.env.PATH, ...settings, ...overrides, GITHUB_OUTPUT: output },
      timeout: 5000
    });
    assert.ifError(result.error);
    return { status: result.status, stdout: result.stdout, output: existsSync(output) ? readFileSync(output, 'utf8') : '' };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
test('configured staging deployment can proceed', () => {
  const result = run();
  assert.equal(result.status, 0);
  assert.equal(result.output.trim(), 'configured=true');
});
test('missing token fails requested staging and production deployments', () => {
  for (const TARGET of ['staging', 'production']) {
    const result = run({ TARGET, HAS_TOKEN: 'false' });
    assert.equal(result.status, 1);
    assert.match(result.stdout, /secret:RAILWAY_TOKEN/);
    assert.equal(result.output, '');
  }
});
test('every missing required staging setting prevents deployment', () => {
  for (const key of ['RAILWAY_ENVIRONMENT_ID', 'SERVICE_BACKEND', 'POD_BASE_URL']) {
    const result = run({ [key]: '' });
    assert.equal(result.status, 1, key);
    assert.match(result.stdout, /::error::/);
    assert.equal(result.output, '');
  }
});
