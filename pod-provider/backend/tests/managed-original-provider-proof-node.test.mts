import { spawnSync } from 'node:child_process';
import path from 'node:path';

test('actual native Node Digital Bazaar JCS and disposable peer tests', () => {
  const script = path.join(__dirname, '../scripts/proof-managed-original-provider.mts');
  const result = spawnSync(process.execPath, ['--test','--test-reporter=tap',script], { encoding: 'utf8', timeout: 25000 });
  expect(result.error).toBeUndefined();
  expect(result.stderr).not.toContain('not ok');
  expect(result.status).toBe(0);
  expect(result.stdout).toMatch(/# tests 5\b/);
  expect(result.stdout).toMatch(/# pass 5\b/);
}, 30000);
