import { spawnSync } from 'node:child_process';
import path from 'node:path';

test('native structural managed-at-create identity is separate from historical f228 identity', () => {
  const script = path.join(__dirname, '../scripts/proof-managed-birth-identity.mts');
  const result = spawnSync(process.execPath, ['--test','--test-reporter=tap',script], { encoding: 'utf8', timeout: 15000 });
  expect(result.error).toBeUndefined();
  expect(result.status).toBe(0);
  expect(result.stdout).toMatch(/# tests 3\b/);
  expect(result.stdout).toMatch(/# pass 3\b/);
}, 20000);
