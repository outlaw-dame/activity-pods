const fs = require('node:fs');
const path = require('node:path');
// The backend's glob (7.x) ships no types; this is the one call the test makes.
const glob: { sync(pattern: string, options: { cwd: string; nodir: boolean }): string[] } = require('glob');
const { createMoleculerFabricConfig } = require('../config/moleculer-fabric');

// The data migrations call repair.* actions without checking that the service exists. The repair service sat under
// services/utils, which the service globs exclude, so it wasn't loaded and those migrations would have failed. It now
// lives in services/ and must stay loaded, with every action a migration calls.
describe('repair service', () => {
  const backendDir = path.resolve(__dirname, '..');

  test('is picked up by the pod-cell service globs', () => {
    const { servicePatterns } = createMoleculerFabricConfig({});
    const loaded = new Set(
      servicePatterns.flatMap((pattern: string) => glob.sync(pattern, { cwd: backendDir, nodir: true }))
    );
    expect(loaded.has('services/repair.mts')).toBe(true);
  });

  test('has every repair action that a migration calls', () => {
    const { RepairService: repair } = require('../services/repair.mts');
    expect(repair.name).toBe('repair');
    const called = new Set();
    for (const file of fs.readdirSync(path.join(backendDir, 'services/migration'))) {
      const source = fs.readFileSync(path.join(backendDir, 'services/migration', file), 'utf8');
      for (const match of source.matchAll(/ctx\.call\(\s*'repair\.([A-Za-z]+)'/gu)) called.add(match[1]);
    }
    expect(called.size).toBeGreaterThan(0);
    for (const action of called) expect(Object.keys(repair.actions)).toContain(action);
  });

  // The old @semapps/backup mixin (services/utils/backup.js) only knew Fuseki and was never loaded. The Oxigraph-aware
  // service replaces it; it loads in every pod-cell and stays off until a backup target is configured.
  test('the backup service is loaded and the Fuseki-only mixin is gone', () => {
    expect(fs.existsSync(path.join(backendDir, 'services/utils/backup.js'))).toBe(false);
    const { servicePatterns } = createMoleculerFabricConfig({});
    const loaded = new Set(
      servicePatterns.flatMap((pattern: string) => glob.sync(pattern, { cwd: backendDir, nodir: true }))
    );
    expect([...loaded].filter(file => path.basename(file).startsWith('backup'))).toEqual([
      'services/backup.service.mts'
    ]);
  });
});
