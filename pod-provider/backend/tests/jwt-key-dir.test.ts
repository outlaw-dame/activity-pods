/**
 * The login signing keys must outlive a deploy. Before: they were always kept in the image's own folder, so each
 * deploy made new keys and signed everyone out. After: SEMAPPS_JWT_DIR, or the Railway volume, holds them.
 */
const fs: typeof import('fs') = require('fs');
const os: typeof import('os') = require('os');
const path: typeof import('path') = require('path');
const { resolveJwtKeyDir } = require('../utils/jwt-key-dir.mts');

describe('resolveJwtKeyDir', () => {
  let root: string;
  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'jwt-dir-'));
  });
  afterEach(() => {
    fs.rmSync(root, { recursive: true, force: true });
  });

  test('uses SEMAPPS_JWT_DIR first and creates it owner-only', () => {
    const explicit = path.join(root, 'keys', 'nested');
    const dir = resolveJwtKeyDir(
      { SEMAPPS_JWT_DIR: explicit, RAILWAY_VOLUME_MOUNT_PATH: path.join(root, 'volume') },
      path.join(root, 'fallback')
    );
    expect(dir).toBe(explicit);
    expect(fs.statSync(dir).isDirectory()).toBe(true);
    expect(fs.statSync(dir).mode & 0o077).toBe(0);
    expect(fs.existsSync(path.join(root, 'volume'))).toBe(false);
  });

  test('uses a jwt folder on the Railway volume when no folder is named', () => {
    const volume = path.join(root, 'data');
    fs.mkdirSync(volume);
    const dir = resolveJwtKeyDir({ RAILWAY_VOLUME_MOUNT_PATH: volume }, path.join(root, 'fallback'));
    expect(dir).toBe(path.join(volume, 'jwt'));
    expect(fs.statSync(dir).isDirectory()).toBe(true);
  });

  test('keeps the old folder without either setting, and accepts one that already exists', () => {
    const fallback = path.join(root, 'fallback');
    fs.mkdirSync(fallback);
    expect(resolveJwtKeyDir({ SEMAPPS_JWT_DIR: '  ' }, fallback)).toBe(fallback);
    expect(resolveJwtKeyDir({}, fallback)).toBe(fallback);
  });

  test('a key written into the folder survives resolving it again, as after a restart', () => {
    const volume = path.join(root, 'data');
    const first = resolveJwtKeyDir({ RAILWAY_VOLUME_MOUNT_PATH: volume }, path.join(root, 'fallback'));
    fs.writeFileSync(path.join(first, 'jwtRS256.key'), 'k');
    const second = resolveJwtKeyDir({ RAILWAY_VOLUME_MOUNT_PATH: volume }, path.join(root, 'fallback'));
    expect(fs.readFileSync(path.join(second, 'jwtRS256.key'), 'utf8')).toBe('k');
  });
});
