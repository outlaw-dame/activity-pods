const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { ensurePersistentUploads } = require('../utils/persistent-uploads.mts');

const quiet = { info: () => {}, warn: () => {} };

describe('ensurePersistentUploads', () => {
  let root: string;
  let cwd: string;
  let target: string;

  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'uploads-'));
    cwd = path.join(root, 'app');
    target = path.join(root, 'volume', 'uploads');
    fs.mkdirSync(cwd, { recursive: true });
  });

  afterEach(() => fs.rmSync(root, { recursive: true, force: true }));

  test('does nothing when POD_UPLOADS_DIR is unset or empty', () => {
    expect(ensurePersistentUploads({ cwd, target: undefined, logger: quiet })).toEqual({ status: 'disabled' });
    expect(ensurePersistentUploads({ cwd, target: '  ', logger: quiet })).toEqual({ status: 'disabled' });
    expect(fs.existsSync(path.join(cwd, 'uploads'))).toBe(false);
  });

  test('links ./uploads to the persistent directory, so a file written through it survives a new image', () => {
    expect(ensurePersistentUploads({ cwd, target, logger: quiet }).status).toBe('linked');
    const avatar = path.join(cwd, 'uploads', 'testr2', 'data', 'avatar.png');
    fs.mkdirSync(path.dirname(avatar), { recursive: true });
    fs.writeFileSync(avatar, 'png');

    // A redeploy: a fresh working directory from the image, same volume.
    fs.rmSync(cwd, { recursive: true, force: true });
    fs.mkdirSync(cwd);
    expect(ensurePersistentUploads({ cwd, target, logger: quiet }).status).toBe('linked');
    expect(fs.readFileSync(avatar, 'utf8')).toBe('png');
  });

  test('is idempotent on restart', () => {
    ensurePersistentUploads({ cwd, target, logger: quiet });
    expect(ensurePersistentUploads({ cwd, target, logger: quiet }).status).toBe('already-linked');
  });

  test('moves files from a real ./uploads directory without overwriting newer copies on the volume', () => {
    fs.mkdirSync(path.join(cwd, 'uploads', 'alice'), { recursive: true });
    fs.writeFileSync(path.join(cwd, 'uploads', 'alice', 'old.png'), 'from-image');
    fs.writeFileSync(path.join(cwd, 'uploads', 'alice', 'both.png'), 'from-image');
    fs.mkdirSync(path.join(target, 'alice'), { recursive: true });
    fs.writeFileSync(path.join(target, 'alice', 'both.png'), 'from-volume');

    const result = ensurePersistentUploads({ cwd, target, logger: quiet });
    expect(result).toMatchObject({ status: 'linked', copied: true });
    expect(fs.lstatSync(path.join(cwd, 'uploads')).isSymbolicLink()).toBe(true);
    expect(fs.readFileSync(path.join(target, 'alice', 'old.png'), 'utf8')).toBe('from-image');
    expect(fs.readFileSync(path.join(target, 'alice', 'both.png'), 'utf8')).toBe('from-volume');
  });

  test('repoints a symlink that names another directory', () => {
    const elsewhere = path.join(root, 'elsewhere');
    fs.mkdirSync(elsewhere);
    fs.symlinkSync(elsewhere, path.join(cwd, 'uploads'), 'dir');
    ensurePersistentUploads({ cwd, target, logger: quiet });
    expect(fs.realpathSync(path.join(cwd, 'uploads'))).toBe(fs.realpathSync(target));
  });

  test('refuses a target that is ./uploads itself', () => {
    expect(() => ensurePersistentUploads({ cwd, target: './uploads', logger: quiet })).toThrow(/must not be/);
  });

  test('the backend image keeps uploads on the /data volume', () => {
    const dockerfile = fs.readFileSync(path.join(__dirname, '../../docker/backend.dockerfile'), 'utf8');
    expect(dockerfile).toMatch(/^ENV POD_UPLOADS_DIR=\/data\/uploads$/m);
  });
});
