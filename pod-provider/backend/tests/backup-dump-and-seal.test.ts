const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { Readable, Writable }: typeof import('node:stream') = require('node:stream');
const { pipeline }: typeof import('node:stream/promises') = require('node:stream/promises');
const { generateX25519Identity, identityToRecipient } = require('age-encryption');
const { DumpVerifier, DumpIncompleteError } = require('../lib/backup/dump-verifier.mts');
const { sealToFile, openSealed } = require('../lib/backup/seal.mts');
const { parseRecipients, readBackupConfig, REQUIRED_ENV } = require('../lib/backup/config.mts');
const { parseCron, nextRun } = require('../lib/backup/schedule.mts');

// Run a dump, given as chunks, through the verifier; resolves to its result or rejects.
async function verify(chunks: string[]) {
  const verifier = new DumpVerifier();
  const sink = new Writable({ write: (_chunk, _encoding, callback) => callback() });
  await pipeline(Readable.from(chunks.map(c => Buffer.from(c))), verifier, sink);
  return verifier.result;
}

const quad = (i: number) => `<http://a/s${i}> <http://a/p> "v\\n${i}" <http://a/g> .\n`;

describe('the completion line of a backup dump', () => {
  test('accepts a complete dump, also when its lines are split across chunks', async () => {
    const text = `${quad(1)}${quad(2)}_:b1 <http://a/p> _:b2 .\n# complete quads=3\n`;
    const whole = await verify([text]);
    expect(whole).toEqual({
      quads: 3,
      bytes: Buffer.byteLength(text),
      sha256: crypto.createHash('sha256').update(text).digest('hex')
    });
    const bytewise = await verify(text.split(''));
    expect(bytewise).toEqual(whole);
    expect(await verify(['# complete quads=0\n'])).toMatchObject({ quads: 0 });
  });

  test.each([
    ['no completion line (cut short between quads)', [quad(1), quad(2)], /no completion line/],
    ['cut short in the middle of a quad', [quad(1), '<http://a/s2> <http://a'], /middle of a line/],
    ['a count that does not match', [quad(1), '# complete quads=2\n'], /counts 2 quads, the dump holds 1/],
    ['a completion line without its newline', [quad(1), '# complete quads=1'], /middle of a line/],
    ['data after the completion line', [quad(1), '# complete quads=1\n', quad(2)], /follows the completion line/],
    ['another comment', ['# something else\n', quad(1), '# complete quads=1\n'], /unexpected comment/],
    ['an empty line', [quad(1), '\n', '# complete quads=1\n'], /empty line/],
    ['an empty body', [], /no completion line/]
  ])('refuses %s', async (_label, chunks, error) => {
    await expect(verify(chunks)).rejects.toThrow(error);
    await expect(verify(chunks)).rejects.toBeInstanceOf(DumpIncompleteError);
  });
});

describe('sealing (zstd, then age)', () => {
  let dir: string;
  let identity: string;
  let recipient: string;
  beforeAll(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'backup-seal-test-'));
    identity = await generateX25519Identity();
    recipient = await identityToRecipient(identity);
  });
  afterAll(() => fs.rmSync(dir, { recursive: true, force: true }));

  const readAll = async (stream: AsyncIterable<Buffer>) => {
    const chunks: Buffer[] = [];
    for await (const chunk of stream) chunks.push(chunk);
    return Buffer.concat(chunks);
  };

  test('round-trips through encryption with a generated identity, and only that identity opens it', async () => {
    const plain = Buffer.concat([crypto.randomBytes(300_000), Buffer.alloc(200_000, 'n')]);
    const file = path.join(dir, 'a.age');
    const digest = await sealToFile(Readable.from([plain]), file, [recipient]);
    const sealed = fs.readFileSync(file);
    expect(digest).toEqual({ bytes: sealed.length, sha256: crypto.createHash('sha256').update(sealed).digest('hex') });
    expect(sealed.subarray(0, 21).toString()).toBe('age-encryption.org/v1');
    expect((fs.statSync(file).mode & 0o777).toString(8)).toBe('600');
    expect(sealed.includes(plain.subarray(300_000, 300_100))).toBe(false);
    expect((await readAll(openSealed(fs.createReadStream(file), [identity]))).equals(plain)).toBe(true);

    const other = await generateX25519Identity();
    await expect(readAll(openSealed(fs.createReadStream(file), [other]))).rejects.toThrow();
    const truncated = path.join(dir, 'truncated.age');
    fs.writeFileSync(truncated, sealed.subarray(0, sealed.length - 100));
    await expect(readAll(openSealed(fs.createReadStream(truncated), [identity]))).rejects.toThrow();
    const altered = Buffer.from(sealed);
    altered[altered.length - 50]! ^= 1;
    fs.writeFileSync(path.join(dir, 'altered.age'), altered);
    await expect(readAll(openSealed(fs.createReadStream(path.join(dir, 'altered.age')), [identity]))).rejects.toThrow();
  });

  test('a dump that fails its check leaves no file behind', async () => {
    const file = path.join(dir, 'refused.age');
    await expect(
      sealToFile(Readable.from([Buffer.from(quad(1))]), file, [recipient], [new DumpVerifier()])
    ).rejects.toThrow(/no completion line/);
    expect(fs.existsSync(file)).toBe(false);
  });

  test('the configuration takes public keys only', () => {
    expect(parseRecipients(`${recipient}, ${recipient}`)).toEqual([recipient, recipient]);
    expect(() => parseRecipients(identity)).toThrow(/private key/);
    expect(() => parseRecipients(`${recipient},${identity}`)).toThrow(/private key/);
    expect(() => parseRecipients('age1notakey')).toThrow(/not an age public key/);
    // A malformed entry is not echoed, not even its start: it may be a secret pasted in the wrong place.
    expect(() => parseRecipients(`${recipient}, age1pastedSecretValue`)).toThrow(
      'BACKUP_AGE_RECIPIENTS: entry 2 of 2 is not an age public key'
    );
  });
});

describe('backup configuration and schedule', () => {
  const defaults = { triplestore: { url: 'http://oxigraph:3030', user: 'admin', password: 'p' }, tempRoot: '/tmp' };
  const complete = {
    BACKUP_S3_ENDPOINT: 'https://s3.example.test',
    BACKUP_S3_REGION: 'auto',
    BACKUP_S3_BUCKET: 'backups',
    BACKUP_S3_ACCESS_KEY_ID: 'id',
    BACKUP_S3_SECRET_ACCESS_KEY: 'secret',
    BACKUP_AGE_RECIPIENTS: `age1${'q'.repeat(58)}`,
    RAILWAY_ENVIRONMENT_NAME: 'Staging'
  };

  test('is off, naming what is missing, until every required variable is set', () => {
    const off = readBackupConfig({}, defaults);
    expect(off.enabled).toBe(false);
    for (const name of REQUIRED_ENV) expect(off.reason).toContain(name);
    // eslint-disable-next-line @typescript-eslint/no-unused-vars -- the bucket is left out
    const { BACKUP_S3_BUCKET: _bucket, ...noBucket } = complete;
    expect(readBackupConfig(noBucket, defaults)).toEqual({
      enabled: false,
      reason: 'no backup target is configured (missing BACKUP_S3_BUCKET)'
    });
  });

  test('reads a complete configuration with its defaults', () => {
    const on = readBackupConfig(complete, defaults);
    expect(on.enabled).toBe(true);
    expect(on.config).toMatchObject({
      prefix: 'pod-provider/staging',
      objectLockDays: { daily: null, weekly: null },
      fullWeekday: 0,
      concurrency: 1,
      retries: 2
    });
    expect(on.config.schedule.expression).toBe('30 3 * * *');
    expect(on.config.runTimeoutMs).toBe(360 * 60 * 1000);
    expect(on.config.s3.conditionalPut).toBe(false);
    expect(readBackupConfig({ ...complete, BACKUP_RUN_TIMEOUT_MINUTES: '5' }, defaults).config.runTimeoutMs).toBe(
      300000
    );
    expect(
      readBackupConfig({ ...complete, BACKUP_S3_CONDITIONAL_PUT: 'true' }, defaults).config.s3.conditionalPut
    ).toBe(true);
    expect(readBackupConfig({ ...complete, BACKUP_S3_CONDITIONAL_PUT: 'yes' }, defaults).reason).toMatch(
      /CONDITIONAL_PUT must be true or false/
    );
    const locked = readBackupConfig(
      { ...complete, BACKUP_OBJECT_LOCK_DAYS: '30', BACKUP_OBJECT_LOCK_WEEKLY_DAYS: '84' },
      defaults
    );
    expect(locked.config.objectLockDays).toEqual({ daily: 30, weekly: 84 });
  });

  test('fills in the Storj gateway, region and path style from BACKUP_S3_PROVIDER, keeping explicit values', () => {
    // eslint-disable-next-line @typescript-eslint/no-unused-vars -- the endpoint and region are left out
    const { BACKUP_S3_ENDPOINT: _e, BACKUP_S3_REGION: _r, ...rest } = complete;
    const storj = readBackupConfig({ ...rest, BACKUP_S3_PROVIDER: 'Storj' }, defaults);
    expect(storj.enabled).toBe(true);
    expect(storj.config.s3).toMatchObject({
      endpoint: 'https://gateway.storjshare.io',
      region: 'us1',
      forcePathStyle: true,
      checksums: 'when_required',
      conditionalPut: false
    });
    expect(storj.config.objectExpiryDays).toEqual({ daily: 30, weekly: 84 });
    // A daily lock without a weekly one is refused, not taken over for weekly objects.
    expect(
      readBackupConfig({ ...rest, BACKUP_S3_PROVIDER: 'storj', BACKUP_OBJECT_LOCK_DAYS: '40' }, defaults).reason
    ).toMatch(/BACKUP_OBJECT_LOCK_DAYS is set but BACKUP_OBJECT_LOCK_WEEKLY_DAYS is not: set it to at least 54/);
    expect(
      readBackupConfig(
        { ...rest, BACKUP_S3_PROVIDER: 'storj', BACKUP_OBJECT_LOCK_DAYS: '40', BACKUP_OBJECT_LOCK_WEEKLY_DAYS: '84' },
        defaults
      ).reason
    ).toMatch(/BACKUP_OBJECT_EXPIRE_DAYS must not be shorter/);
    expect(
      readBackupConfig(
        { ...rest, BACKUP_S3_PROVIDER: 'storj', BACKUP_OBJECT_LOCK_DAYS: '30', BACKUP_OBJECT_LOCK_WEEKLY_DAYS: '84' },
        defaults
      ).config.objectLockDays
    ).toEqual({ daily: 30, weekly: 84 });
    const own = readBackupConfig({ ...complete, BACKUP_S3_PROVIDER: 'storj' }, defaults);
    expect(own.config.s3).toMatchObject({ endpoint: 'https://s3.example.test', region: 'auto' });
    expect(readBackupConfig({ ...complete, BACKUP_S3_PROVIDER: 'nope' }, defaults)).toEqual({
      enabled: false,
      reason: 'BACKUP_S3_PROVIDER "nope" is not one of: storj'
    });
  });

  test('keeps weekly objects at least 14 days longer than daily ones, which point to them', () => {
    const read = (extra: Record<string, string>) => readBackupConfig({ ...complete, ...extra }, defaults);
    expect(read({ BACKUP_OBJECT_LOCK_DAYS: '30', BACKUP_OBJECT_LOCK_WEEKLY_DAYS: '43' }).reason).toMatch(
      /BACKUP_OBJECT_LOCK_WEEKLY_DAYS \(43\) must be at least BACKUP_OBJECT_LOCK_DAYS \+ 14 \(44\)/
    );
    expect(read({ BACKUP_OBJECT_LOCK_DAYS: '30', BACKUP_OBJECT_LOCK_WEEKLY_DAYS: '44' }).config.objectLockDays).toEqual(
      {
        daily: 30,
        weekly: 44
      }
    );
    expect(read({ BACKUP_OBJECT_EXPIRE_DAYS: '30' }).reason).toMatch(
      /BACKUP_OBJECT_EXPIRE_DAYS is set but BACKUP_OBJECT_EXPIRE_WEEKLY_DAYS is not/
    );
    expect(read({ BACKUP_OBJECT_EXPIRE_DAYS: '30', BACKUP_OBJECT_EXPIRE_WEEKLY_DAYS: '40' }).reason).toMatch(
      /EXPIRE_WEEKLY_DAYS \(40\) must be at least/
    );
    // Weekly values alone are fine (nothing daily points to them for longer than they are kept).
    expect(read({ BACKUP_OBJECT_LOCK_WEEKLY_DAYS: '84' }).config.objectLockDays).toEqual({ daily: null, weekly: 84 });
    expect(
      read({
        BACKUP_OBJECT_LOCK_DAYS: '30',
        BACKUP_OBJECT_LOCK_WEEKLY_DAYS: '84',
        BACKUP_OBJECT_EXPIRE_DAYS: '30',
        BACKUP_OBJECT_EXPIRE_WEEKLY_DAYS: '80'
      }).reason
    ).toMatch(/BACKUP_OBJECT_EXPIRE_WEEKLY_DAYS must not be shorter than BACKUP_OBJECT_LOCK_WEEKLY_DAYS/);
  });

  test('turns off with a reason on a malformed value', () => {
    expect(readBackupConfig({ ...complete, BACKUP_S3_ENDPOINT: 'http://s3.example.test' }, defaults).reason).toMatch(
      /https/
    );
    expect(readBackupConfig({ ...complete, BACKUP_CRON: '30 3 * *' }, defaults).reason).toMatch(/5 fields/);
    expect(readBackupConfig({ ...complete, BACKUP_S3_PREFIX: 'a/../b' }, defaults).reason).toMatch(/PREFIX/);
    expect(readBackupConfig({ ...complete, BACKUP_OBJECT_LOCK_DAYS: 'x' }, defaults).reason).toMatch(/LOCK_DAYS/);
  });

  test('computes the next run in UTC', () => {
    const daily = parseCron('30 3 * * *');
    expect(nextRun(daily, new Date('2026-12-25T03:29:59Z')).toISOString()).toBe('2026-12-25T03:30:00.000Z');
    expect(nextRun(daily, new Date('2026-12-25T03:30:00Z')).toISOString()).toBe('2026-12-26T03:30:00.000Z');
    const sundays = parseCron('0 */6 * * 0');
    expect(nextRun(sundays, new Date('2026-12-25T10:00:00Z')).toISOString()).toBe('2026-12-27T00:00:00.000Z');
    expect(nextRun(parseCron('15 1 1,15 * *'), new Date('2026-12-15T02:00:00Z')).toISOString()).toBe(
      '2027-01-01T01:15:00.000Z'
    );
    expect(nextRun(parseCron('0 0 31 2 *'), new Date('2026-01-01T00:00:00Z'))).toBeNull();
    expect(() => parseCron('60 * * * *')).toThrow(/minute/);
  });
});
