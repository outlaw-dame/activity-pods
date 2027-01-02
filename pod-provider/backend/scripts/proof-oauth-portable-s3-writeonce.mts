import test from 'node:test';
import assert from 'node:assert/strict';
import { inspectPortableS3ObjectLock } from '../candidates/oauth-portable-s3-custody-readonly.mjs';
import { probeDisposableS3ConditionalCreate } from '../candidates/oauth-portable-s3-writeonce-probe.mjs';

/** A conditional PutObject, as the probe builds it. */
interface PutInput {
  Bucket: string;
  Key: string;
  IfNoneMatch: string;
  ContentType: string;
  Body: Uint8Array;
  ContentMD5: string;
  ChecksumSHA256: string;
}
interface Command<Input> {
  name: string;
  input: Input;
}
interface SendOptions {
  abortSignal: AbortSignal;
}
interface S3Writer {
  config?: { maxAttempts: () => Promise<number> };
  send(command: Command<PutInput>, opts: SendOptions): Promise<unknown>;
}
interface S3Reader {
  config?: { maxAttempts: () => Promise<number> };
  send(command: Command<{ Bucket: string }>, opts?: SendOptions): Promise<unknown>;
}
interface MockOptions {
  behavior?: string;
  delMarker?: boolean;
  wrongRetain?: boolean;
  versioning?: boolean;
  bucket?: string;
  initialHistory?: object | null;
  writerAttempts?: number;
  readerAttempts?: number;
  defaultDays?: number;
  retainedMs?: number;
}
// The candidate module is untyped JavaScript, which types its options from their defaults alone.
type ConditionalCreate = (options: Record<string, unknown>) => ReturnType<typeof probeDisposableS3ConditionalCreate>;
type Coded = { code?: string } | undefined;

const NOW = Date.UTC(2026, 10, 23),
  DAY = 86400000;
const BUCKET = 'paper-worm-disposable-qafixture';
const endpoint = 'https://gateway.storjshare.io/';
const names = [
  'PutObjectCommand',
  'GetBucketVersioningCommand',
  'GetObjectLockConfigurationCommand',
  'ListObjectVersionsCommand',
  'HeadObjectCommand',
  'GetObjectRetentionCommand',
  'GetObjectCommand'
];
const commands = Object.fromEntries(
  names.map(name => [
    name,
    class {
      declare name: string;
      declare input: unknown;
      constructor(input: unknown) {
        this.name = name;
        this.input = input;
      }
    }
  ])
);
const conflict = () =>
  Object.assign(new Error('already exists'), {
    name: 'PreconditionFailed',
    $metadata: { httpStatusCode: 412 }
  });
function mock({
  behavior = 'one',
  delMarker = false,
  wrongRetain = false,
  versioning = true,
  bucket = BUCKET,
  initialHistory = null,
  writerAttempts = 1,
  readerAttempts = 1,
  defaultDays = 440,
  retainedMs = NOW + 500 * DAY
}: MockOptions = {}) {
  const writes: PutInput[] = [],
    reads: string[] = [];
  let stored: { key: string; bytes: Buffer; version: string } | null = null;
  const writer: S3Writer = {
    config: { maxAttempts: async () => writerAttempts },
    send: async (command, { abortSignal }) => {
      assert.equal(abortSignal.aborted, false);
      assert.equal(command.name, 'PutObjectCommand');
      const a = command.input;
      writes.push(a);
      assert.equal(a.Bucket, bucket);
      assert.equal(a.IfNoneMatch, '*');
      assert.equal(a.ContentType, 'application/octet-stream');
      assert.ok(a.Body instanceof Uint8Array);
      assert.equal(typeof a.ContentMD5, 'string');
      assert.equal(typeof a.ChecksumSHA256, 'string');
      if (behavior === 'ambiguous' && writes.length === 2) throw Error('Lost ACK; outcome unknown');
      if (behavior === 'both-refuse') throw conflict();
      if (behavior === 'both-accept') {
        stored = { key: a.Key, bytes: Buffer.from(a.Body), version: 'v' + writes.length };
        return { VersionId: stored.version, $metadata: { httpStatusCode: 200 } };
      }
      if (stored) throw conflict();
      stored = { key: a.Key, bytes: Buffer.from(a.Body), version: 'immutable-version-1' };
      return { VersionId: stored.version, $metadata: { httpStatusCode: 200 } };
    }
  };
  const reader: S3Reader = {
    config: { maxAttempts: async () => readerAttempts },
    send: async command => {
      reads.push(command.name);
      const args = command.input;
      assert.equal(args.Bucket, bucket);
      switch (command.name) {
        case 'GetBucketVersioningCommand':
          return { Status: versioning ? 'Enabled' : 'Suspended' };
        case 'GetObjectLockConfigurationCommand':
          return {
            ObjectLockConfiguration: {
              ObjectLockEnabled: 'Enabled',
              Rule: { DefaultRetention: { Mode: 'COMPLIANCE', Days: defaultDays } }
            }
          };
        case 'ListObjectVersionsCommand':
          if (stored === null && initialHistory !== null) return initialHistory;
          return {
            IsTruncated: false,
            Versions: stored
              ? [
                  {
                    Key: stored.key,
                    VersionId: stored.version,
                    IsLatest: true,
                    Size: stored.bytes.length
                  }
                ]
              : [],
            DeleteMarkers:
              delMarker && stored
                ? [
                    {
                      Key: stored.key,
                      VersionId: 'hidden'
                    }
                  ]
                : []
          };
        case 'HeadObjectCommand':
          return { VersionId: stored?.version, ContentLength: stored?.bytes?.length, DeleteMarker: false };
        case 'GetObjectRetentionCommand':
          return {
            Retention: { Mode: wrongRetain ? 'GOVERNANCE' : 'COMPLIANCE', RetainUntilDate: new Date(retainedMs) }
          };
        case 'GetObjectCommand':
          return { VersionId: stored?.version, Body: stored?.bytes };
        default:
          throw Error('Unexpected read operation');
      }
    }
  };
  const options = {
    provider: 'storj',
    endpoint,
    bucket,
    reader,
    writer,
    commands,
    clock: () => NOW,
    explicitBucketApproval: 'permanently-retain:' + bucket
  };
  return { options, writes, reads };
}
async function refused(call: () => Promise<unknown>, code: string) {
  await assert.rejects(call, (e: Coded) => e?.code === code);
}
function withGate(ready: boolean) {
  const old = process.env.PAPER_PORTABLE_WORM_WRITE_DISPOSABLE;
  if (ready) process.env.PAPER_PORTABLE_WORM_WRITE_DISPOSABLE = 'confirmed';
  else delete process.env.PAPER_PORTABLE_WORM_WRITE_DISPOSABLE;
  return () =>
    old === undefined
      ? delete process.env.PAPER_PORTABLE_WORM_WRITE_DISPOSABLE
      : (process.env.PAPER_PORTABLE_WORM_WRITE_DISPOSABLE = old);
}
test('genuine single-winner conditional race and exact COMPLIANCE readback', async () => {
  const restore = withGate(true);
  try {
    const { options, writes, reads } = mock();
    const result = await probeDisposableS3ConditionalCreate(options);
    assert.equal(writes.length, 2);
    assert.equal(writes[0]!.Key, writes[1]!.Key);
    assert.notDeepEqual(writes[0]!.Body, writes[1]!.Body);
    assert.equal(result.schema, 'paper.portable-s3.conditional-create-observation.v1');
    assert.equal(result.observedConditionalConflict, true);
    assert.equal(result.observedOneVersionReadback, true);
    assert.equal(result.confirmedObjectRetention, true);
    assert.equal(result.freshRetentionMinimumDays, 400);
    assert.equal(result.retainUntilMs, NOW + 500 * DAY);
    assert.equal(result.writeStartedAtMs, NOW);
    assert.equal(result.readbackAtMs, NOW);
    assert.equal(result.independentlyAdministered, false);
    assert.equal(result.hostileDeleteRetentionVerified, false);
    assert.equal(result.monotonicLatestHeadVerified, false);
    assert.equal(result.releaseAccepted, false);
    assert.equal(result.bucket, BUCKET);
    assert.ok(result.key.startsWith('paper/oauth-witness/epochs/v1/'));
    assert.equal(result.versionId, 'immutable-version-1');
    assert.ok(reads.includes('GetObjectRetentionCommand'));
    assert.ok(reads.filter(x => x === 'GetBucketVersioningCommand').length >= 3);
  } finally {
    restore();
  }
});
test('operator existing bare Storj disposable bucket is accepted without loosening approval', async () => {
  const restore = withGate(true);
  try {
    const exact = 'paper-worm-disposable';
    const { options, writes } = mock({ bucket: exact });
    const result = await probeDisposableS3ConditionalCreate(options);
    assert.equal(result.bucket, exact);
    assert.equal(result.releaseAccepted, false);
    assert.equal(writes.length, 2);
    const wrong = mock({ bucket: exact });
    await refused(
      () =>
        (probeDisposableS3ConditionalCreate as ConditionalCreate)({
          ...wrong.options,
          explicitBucketApproval: 'permanently-retain:paper-worm-disposable-qafixture'
        }),
      'PORTABLE_WORM_WRITE_CONFIGURATION_UNSAFE'
    );
    assert.equal(wrong.writes.length, 0);
  } finally {
    restore();
  }
});
test('the unsuffixed bucket name is scoped to Storj, not arbitrary S3', async () => {
  const restore = withGate(true);
  try {
    const { options, writes } = mock({ bucket: 'paper-worm-disposable' });
    await refused(
      () =>
        (probeDisposableS3ConditionalCreate as ConditionalCreate)({
          ...options,
          provider: 'custom-s3'
        }),
      'PORTABLE_WORM_WRITE_CONFIGURATION_UNSAFE'
    );
    await refused(
      () =>
        (probeDisposableS3ConditionalCreate as ConditionalCreate)({
          ...options,
          provider: 'backblaze-b2'
        }),
      'PORTABLE_WORM_WRITE_CONFIGURATION_UNSAFE'
    );
    assert.equal(writes.length, 0);
  } finally {
    restore();
  }
});
test('similar non-disposable bucket spellings fail even with matching approvals', async () => {
  const restore = withGate(true);
  try {
    for (const bucket of [
      'paper-worm-disposable-',
      'paper-worm-disposablex',
      'paper-worm-disposable.test',
      'paper-worm-disposable-foo',
      'paper-worm-disposable--evil',
      'production-oauth-archive'
    ]) {
      const { options, writes } = mock({ bucket });
      await refused(() => probeDisposableS3ConditionalCreate(options), 'PORTABLE_WORM_WRITE_CONFIGURATION_UNSAFE');
      assert.equal(writes.length, 0);
    }
  } finally {
    restore();
  }
});
test('safety gates refuse prod-looking buckets and any absent human acknowledgement', async () => {
  const { options, writes } = mock();
  await refused(() => probeDisposableS3ConditionalCreate(options), 'PORTABLE_WORM_WRITE_CONFIGURATION_UNSAFE');
  const restore = withGate(true);
  try {
    for (const overrides of [
      { bucket: 'paper-auth-production' },
      { bucket: 'paper-worm-disposable-prod' },
      { explicitBucketApproval: 'yes' },
      { writer: options.reader },
      { reader: options.writer }
    ]) {
      await refused(
        () => probeDisposableS3ConditionalCreate({ ...options, ...overrides }),
        'PORTABLE_WORM_WRITE_CONFIGURATION_UNSAFE'
      );
    }
    assert.equal(writes.length, 0);
  } finally {
    restore();
  }
});
test('versioning and COMPLIANCE preflight reject BEFORE any PUT', async () => {
  const restore = withGate(true);
  try {
    const { options, writes } = mock({ versioning: false });
    await refused(() => probeDisposableS3ConditionalCreate(options), 'PORTABLE_WORM_BUCKET_NOT_COMPLIANT');
    assert.equal(writes.length, 0);
  } finally {
    restore();
  }
});
test('never retry ambiguous PutObject ACK, even if one write succeeded', async () => {
  const restore = withGate(true);
  try {
    const { options, writes } = mock({ behavior: 'ambiguous' });
    await refused(() => probeDisposableS3ConditionalCreate(options), 'PORTABLE_WORM_WRITE_AMBIGUOUS');
    assert.equal(writes.length, 2, 'there must be no retry or third write');
  } finally {
    restore();
  }
});
test('two successful PUTs prove broken conditional semantics and fail', async () => {
  const restore = withGate(true);
  try {
    const { options, writes } = mock({ behavior: 'both-accept' });
    await refused(() => probeDisposableS3ConditionalCreate(options), 'PORTABLE_WORM_WRITE_CONDITIONAL_NOT_PROVEN');
    assert.equal(writes.length, 2);
  } finally {
    restore();
  }
});
test('both conflicting PUTs do not imply success or a safe current head', async () => {
  const restore = withGate(true);
  try {
    const { options, writes } = mock({ behavior: 'both-refuse' });
    await refused(() => probeDisposableS3ConditionalCreate(options), 'PORTABLE_WORM_WRITE_CONDITIONAL_NOT_PROVEN');
    assert.equal(writes.length, 2);
  } finally {
    restore();
  }
});
test('a delete marker or non-COMPLIANCE exact version refuses acceptance', async () => {
  const restore = withGate(true);
  try {
    for (const [variant, code] of [
      [{ delMarker: true }, 'PORTABLE_WORM_VERSION_HISTORY_UNSAFE'],
      [{ wrongRetain: true }, 'PORTABLE_WORM_RETENTION_UNSAFE']
    ] as [MockOptions, string][]) {
      const { options, writes } = mock(variant);
      await refused(() => probeDisposableS3ConditionalCreate(options), code);
      assert.equal(writes.length, 2);
    }
  } finally {
    restore();
  }
});

test('SDK retry settings are enforced before any irreversible write', async () => {
  const restore = withGate(true);
  try {
    for (const variant of [{ writerAttempts: 2 }, { readerAttempts: 3 }]) {
      const { options, writes, reads } = mock(variant);
      await refused(() => probeDisposableS3ConditionalCreate(options), 'PORTABLE_WORM_WRITE_RETRY_UNSAFE');
      assert.equal(writes.length, 0);
      assert.equal(reads.length, 0);
    }
    const missing = mock();
    delete missing.options.writer.config;
    await refused(() => probeDisposableS3ConditionalCreate(missing.options), 'PORTABLE_WORM_WRITE_RETRY_UNSAFE');
    assert.equal(missing.writes.length, 0);
    const changed = mock();
    let checks = 0;
    changed.options.writer.config!.maxAttempts = async () => (++checks === 1 ? 1 : 2);
    await refused(() => probeDisposableS3ConditionalCreate(changed.options), 'PORTABLE_WORM_WRITE_RETRY_UNSAFE');
    assert.equal(changed.writes.length, 0);
  } finally {
    restore();
  }
});
test('nonempty or ambiguous initial key history refuses without choosing a new key', async () => {
  const restore = withGate(true);
  try {
    for (const initialHistory of [
      { IsTruncated: true, Versions: [] },
      { IsTruncated: false, Versions: [{}] },
      { IsTruncated: false, Versions: [], DeleteMarkers: [{}] },
      { IsTruncated: false, Versions: [], CommonPrefixes: [{}] },
      {}
    ]) {
      const { options, writes } = mock({ initialHistory });
      await refused(() => probeDisposableS3ConditionalCreate(options), 'PORTABLE_WORM_WRITE_INITIAL_HISTORY_UNSAFE');
      assert.equal(writes.length, 0);
    }
  } finally {
    restore();
  }
});
test('withdrawn operator gate between preflight and PUT refuses', async () => {
  const restore = withGate(true);
  try {
    const { options, writes } = mock();
    const send = options.reader.send;
    options.reader.send = async (command, opts) => {
      const result = await send(command, opts);
      if (command.name === 'ListObjectVersionsCommand') delete process.env.PAPER_PORTABLE_WORM_WRITE_DISPOSABLE;
      return result;
    };
    await refused(() => probeDisposableS3ConditionalCreate(options), 'PORTABLE_WORM_WRITE_CONFIGURATION_UNSAFE');
    assert.equal(writes.length, 0);
  } finally {
    restore();
  }
});

test('a transport that ignores cancellation cannot return a winning late ACK', { timeout: 12000 }, async () => {
  const restore = withGate(true);
  const { options, writes } = mock();
  const original = options.writer.send;
  let lateSignal: AbortSignal | undefined;
  // eslint-disable-next-line @typescript-eslint/no-empty-function -- only keeps the event loop alive
  const keepAlive = setTimeout(() => {}, 10000);
  try {
    options.writer.send = async (command, opts) => {
      if (writes.length === 0) {
        lateSignal = opts.abortSignal;
        const value = await original(command, opts);
        // The server-side simulated write succeeds but its transport never
        // settles before cancellation. No third PUT or readback acceptance.
        await new Promise<void>(resolve => {
          if (lateSignal!.aborted) resolve();
          else lateSignal!.addEventListener('abort', () => setTimeout(resolve, 10), { once: true });
        });
        return value;
      }
      return original(command, opts);
    };
    await refused(() => probeDisposableS3ConditionalCreate(options), 'PORTABLE_WORM_WRITE_AMBIGUOUS');
    assert.equal(lateSignal!.aborted, true);
    assert.equal(writes.length, 2);
  } finally {
    clearTimeout(keepAlive);
    restore();
  }
});

test('actual 30-day Storj policy refuses before either mutation', async () => {
  const restore = withGate(true);
  try {
    const { options, writes } = mock({ defaultDays: 30 });
    await refused(() => probeDisposableS3ConditionalCreate(options), 'PORTABLE_WORM_BUCKET_NOT_COMPLIANT');
    assert.equal(writes.length, 0);
  } finally {
    restore();
  }
});
test('fresh receipt requires full retention from mutation admission, not historical 30 days', async () => {
  const restore = withGate(true);
  try {
    for (const retainedMs of [NOW + 30 * DAY, NOW + 399 * DAY, NOW + 400 * DAY - 1]) {
      const { options, writes } = mock({ defaultDays: 400, retainedMs });
      await refused(() => probeDisposableS3ConditionalCreate(options), 'PORTABLE_WORM_WRITE_FRESH_RETENTION_UNSAFE');
      assert.equal(writes.length, 2);
    }
    const exact = mock({ defaultDays: 400, retainedMs: NOW + 400 * DAY });
    exact.options.clock = () => NOW + 999;
    const result = await probeDisposableS3ConditionalCreate(exact.options);
    assert.equal(result.retainUntilMs, NOW + 400 * DAY);
    assert.equal(result.writeStartedAtMs, NOW + 999);
    assert.equal(exact.writes.length, 2);
  } finally {
    restore();
  }
});

test('explicit 30-day disposable profile proves full fresh duration without lowering the archive verifier', async () => {
  const restore = withGate(true);
  try {
    const fixture = mock({ bucket: 'paper-worm-disposable', defaultDays: 30, retainedMs: NOW + 30 * DAY });
    const options = {
      ...fixture.options,
      retentionProfile: 'disposable-30d',
      explicitBucketApproval: 'retain-disposable-30d:paper-worm-disposable'
    };
    await refused(
      () =>
        (probeDisposableS3ConditionalCreate as ConditionalCreate)({
          ...options,
          explicitBucketApproval: fixture.options.explicitBucketApproval
        }),
      'PORTABLE_WORM_WRITE_CONFIGURATION_UNSAFE'
    );
    await refused(
      () => probeDisposableS3ConditionalCreate({ ...options, retentionProfile: 'arbitrary' }),
      'PORTABLE_WORM_WRITE_CONFIGURATION_UNSAFE'
    );
    assert.equal(fixture.writes.length, 0);
    await refused(
      () => inspectPortableS3ObjectLock({ ...fixture.options, minRetentionDays: 30, minRemainingDays: 2 }),
      'PORTABLE_WORM_CONFIGURATION_UNSAFE'
    );
    const result = await probeDisposableS3ConditionalCreate(options);
    assert.equal(fixture.writes.length, 2);
    assert.equal(result.schema, 'paper.portable-s3.disposable-conditional-create-observation.v1');
    assert.equal(result.freshRetentionMinimumDays, 30);
    assert.equal(result.retainUntilMs, NOW + 30 * DAY);
    assert.equal(result.productionArchiveRetentionVerified, false);
    assert.equal(result.releaseAccepted, false);
    const short = mock({ defaultDays: 30, retainedMs: NOW + 29 * DAY });
    await refused(
      () =>
        (probeDisposableS3ConditionalCreate as ConditionalCreate)({
          ...short.options,
          retentionProfile: 'disposable-30d',
          explicitBucketApproval: 'retain-disposable-30d:' + BUCKET
        }),
      'PORTABLE_WORM_WRITE_FRESH_RETENTION_UNSAFE'
    );
    assert.equal(short.writes.length, 2);
    const unsafe = mock({ bucket: 'production-oauth-archive', defaultDays: 30, retainedMs: NOW + 30 * DAY });
    await refused(
      () =>
        (probeDisposableS3ConditionalCreate as ConditionalCreate)({
          ...unsafe.options,
          retentionProfile: 'disposable-30d',
          explicitBucketApproval: 'retain-disposable-30d:production-oauth-archive'
        }),
      'PORTABLE_WORM_WRITE_CONFIGURATION_UNSAFE'
    );
    assert.equal(unsafe.writes.length, 0);
  } finally {
    restore();
  }
});
