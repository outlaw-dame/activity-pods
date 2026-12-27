// Runs docker/fuseki/compact-on-start.sh and its entrypoint wrapper against fixture databases, to check what the
// ledger recovery keeps and deletes. No Fuseki or Java is needed: recovery is plain bash.
const fs: typeof import('fs') = require('fs');
const os: typeof import('os') = require('os');
const path: typeof import('path') = require('path');
const { spawnSync }: typeof import('child_process') = require('child_process');

const DIR = path.join(__dirname, '../../docker/fuseki');
const COMPACT = path.join(DIR, 'compact-on-start.sh');
const WRAPPER = path.join(DIR, 'entrypoint-with-compaction.sh');

let base: string;
beforeEach(() => {
  base = fs.mkdtempSync(path.join(os.tmpdir(), 'fuseki-recovery-'));
  fs.mkdirSync(path.join(base, 'databases'));
  fs.mkdirSync(path.join(base, 'compaction'));
});
afterEach(() => fs.rmSync(base, { recursive: true, force: true }));

// A database with the given generations, each holding one file.
const makeDb = (name: string, generations: string[]) => {
  const db = path.join(base, 'databases', name);
  for (const g of generations) {
    fs.mkdirSync(path.join(db, g), { recursive: true });
    fs.writeFileSync(path.join(db, g, 'nodes.dat'), g);
  }
  return db;
};
const generationsOf = (db: string) => fs.readdirSync(db).sort();
const writeLedger = (lines: string[]) =>
  fs.writeFileSync(path.join(base, 'compaction', 'ledger'), `${lines.join('\n')}\n`);
const ledgerKept = () => fs.existsSync(path.join(base, 'compaction', 'ledger'));
const run = (cmd: string, args: string[], env: Record<string, string> = {}) =>
  spawnSync('bash', [cmd, ...args], { env: { PATH: process.env.PATH, FUSEKI_BASE: base, ...env }, encoding: 'utf8' });

describe('Fuseki compaction ledger recovery', () => {
  test('a verified copy (equal counts, new generation present) replaces the old generation', () => {
    const db = makeDb('pod1', ['Data-0001', 'Data-0002']);
    writeLedger([`START ${db} Data-0001`, `DONE ${db} Data-0001 Data-0002 2200:200 2200:200`]);
    const r = run(COMPACT, ['--recover-only']);
    expect(r.status).toBe(0);
    expect(generationsOf(db)).toEqual(['Data-0002']);
    expect(ledgerKept()).toBe(false);
  });

  test('a FAIL after the new generation was created rolls back to the original', () => {
    const db = makeDb('pod1', ['Data-0001', 'Data-0002']);
    writeLedger([`START ${db} Data-0001`, `FAIL ${db} Data-0001 java.io.IOException: No space left on device`]);
    const r = run(COMPACT, ['--recover-only']);
    expect(r.status).toBe(0);
    expect(generationsOf(db)).toEqual(['Data-0001']);
    expect(r.stdout).toContain('removing unverified generation');
  });

  test('a DONE whose counts differ rolls back to the original', () => {
    const db = makeDb('pod1', ['Data-0001', 'Data-0002']);
    writeLedger([`START ${db} Data-0001`, `DONE ${db} Data-0001 Data-0002 2200:200 2199:200`]);
    const r = run(COMPACT, ['--recover-only']);
    expect(r.status).toBe(0);
    expect(generationsOf(db)).toEqual(['Data-0001']);
  });

  test('a DONE cut off before its counts (crash while writing it) rolls back to the original', () => {
    const db = makeDb('pod1', ['Data-0001', 'Data-0002']);
    writeLedger([`START ${db} Data-0001`, `DONE ${db} Data-0001 Data-0002`]);
    const r = run(COMPACT, ['--recover-only']);
    expect(r.status).toBe(0);
    expect(generationsOf(db)).toEqual(['Data-0001']);
  });

  test('a START with nothing after it (killed mid-copy) removes the partial generation', () => {
    const db = makeDb('pod1', ['Data-0001', 'Data-0002']);
    const other = makeDb('pod2', ['Data-0001', 'Data-0002']);
    writeLedger([`START ${db} Data-0001`]);
    const r = run(COMPACT, ['--recover-only']);
    expect(r.status).toBe(0);
    expect(generationsOf(db)).toEqual(['Data-0001']);
    // A database the ledger never names is left alone.
    expect(generationsOf(other)).toEqual(['Data-0001', 'Data-0002']);
  });

  test('never deletes anything when the recorded original is missing, and refuses to start', () => {
    const db = makeDb('pod1', ['Data-0002']);
    writeLedger([`START ${db} Data-0001`, `FAIL ${db} Data-0001 boom`]);
    const r = run(COMPACT, ['--recover-only']);
    expect(r.status).toBe(3);
    expect(generationsOf(db)).toEqual(['Data-0002']);
    expect(ledgerKept()).toBe(true);
  });

  test('the wrapper recovers an interrupted copy even with compaction switched off, then starts Fuseki', () => {
    const db = makeDb('pod1', ['Data-0001', 'Data-0002']);
    writeLedger([`START ${db} Data-0001`]);
    const r = run(WRAPPER, ['fuseki-server'], { FUSEKI_COMPACT_ON_START: 'false', FUSEKI_INNER_ENTRYPOINT: 'echo' });
    expect(r.status).toBe(0);
    expect(generationsOf(db)).toEqual(['Data-0001']);
    expect(r.stdout.trim().split('\n').pop()).toBe('fuseki-server');
  });

  test('the wrapper does not start Fuseki on a copy it could not roll back', () => {
    const db = makeDb('pod1', ['Data-0002']);
    writeLedger([`START ${db} Data-0001`]);
    const r = run(WRAPPER, ['fuseki-server'], { FUSEKI_COMPACT_ON_START: 'false', FUSEKI_INNER_ENTRYPOINT: 'echo' });
    expect(r.status).toBe(3);
    expect(r.stdout).not.toMatch(/^fuseki-server$/m);
  });

  test('with no ledger, recovery changes nothing and Fuseki starts', () => {
    const db = makeDb('pod1', ['Data-0001']);
    const r = run(WRAPPER, ['fuseki-server'], { FUSEKI_COMPACT_ON_START: 'false', FUSEKI_INNER_ENTRYPOINT: 'echo' });
    expect(r.status).toBe(0);
    expect(generationsOf(db)).toEqual(['Data-0001']);
    expect(r.stdout.trim()).toBe('fuseki-server');
  });
});

describe('Fuseki compaction run selection', () => {
  // A stand-in for jjs that records which databases each compaction JVM was given, and writes no ledger.
  const fakeJava = () => {
    const home = path.join(base, 'java');
    fs.mkdirSync(path.join(home, 'bin'), { recursive: true });
    const jjs = path.join(home, 'bin', 'jjs');
    fs.writeFileSync(
      jjs,
      `#!/bin/bash\nwhile [ "$1" != "--" ]; do shift; done\ncat "$2" >> "${path.join(base, 'jvm-calls')}"\n`
    );
    fs.chmodSync(jjs, 0o755);
    return home;
  };
  const fakeDfPath = (freeKb: number) => {
    const bin = path.join(base, 'bin');
    fs.mkdirSync(bin, { recursive: true });
    const df = path.join(bin, 'df');
    fs.writeFileSync(
      df,
      '#!/bin/sh\nprintf "%s\\n" "Filesystem 1024-blocks Used Available Capacity Mounted on" "fixture 1000000 900000 ' +
        freeKb +
        ' 90% /fuseki"\n'
    );
    fs.chmodSync(df, 0o755);
    return bin + path.delimiter + process.env.PATH;
  };

  test('a volume below the reserve starts no compaction JVM and preserves existing generations', () => {
    const db = makeDb('pod1', ['Data-0001']);
    const r = run(COMPACT, [], {
      JAVA_HOME: fakeJava(),
      PATH: fakeDfPath(72000),
      FUSEKI_COMPACT_MIN_MB: '0'
    });
    expect(r.status).toBe(1);
    expect(r.stdout).toContain('insufficient free space reserve');
    expect(generationsOf(db)).toEqual(['Data-0001']);
    expect(fs.existsSync(path.join(base, 'jvm-calls'))).toBe(false);
  });

  test('free space above the reserve but below copy budget does not start a compaction JVM', () => {
    const db = makeDb('pod1', ['Data-0001']);
    fs.writeFileSync(path.join(db, 'Data-0001', 'nodes.dat'), 'x'.repeat(64 * 1024));
    const r = run(COMPACT, [], {
      JAVA_HOME: fakeJava(),
      PATH: fakeDfPath(128 * 1024 + 1),
      FUSEKI_COMPACT_RESERVE_MB: '128',
      FUSEKI_COMPACT_MIN_MB: '0',
      FUSEKI_COMPACT_BATCH: '1'
    });
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('insufficient copy headroom');
    expect(generationsOf(db)).toEqual(['Data-0001']);
    expect(fs.existsSync(path.join(base, 'jvm-calls'))).toBe(false);
  });

  const compacted = () =>
    fs
      .readFileSync(path.join(base, 'jvm-calls'), 'utf8')
      .trim()
      .split('\n')
      .map(db => path.basename(db));

  test('batches left by an interrupted run are never executed, and the database cap holds', () => {
    makeDb('pod1', ['Data-0001']);
    makeDb('pod2', ['Data-0001']);
    makeDb('pod3', ['Data-0001']);
    fs.writeFileSync(path.join(base, 'databases', 'pod1', 'Data-0001', 'nodes.dat'), 'x'.repeat(64 * 1024));
    // Leftovers from a run killed before its cleanup, in the old and the new layout.
    const stale = path.join(base, 'databases', 'pod3');
    fs.writeFileSync(path.join(base, 'compaction', 'candidates.batch.ab'), `${stale}\n`);
    fs.mkdirSync(path.join(base, 'compaction', 'run.old'));
    fs.writeFileSync(path.join(base, 'compaction', 'run.old', 'candidates.batch.ab'), `${stale}\n`);

    const r = run(COMPACT, [], {
      JAVA_HOME: fakeJava(),
      FUSEKI_COMPACT_MIN_MB: '0',
      FUSEKI_COMPACT_MAX_DATABASES: '1',
      FUSEKI_COMPACT_BATCH: '1'
    });
    expect(r.status).toBe(0);
    // Only the largest database, once.
    expect(compacted()).toEqual(['pod1']);
    expect(
      fs.readdirSync(path.join(base, 'compaction')).filter(f => f.startsWith('run.') || f.startsWith('candidates'))
    ).toEqual([]);
  });
});
