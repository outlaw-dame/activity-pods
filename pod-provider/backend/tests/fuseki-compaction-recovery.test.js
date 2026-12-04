// Runs docker/fuseki/compact-on-start.sh and its entrypoint wrapper against fixture databases, to check what the
// ledger recovery keeps and deletes. No Fuseki or Java is needed: recovery is plain bash.
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const DIR = path.join(__dirname, '../../docker/fuseki');
const COMPACT = path.join(DIR, 'compact-on-start.sh');
const WRAPPER = path.join(DIR, 'entrypoint-with-compaction.sh');

let base;
beforeEach(() => {
  base = fs.mkdtempSync(path.join(os.tmpdir(), 'fuseki-recovery-'));
  fs.mkdirSync(path.join(base, 'databases'));
  fs.mkdirSync(path.join(base, 'compaction'));
});
afterEach(() => fs.rmSync(base, { recursive: true, force: true }));

// A database with the given generations, each holding one file.
const makeDb = (name, generations) => {
  const db = path.join(base, 'databases', name);
  for (const g of generations) {
    fs.mkdirSync(path.join(db, g), { recursive: true });
    fs.writeFileSync(path.join(db, g, 'nodes.dat'), g);
  }
  return db;
};
const generationsOf = db => fs.readdirSync(db).sort();
const writeLedger = lines => fs.writeFileSync(path.join(base, 'compaction', 'ledger'), `${lines.join('\n')}\n`);
const ledgerKept = () => fs.existsSync(path.join(base, 'compaction', 'ledger'));
const run = (cmd, args, env = {}) =>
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
