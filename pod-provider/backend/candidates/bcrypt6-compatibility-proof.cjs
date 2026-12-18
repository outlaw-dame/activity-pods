'use strict';
// Only disposable synthetic passwords; no database, live account or secret input.
const assert = require('node:assert/strict');
const { createRequire } = require('node:module');
const fs = require('node:fs');
const req = createRequire(require.resolve('@semapps/auth/package.json'));
const bcrypt = req('bcrypt');
const pkg = req('bcrypt/package.json');
const mode = process.argv[2];
const fixtures = [
  'Papel fixture password 2026!',
  'Unicode fixture — café 🔐',
  'embedded\u0000nul',
  'a'.repeat(72),
  'b'.repeat(71) + 'é',
  'c'.repeat(80)
];
const salt = '$2b$04$abcdefghijklmnopqrstuu';
async function main() {
  assert.equal(pkg.version, mode === 'old-create' || mode === 'old-verify' ? '5.1.1' : '6.0.0');
  if (mode === 'old-create' || mode === 'new-create') {
    const results = [];
    for (const password of fixtures) {
      const hash = await bcrypt.hash(password, salt);
      assert.equal(bcrypt.hashSync(password, salt), hash);
      assert.equal(await bcrypt.compare(password, hash), true);
      assert.equal(await bcrypt.compare('definitely different', hash), false);
      const oldPrefix = hash.replace(/^\$2b\$/, '$2a$');
      assert.equal(await bcrypt.compare(password, oldPrefix), true);
      assert.equal(bcrypt.compareSync(password, oldPrefix), true);
      results.push(hash);
    }
    // Preserve existing bcrypt byte-boundary behavior. A future password
    // admission policy change must be separate, not a side effect of this upgrade.
    assert.equal(await bcrypt.compare('c'.repeat(72) + 'different suffix', results[5]), true);
    assert.equal(await bcrypt.compare('embedded', results[2]), false);
    fs.writeFileSync(process.argv[3], JSON.stringify(results));
  } else if (mode === 'old-verify' || mode === 'new-verify') {
    const hashes = JSON.parse(fs.readFileSync(process.argv[3], 'utf8'));
    assert.equal(hashes.length, fixtures.length);
    for (let i = 0; i < fixtures.length; i++) {
      const hash = hashes[i], password = fixtures[i];
      assert.equal(await bcrypt.compare(password, hash), true);
      assert.equal(await bcrypt.compare('definitely different', hash), false);
      assert.equal(await bcrypt.hash(password, salt), hash);
      assert.equal(bcrypt.compareSync(password, hash.replace(/^\$2b\$/, '$2a$')), true);
    }
    assert.equal(await bcrypt.compare('embedded', hashes[2]), false);
  } else throw Error('unknown proof mode');
  console.log('bcrypt ' + pkg.version + ': ' + mode + ' passed (' + fixtures.length + ' synthetic password fixtures)');
}
main().catch(error => { console.error(error); process.exitCode = 1; });
