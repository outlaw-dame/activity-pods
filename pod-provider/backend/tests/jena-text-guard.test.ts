/**
 * Guard: Jena full-text search (jena-text / Lucene) must not be enabled on Pod
 * datasets without a filtering design.
 *
 * Why: text:query returns subjects straight from a Lucene index. Neither the
 * plain TDB2 datasets the backend creates nor SemApps' secured assembler apply
 * WebACL to those hits, so a text index would answer searches with resources
 * the caller cannot read. Applications already get SPARQL through the
 * filtered sandbox (services/utils/app-sparql-sandbox.mts), where text:query does
 * not exist. If full-text search is wanted, route it through that sandbox or an
 * external index that filters by the caller's grants, then update this guard.
 */
const fs: typeof import('fs') = require('fs');
const path: typeof import('path') = require('path');

const ROOT = path.resolve(__dirname, '../..');
const SKIP_DIRS = new Set(['node_modules', 'data', 'dist', 'build', '.git']);
const MARKERS = [
  /jena\.apache\.org\/text#/,
  /\btext:TextDataset\b/,
  /\btext:TextIndexLucene\b/,
  /\bjena\.textindexer\b/
];
const SCANNED = /\.(js|cjs|mjs|ts|mts|cts|ttl|trig|n3|yml|yaml|json|sh|ini|conf|properties)$|Dockerfile|dockerfile/;

function* walk(dir: string): Generator<string> {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) yield* walk(path.join(dir, entry.name));
    } else if (SCANNED.test(entry.name)) {
      yield path.join(dir, entry.name);
    }
  }
}

describe('Jena text index guard', () => {
  test('no Pod dataset or Fuseki configuration enables jena-text', () => {
    const offenders: string[] = [];
    for (const file of walk(ROOT)) {
      if (file === __filename) continue;
      const text = fs.readFileSync(file, 'utf8');
      if (MARKERS.some(marker => marker.test(text))) offenders.push(path.relative(ROOT, file));
    }
    expect(offenders).toEqual([]);
  });
});
