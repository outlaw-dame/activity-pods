const { canonicalDataset, compare, shapeDiff, podDatasets } = require('../scripts/apdm-fanout-dataset-digest.ts');

const uri = (value: string) => ({ type: 'uri', value });
const lit = (value: string, datatype?: string) => ({ type: 'literal', value, ...(datatype ? { datatype } : {}) });
const DT = 'http://www.w3.org/2001/XMLSchema#dateTime';
const AS = 'https://www.w3.org/ns/activitystreams#';
const KNOWN = new Set([
  'https://pod.example/alice',
  'https://pod.example/alice/inbox',
  `${AS}object`,
  `${AS}published`,
  `${AS}content`,
  'http://www.w3.org/ns/ldp#contains',
  'http://semapps.org/mirror'
]);

function rows(activity: string, note: string, published: string, content = 'hello') {
  return [
    { s: uri('https://pod.example/alice/inbox'), p: uri('http://www.w3.org/ns/ldp#contains'), o: uri(activity) },
    { s: uri(activity), p: uri(`${AS}object`), o: uri(note) },
    { s: uri(note), p: uri(`${AS}published`), o: lit(published, DT) },
    { s: uri(note), p: uri(`${AS}content`), o: lit(content), g: uri('http://semapps.org/mirror') }
  ];
}

describe('fan-out dataset digest', () => {
  test('new IRIs and timestamps do not change the digest', async () => {
    const a = await canonicalDataset(
      rows(
        'https://pod.example/bob/data/0b7e2a52-6c1f-4d4e-9d0a-1f1e2a3b4c5d',
        'https://pod.example/bob/data/1c8f3b63-7d2a-4e5f-8e1b-2a2f3b4c5d6e',
        '2026-12-03T10:00:00Z'
      ),
      KNOWN
    );
    const b = await canonicalDataset(
      rows(
        'https://pod.example/bob/data/9a9e2a52-6c1f-4d4e-9d0a-1f1e2a3b4c5d',
        'https://pod.example/bob/data/8b8f3b63-7d2a-4e5f-8e1b-2a2f3b4c5d6e',
        '2026-12-04T11:00:00Z'
      ),
      KNOWN
    );
    expect(a.nquads).toBe(b.nquads);
    expect(a.freshIris).toBe(2);
  });

  test('a missing triple, other content or another graph changes the digest', async () => {
    const base = rows(
      'https://pod.example/bob/data/0b7e2a52-6c1f-4d4e-9d0a-1f1e2a3b4c5d',
      'https://pod.example/bob/data/1c8f3b63-7d2a-4e5f-8e1b-2a2f3b4c5d6e',
      '2026-12-03T10:00:00Z'
    );
    const a = await canonicalDataset(base, KNOWN);
    expect((await canonicalDataset(base.slice(1), KNOWN)).nquads).not.toBe(a.nquads);
    expect(
      (
        await canonicalDataset(
          rows(
            'https://pod.example/bob/data/0b7e2a52-6c1f-4d4e-9d0a-1f1e2a3b4c5d',
            'https://pod.example/bob/data/1c8f3b63-7d2a-4e5f-8e1b-2a2f3b4c5d6e',
            'x',
            'bye'
          ),
          KNOWN
        )
      ).nquads
    ).not.toBe(a.nquads);
    const moved = base.map((row, index) => (index === 3 ? { ...row, g: undefined } : row));
    expect((await canonicalDataset(moved, KNOWN)).nquads).not.toBe(a.nquads);
  });

  test('IRIs added by setup stay named, so hundreds of followers canonicalize quickly', async () => {
    const followers = Array.from({ length: 400 }, (_, i) => ({
      s: uri('https://pod.example/alice/followers'),
      p: uri(`${AS}items`),
      o: uri(`https://pod.example/p8mr${String(i).padStart(16, '0')}`)
    }));
    const started = Date.now();
    const result = await canonicalDataset(followers, KNOWN);
    expect(result.freshIris).toBe(0);
    expect(result.nquads).toContain('<https://pod.example/p8mr0000000000000399>');
    expect(Date.now() - started).toBeLessThan(5000);
  });

  test('compare reports the first differing dataset', () => {
    const same = { sender: { sha256: 'a', quadCount: 1, nquads: 'x .' } };
    expect(compare(same, same).equal).toBe(true);
    const outcome = compare(same, { sender: { sha256: 'b', quadCount: 2, nquads: 'x .\ny .' } });
    expect(outcome.equal).toBe(false);
    expect(outcome.lines).toContain('  0 vs 1: y .');
  });

  test('a difference made only of dc:created / dc:modified counts is reported but not a mismatch', () => {
    const created =
      '_:c14n0 <http://purl.org/dc/terms/created> "normalized-datetime"^^<http://www.w3.org/2001/XMLSchema#dateTime> .';
    const left = { sender: { sha256: 'a', quadCount: 2, nquads: `${created}\n_:c14n0 <p> "x" .` } };
    const right = {
      sender: {
        sha256: 'b',
        quadCount: 3,
        nquads: `${created}\n${created.replace('c14n0', 'c14n1')}\n_:c14n0 <p> "x" .`
      }
    };
    const outcome = compare(left, right);
    expect(outcome.equal).toBe(true);
    expect(outcome.timestampOnly).toEqual(['sender']);
    const other = { sender: { sha256: 'c', quadCount: 3, nquads: `${created}\n_:c14n0 <p> "x" .\n_:c14n0 <p> "y" .` } };
    expect(compare(left, other).equal).toBe(false);
  });

  test('the timestamp-free hash decides when both digests carry it', () => {
    const left = { sender: { sha256: 'a', sha256WithoutTimestamps: 'same', quadCount: 2, nquads: 'x .' } };
    const right = { sender: { sha256: 'b', sha256WithoutTimestamps: 'same', quadCount: 2, nquads: 'x .' } };
    expect(compare(left, right)).toMatchObject({ equal: true, timestampOnly: ['sender'] });
    expect(compare(left, { sender: { ...right.sender, sha256WithoutTimestamps: 'other' } }).equal).toBe(false);
  });

  test('shape diff ignores canonical labels', () => {
    const left = '_:c14n0 <p> "a" .\n_:c14n1 <q> _:c14n0 .';
    const right = '_:c14n1 <p> "a" .\n_:c14n0 <q> _:c14n1 .\n_:c14n2 <r> "x" .';
    expect(shapeDiff(left, right)).toEqual([{ shape: '_ <r> "x" .', left: 0, right: 1 }]);
  });

  test('pod datasets include suffixed companions only', () => {
    expect(podDatasets(['alice', 'alice_mirror', 'alicex', 'bob'], 'alice')).toEqual(['alice', 'alice_mirror']);
  });
});
