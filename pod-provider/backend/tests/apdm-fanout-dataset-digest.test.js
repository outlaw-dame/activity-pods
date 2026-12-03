const { canonicalDataset, compare, podDatasets } = require('../scripts/apdm-fanout-dataset-digest');

const uri = value => ({ type: 'uri', value });
const lit = (value, datatype) => ({ type: 'literal', value, ...(datatype ? { datatype } : {}) });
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

function rows(activity, note, published, content = 'hello') {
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
      rows('https://pod.example/bob/data/1', 'https://pod.example/bob/data/2', '2026-12-03T10:00:00Z'),
      KNOWN
    );
    const b = await canonicalDataset(
      rows('https://pod.example/bob/data/x', 'https://pod.example/bob/data/y', '2026-12-04T11:00:00Z'),
      KNOWN
    );
    expect(a.nquads).toBe(b.nquads);
    expect(a.freshIris).toBe(2);
  });

  test('a missing triple, other content or another graph changes the digest', async () => {
    const base = rows('https://pod.example/bob/data/1', 'https://pod.example/bob/data/2', '2026-12-03T10:00:00Z');
    const a = await canonicalDataset(base, KNOWN);
    expect((await canonicalDataset(base.slice(1), KNOWN)).nquads).not.toBe(a.nquads);
    expect(
      (
        await canonicalDataset(
          rows('https://pod.example/bob/data/1', 'https://pod.example/bob/data/2', 'x', 'bye'),
          KNOWN
        )
      ).nquads
    ).not.toBe(a.nquads);
    const moved = base.map((row, index) => (index === 3 ? { ...row, g: undefined } : row));
    expect((await canonicalDataset(moved, KNOWN)).nquads).not.toBe(a.nquads);
  });

  test('compare reports the first differing dataset', () => {
    const same = { sender: { sha256: 'a', quadCount: 1, nquads: 'x .' } };
    expect(compare(same, same).equal).toBe(true);
    const outcome = compare(same, { sender: { sha256: 'b', quadCount: 2, nquads: 'x .\ny .' } });
    expect(outcome.equal).toBe(false);
    expect(outcome.lines).toContain('+ y .');
  });

  test('pod datasets include suffixed companions only', () => {
    expect(podDatasets(['alice', 'alice_mirror', 'alicex', 'bob'], 'alice')).toEqual(['alice', 'alice_mirror']);
  });
});
