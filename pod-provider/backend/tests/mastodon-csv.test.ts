const {
  readCsvRecords,
  parseMastodonCsv,
  normalizeDomain,
  mapWithConcurrency
}: typeof import('../utils/mastodon-csv.mts') = require('../utils/mastodon-csv.mts');

describe('Mastodon CSV import parsing', () => {
  test('readCsvRecords handles quotes, doubled quotes, CRLF and blank lines', () => {
    const records = readCsvRecords('a,"b, c","say ""hi"""\r\n\r\nd,e\n"multi\nline",f');
    expect(records).toEqual([
      { line: 1, cells: ['a', 'b, c', 'say "hi"'] },
      { line: 3, cells: ['d', 'e'] },
      { line: 4, cells: ['multi\nline', 'f'] }
    ]);
  });

  test('readCsvRecords rejects an unterminated quoted field', () => {
    expect(() => readCsvRecords('alice@a.example,"true\n')).toThrow(/Unterminated/);
  });

  test('following export: header, options, languages, malformed rows', () => {
    const csv = [
      'Account address,Show boosts,Notify on new posts,Languages',
      'alice@one.example,true,false,',
      '@bob@Two.Example,false,true,"en, fr"',
      'not-an-address,true,false,',
      'carol@three.example',
      'alice@ONE.example,true,false,'
    ].join('\n');

    const result = parseMastodonCsv('following', csv);
    expect(result.rows).toEqual([
      { line: 2, account: 'alice@one.example', showBoosts: true, notify: false },
      { line: 3, account: 'bob@two.example', showBoosts: false, notify: true, languages: ['en', 'fr'] },
      { line: 5, account: 'carol@three.example', showBoosts: true, notify: false }
    ]);
    expect(result.invalid).toEqual([{ line: 4, reason: 'invalid_account_address' }]);
    expect(result.duplicates).toBe(1);
    expect(result.truncated).toBe(false);
  });

  test('blocks export: header-less single column', () => {
    const result = parseMastodonCsv('blocks', '\uFEFFspam@bad.example\r\n@troll@worse.example\r\n\r\n@@nope\r\n');
    expect(result.rows.map(row => row.account)).toEqual(['spam@bad.example', 'troll@worse.example']);
    expect(result.invalid).toEqual([{ line: 4, reason: 'invalid_account_address' }]);
  });

  test('mutes export: hide notifications column', () => {
    const csv =
      'Account address,Hide notifications\nloud@one.example,true\nquiet@two.example,false\nx@y.example,maybe\n';
    const result = parseMastodonCsv('mutes', csv);
    expect(result.rows).toEqual([
      { line: 2, account: 'loud@one.example', hideNotifications: true },
      { line: 3, account: 'quiet@two.example', hideNotifications: false },
      { line: 4, account: 'x@y.example', hideNotifications: true }
    ]);
  });

  test('blocked domains export: normalizes domains and reports invalid ones', () => {
    const csv = '#domain\nBad.Example\n*.wild.example\nnot a domain\nbad.example.\nlocalhost\n';
    const result = parseMastodonCsv('domain_blocks', csv);
    expect(result.rows).toEqual([
      { line: 2, domain: 'bad.example' },
      { line: 3, domain: 'wild.example' }
    ]);
    expect(result.invalid).toEqual([
      { line: 4, reason: 'invalid_domain' },
      { line: 6, reason: 'invalid_domain' }
    ]);
    expect(result.duplicates).toBe(1);
  });

  test('caps the number of rows and reports truncation', () => {
    const csv = Array.from({ length: 5 }, (_, i) => `user${i}@one.example`).join('\n');
    const result = parseMastodonCsv('blocks', csv, { maxRows: 3 });
    expect(result.rows).toHaveLength(3);
    expect(result.truncated).toBe(true);
    expect(result.totalRecords).toBe(5);
  });

  test('rejects unknown types, non-strings and oversized input', () => {
    expect(() => parseMastodonCsv('lists', 'a@b.example')).toThrow(/Unsupported/);
    expect(() => parseMastodonCsv('blocks', null)).toThrow(/string/);
    expect(() => parseMastodonCsv('blocks', 'a@b.example\n'.repeat(10), { maxChars: 20 })).toThrow(/exceeds/);
  });

  test('normalizeDomain', () => {
    expect(normalizeDomain(' Example.ORG ')).toBe('example.org');
    expect(normalizeDomain('a..b')).toBeNull();
    expect(normalizeDomain('http://example.org')).toBeNull();
  });

  test('mapWithConcurrency keeps order, bounds parallelism and captures failures', async () => {
    let running = 0;
    let peak = 0;
    const results = await mapWithConcurrency([1, 2, 3, 4, 5, 6], 2, async value => {
      running += 1;
      peak = Math.max(peak, running);
      await new Promise(resolve => setTimeout(resolve, 5));
      running -= 1;
      if (value === 4) throw new Error('boom');
      return value * 10;
    });
    expect(peak).toBeLessThanOrEqual(2);
    expect(results[0]).toBe(10);
    expect(results[3]).toMatchObject({ status: 'failed' });
    expect(results[5]).toBe(60);
  });
});
