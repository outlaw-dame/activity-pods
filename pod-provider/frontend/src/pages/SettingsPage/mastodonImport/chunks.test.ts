import { describe, test, expect } from '@jest/globals';
import { splitMastodonCsv } from './chunks';

describe('splitMastodonCsv', () => {
  test('repeats the header in every chunk and keeps line offsets', () => {
    const csv = ['Account address,Show boosts', 'a@x.example,true', 'b@x.example,true', 'c@x.example,true', ''].join(
      '\r\n'
    );
    const { chunks, totalRows, truncated } = splitMastodonCsv(csv, { rowsPerRequest: 2 });
    expect(totalRows).toBe(3);
    expect(truncated).toBe(false);
    expect(chunks).toEqual([
      { csv: 'Account address,Show boosts\na@x.example,true\nb@x.example,true', lineOffset: 0, rows: 2 },
      { csv: 'Account address,Show boosts\nc@x.example,true', lineOffset: 2, rows: 1 }
    ]);
  });

  test('header-less files and the row cap', () => {
    const csv = Array.from({ length: 5 }, (_, i) => `u${i}@x.example`).join('\n');
    const { chunks, truncated } = splitMastodonCsv(csv, { maxRows: 3, rowsPerRequest: 10 });
    expect(truncated).toBe(true);
    expect(chunks).toEqual([{ csv: 'u0@x.example\nu1@x.example\nu2@x.example', lineOffset: 0, rows: 3 }]);
  });
});
