// Splits a Mastodon export into small CSV requests so each import call stays
// short. Mastodon exports never contain line breaks inside a field, so a line
// split is enough; the header row (if any) is repeated in every chunk so the
// backend parser recognises it. Server-side line numbers map back to the file
// with `originalLine = serverLine + chunk.lineOffset`.

export const MAX_IMPORT_ROWS = 2000;
export const ROWS_PER_REQUEST = 100;

const HEADER_FIRST_CELLS = new Set(['account address', '#domain', 'domain']);

export interface CsvChunk {
  csv: string;
  lineOffset: number;
  rows: number;
}

export const splitMastodonCsv = (
  text: string,
  { maxRows = MAX_IMPORT_ROWS, rowsPerRequest = ROWS_PER_REQUEST } = {}
): { chunks: CsvChunk[]; totalRows: number; truncated: boolean } => {
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/);
  while (lines.length > 0 && lines[lines.length - 1].trim() === '') lines.pop();

  const first = (lines[0] || '').split(',')[0].trim().toLowerCase();
  const header = HEADER_FIRST_CELLS.has(first) ? lines[0] : null;
  const dataLines = header !== null ? lines.slice(1) : lines;
  const kept = dataLines.slice(0, maxRows);

  const chunks: CsvChunk[] = [];
  for (let start = 0; start < kept.length; start += rowsPerRequest) {
    const slice = kept.slice(start, start + rowsPerRequest);
    chunks.push({
      csv: [...(header !== null ? [header] : []), ...slice].join('\n'),
      lineOffset: start,
      rows: slice.length
    });
  }

  return { chunks, totalRows: dataLines.length, truncated: dataLines.length > maxRows };
};
