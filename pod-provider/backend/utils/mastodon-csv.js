'use strict';

/**
 * Parsers for the CSV files produced by Mastodon's "Export" page
 * (Settings > Import and export > Data export) and accepted by its importer.
 *
 *   following_accounts.csv  Account address,Show boosts,Notify on new posts,Languages
 *   blocked_accounts.csv    one address per line, no header
 *   muted_accounts.csv      Account address,Hide notifications
 *   blocked_domains.csv     one domain per line, no header
 *
 * Mastodon also accepts header-less single-column follow and mute files, so
 * the header row is optional for every type.
 */

const { parseAccountHandle } = require('./fediverse-move');

const IMPORT_TYPES = Object.freeze(['following', 'blocks', 'mutes', 'domain_blocks']);
const MAX_IMPORT_ROWS = 2000;
const MAX_IMPORT_CHARS = 1024 * 1024;

const HEADER_FIRST_CELLS = new Set(['account address', '#domain', 'domain']);

const parseBoolean = (value, fallback) => {
  if (value === undefined || value === null) return fallback;
  const normalized = String(value).trim().toLowerCase();
  if (normalized === '') return fallback;
  if (['true', '1', 'yes'].includes(normalized)) return true;
  if (['false', '0', 'no'].includes(normalized)) return false;
  return fallback;
};

/**
 * Minimal RFC 4180 reader: quoted fields, doubled quotes, CRLF / LF line ends.
 * Returns [{ line, cells }] where `line` is the 1-based physical line on which
 * the record starts. Blank lines are skipped. Throws on an unterminated quote.
 */
const readCsvRecords = text => {
  const records = [];
  let cells = [];
  let cell = '';
  let inQuotes = false;
  let line = 1;
  let recordLine = 1;
  let sawContent = false;

  const pushRecord = () => {
    cells.push(cell);
    if (sawContent || cells.some(value => value.trim() !== '')) {
      records.push({ line: recordLine, cells });
    }
    cells = [];
    cell = '';
    sawContent = false;
  };

  for (let i = 0; i < text.length; i += 1) {
    const char = text[i];

    if (inQuotes) {
      if (char === '"') {
        if (text[i + 1] === '"') {
          cell += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        if (char === '\n') line += 1;
        cell += char;
      }
      continue;
    }

    if (char === '"' && cell.trim() === '') {
      inQuotes = true;
      sawContent = true;
      cell = '';
    } else if (char === ',') {
      cells.push(cell);
      cell = '';
      sawContent = true;
    } else if (char === '\r') {
      // Handled together with the following \n (or as a bare CR line end).
      if (text[i + 1] !== '\n') {
        pushRecord();
        line += 1;
        recordLine = line;
      }
    } else if (char === '\n') {
      pushRecord();
      line += 1;
      recordLine = line;
    } else {
      cell += char;
    }
  }

  if (inQuotes) {
    const error = new Error(`Unterminated quoted field starting on line ${recordLine}`);
    error.code = 'CSV_UNTERMINATED_QUOTE';
    throw error;
  }
  if (cell !== '' || cells.length > 0) pushRecord();
  return records;
};

const normalizeDomain = raw => {
  if (typeof raw !== 'string') return null;
  let value = raw.trim().toLowerCase();
  if (value.startsWith('*.')) value = value.slice(2);
  value = value.replace(/\.$/u, '');
  if (!value || value.length > 253) return null;
  if (!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/u.test(value)) return null;
  return value;
};

const isHeaderRow = cells =>
  HEADER_FIRST_CELLS.has(
    String(cells[0] || '')
      .trim()
      .toLowerCase()
  );

/**
 * Parses one Mastodon export file.
 *
 * Returns {
 *   type,
 *   rows:     [{ line, account | domain, ...options }]   valid, de-duplicated, capped
 *   invalid:  [{ line, reason }]                           malformed rows (no raw values echoed)
 *   duplicates: number,
 *   truncated: boolean,                                    true when more than maxRows valid rows
 *   totalRecords: number
 * }
 */
const parseMastodonCsv = (type, text, { maxRows = MAX_IMPORT_ROWS, maxChars = MAX_IMPORT_CHARS } = {}) => {
  if (!IMPORT_TYPES.includes(type)) {
    const error = new Error(`Unsupported import type: ${type}`);
    error.code = 'UNSUPPORTED_IMPORT_TYPE';
    throw error;
  }
  if (typeof text !== 'string') {
    const error = new Error('CSV content must be a string');
    error.code = 'INVALID_CSV';
    throw error;
  }
  if (text.length > maxChars) {
    const error = new Error(`CSV content exceeds ${maxChars} characters`);
    error.code = 'CSV_TOO_LARGE';
    throw error;
  }

  const records = readCsvRecords(text.replace(/^\uFEFF/u, ''));
  const rows = [];
  const invalid = [];
  const seen = new Set();
  let duplicates = 0;
  let truncated = false;

  records.forEach(({ line, cells }, index) => {
    if (index === 0 && isHeaderRow(cells)) return;

    const first = String(cells[0] || '').trim();
    if (first.startsWith('#')) return; // comment lines in hand-written domain lists

    let row;
    if (type === 'domain_blocks') {
      const domain = normalizeDomain(first);
      if (!domain) {
        invalid.push({ line, reason: 'invalid_domain' });
        return;
      }
      row = { line, domain, key: domain };
    } else {
      const handle = parseAccountHandle(first);
      if (!handle) {
        invalid.push({ line, reason: 'invalid_account_address' });
        return;
      }
      row = { line, account: handle.acct, key: handle.acct.toLowerCase() };

      if (type === 'following') {
        row.showBoosts = parseBoolean(cells[1], true);
        row.notify = parseBoolean(cells[2], false);
        const languages = String(cells[3] || '')
          .split(',')
          .map(language => language.trim())
          .filter(language => /^[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})*$/u.test(language));
        if (languages.length > 0) row.languages = languages;
      } else if (type === 'mutes') {
        row.hideNotifications = parseBoolean(cells[1], true);
      }
    }

    if (seen.has(row.key)) {
      duplicates += 1;
      return;
    }
    if (rows.length >= maxRows) {
      truncated = true;
      return;
    }
    seen.add(row.key);
    delete row.key;
    rows.push(row);
  });

  return { type, rows, invalid, duplicates, truncated, totalRecords: records.length };
};

/**
 * Runs `worker` over `items` with at most `limit` in flight. Results keep the
 * input order. A worker failure is captured per item instead of aborting.
 */
const mapWithConcurrency = async (items, limit, worker) => {
  const results = new Array(items.length);
  let next = 0;
  const width = Math.max(1, Math.min(limit, items.length));

  const runners = Array.from({ length: width }, async () => {
    while (next < items.length) {
      const index = next;
      next += 1;
      try {
        results[index] = await worker(items[index], index);
      } catch (error) {
        results[index] = { status: 'failed', error };
      }
    }
  });

  await Promise.all(runners);
  return results;
};

module.exports = {
  IMPORT_TYPES,
  MAX_IMPORT_ROWS,
  MAX_IMPORT_CHARS,
  readCsvRecords,
  normalizeDomain,
  parseMastodonCsv,
  mapWithConcurrency
};
