#!/usr/bin/env node
/**
 * Sums up the pod backend's triplestore mirror (phase 3 of the move from Fuseki to Oxigraph) from a Railway log
 * dump (railway.mjs logs --filter "triplestore mirror" --out logs.json):
 *   - the newest summary line: Pods by state, writes mirrored and failed, reads compared, differences by kind;
 *   - every difference line in the window, counted by kind and query form;
 *   - copies that failed and Pods sent for a new copy.
 *
 *   node scripts/deploy/mirror-report.mjs logs.json
 *
 * The run's summary is public on a public repository, so it carries counts only: never a Pod's name, which is the
 * user's name, nor a query hash.
 *
 * Line formats, from pod-provider/backend/mixins/triplestore-mirror.js (a JSON object after the prefix):
 *   triplestore mirror summary {...}
 *   triplestore mirror difference {"kind","form","dataset","query"}
 *   triplestore mirror copy failed {"dataset","attempts","reason"}
 *   triplestore mirror recopy {"dataset","reason"}
 */

import { readFile, appendFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';

const PREFIXES = ['summary', 'difference', 'copy failed', 'recopy'];
const clean = value =>
  String(value ?? '-')
    .replace(/[^\w.:-]/g, '')
    .slice(0, 40) || '-';

const parse = message => {
  const at = message.indexOf('triplestore mirror ');
  if (at < 0) return null;
  const rest = message.slice(at + 'triplestore mirror '.length);
  const type = PREFIXES.find(p => rest.startsWith(`${p} {`));
  if (!type) return null;
  try {
    return { type, data: JSON.parse(rest.slice(type.length + 1)) };
  } catch {
    return { type, data: null };
  }
};

export function summarize(entries) {
  const result = { summary: null, differences: {}, totalDifferences: 0, copyFailures: 0, recopies: 0, unparsed: 0 };
  for (const entry of entries) {
    const message = typeof entry === 'string' ? entry : entry?.message;
    if (typeof message !== 'string') continue;
    const line = parse(message);
    if (!line) continue;
    if (!line.data) {
      result.unparsed++;
      continue;
    }
    if (line.type === 'summary') {
      const time = typeof entry === 'object' && entry?.timestamp ? String(entry.timestamp) : '';
      if (!result.summary || time >= result.summaryAt) {
        result.summary = line.data;
        result.summaryAt = time;
      }
    } else if (line.type === 'difference') {
      const key = `${clean(line.data.kind)} ${clean(line.data.form)}`;
      result.differences[key] = (result.differences[key] ?? 0) + 1;
      result.totalDifferences++;
    } else if (line.type === 'copy failed') result.copyFailures++;
    else result.recopies++;
  }
  return result;
}

const number = value => (Number.isFinite(value) ? value : 0);

export function markdown(result, { read = null, readLimit = null } = {}) {
  const { summary } = result;
  const lines = [`### Triplestore mirror: ${result.totalDifferences} read differences in this log window`];
  if (read !== null && readLimit !== null && read >= readLimit) {
    lines.push('', `Read the maximum of ${readLimit} log lines, so older lines in this deployment are not counted.`);
  }
  if (!summary)
    lines.push('', 'No mirror summary in this log window: the mirror is off, or started less than 5 minutes ago.');
  else {
    const states = Object.entries(summary.byState || {})
      .map(([state, count]) => `${clean(state)} ${number(count)}`)
      .join(', ');
    const skipped = Object.values(summary.readsSkipped || {}).reduce((a, b) => a + number(b), 0);
    lines.push(
      '',
      `Newest summary${result.summaryAt ? ` (${clean(result.summaryAt)})` : ''}, counted since the backend started:`,
      '',
      '| | |',
      '| --- | --- |',
      `| Pods | ${number(summary.pods)} (${states || 'none'}) |`,
      `| Writes mirrored | ${number(summary.writesMirrored)} |`,
      `| Mirrored writes failed | ${number(summary.writesFailed)} |`,
      `| Reads compared | ${number(summary.readsCompared)} (same ${number(summary.readsSame)}, different ${number(summary.readsDifferent)}, order only ${number(summary.readsOrderOnly)}, not compared ${skipped}) |`,
      `| Copies | ${number(summary.copies)} (failed ${number(summary.copiesFailed)}) |`
    );
  }
  if (result.totalDifferences) {
    lines.push('', '| Kind | Query form | Count |', '| --- | --- | --- |');
    for (const [key, count] of Object.entries(result.differences).sort((a, b) => b[1] - a[1])) {
      const [kind, form] = key.split(' ');
      lines.push(`| ${kind} | ${form} | ${count} |`);
    }
  }
  if (result.copyFailures || result.recopies) {
    lines.push(
      '',
      `${result.copyFailures} copies failed and ${result.recopies} Pods were sent for a new copy in this window.`
    );
  }
  if (result.unparsed) lines.push('', `${result.unparsed} mirror lines did not match the expected format.`);
  return lines.join('\n');
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) {
  const file = process.argv[2];
  if (!file) {
    console.error('usage: mirror-report.mjs logs.json');
    process.exit(2);
  }
  const entries = JSON.parse(await readFile(file, 'utf8'));
  const list = Array.isArray(entries) ? entries : [];
  const readLimit = Number(process.env.MIRROR_LOG_LIMIT) || null;
  const text = markdown(summarize(list), { read: list.length, readLimit });
  process.stdout.write(text + '\n');
  if (process.env.GITHUB_STEP_SUMMARY) await appendFile(process.env.GITHUB_STEP_SUMMARY, text + '\n');
}
