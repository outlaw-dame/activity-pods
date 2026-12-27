#!/usr/bin/env node
/**
 * Sums up the pod's POD_REMOTE_FETCH=shadow differences from a Railway log dump
 * (railway.mjs logs --out logs.json), by remote domain and outcome.
 *
 *   node scripts/deploy/shadow-report.mjs logs.json
 *
 * The run's summary is public on a public repository, so it carries domain
 * counts only: never the fetched URLs, which could show who looked up whom.
 *
 * Line format, from pod-provider/backend/middlewares/remote-fetch-router.mts:
 *   [RemoteFetch] shadow difference for <url>: direct <status> / sidecar <status> (<reason>)
 */

import { readFile, appendFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';

const LINE = /\[RemoteFetch\] shadow difference for (\S+): direct (\S+) \/ sidecar (\S+) \(([^)]*)\)/;

export function summarize(entries) {
  const rows = new Map();
  let total = 0;
  let unparsed = 0;
  for (const entry of entries) {
    const message = typeof entry === 'string' ? entry : entry?.message;
    if (typeof message !== 'string' || !message.includes('[RemoteFetch] shadow')) continue;
    const match = LINE.exec(message);
    if (!match) {
      unparsed++;
      continue;
    }
    total++;
    let domain;
    try {
      domain = new URL(match[1]).hostname.toLowerCase();
    } catch {
      domain = '(invalid url)';
    }
    const reason = (match[4] || '').trim().replace(/[^\w.:-]/g, '').slice(0, 60) || '-';
    const key = `${domain}\u0000${match[2]}\u0000${match[3]}\u0000${reason}`;
    rows.set(key, (rows.get(key) ?? 0) + 1);
  }
  const sorted = [...rows.entries()]
    .map(([key, count]) => {
      const [domain, direct, sidecar, reason] = key.split('\u0000');
      return { domain, direct, sidecar, reason, count };
    })
    .sort((a, b) => b.count - a.count || a.domain.localeCompare(b.domain));
  return { total, unparsed, rows: sorted };
}

export function markdown({ total, unparsed, rows }, { limit = 50, read = null, readLimit = null } = {}) {
  const lines = [`### Remote fetch shadow differences: ${total}`];
  if (read !== null && readLimit !== null && read >= readLimit) {
    lines.push('', `Read the maximum of ${readLimit} log lines, so older differences in this deployment are not counted.`);
  }
  if (total === 0) lines.push('', 'No differences between direct and sidecar fetches in this log window.');
  else {
    lines.push('', '| Domain | Direct | Sidecar | Reason | Count |', '| --- | --- | --- | --- | --- |');
    for (const r of rows.slice(0, limit)) lines.push(`| ${r.domain} | ${r.direct} | ${r.sidecar} | ${r.reason} | ${r.count} |`);
    if (rows.length > limit) lines.push('', `${rows.length - limit} more rows not shown.`);
  }
  if (unparsed) lines.push('', `${unparsed} shadow lines did not match the expected format.`);
  return lines.join('\n');
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) {
  const file = process.argv[2];
  if (!file) {
    console.error('usage: shadow-report.mjs logs.json');
    process.exit(2);
  }
  const entries = JSON.parse(await readFile(file, 'utf8'));
  const list = Array.isArray(entries) ? entries : [];
  const readLimit = Number(process.env.SHADOW_LOG_LIMIT) || null;
  const text = markdown(summarize(list), { read: list.length, readLimit });
  process.stdout.write(text + '\n');
  if (process.env.GITHUB_STEP_SUMMARY) await appendFile(process.env.GITHUB_STEP_SUMMARY, text + '\n');
}
