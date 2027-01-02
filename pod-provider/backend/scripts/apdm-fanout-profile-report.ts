#!/usr/bin/env node
'use strict';

/**
 * Builds the local fan-out cost report from measured Phase 8 records and the
 * matching call-path profile records (same requestId; warmups are excluded
 * because the Phase 8 runner deletes them from its output).
 *
 * Usage:
 *   node scripts/apdm-fanout-profile-report.ts <out.json> <out.md> <variant>=<dir> [<variant>=<dir> ...]
 *
 * Each <dir> holds apdm-p8-<N>.jsonl and apdm-fanout-<N>.jsonl for the measured N values.
 * Per-recipient figures are least-squares slopes over the measured N values, so the
 * fixed per-post cost does not inflate them.
 */

const fs = require('fs');
const path = require('path');

/** A measured Phase 8 record, as far as the report reads it. */
interface P8Record {
  requestId?: string;
  errors?: unknown;
  elapsedMs?: unknown;
  cpuUserMs?: unknown;
  cpuSystemMs?: unknown;
  actionCount?: unknown;
  fuseki?: { requestCount?: unknown };
}
/** Call counts and time of one action path in a call-path profile. */
interface ActionStat {
  path: string;
  count: number;
  totalDurationMs: number;
}
interface QueryStat extends ActionStat {
  operation: string;
  shapeHash: string;
}
/** A call-path profile record with the same requestId as its Phase 8 record. */
interface ProfileRecord {
  requestId?: string;
  totalTriplestoreCalls: number;
  droppedPaths: number;
  droppedContexts: number;
  actions: ActionStat[];
  queries: QueryStat[];
  shapes?: Record<string, string>;
}
interface Sample {
  p8: P8Record;
  profile: ProfileRecord | null;
}
interface CaseEntry {
  count: number;
  samples: Sample[];
}
/** The median of one key's per-sample totals at a recipient count x. */
interface Point {
  x: number;
  count: number | null;
  durationMs: number | null;
}
type Metrics = ReturnType<typeof caseMetrics>;

function readJsonLines(filePath: string) {
  if (!fs.existsSync(filePath)) return [];
  return fs
    .readFileSync(filePath, 'utf8')
    .split(/\r?\n/u)
    .map((line: string) => line.trim())
    .filter(Boolean)
    .map((line: string) => JSON.parse(line));
}

function median(values: number[]) {
  if (!values.length) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  return sorted.length % 2 ? sorted[middle]! : (sorted[middle - 1]! + sorted[middle]!) / 2;
}

function slope(points: { x: number; y: number | null }[]) {
  const usable = points.filter(
    (point): point is { x: number; y: number } => Number.isFinite(point.x) && Number.isFinite(point.y)
  );
  if (usable.length < 2) return null;
  const meanX = usable.reduce((sum, point) => sum + point.x, 0) / usable.length;
  const meanY = usable.reduce((sum, point) => sum + point.y, 0) / usable.length;
  const denominator = usable.reduce((sum, point) => sum + (point.x - meanX) ** 2, 0);
  if (denominator === 0) return null;
  const value = usable.reduce((sum, point) => sum + (point.x - meanX) * (point.y - meanY), 0) / denominator;
  return { perRecipient: value, intercept: meanY - value * meanX };
}

function round(value: number | null | undefined, digits = 2) {
  return value === null || value === undefined ? null : Number(value.toFixed(digits));
}

function loadVariant(variant: string, directory: string) {
  const counts: number[] = fs
    .readdirSync(directory)
    .map((name: string) => /^apdm-p8-(\d+)\.jsonl$/u.exec(name))
    .filter(Boolean)
    .map((match: RegExpExecArray) => Number(match[1]))
    .sort((a: number, b: number) => a - b);
  const cases: CaseEntry[] = [];
  for (const count of counts) {
    const all: P8Record[] = readJsonLines(path.join(directory, `apdm-p8-${count}.jsonl`));
    const p8 = all.filter(record => Array.isArray(record.errors) && record.errors.length === 0);
    if (p8.length !== all.length) {
      // A variant that fails deliveries must not look faster: say so loudly.
      process.stderr.write(
        `WARNING ${variant} N=${count}: ${all.length - p8.length} sample(s) had delivery errors and are excluded\n`
      );
    }
    const profileByRequest = new Map<string | undefined, ProfileRecord>(
      readJsonLines(path.join(directory, `apdm-fanout-${count}.jsonl`)).map((record: ProfileRecord) => [
        record.requestId,
        record
      ])
    );
    const samples = p8.map(record => ({ p8: record, profile: profileByRequest.get(record.requestId) || null }));
    cases.push({ count, samples });
  }
  return { variant, directory, cases };
}

function caseMetrics(entry: CaseEntry) {
  const p8 = entry.samples.map(sample => sample.p8);
  const profiles = entry.samples.map(sample => sample.profile).filter(Boolean) as ProfileRecord[];
  return {
    recipientCount: entry.count,
    samples: p8.length,
    profiledSamples: profiles.length,
    elapsedMsMedian: median(p8.map(record => Number(record.elapsedMs))),
    cpuMsMedian: median(p8.map(record => Number(record.cpuUserMs) + Number(record.cpuSystemMs))),
    actionCountMedian: median(p8.map(record => Number(record.actionCount))),
    fusekiRequestsMedian: median(p8.map(record => Number(record.fuseki?.requestCount))),
    triplestoreCallsMedian: median(profiles.map(record => record.totalTriplestoreCalls)),
    droppedProfilePaths: profiles.reduce((sum, record) => sum + record.droppedPaths + record.droppedContexts, 0)
  };
}

function aggregateBy<T>(
  entries: CaseEntry[],
  selectRecords: (sample: Sample) => T[],
  keyOf: (item: T) => string,
  valueOf: (item: T) => { count: number; durationMs: number }
) {
  // Returns Map<key, Array<{x: N, y: median value per sample}>> and a merged label map.
  const table = new Map<string, Point[]>();
  for (const entry of entries) {
    // Only samples that have a call-path profile: a sample whose profile is missing would count as zero
    // calls and pull the median (and the per-recipient slope) down.
    const perSample = entry.samples
      .filter(sample => sample.profile)
      .map(sample => {
        const totals = new Map<string, { count: number; durationMs: number }>();
        for (const item of selectRecords(sample)) {
          const key = keyOf(item);
          const current = totals.get(key) || { count: 0, durationMs: 0 };
          const value = valueOf(item);
          current.count += value.count;
          current.durationMs += value.durationMs;
          totals.set(key, current);
        }
        return totals;
      });
    if (perSample.length === 0) continue;
    const keys = new Set(perSample.flatMap(totals => [...totals.keys()]));
    for (const key of keys) {
      if (!table.has(key)) table.set(key, []);
      table.get(key)!.push({
        x: entry.count,
        count: median(perSample.map(totals => (totals.get(key) || { count: 0 }).count)),
        durationMs: median(perSample.map(totals => (totals.get(key) || { durationMs: 0 }).durationMs))
      });
    }
  }
  // Fill missing N with zero so slopes are honest (only N that have at least one profiled sample).
  const allCounts = entries.filter(entry => entry.samples.some(sample => sample.profile)).map(entry => entry.count);
  for (const points of table.values()) {
    for (const count of allCounts) {
      if (!points.some(point => point.x === count)) points.push({ x: count, count: 0, durationMs: 0 });
    }
    points.sort((a, b) => a.x - b.x);
  }
  return table;
}

function rankPerRecipient(table: Map<string, Point[]>) {
  return [...table.entries()]
    .map(([key, points]) => {
      const countSlope = slope(points.map(point => ({ x: point.x, y: point.count })));
      const durationSlope = slope(points.map(point => ({ x: point.x, y: point.durationMs })));
      return {
        key,
        perRecipientCalls: countSlope ? round(countSlope.perRecipient, 3) : null,
        fixedCalls: countSlope ? round(countSlope.intercept, 2) : null,
        perRecipientMs: durationSlope ? round(durationSlope.perRecipient, 3) : null,
        atMaxN: points[points.length - 1]
      };
    })
    .filter(item => item.perRecipientCalls !== null && Math.abs(item.perRecipientCalls) >= 0.05)
    .sort((a, b) => b.perRecipientCalls! - a.perRecipientCalls! || b.perRecipientMs! - a.perRecipientMs!);
}

function shortenPath(actionPath: string) {
  return actionPath
    .replace(/^activitypub\.outbox\.post>?/u, '')
    .replace(/activitypub\./gu, 'ap.')
    .replace(/triplestore\./gu, 'ts.');
}

function analyzeVariant(loaded: ReturnType<typeof loadVariant>) {
  const entries = loaded.cases.filter(entry => entry.samples.length > 0);
  const metrics = entries.map(caseMetrics);
  const fit = (key: keyof Metrics) => slope(metrics.map(item => ({ x: item.recipientCount, y: item[key] })));
  const totals = {
    actionsPerRecipient: round(fit('actionCountMedian')?.perRecipient),
    fusekiRequestsPerRecipient: round(fit('fusekiRequestsMedian')?.perRecipient),
    triplestoreCallsPerRecipient: round(fit('triplestoreCallsMedian')?.perRecipient),
    elapsedMsPerRecipient: round(fit('elapsedMsMedian')?.perRecipient),
    cpuMsPerRecipient: round(fit('cpuMsMedian')?.perRecipient)
  };

  const profiled = entries.filter(entry => entry.samples.some(sample => sample.profile));
  const actionPaths = rankPerRecipient(
    aggregateBy(
      profiled,
      sample => (sample.profile ? sample.profile.actions : []),
      item => item.path,
      item => ({ count: item.count, durationMs: item.totalDurationMs })
    )
  );
  const actionNames = rankPerRecipient(
    aggregateBy(
      profiled,
      sample => (sample.profile ? sample.profile.actions : []),
      item => item.path.split('>').pop()!,
      item => ({ count: item.count, durationMs: item.totalDurationMs })
    )
  );
  const shapes = new Map<string | undefined, string>();
  for (const entry of profiled) {
    for (const sample of entry.samples) {
      if (!sample.profile) continue;
      for (const [hash, text] of Object.entries(sample.profile.shapes || {})) shapes.set(hash, text);
    }
  }
  const queryPaths = rankPerRecipient(
    aggregateBy(
      profiled,
      sample => (sample.profile ? sample.profile.queries : []),
      item => `${item.path}\u0000${item.operation}\u0000${item.shapeHash}`,
      item => ({ count: item.count, durationMs: item.totalDurationMs })
    )
  ).map(item => {
    const [actionPath, operation, shapeHash] = item.key.split('\u0000');
    return { ...item, path: actionPath, operation, shapeHash, shape: shapes.get(shapeHash) || null };
  });

  return { variant: loaded.variant, metrics, totals, actionNames, actionPaths, queryPaths };
}

function markdown(results: ReturnType<typeof analyzeVariant>[]) {
  const lines: string[] = [];
  for (const result of results) {
    lines.push(`## Variant \`${result.variant}\``, '');
    lines.push(
      '| N | samples | elapsed ms (median) | CPU ms | Moleculer actions | Fuseki HTTP requests | triplestore calls |'
    );
    lines.push('|---:|---:|---:|---:|---:|---:|---:|');
    for (const item of result.metrics) {
      lines.push(
        `| ${item.recipientCount} | ${item.samples} | ${round(item.elapsedMsMedian, 0)} | ${round(item.cpuMsMedian, 0)} | ${item.actionCountMedian} | ${item.fusekiRequestsMedian} | ${item.triplestoreCallsMedian ?? 'n/a'} |`
      );
    }
    lines.push(
      '',
      `Per additional recipient (least-squares slope): **${result.totals.actionsPerRecipient}** actions, **${result.totals.fusekiRequestsPerRecipient}** Fuseki requests, **${result.totals.triplestoreCallsPerRecipient}** triplestore calls, **${result.totals.elapsedMsPerRecipient} ms** elapsed, **${result.totals.cpuMsPerRecipient} ms** CPU.`,
      ''
    );
    lines.push(
      '### Per-recipient actions by name',
      '',
      '| action | calls / recipient | ms / recipient |',
      '|---|---:|---:|'
    );
    for (const item of result.actionNames.slice(0, 30))
      lines.push(`| ${item.key} | ${item.perRecipientCalls} | ${item.perRecipientMs} |`);
    lines.push(
      '',
      '### Per-recipient triplestore calls by call path',
      '',
      '| path | op | shape | calls / recipient | ms / recipient |',
      '|---|---|---|---:|---:|'
    );
    for (const item of result.queryPaths.slice(0, 40)) {
      lines.push(
        `| ${shortenPath(item.path!)} | ${item.operation} | \`${item.shapeHash}\` | ${item.perRecipientCalls} | ${item.perRecipientMs} |`
      );
    }
    lines.push('', '<details><summary>Query shapes (IRIs and literals removed)</summary>', '');
    const seen = new Set();
    for (const item of result.queryPaths.slice(0, 40)) {
      if (seen.has(item.shapeHash)) continue;
      seen.add(item.shapeHash);
      lines.push(`- \`${item.shapeHash}\`: \`${(item.shape || '').replace(/`/gu, "'").slice(0, 600)}\``);
    }
    lines.push('', '</details>', '');
  }
  if (results.length > 1) {
    const [base, ...others] = results;
    lines.push('## Comparison against `' + base!.variant + '`', '');
    lines.push(
      '| variant | N | elapsed ms | Δ | Fuseki requests | Δ | actions | Δ |',
      '|---|---:|---:|---:|---:|---:|---:|---:|'
    );
    const pct = (value: number | null, reference: number | null) =>
      reference ? `${(((value! - reference) / reference) * 100).toFixed(1)}%` : 'n/a';
    for (const other of others) {
      for (const item of other.metrics) {
        const reference = base!.metrics.find(metric => metric.recipientCount === item.recipientCount);
        if (!reference) continue;
        lines.push(
          `| ${other.variant} | ${item.recipientCount} | ${round(item.elapsedMsMedian, 0)} | ${pct(item.elapsedMsMedian, reference.elapsedMsMedian)} | ${item.fusekiRequestsMedian} | ${pct(item.fusekiRequestsMedian, reference.fusekiRequestsMedian)} | ${item.actionCountMedian} | ${pct(item.actionCountMedian, reference.actionCountMedian)} |`
        );
      }
    }
    lines.push('');
  }
  return `${lines.join('\n')}\n`;
}

function main(argv = process.argv.slice(2)) {
  const [jsonOut, mdOut, ...variantArgs] = argv;
  if (!jsonOut || !mdOut || variantArgs.length === 0) {
    throw new Error('Usage: apdm-fanout-profile-report.ts <out.json> <out.md> <variant>=<dir> [...]');
  }
  const results = variantArgs.map(arg => {
    const separator = arg.indexOf('=');
    if (separator < 1) throw new Error(`Invalid variant argument ${arg}`);
    return analyzeVariant(loadVariant(arg.slice(0, separator), arg.slice(separator + 1)));
  });
  fs.writeFileSync(jsonOut, `${JSON.stringify({ generatedAt: new Date().toISOString(), results }, null, 2)}\n`);
  fs.writeFileSync(mdOut, markdown(results));
}

if (require.main === module) {
  try {
    main();
  } catch (error) {
    process.stderr.write(`${(error as Error).stack || (error as Error).message}\n`);

    process.exit(1);
  }
}

module.exports = { slope, median, analyzeVariant, loadVariant, markdown, main };
