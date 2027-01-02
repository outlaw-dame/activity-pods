'use strict';

const fs = require('fs');
const path = require('path');

const COUNTS = [1, 10, 100, 200, 1000];
const MAX_N1000_ELAPSED_DRIFT_PERCENT = 10;
const MAX_N1000_CPU_DRIFT_PERCENT = 15;

type MetricField = 'elapsedMs' | 'cpuMs' | 'heapUsedDeltaBytes' | 'actionCount' | 'fusekiRequestCount';
type Distribution = Record<string, number | undefined>;
/** One N of an APDM summary: the sample counts and a distribution per metric. */
type CaseSummary = {
  samples: number;
  failedSamples: number;
  successfulSamples: number;
} & Partial<Record<MetricField, Distribution>>;
interface Summary {
  complete?: boolean;
  cases?: Record<string, CaseSummary>;
}
interface MetricComparison {
  control: number;
  attributed: number;
  deltaPercent: number | null;
}

function finite(value: unknown, label: string) {
  const number = Number(value);
  if (!Number.isFinite(number)) throw new Error(`Missing finite ${label}`);
  return number;
}

function deltaPercent(enabled: number, control: number) {
  if (control === 0) return enabled === 0 ? 0 : null;
  return (enabled / control - 1) * 100;
}

function load(filePath: string): Summary {
  const value = JSON.parse(fs.readFileSync(filePath, 'utf8'));
  if (!value.complete) throw new Error(`Incomplete APDM summary ${filePath}`);
  return value;
}

function metricPair(off: CaseSummary, on: CaseSummary, field: MetricField, statistic: string, label: string) {
  return [
    finite(off[field]?.[statistic], `control ${label} ${statistic}`),
    finite(on[field]?.[statistic], `attributed ${label} ${statistic}`)
  ];
}

function compare(control: Summary, attributed: Summary) {
  const failures: string[] = [];
  const cases: Record<number, Record<MetricField, MetricComparison>> = {};
  for (const count of COUNTS) {
    const off = control.cases?.[String(count)];
    const on = attributed.cases?.[String(count)];
    if (!off || !on) throw new Error(`Missing N=${count}`);
    if (off.samples !== on.samples || off.samples < 3) failures.push(`N=${count} requires matched >=3 samples`);
    if (off.failedSamples !== 0 || on.failedSamples !== 0) failures.push(`N=${count} contains failed delivery samples`);
    if (off.successfulSamples !== off.samples || on.successfulSamples !== on.samples) {
      failures.push(`N=${count} requires every measured sample to succeed`);
    }

    const metrics = {
      elapsedMs: metricPair(off, on, 'elapsedMs', 'p50', 'elapsed'),
      cpuMs: metricPair(off, on, 'cpuMs', 'p50', 'CPU'),
      heapUsedDeltaBytes: metricPair(off, on, 'heapUsedDeltaBytes', 'p50', 'heap'),
      actionCount: metricPair(off, on, 'actionCount', 'mean', 'actions'),
      fusekiRequestCount: metricPair(off, on, 'fusekiRequestCount', 'mean', 'Fuseki')
    };
    cases[count] = Object.fromEntries(
      Object.entries(metrics).map(([name, [baseline, enabled]]) => [
        name,
        {
          control: baseline,
          attributed: enabled,
          deltaPercent: deltaPercent(enabled!, baseline!)
        }
      ])
    ) as Record<MetricField, MetricComparison>;
  }

  const n1000 = cases[1000]!;
  // A zero control with a non-zero attributed value has no percentage: treat it as a failure, not as 0%.
  for (const metric of ['elapsedMs', 'cpuMs', 'actionCount', 'fusekiRequestCount'] as const) {
    if (n1000[metric].deltaPercent === null) {
      failures.push(
        `N=1000 ${metric} control is 0 while attribution is ${n1000[metric].attributed}; drift is undefined`
      );
      n1000[metric].deltaPercent = Number.POSITIVE_INFINITY;
    }
  }
  // The loop above replaced every null drift of these four metrics.
  if (Math.abs(n1000.elapsedMs.deltaPercent!) > MAX_N1000_ELAPSED_DRIFT_PERCENT) {
    failures.push(
      `N=1000 attribution elapsed p50 drift ${n1000.elapsedMs.deltaPercent!.toFixed(1)}% exceeds ±${MAX_N1000_ELAPSED_DRIFT_PERCENT}%`
    );
  }
  if (Math.abs(n1000.cpuMs.deltaPercent!) > MAX_N1000_CPU_DRIFT_PERCENT) {
    failures.push(
      `N=1000 attribution CPU p50 drift ${n1000.cpuMs.deltaPercent!.toFixed(1)}% exceeds ±${MAX_N1000_CPU_DRIFT_PERCENT}%`
    );
  }
  if (Math.abs(n1000.actionCount.deltaPercent!) > 0.01 || Math.abs(n1000.fusekiRequestCount.deltaPercent!) > 0.01) {
    failures.push('N=1000 attribution changed action/Fuseki request counts; instrumentation is not observational');
  }

  return {
    version: 1,
    phase: 'APDM-P11-A',
    generatedAt: new Date().toISOString(),
    statistics: {
      elapsedMs: 'p50',
      cpuMs: 'p50',
      heapUsedDeltaBytes: 'p50',
      actionCount: 'mean',
      fusekiRequestCount: 'mean'
    },
    limits: {
      maxAbsN1000ElapsedDriftPercent: MAX_N1000_ELAPSED_DRIFT_PERCENT,
      maxAbsN1000CpuDriftPercent: MAX_N1000_CPU_DRIFT_PERCENT
    },
    cases,
    gate: { passed: failures.length === 0, failures }
  };
}

function render(result: ReturnType<typeof compare>) {
  const lines = [
    '# APDM Phase 11 attribution overhead',
    '',
    `Observational-overhead gate: **${result.gate.passed ? 'PASS' : 'FAIL'}**`,
    '',
    '> Elapsed and CPU use p50. Large apparent speedups are rejected as drift just like slowdowns; instrumentation cannot legitimately make the measured delivery path materially faster.',
    '',
    '| N | elapsed p50 Δ | CPU p50 Δ | actions mean Δ | Fuseki mean Δ |',
    '|---:|---:|---:|---:|---:|'
  ];
  for (const count of COUNTS) {
    const item = result.cases[count]!;
    const pct = (value: number | null, digits: number) =>
      Number.isFinite(value) ? `${value!.toFixed(digits)}%` : 'n/a';
    lines.push(
      `| ${count} | ${pct(item.elapsedMs.deltaPercent, 1)} | ${pct(item.cpuMs.deltaPercent, 1)} | ${pct(item.actionCount.deltaPercent, 2)} | ${pct(item.fusekiRequestCount.deltaPercent, 2)} |`
    );
  }
  if (result.gate.failures.length)
    lines.push('', '## Failures', '', ...result.gate.failures.map(value => `- ${value}`));
  return `${lines.join('\n')}\n`;
}

function main(argv = process.argv.slice(2)) {
  if (argv.length !== 4)
    throw new Error('Usage: apdm-phase11-overhead-compare.ts CONTROL ATTRIBUTED OUTPUT_JSON OUTPUT_MD');
  const [controlPath, attributedPath, outputJson, outputMd] = argv.map(value => path.resolve(value));
  const result = compare(load(controlPath), load(attributedPath));
  fs.writeFileSync(outputJson, `${JSON.stringify(result, null, 2)}\n`, 'utf8');
  fs.writeFileSync(outputMd, render(result), 'utf8');
  if (!result.gate.passed) process.exitCode = 2;
}

if (require.main === module) main();
module.exports = {
  COUNTS,
  MAX_N1000_CPU_DRIFT_PERCENT,
  MAX_N1000_ELAPSED_DRIFT_PERCENT,
  compare,
  deltaPercent,
  metricPair,
  render
};
