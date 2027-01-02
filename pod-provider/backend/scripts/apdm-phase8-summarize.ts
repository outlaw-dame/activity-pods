'use strict';

const fs: typeof import('fs') = require('fs');
const path: typeof import('path') = require('path');

type Counts = Record<string, unknown>;
/** One APDM Phase 8 instrumentation record, as the backend writes it to the JSONL output. */
interface MeasurementRecord {
  phase?: string;
  recipientCount?: unknown;
  errors?: unknown;
  elapsedMs?: unknown;
  cpuUserMs?: unknown;
  cpuSystemMs?: unknown;
  heapUsedDelta?: unknown;
  actionCount?: unknown;
  actionCounts?: Counts;
  categoryCounts?: Counts;
  fuseki?: { requestCount?: unknown; [field: string]: Counts | unknown };
  [field: string]: unknown;
}
type CountField = 'actionCounts' | 'categoryCounts';
type FusekiCountField = 'pathCounts' | 'methodCounts' | 'statusCounts' | 'requestKeyCounts';
interface Point {
  x: number;
  y: number;
}

const REQUIRED_RECIPIENT_COUNTS = [1, 10, 100, 200, 1000];
const MIN_MEASURED_SAMPLES = 3;

function parseJsonLines(source: string): MeasurementRecord[] {
  return source
    .split(/\r?\n/u)
    .map(line => line.trim())
    .filter(Boolean)
    .map((line, index) => {
      try {
        return JSON.parse(line);
      } catch (error) {
        throw new Error(`Invalid JSONL record at line ${index + 1}: ${(error as Error).message}`);
      }
    });
}

function percentile(values: number[], fraction: number) {
  if (values.length === 0) return undefined;
  const sorted = [...values].sort((a, b) => a - b);
  const index = Math.min(sorted.length - 1, Math.max(0, Math.ceil(sorted.length * fraction) - 1));
  return sorted[index];
}

function mean(values: number[]) {
  if (values.length === 0) return undefined;
  return values.reduce((sum, value) => sum + value, 0) / values.length;
}

function aggregateCounts(records: MeasurementRecord[], field: CountField): Record<string, number> {
  const result = Object.create(null);
  for (const record of records) {
    const values = record[field] || {};
    for (const [key, value] of Object.entries(values)) result[key] = (result[key] || 0) + Number(value || 0);
  }
  return result;
}

function aggregateNestedCounts(
  records: MeasurementRecord[],
  parentField: 'fuseki',
  field: FusekiCountField
): Record<string, number> {
  const result = Object.create(null);
  for (const record of records) {
    const values = (record[parentField]?.[field] as Counts | undefined) || {};
    for (const [key, value] of Object.entries(values)) result[key] = (result[key] || 0) + Number(value || 0);
  }
  return result;
}

function isNonnegativeFinite(value: unknown) {
  const number = Number(value);
  return Number.isFinite(number) && number >= 0;
}

function isSuccessfulRecord(record: MeasurementRecord | null | undefined) {
  if (!record || !Array.isArray(record.errors) || record.errors.length !== 0) return false;
  if (
    !isNonnegativeFinite(record.elapsedMs) ||
    !isNonnegativeFinite(record.cpuUserMs) ||
    !isNonnegativeFinite(record.cpuSystemMs)
  )
    return false;
  if (!Number.isFinite(Number(record.heapUsedDelta))) return false;
  if (!Number.isInteger(Number(record.actionCount)) || Number(record.actionCount) < 0) return false;
  if (!Number.isInteger(Number(record.fuseki?.requestCount)) || Number(record.fuseki?.requestCount) < 0) return false;
  return true;
}

function summarizeRecipientCase(records: MeasurementRecord[]) {
  const successfulRecords = records.filter(isSuccessfulRecord);
  const elapsed = successfulRecords.map(record => Number(record.elapsedMs));
  const cpu = successfulRecords.map(record => Number(record.cpuUserMs) + Number(record.cpuSystemMs));
  const heapDelta = successfulRecords.map(record => Number(record.heapUsedDelta));
  const actionCounts = successfulRecords.map(record => Number(record.actionCount));
  const fusekiCounts = successfulRecords.map(record => Number(record.fuseki!.requestCount));

  return {
    samples: records.length,
    successfulSamples: successfulRecords.length,
    failedSamples: records.length - successfulRecords.length,
    elapsedMs: {
      mean: mean(elapsed),
      p50: percentile(elapsed, 0.5),
      p95: percentile(elapsed, 0.95),
      p99: percentile(elapsed, 0.99)
    },
    cpuMs: { mean: mean(cpu), p50: percentile(cpu, 0.5), p95: percentile(cpu, 0.95) },
    heapUsedDeltaBytes: { mean: mean(heapDelta), p50: percentile(heapDelta, 0.5), p95: percentile(heapDelta, 0.95) },
    actionCount: { mean: mean(actionCounts), p50: percentile(actionCounts, 0.5), p95: percentile(actionCounts, 0.95) },
    fusekiRequestCount: {
      mean: mean(fusekiCounts),
      p50: percentile(fusekiCounts, 0.5),
      p95: percentile(fusekiCounts, 0.95)
    },
    actionCounts: aggregateCounts(successfulRecords, 'actionCounts'),
    categoryCounts: aggregateCounts(successfulRecords, 'categoryCounts'),
    fusekiPathCounts: aggregateNestedCounts(successfulRecords, 'fuseki', 'pathCounts'),
    fusekiMethodCounts: aggregateNestedCounts(successfulRecords, 'fuseki', 'methodCounts'),
    fusekiStatusCounts: aggregateNestedCounts(successfulRecords, 'fuseki', 'statusCounts'),
    fusekiRequestKeyCounts: aggregateNestedCounts(successfulRecords, 'fuseki', 'requestKeyCounts'),
    errorSamples: records.length - successfulRecords.length
  };
}

function linearFit(points: Point[]) {
  if (points.length < 2) return undefined;
  const n = points.length;
  const sumX = points.reduce((sum, point) => sum + point.x, 0);
  const sumY = points.reduce((sum, point) => sum + point.y, 0);
  const sumXY = points.reduce((sum, point) => sum + point.x * point.y, 0);
  const sumXX = points.reduce((sum, point) => sum + point.x * point.x, 0);
  const denominator = n * sumXX - sumX * sumX;
  if (denominator === 0) return undefined;
  const slope = (n * sumXY - sumX * sumY) / denominator;
  const intercept = (sumY - slope * sumX) / n;
  return { slope, intercept };
}

function summarize(
  records: (MeasurementRecord | null | undefined)[],
  requiredRecipientCounts = REQUIRED_RECIPIENT_COUNTS
) {
  const phaseRecords = records.filter(record => record && record.phase === 'APDM-P8-A') as MeasurementRecord[];
  const byCount = new Map<number, MeasurementRecord[]>();
  for (const record of phaseRecords) {
    const count = Number(record.recipientCount);
    if (!Number.isInteger(count) || count <= 0) continue;
    if (!byCount.has(count)) byCount.set(count, []);
    byCount.get(count)!.push(record);
  }

  const cases: Record<number, ReturnType<typeof summarizeRecipientCase>> = {};
  for (const count of [...byCount.keys()].sort((a, b) => a - b))
    cases[count] = summarizeRecipientCase(byCount.get(count)!);

  const missingRecipientCounts = requiredRecipientCounts.filter(count => {
    const caseRecords = byCount.get(count) || [];
    return caseRecords.filter(isSuccessfulRecord).length < MIN_MEASURED_SAMPLES;
  });

  const usableEntries = [...byCount.entries()]
    .map(([count, caseRecords]): [number, MeasurementRecord[]] => [count, caseRecords.filter(isSuccessfulRecord)])
    .filter(
      ([count, caseRecords]) => requiredRecipientCounts.includes(count) && caseRecords.length >= MIN_MEASURED_SAMPLES
    );

  const actionFitPoints = usableEntries
    .map(([count, caseRecords]) => ({
      x: count,
      y: mean(caseRecords.map(record => Number(record.actionCount)))
    }))
    .filter((point): point is Point => Number.isFinite(point.y));

  const fusekiFitPoints = usableEntries
    .map(([count, caseRecords]) => ({
      x: count,
      y: mean(caseRecords.map(record => Number(record.fuseki!.requestCount)))
    }))
    .filter((point): point is Point => Number.isFinite(point.y));

  return {
    phase: 'APDM-P8-A',
    generatedAt: new Date().toISOString(),
    requiredRecipientCounts,
    minimumMeasuredSamples: MIN_MEASURED_SAMPLES,
    missingRecipientCounts,
    complete: missingRecipientCounts.length === 0,
    cases,
    measuredModels: {
      nestedMoleculerActions: linearFit(actionFitPoints),
      fusekiHttpRequests: linearFit(fusekiFitPoints)
    },
    historicalTopLevelModel: {
      expression: '6N + O(1)',
      status: missingRecipientCounts.length === 0 ? 'ready-for-reconciliation' : 'insufficient-measurements'
    }
  };
}

function main(argv = process.argv.slice(2)) {
  const inputPath = path.resolve(argv[0] || 'apdm-phase8-tier1.jsonl');
  const outputPath = argv[1] ? path.resolve(argv[1]) : undefined;
  const source = fs.readFileSync(inputPath, 'utf8');
  const summary = summarize(parseJsonLines(source));
  const rendered = `${JSON.stringify(summary, null, 2)}\n`;
  if (outputPath) {
    fs.mkdirSync(path.dirname(outputPath), { recursive: true });
    fs.writeFileSync(outputPath, rendered, 'utf8');
  } else process.stdout.write(rendered);

  if (!summary.complete) {
    process.stderr.write(
      `[APDM-P8] Recipient cases below ${MIN_MEASURED_SAMPLES} valid successful samples: ${summary.missingRecipientCounts.join(', ')}\n`
    );
    process.exitCode = 2;
  }
}

if (require.main === module) main();

module.exports = {
  MIN_MEASURED_SAMPLES,
  REQUIRED_RECIPIENT_COUNTS,
  aggregateCounts,
  aggregateNestedCounts,
  isSuccessfulRecord,
  linearFit,
  mean,
  parseJsonLines,
  percentile,
  summarize,
  summarizeRecipientCase
};
