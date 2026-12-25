// Prints a Markdown summary of scale-bench.mjs or compat-migrate.mjs JSON results (for the workflow step summary).
// Usage: node summarize.mjs result.json [...]
import { readFile } from 'node:fs/promises';

const cell = v => (v === null || v === undefined ? '' : typeof v === 'object' ? JSON.stringify(v) : String(v));
for (const file of process.argv.slice(2)) {
  let r;
  try {
    r = JSON.parse(await readFile(file, 'utf8'));
  } catch (e) {
    console.log(`### ${file}\n\nNo result (${e.message})\n`);
    continue;
  }
  if (r.phases) {
    console.log(
      `### ${r.kind}: ${r.datasets} Pods x ${r.resources} resources (loaded ${r.podsLoaded}, start ${r.startMiB} MiB)\n`
    );
    const cols = [
      'phase',
      'seconds',
      'ops',
      'failures',
      'opsPerSecond',
      'p50ms',
      'p95ms',
      'p99ms',
      'peakMiB',
      'endMiB',
      'diskMiB',
      'container',
      'stoppedBecause'
    ];
    console.log(`| ${cols.join(' | ')} |\n| ${cols.map(() => '---').join(' | ')} |`);
    for (const p of r.phases) console.log(`| ${cols.map(c => cell(p[c])).join(' | ')} |`);
    if (r.errors.length)
      console.log(
        `\nFirst errors:\n\n${r.errors
          .slice(0, 5)
          .map(e => `- \`${e}\``)
          .join('\n')}`
      );
    console.log('');
  } else if (r.summary) {
    console.log(`### Migration rehearsal and query compatibility (${r.pods} Pods)\n`);
    console.log(
      `- Migration identical: ${r.summary.migrationIdentical}; after updates: ${r.summary.datasetsIdenticalAfterUpdates}`
    );
    console.log(
      `- Migration per Pod: export ${r.migration.exportMsPerPod} ms, import ${r.migration.importMsPerPod} ms, ${r.migration.nquadsBytesPerPod} bytes of N-Quads`
    );
    console.log(
      `- Query shapes: ${r.summary.queryShapes}, differing: ${r.summary.queryShapesDiffering.join(', ') || 'none'}\n`
    );
    console.log('| query | same | different | rows | Fuseki ms | Oxigraph ms |\n| --- | --- | --- | --- | --- | --- |');
    for (const [k, v] of Object.entries(r.queries))
      console.log(`| ${k} | ${v.same} | ${v.different} | ${cell(v.rows)} | ${v.fusekiMs} | ${v.oxigraphMs} |`);
    console.log(`\nUpdates: ${cell(r.updates)}\n\nJSON-LD shape: ${cell(r.jsonldShape)}\n`);
    if (r.mismatches.length)
      console.log(
        `Mismatches (first 10):\n\n\`\`\`\n${JSON.stringify(r.mismatches.slice(0, 10), null, 1).slice(0, 6000)}\n\`\`\`\n`
      );
  }
}
