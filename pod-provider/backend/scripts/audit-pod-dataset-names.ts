#!/usr/bin/env node
/**
 * Lists the store's datasets whose names Oxigraph would refuse (see utils/pod-dataset-name.mts), so they can be
 * renamed before a move from Fuseki. Read-only: it only calls GET $/datasets.
 *
 * Usage: STORE_URL=http://127.0.0.1:3030/ STORE_USER=admin STORE_PASSWORD=... node scripts/audit-pod-dataset-names.ts [--json]
 * Exit code: 0 when every name is valid, 1 when some are not, 2 when the store could not be read.
 */
const { podDatasetNameProblem } = require('../utils/pod-dataset-name.mts');

// Fuseki and Oxigraph both answer GET $/datasets with { datasets: [{ "ds.name": "/<name>", ... }] }
type DatasetList = { datasets?: { 'ds.name'?: string }[] } | null | undefined;

const datasetNames = (body: DatasetList): string[] =>
  (body?.datasets || []).map(d => String(d['ds.name'] || '').replace(/^\//, '')).filter(Boolean);

const audit = (names: string[]) => {
  const invalid: { name: string; problem: string }[] = [];
  const legacySecure: string[] = [];
  for (const name of names) {
    const problem = podDatasetNameProblem(name);
    if (problem) invalid.push({ name, problem });
    // SemApps "secure" datasets kept WebACL and mirror data in <name>Acl / <name>Mirror datasets; ours keep them
    // as named graphs in the Pod's own dataset, so such datasets are leftovers to check, not Pods to move
    else if (/(Acl|Mirror)$/.test(name) && names.includes(name.replace(/(Acl|Mirror)$/, ''))) legacySecure.push(name);
  }
  return { total: names.length, invalid, legacySecure };
};

const main = async () => {
  const url = process.env.STORE_URL || 'http://127.0.0.1:3030/';
  const auth = `Basic ${Buffer.from(`${process.env.STORE_USER || 'admin'}:${process.env.STORE_PASSWORD || ''}`).toString('base64')}`;
  let body: DatasetList;
  try {
    const response = await fetch(new URL('$/datasets', url), {
      headers: { Authorization: auth, Accept: 'application/json' },
      signal: AbortSignal.timeout(10000)
    });
    if (!response.ok) throw new Error(`${response.status} ${response.statusText}`);
    body = (await response.json()) as DatasetList;
  } catch (error) {
    console.error(`Could not list the store's datasets: ${(error as Error).message}`);
    process.exit(2);
  }
  const result = audit(datasetNames(body));
  if (process.argv.includes('--json')) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(`${result.total} datasets, ${result.invalid.length} with a name Oxigraph refuses`);
    for (const { name, problem } of result.invalid) console.log(`  ${name}: ${problem}`);
    if (result.legacySecure.length) {
      console.log(
        `${result.legacySecure.length} look like old SemApps Acl/Mirror datasets (not Pods): ${result.legacySecure.join(', ')}`
      );
    }
  }
  process.exit(result.invalid.length ? 1 : 0);
};

if (require.main === module) main();

module.exports = { audit, datasetNames };
