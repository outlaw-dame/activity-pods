#!/usr/bin/env node
/*
 * Retire every did:plc a hosted-staging provider hosts, before its data is wiped.
 *
 * Operator tool. Run it where the staging provider's environment is (for example `railway run` or a shell in the
 * provider's Railway service), with the provider running:
 *
 *   node scripts/staging/retire-staging-dids.mjs            dry run: lists what would be retired (the default)
 *   node scripts/staging/retire-staging-dids.mjs --confirm  submits a PLC tombstone for each of them
 *
 * It joins the provider's Moleculer cluster as its own node (SEMAPPS_REDIS_TRANSPORTER_URL, and
 * SEMAPPS_MOLECULER_NAMESPACE when the provider sets one) and calls atproto-staging-did-retirement.run there. That
 * action refuses unless the provider is the verified hosted-staging provider, and the signer signs a tombstone only
 * for it: { type: 'plc_tombstone', prev: <latest operation CID> }, with the provider's own rotation key, submitted to
 * the provider's PLC directory (on hosted staging, https://plc.directory) and read back by the PLC submitter. A DID
 * whose latest operation the provider key can no longer sign (a key of the user's moved it) is skipped and listed.
 * A tombstone cannot be undone once the directory accepts it: the DID stops resolving for good.
 *
 * The report (JSON on stdout) holds DIDs, account WebIDs and operation CIDs only, never a key or a signature.
 * Exit status: 0 when nothing failed, 1 when a DID failed or is still pending, 2 on a usage or connection error.
 */
import { pathToFileURL } from 'node:url';
import { callProviderAction } from './provider-cluster.mjs';

export const RETIREMENT_ACTION = 'atproto-staging-did-retirement.run';

/** --confirm is the only argument; without it the run is a dry run. */
export function parseArguments(argv) {
  const known = new Set(['--confirm']);
  const unknown = argv.filter(arg => !known.has(arg));
  if (unknown.length > 0) throw new Error('Usage: retire-staging-dids.mjs [--confirm]');
  return { confirm: argv.includes('--confirm') };
}

/** Calls the provider's retirement action through a broker that joins its cluster. */
export function callProviderRetirement({ confirm, env = process.env }) {
  return callProviderAction({ service: 'atproto-staging-did-retirement', action: 'run', params: { confirm }, env });
}

export async function main(argv = process.argv.slice(2), { callRetirement = callProviderRetirement, out = process.stdout,
  err = process.stderr } = {}) {
  let options;
  try {
    options = parseArguments(argv);
  } catch (error) {
    err.write(`${error.message}\n`);
    return 2;
  }
  let report;
  try {
    report = await callRetirement({ confirm: options.confirm });
  } catch (error) {
    // The provider's refusal (not hosted staging, not an operator call) or a connection failure.
    err.write(`Retirement refused or unreachable: ${error?.type || error?.code || error?.message || 'unknown error'}\n`);
    return 2;
  }
  out.write(`${JSON.stringify(report, null, 2)}\n`);
  if (report?.dryRun) {
    err.write(`Dry run: ${report.retirable?.length ?? 0} DID(s) would be retired at ${report.directory}; ` +
      `${report.skipped?.length ?? 0} skipped. Run again with --confirm to retire them.\n`);
    return report.failed?.length ? 1 : 0;
  }
  return report?.failed?.length || report?.pending?.length ? 1 : 0;
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) {
  main().then(code => process.exit(code), () => process.exit(2));
}
