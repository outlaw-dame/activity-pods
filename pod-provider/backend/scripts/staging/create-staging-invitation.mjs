#!/usr/bin/env node
/*
 * Create an invitation on an invitation-only hosted-staging provider from the operator's shell: the first one,
 * before any provider account exists to open Provider -> Invitations in the dashboard (for example right after a
 * staging wipe). Later invitations are created in the dashboard.
 *
 *   node scripts/staging/create-staging-invitation.mjs [--max-uses <1..1000>] [--expires-at <ISO 8601>] [--note <text>]
 *
 * Without --max-uses the invitation admits one account. Run it where the provider's environment is (for example
 * `railway run` on the pod-backend service), with the provider running: it joins the provider's cluster
 * (scripts/staging/provider-cluster.mjs) and calls user-settings-api.createInvitationForOperator, which refuses
 * unless the provider is the verified hosted-staging provider and the call is a top-level operator call.
 *
 * The invitation code is printed once, on stdout, for the operator to hand to the person; nothing else stores or
 * logs it. Treat it like a password. Exit status: 0 on success, 2 on a usage error, a refusal or no connection.
 */
import { pathToFileURL } from 'node:url';
import { callProviderAction } from './provider-cluster.mjs';

export function parseArguments(argv) {
  const usage = 'Usage: create-staging-invitation.mjs [--max-uses <1..1000>] [--expires-at <ISO 8601>] [--note <text>]';
  const params = {};
  for (let i = 0; i < argv.length; i += 2) {
    const [name, value] = [argv[i], argv[i + 1]];
    if (value === undefined) throw new Error(usage);
    if (name === '--max-uses' && params.maxUses === undefined) {
      const n = Number(value);
      if (!/^[0-9]+$/.test(value) || !Number.isInteger(n) || n < 1 || n > 1000) throw new Error(usage);
      params.maxUses = n;
    } else if (name === '--expires-at' && params.expiresAt === undefined) {
      if (!Number.isFinite(Date.parse(value))) throw new Error(usage);
      params.expiresAt = new Date(value).toISOString();
    } else if (name === '--note' && params.note === undefined) {
      params.note = value.slice(0, 500);
    } else {
      throw new Error(usage);
    }
  }
  return params;
}

export async function main(argv = process.argv.slice(2), {
  call = params => callProviderAction({ service: 'user-settings-api', action: 'createInvitationForOperator', params }),
  out = process.stdout,
  err = process.stderr
} = {}) {
  let params;
  try {
    params = parseArguments(argv);
  } catch (error) {
    err.write(`${error.message}\n`);
    return 2;
  }
  let answer;
  try {
    answer = await call(params);
  } catch (error) {
    err.write(`Invitation refused or provider unreachable: ${error?.type || error?.code || error?.message || 'unknown error'}\n`);
    return 2;
  }
  const invitation = answer?.data;
  if (typeof invitation?.token !== 'string') {
    err.write('The provider answered without an invitation\n');
    return 2;
  }
  // The code goes alone on stdout. Everything else goes to stderr and says plainly which line is the code: the
  // invitation's id looks like a code too, and pasting it into the signup form is refused as an unknown code.
  err.write(`\nInvitation code (${invitation.token.length} characters). Paste this line into the signup form:\n\n`);
  out.write(`${invitation.token}\n`);
  err.write(`\nIt admits ${invitation.maxUses} account(s)${invitation.expiresAt ? ` until ${invitation.expiresAt}` : ''}.` +
    ` To revoke it, use Provider -> Invitations (its id there is ${invitation.id}, which is not the code).\n`);
  return 0;
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) {
  main().then(code => process.exit(code), () => process.exit(2));
}
