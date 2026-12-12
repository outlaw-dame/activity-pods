/** Literal hosted issuer entrypoint. No role selector or fixture fallback. */
import {openHostedDatasetClaimIssuerServer} from './account-reservation-authority.mjs';
import {runHostedHelper} from './hosted-helper-runtime.mjs';
if(process.argv.length!==2){process.stderr.write('Hosted helper arguments refused\n');process.exitCode=1;}
else await runHostedHelper(openHostedDatasetClaimIssuerServer);
