#!/usr/bin/env node
'use strict';

/*
 * Operator tool for the hosted staging signup mode. Runs only on the
 * operator's own machine: never in CI, on Railway, or inside the provider.
 *
 *   keygen  Prints a new Ed25519 private key (PKCS#8 PEM) to stdout and the
 *           public key (base64 SPKI DER) plus its fingerprint to stderr.
 *           Encrypt the private key immediately, for example:
 *             node sign-staging-authorization.cjs keygen | age -p -o staging-signer.age
 *
 *   sign    Reads the PKCS#8 PEM private key from stdin and prints a signed
 *           authorization to stdout, for example:
 *             age -d staging-signer.age | node sign-staging-authorization.cjs sign \
 *               --project <railway project id> --environment <railway environment id> \
 *               --provider https://... --frontend https://... --callback https://... \
 *               --plc https://... --pg-host postgres.railway.internal --pg-database paper \
 *               --fuseki http://fuseki.railway.internal:3030 \
 *               --days 7 > authorization.json
 *
 *   For provider PostgreSQL access, include --pg-ca-sha256 <CA DER digest>.
 *   Without it, sign creates a legacy policy-only document; database TLS
 *   admission refuses. Mount the matching CA separately as an owner-only
 *   file, PAPER_PROVIDER_POSTGRES_CA_FILE.
 *
 *   sign-helper uses the same required arguments as sign, plus:
 *     --role coordinator|issuer|dataset-admin --service <Railway service UUID>
 *     --private-domain <service>.railway.internal
 *     --pg-ca-sha256 <lowercase SHA-256 of CA certificate DER>
 *     --claim-key-sha256 <lowercase SHA-256 of issuer public SPKI DER>
 *   For network-capable coordinator/issuer V2, also supply both domains,
 *   both leaf DER SHA-256 fingerprints, and the transport CA DER SHA-256:
 *     --coordinator-domain --issuer-domain --coordinator-cert-sha256
 *     --issuer-cert-sha256 --transport-ca-sha256 (each takes one value).
 *   For dataset-admin V3, use --fuseki https://<service>.railway.internal:<port>
 *   and --fuseki-ca-sha256 plus --fuseki-cert-sha256. Mount the matching CA
 *   PEM owner-only at PAPER_HELPER_TRANSPORT_FILE in that service. This
 *   authorizes storage identity only, not a listener or signup activation.
 *   Sign separately for each helper service. Never reuse a provider document.
 *
 * The private key never touches disk unencrypted when used this way. The
 * output contains no secret; it is still mounted owner-only (0600) because
 * the provider refuses group- or world-readable files.
 */

const crypto = require('node:crypto');
const { stagingKeyFingerprint, verifyHostedStagingAuthorization, verifyHostedHelperAuthorization } = require('../utils/paper-release-mode');

function fail(message) {
  process.stderr.write(message + '\n');
  process.exit(2);
}

function args(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 2) {
    const name = argv[i];
    if (!name?.startsWith('--') || argv[i + 1] === undefined || out[name.slice(2)] !== undefined) {
      fail('Invalid arguments');
    }
    out[name.slice(2)] = argv[i + 1];
  }
  return out;
}

function readStdin() {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    process.stdin.on('data', chunk => {
      size += chunk.length;
      if (size > 16384) reject(new Error('Input too large'));
      else chunks.push(chunk);
    });
    process.stdin.on('end', () => resolve(Buffer.concat(chunks)));
    process.stdin.on('error', reject);
  });
}

async function main() {
  const [command, ...rest] = process.argv.slice(2);
  if (command === 'keygen') {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
    const spki = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    process.stdout.write(privateKey.export({ type: 'pkcs8', format: 'pem' }));
    process.stderr.write(`public key (SPKI, base64): ${spki}\nfingerprint: ${stagingKeyFingerprint(spki)}\n`);
    return;
  }
  if (!['sign', 'sign-helper'].includes(command)) fail('Usage: sign-staging-authorization.cjs keygen | sign | sign-helper --project ... (see header)');
  const helper = command === 'sign-helper';

  const a = args(rest);
  const required = ['project', 'environment', 'provider', 'frontend', 'callback', 'plc', 'pg-host', 'pg-database', 'fuseki'];
  if (helper) required.push('role', 'service', 'private-domain', 'pg-ca-sha256', 'claim-key-sha256');
  const transportArgs = ['coordinator-domain', 'issuer-domain', 'coordinator-cert-sha256',
    'issuer-cert-sha256', 'transport-ca-sha256'];
  const network = helper && transportArgs.some(name => a[name] !== undefined);
  if (network) required.push(...transportArgs);
  const storageArgs = ['fuseki-ca-sha256', 'fuseki-cert-sha256'];
  const storage = helper && storageArgs.some(name => a[name] !== undefined);
  if (storage) required.push(...storageArgs);
  if (network && storage) fail('Cannot mix helper network and storage authorization versions');
  const allowed = [...required, 'days', ...(!helper ? ['pg-ca-sha256'] : [])];
  if (required.some(name => a[name] === undefined) || Object.keys(a).some(name => !allowed.includes(name))) {
    fail('Missing or unknown argument');
  }
  const days = a.days === undefined ? 7 : Number(a.days);
  if (!Number.isInteger(days) || days < 1 || days > 7) fail('--days must be an integer from 1 to 7');

  let privateKey;
  try {
    privateKey = crypto.createPrivateKey(await readStdin());
  } catch { fail('Could not read a private key from stdin'); }
  if (privateKey.asymmetricKeyType !== 'ed25519') fail('Signing key must be Ed25519');

  const notBefore = Math.floor(Date.now() / 1000);
  const payload = {
    v: storage ? 3 : (network || (!helper && a['pg-ca-sha256'] !== undefined) ? 2 : 1),
    mode: helper ? 'hosted-staging-helper' : 'hosted-staging',
    railwayProjectId: a.project,
    railwayEnvironmentId: a.environment,
    origins: { provider: a.provider, frontend: a.frontend, callback: a.callback, plc: a.plc },
    postgres: { host: a['pg-host'], database: a['pg-database'] },
    fuseki: a.fuseki,
    notBefore,
    expiresAt: notBefore + days * 24 * 60 * 60,
    ...(helper ? { role: a.role, railwayServiceId: a.service, privateDomain: a['private-domain'],
      postgresCaSha256: a['pg-ca-sha256'], claimIssuerKeySha256: a['claim-key-sha256'] } :
      (a['pg-ca-sha256'] !== undefined ? { postgresCaSha256: a['pg-ca-sha256'] } : {})),
    ...(network ? { transport: {
      coordinatorDomain: a['coordinator-domain'], issuerDomain: a['issuer-domain'],
      coordinatorCertSha256: a['coordinator-cert-sha256'], issuerCertSha256: a['issuer-cert-sha256'],
      caSha256: a['transport-ca-sha256']
    } } : {}),
    ...(storage ? { fusekiTls: {
      caSha256: a['fuseki-ca-sha256'], certSha256: a['fuseki-cert-sha256']
    } } : {})
  };
  const payloadBytes = Buffer.from(JSON.stringify(payload), 'utf8');
  const envelope = JSON.stringify({
    payload: payloadBytes.toString('base64url'),
    signature: crypto.sign(null, payloadBytes, privateKey).toString('base64url')
  });

  // Self-check against the same verifier the provider runs, with the
  // signer's own public key and an environment matching the payload.
  const spki = crypto.createPublicKey(privateKey).export({ type: 'spki', format: 'der' }).toString('base64');
  try {
    if (helper) {
      verifyHostedHelperAuthorization(envelope, a.role, {
        trustedKeys: [spki],
        env: {
          NODE_ENV: 'production', PAPER_RELEASE_MODE: 'hosted-staging-helper',
          RAILWAY_PROJECT_ID: a.project, RAILWAY_ENVIRONMENT_ID: a.environment,
          RAILWAY_SERVICE_ID: a.service, RAILWAY_PRIVATE_DOMAIN: a['private-domain']
        }
      });
    } else {
      verifyHostedStagingAuthorization(envelope, {
        trustedKeys: [spki],
        env: {
          NODE_ENV: 'production', PAPER_RELEASE_MODE: 'hosted-staging',
          RAILWAY_PROJECT_ID: a.project, RAILWAY_ENVIRONMENT_ID: a.environment,
          SEMAPPS_HOME_URL: a.provider + '/', SEMAPPS_FRONTEND_URL: a.frontend + '/',
          APODS_ATPROTO_PLC_DIRECTORY_URL: a.plc
        }
      });
    }
  } catch { fail('The authorization would be refused; check role, origins, IDs, database and public-key fingerprints'); }

  process.stdout.write(envelope + '\n');
  process.stderr.write(`signed by ${stagingKeyFingerprint(spki)}; expires ${new Date(payload.expiresAt * 1000).toISOString()}\n`);
}

main().catch(() => fail('Signing failed'));
