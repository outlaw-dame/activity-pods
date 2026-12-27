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
 *           authorization for the ordinary provider to stdout, for example:
 *             age -d staging-signer.age | node sign-staging-authorization.cjs sign \
 *               --project <railway project id> --environment <railway environment id> \
 *               --provider https://... --frontend https://... --callback https://... \
 *               --handle-domain staging.example.org \
 *               --pg-host postgres.railway.internal --pg-database paper \
 *               --fuseki http://fuseki.railway.internal:3030 \
 *               --days 7 > authorization.json
 *
 *           The ordinary provider registers its did:plc identities in the
 *           public PLC directory: origins.plc is always https://plc.directory
 *           (--plc may be given, and must then be exactly that origin). Its
 *           handles live under --handle-domain, a subdomain of a domain the
 *           operator controls (at least three labels, no reserved TLD such as
 *           .test, not a Railway or Bluesky name). Set APODS_ATPROTO_HANDLE_DOMAIN
 *           to the same value and point wildcard DNS *.<handle domain> at the
 *           provider. Leave APODS_ATPROTO_PLC_DIRECTORY_URL unset or set it to
 *           https://plc.directory.
 *
 *   sign-candidate  The same arguments, but with --plc <Railway PLC origin> and
 *           no --handle-domain: a document for the non-activated candidate
 *           paths (isHostedStaging), which the ordinary provider refuses. It
 *           is also the provider base document for sign-peer.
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
 *   For dataset-reconciler V4, use --role dataset-reconciler with
 *   --app-scope --reservation-id --ticket-sha256 and optional --minutes 1..15.
 *   The legacy Fuseki origin is deployment context only; no storage access.
 *   Sign separately for each helper service. Never reuse a provider document.
 *   sign-peer --payload-file /absolute/peer.json --provider-base /absolute/provider.json
 *     --helper-base /absolute/helper.json reads the offline Ed25519 key from stdin.
 *     The unsigned payload contains only service IDs, domains, public-key/CA/leaf
 *     fingerprints, MAC digest, exact base-document digests and a validity interval.
 *     Both base files and the payload must be owner-only; the signer validates
 *     both independently before output. Never include actual channel secrets.
 *   sign-archive --payload-file /absolute/archive.json --reconciler-base /absolute/v4.json
 *     signs independently obtained exact receipt/event/version pins for one current
 *     reconciliation scope. No archive credentials or live archive calls.
 *
 * The private key never touches disk unencrypted when used this way. The
 * output contains no secret; it is still mounted owner-only (0600) because
 * the provider refuses group- or world-readable files.
 */

const crypto = require('node:crypto');
const { stagingKeyFingerprint, verifyHostedStagingAuthorization, verifyHostedStagingProviderAuthorization,
  verifyHostedHelperAuthorization, verifyHostedPeerAuthorization, verifyHostedArchiveAuthorization,
  readOwnerOnlyFile, HOSTED_STAGING_PLC_DIRECTORY } = require('../utils/paper-release-mode.mts');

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

async function signPeer(rest) {
  const a=args(rest);
  const names=['payload-file','provider-base','helper-base'];
  if(Object.keys(a).length!==names.length||names.some(k=>a[k]===undefined))fail('Missing or unknown peer argument');
  try{
    const payload=JSON.parse(readOwnerOnlyFile(a['payload-file']));
    const bases={provider:readOwnerOnlyFile(a['provider-base']),helper:readOwnerOnlyFile(a['helper-base'])};
    const key=crypto.createPrivateKey(await readStdin());
    if(key.asymmetricKeyType!=='ed25519')fail('Signing key must be Ed25519');
    const spki=crypto.createPublicKey(key).export({type:'spki',format:'der'}).toString('base64');
    const bytes=Buffer.from(JSON.stringify(payload));
    const envelope=JSON.stringify({payload:bytes.toString('base64url'),signature:crypto.sign(null,bytes,key).toString('base64url')});
    const options={trustedKeys:[spki]};
    const baseEnv={NODE_ENV:'production',RAILWAY_PROJECT_ID:payload.projectId,RAILWAY_ENVIRONMENT_ID:payload.environmentId};
    // The base documents are verified below. Their untrusted contents are
    // used only to construct the synthetic environment for this self-check.
    const providerPayload=JSON.parse(Buffer.from(JSON.parse(bases.provider).payload,'base64url').toString('utf8'));
    const providerEnv={...baseEnv,PAPER_RELEASE_MODE:'hosted-staging',
      RAILWAY_SERVICE_ID:payload.provider.serviceId,RAILWAY_PRIVATE_DOMAIN:payload.provider.domain,
      SEMAPPS_HOME_URL:providerPayload.origins.provider+'/',SEMAPPS_FRONTEND_URL:providerPayload.origins.frontend+'/',
      APODS_ATPROTO_PLC_DIRECTORY_URL:providerPayload.origins.plc};
    const helperEnv={...baseEnv,PAPER_RELEASE_MODE:'hosted-staging-helper',
      RAILWAY_SERVICE_ID:payload.helper.serviceId,RAILWAY_PRIVATE_DOMAIN:payload.helper.domain};
    const provider=verifyHostedStagingAuthorization(bases.provider,{...options,env:providerEnv});
    const helper=verifyHostedHelperAuthorization(bases.helper,payload.helper.role,{...options,env:helperEnv});
    for(const field of ['provider','frontend','callback','plc'])if(provider.origins[field]!==helper.origins[field])throw Error('Scope mismatch');
    for(const field of ['host','database'])if(provider.postgres[field]!==helper.postgres[field])throw Error('Database mismatch');
    if(provider.postgresCaSha256!==helper.postgresCaSha256)throw Error('CA mismatch');
    verifyHostedPeerAuthorization(envelope,bases.provider,payload.channel,'provider',{...options,env:providerEnv});
    verifyHostedPeerAuthorization(envelope,bases.helper,payload.channel,payload.helper.role,{...options,env:helperEnv});
    process.stdout.write(envelope+'\n');
    process.stderr.write('signed peer by '+stagingKeyFingerprint(spki)+'; expires '+new Date(payload.expiresAt*1000).toISOString()+'\n');
  }catch{fail('Peer authorization refused; check both base documents, identities, scope and public fingerprints');}
}

// The operator obtains the exact native event and retained-version pins
// outside the ordinary provider; this tool never creates or reads an archive.
async function signArchive(rest){
  const a=args(rest);
  if(Object.keys(a).length!==2||!a['payload-file']||!a['reconciler-base'])fail('Missing or unknown archive argument');
  try{
    const payload=JSON.parse(readOwnerOnlyFile(a['payload-file']));
    const base=readOwnerOnlyFile(a['reconciler-base']);
    const b=JSON.parse(Buffer.from(JSON.parse(base).payload,'base64url').toString('utf8'));
    const key=crypto.createPrivateKey(await readStdin());
    if(key.asymmetricKeyType!=='ed25519')fail('Signing key must be Ed25519');
    const spki=crypto.createPublicKey(key).export({type:'spki',format:'der'}).toString('base64');
    const bytes=Buffer.from(JSON.stringify(payload));
    const envelope=JSON.stringify({payload:bytes.toString('base64url'),signature:crypto.sign(null,bytes,key).toString('base64url')});
    const env={NODE_ENV:'production',PAPER_RELEASE_MODE:'hosted-staging-helper',
      RAILWAY_PROJECT_ID:b.railwayProjectId,RAILWAY_ENVIRONMENT_ID:b.railwayEnvironmentId,
      RAILWAY_SERVICE_ID:b.railwayServiceId,RAILWAY_PRIVATE_DOMAIN:b.privateDomain};
    const verified=verifyHostedArchiveAuthorization(envelope,base,{env,trustedKeys:[spki]});
    const {validatePortableS3Endpoint}=await import('../candidates/oauth-portable-s3-custody-readonly.mjs');
    const {provider,endpoint}=verified.archive;
    validatePortableS3Endpoint(provider,endpoint,provider==='custom-s3'?endpoint:null);
    process.stdout.write(envelope+'\n');
    process.stderr.write('signed archive observation by '+stagingKeyFingerprint(spki)+'\n');
  }catch{fail('Archive observation authorization refused');}
}

async function main() {
  const [command, ...rest] = process.argv.slice(2);
  if(command==='sign-peer')return signPeer(rest);
  if(command==='sign-archive')return signArchive(rest);
  if (command === 'keygen') {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
    const spki = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    process.stdout.write(privateKey.export({ type: 'pkcs8', format: 'pem' }));
    process.stderr.write(`public key (SPKI, base64): ${spki}\nfingerprint: ${stagingKeyFingerprint(spki)}\n`);
    return;
  }
  if (!['sign', 'sign-candidate', 'sign-helper'].includes(command)) {
    fail('Usage: sign-staging-authorization.cjs keygen | sign | sign-candidate | sign-helper | sign-peer | sign-archive (see header)');
  }
  const helper = command === 'sign-helper';
  // The ordinary provider: public PLC directory and a signed handle domain.
  const ordinaryProvider = command === 'sign';

  const a = args(rest);
  if (ordinaryProvider) {
    if (a.plc !== undefined && a.plc !== HOSTED_STAGING_PLC_DIRECTORY) {
      fail(`The provider's PLC directory is ${HOSTED_STAGING_PLC_DIRECTORY}; omit --plc or give exactly that origin`);
    }
    a.plc = HOSTED_STAGING_PLC_DIRECTORY;
  }
  const required = ['project', 'environment', 'provider', 'frontend', 'callback', 'plc', 'pg-host', 'pg-database', 'fuseki'];
  if (ordinaryProvider) required.push('handle-domain');
  if (helper) required.push('role', 'service', 'private-domain', 'pg-ca-sha256', 'claim-key-sha256');
  const transportArgs = ['coordinator-domain', 'issuer-domain', 'coordinator-cert-sha256',
    'issuer-cert-sha256', 'transport-ca-sha256'];
  const network = helper && transportArgs.some(name => a[name] !== undefined);
  if (network) required.push(...transportArgs);
  const storageArgs = ['fuseki-ca-sha256', 'fuseki-cert-sha256'];
  const storage = helper && storageArgs.some(name => a[name] !== undefined);
  if (storage) required.push(...storageArgs);
  const recovery = helper && a.role === 'dataset-reconciler';
  if (recovery) required.push('app-scope', 'reservation-id', 'ticket-sha256');
  if (Number(network) + Number(storage) + Number(recovery) > 1) fail('Cannot mix helper authorization versions');
  const allowed = [...required, ...(recovery ? ['minutes'] : ['days']), ...(!helper ? ['pg-ca-sha256'] : [])];
  if (required.some(name => a[name] === undefined) || Object.keys(a).some(name => !allowed.includes(name))) {
    fail('Missing or unknown argument');
  }
  const days = a.days === undefined ? 7 : Number(a.days);
  if (!Number.isInteger(days) || days < 1 || days > 7) fail('--days must be an integer from 1 to 7');

  const minutes = a.minutes === undefined ? 10 : Number(a.minutes);
  if (recovery && (!Number.isInteger(minutes) || minutes < 1 || minutes > 15)) fail('--minutes must be an integer from 1 to 15');

  let privateKey;
  try {
    privateKey = crypto.createPrivateKey(await readStdin());
  } catch { fail('Could not read a private key from stdin'); }
  if (privateKey.asymmetricKeyType !== 'ed25519') fail('Signing key must be Ed25519');

  const notBefore = Math.floor(Date.now() / 1000);
  const payload = {
    v: recovery ? 4 : storage ? 3 : (network || (!helper && a['pg-ca-sha256'] !== undefined) ? 2 : 1),
    mode: helper ? 'hosted-staging-helper' : 'hosted-staging',
    railwayProjectId: a.project,
    railwayEnvironmentId: a.environment,
    origins: { provider: a.provider, frontend: a.frontend, callback: a.callback, plc: a.plc,
      ...(ordinaryProvider ? { handleDomain: a['handle-domain'] } : {}) },
    postgres: { host: a['pg-host'], database: a['pg-database'] },
    fuseki: a.fuseki,
    notBefore,
    expiresAt: notBefore + (recovery ? minutes * 60 : days * 24 * 60 * 60),
    ...(helper ? { role: a.role, railwayServiceId: a.service, privateDomain: a['private-domain'],
      postgresCaSha256: a['pg-ca-sha256'], claimIssuerKeySha256: a['claim-key-sha256'] } :
      (a['pg-ca-sha256'] !== undefined ? { postgresCaSha256: a['pg-ca-sha256'] } : {})),
    ...(network ? { transport: {
      coordinatorDomain: a['coordinator-domain'], issuerDomain: a['issuer-domain'],
      coordinatorCertSha256: a['coordinator-cert-sha256'], issuerCertSha256: a['issuer-cert-sha256'],
      caSha256: a['transport-ca-sha256']
    } } : {}),
    ...(recovery ? { reconciliation: { appScope:a['app-scope'], reservationId:a['reservation-id'],
      ticketSha256:a['ticket-sha256'] } } : {}),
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
    } else if (ordinaryProvider) {
      verifyHostedStagingProviderAuthorization(envelope, {
        trustedKeys: [spki],
        env: {
          NODE_ENV: 'production', PAPER_RELEASE_MODE: 'hosted-staging',
          RAILWAY_PROJECT_ID: a.project, RAILWAY_ENVIRONMENT_ID: a.environment,
          SEMAPPS_HOME_URL: a.provider + '/', SEMAPPS_FRONTEND_URL: a.frontend + '/',
          APODS_ATPROTO_PLC_DIRECTORY_URL: a.plc, APODS_ATPROTO_HANDLE_DOMAIN: a['handle-domain']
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
  } catch {
    fail('The authorization would be refused; check role, origins, handle domain, IDs, database and public-key fingerprints');
  }

  process.stdout.write(envelope + '\n');
  process.stderr.write(`signed by ${stagingKeyFingerprint(spki)}; expires ${new Date(payload.expiresAt * 1000).toISOString()}\n`);
}

main().catch(() => fail('Signing failed'));
