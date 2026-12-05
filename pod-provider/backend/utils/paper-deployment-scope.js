'use strict';

/**
 * Where the disposable signup path's dependencies live.
 *
 * The signup candidates were written against one fixed local trust scope:
 * provider https://paper.example.org, Fuseki http://127.0.0.1:3041,
 * PostgreSQL 127.0.0.1:5548/atproto_signed_repo_proof_test and PLC
 * http://127.0.0.1:2582. This module keeps exactly that scope for test mode
 * and, for a verified hosted-staging deployment, substitutes the addresses
 * named in the signed staging authorization. Nothing else is configurable:
 * no environment variable can move a dependency.
 *
 * Loopback helper ports are fixture-only. Real hosted helpers require
 * separate role-specific admission and authenticated private transport.
 * This module does not authorize or start those helpers.
 *
 * Production without a verified authorization has no scope at all.
 */

const { hostedStagingAuthorization, readOwnerOnlyFile } = require('./paper-release-mode');
const { pinnedPostgresTls } = require('./paper-postgres-tls');

const FIXTURE_SCOPE = Object.freeze({
  mode: 'test-disposable',
  providerOrigin: 'https://paper.example.org',
  fusekiOrigin: 'http://127.0.0.1:3041',
  plcOrigin: 'http://127.0.0.1:2582',
  postgres: Object.freeze({ host: '127.0.0.1', port: '5548', database: 'atproto_signed_repo_proof_test', tls: false })
});

function refuse() {
  const error = new Error('Disposable deployment scope unavailable');
  error.code = 'DEPLOYMENT_SCOPE_UNAVAILABLE';
  throw error;
}

function deploymentScope(env = process.env) {
  let authorization;
  try { authorization = hostedStagingAuthorization({ env }); } catch { refuse(); }
  if (authorization) {
    return Object.freeze({
      mode: 'hosted-staging',
      providerOrigin: authorization.origins.provider,
      fusekiOrigin: authorization.fuseki,
      plcOrigin: authorization.origins.plc,
      // A signed origin does not itself authenticate a database peer.
      // postgresTls separately requires a signed CA pin and matching PEM.
      postgres: Object.freeze({
        host: authorization.postgres.host, port: '5432',
        database: authorization.postgres.database, tls: true
      })
    });
  }
  if (env.NODE_ENV === 'test') return FIXTURE_SCOPE;
  return refuse();
}

/** True when `value` is a PostgreSQL URL for `login` inside the current scope. */
function isScopedPostgresUrl(value, login, env = process.env) {
  const { postgres } = deploymentScope(env);
  let url;
  try { url = new URL(value); } catch { return false; }
  return ['postgres:', 'postgresql:'].includes(url.protocol) &&
    url.hostname === postgres.host && url.port === postgres.port &&
    url.pathname === '/' + postgres.database && url.username === login &&
    url.password !== '' && url.search === '' && url.hash === '';
}

/** node-postgres `ssl` option for the current scope. */
function postgresTls(env = process.env) {
  try {
    const authorization = hostedStagingAuthorization({ env });
    if (!authorization) {
      if (env.NODE_ENV === 'test') return false;
      return refuse();
    }
    // A legacy V1 staging document cannot establish database peer identity.
    if (!authorization.postgresCaSha256) return refuse();
    return pinnedPostgresTls(readOwnerOnlyFile(env.PAPER_PROVIDER_POSTGRES_CA_FILE),
      authorization.postgresCaSha256);
  } catch { return refuse(); }
}

module.exports = { FIXTURE_SCOPE, deploymentScope, isScopedPostgresUrl, postgresTls };
