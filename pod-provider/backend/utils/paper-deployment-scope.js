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
 * The coordinator, issuer and dataset-admin helpers keep their loopback
 * ports (3042, 3043, 3045) in both modes, because in hosted staging they run
 * in the same container as the provider.
 *
 * Production without a verified authorization has no scope at all.
 */

const { hostedStagingAuthorization } = require('./paper-release-mode');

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
      // Railway's standard PostgreSQL image serves TLS with a certificate it
      // generates itself, so the client requires encryption; peer identity
      // comes from Railway's private network and the restricted login roles.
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
  return deploymentScope(env).postgres.tls ? { rejectUnauthorized: false } : false;
}

module.exports = { FIXTURE_SCOPE, deploymentScope, isScopedPostgresUrl, postgresTls };
