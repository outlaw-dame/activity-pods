'use strict';

// Store-neutral names for the triplestore settings, as upstream ActivityPods uses since it moved to Oxigraph. The
// older Fuseki-specific names keep working as aliases, so existing deployments need no change:
//   SEMAPPS_TRIPLESTORE_URL       (alias SEMAPPS_SPARQL_ENDPOINT)
//   SEMAPPS_TRIPLESTORE_USER      (alias SEMAPPS_JENA_USER)
//   SEMAPPS_TRIPLESTORE_PASSWORD  (alias SEMAPPS_JENA_PASSWORD)
// Setting both names of a pair to different values stops the backend at start, rather than silently picking one.

const TRIPLESTORE_SETTINGS = Object.freeze([
  Object.freeze({ key: 'url', name: 'SEMAPPS_TRIPLESTORE_URL', alias: 'SEMAPPS_SPARQL_ENDPOINT' }),
  Object.freeze({ key: 'user', name: 'SEMAPPS_TRIPLESTORE_USER', alias: 'SEMAPPS_JENA_USER' }),
  Object.freeze({ key: 'password', name: 'SEMAPPS_TRIPLESTORE_PASSWORD', alias: 'SEMAPPS_JENA_PASSWORD' })
]);

const isSet = value => value !== undefined && value !== '';

const resolveTriplestoreSettings = (env = process.env) => {
  const settings = {};
  for (const { key, name, alias } of TRIPLESTORE_SETTINGS) {
    if (isSet(env[name]) && isSet(env[alias]) && env[name] !== env[alias]) {
      throw new Error(`${name} and ${alias} are both set, to different values: set only ${name}`);
    }
    settings[key] = isSet(env[name]) ? env[name] : env[alias];
  }
  return settings;
};

// Every environment variable that may hold the store's admin password (for checks that must keep it out of a process)
const TRIPLESTORE_PASSWORD_ENV = Object.freeze(['SEMAPPS_TRIPLESTORE_PASSWORD', 'SEMAPPS_JENA_PASSWORD']);

module.exports = { resolveTriplestoreSettings, TRIPLESTORE_SETTINGS, TRIPLESTORE_PASSWORD_ENV };
