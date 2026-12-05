'use strict';

// Store-neutral names for the triplestore settings, as upstream ActivityPods uses since it moved to Oxigraph. The
// older Fuseki-specific names keep working as aliases, so existing deployments need no change:
//   SEMAPPS_TRIPLESTORE_URL       (alias SEMAPPS_SPARQL_ENDPOINT)
//   SEMAPPS_TRIPLESTORE_USER      (alias SEMAPPS_JENA_USER)
//   SEMAPPS_TRIPLESTORE_PASSWORD  (alias SEMAPPS_JENA_PASSWORD)
// Setting both names of a pair to different values stops the backend at start, rather than silently picking one.
// The one exception: a name set in the real environment outranks the other name when that one only comes from a
// .env* file (as dotenv-flow itself lets the environment win), so setting only the new name works next to a copied
// .env.example or the tracked .env.test. Pass `explicit`, the names set before the .env* files were loaded.

const TRIPLESTORE_SETTINGS = Object.freeze([
  Object.freeze({ key: 'url', name: 'SEMAPPS_TRIPLESTORE_URL', alias: 'SEMAPPS_SPARQL_ENDPOINT' }),
  Object.freeze({ key: 'user', name: 'SEMAPPS_TRIPLESTORE_USER', alias: 'SEMAPPS_JENA_USER' }),
  Object.freeze({ key: 'password', name: 'SEMAPPS_TRIPLESTORE_PASSWORD', alias: 'SEMAPPS_JENA_PASSWORD' })
]);

const isSet = value => value !== undefined && value !== '';

const resolveTriplestoreSettings = (env = process.env, { explicit } = {}) => {
  const settings = {};
  for (const { key, name, alias } of TRIPLESTORE_SETTINGS) {
    let chosen = isSet(env[name]) ? name : alias;
    if (isSet(env[name]) && isSet(env[alias]) && env[name] !== env[alias]) {
      const nameExplicit = !explicit || explicit.has(name);
      const aliasExplicit = !explicit || explicit.has(alias);
      if (nameExplicit === aliasExplicit) {
        throw new Error(
          `${name} and ${alias} are both set, to different values${explicit ? ' in the same place (environment or .env* files)' : ''}: set only ${name}`
        );
      }
      chosen = nameExplicit ? name : alias;
    }
    settings[key] = env[chosen];
  }
  return settings;
};

// Every environment variable that may hold the store's admin password (for checks that must keep it out of a process)
const TRIPLESTORE_PASSWORD_ENV = Object.freeze(['SEMAPPS_TRIPLESTORE_PASSWORD', 'SEMAPPS_JENA_PASSWORD']);

module.exports = { resolveTriplestoreSettings, TRIPLESTORE_SETTINGS, TRIPLESTORE_PASSWORD_ENV };
