'use strict';

// Deletes a Pod dataset through the triplestore's admin API, for both Jena Fuseki and Oxigraph.
//
// SemApps 1.3.6 `triplestore.dataset.delete` treats any dataset with triples in the WebACL graph (every Pod) as a
// "secure" Fuseki dataset: it refuses to run unless `fusekiBase` is set, then deletes `databases/<name>`,
// `<name>Acl`, `<name>Mirror` and `configuration/<name>.ttl` from disk itself. That breaks two ways:
// - without SEMAPPS_FUSEKI_BASE (Railway sets none) deleting a Pod throws, so its data stays;
// - on Oxigraph the server deletes its own store, so our file deletes would race it, and could remove a store
//   that a new Pod with the same name just created.
// Here the admin API's DELETE does the work. Only on Fuseki, and only when SEMAPPS_FUSEKI_BASE points at its data,
// are the folders Fuseki leaves on disk removed afterwards, as before.

const fs = require('fs');
const path = require('path');
const fetch = require('node-fetch');
const urlJoin = require('url-join');
const { MoleculerError } = require('moleculer').Errors;

const STORE_KINDS = ['fuseki', 'oxigraph'];

// A name that is safe as one path segment: no separators, not `.` or `..`, nothing hidden
const SAFE_FOLDER_NAME = /^[A-Za-z0-9_+-][A-Za-z0-9_.+-]{0,127}$/;

const fusekiLeftovers = (fusekiBase, dataset) => [
  path.join(fusekiBase, 'databases', dataset),
  path.join(fusekiBase, 'databases', `${dataset}Acl`),
  path.join(fusekiBase, 'databases', `${dataset}Mirror`),
  path.join(fusekiBase, 'configuration', `${dataset}.ttl`)
];

/**
 * The `delete` action for a SemApps DatasetService. Uses the service's own `settings.url`, `settings.fusekiBase`,
 * `headers` and `existingDatasets` (set up by DatasetService's `started`).
 * @param {{ kind: 'fuseki' | 'oxigraph' }} options which store the backend talks to
 */
const datasetDeleteAction = ({ kind }) => {
  if (!STORE_KINDS.includes(kind)) {
    throw new Error(`Unknown triplestore kind "${kind}" (expected ${STORE_KINDS.join(' or ')})`);
  }
  return {
    params: {
      dataset: { type: 'string', min: 1 },
      iKnowWhatImDoing: { type: 'boolean' }
    },
    async handler(ctx) {
      const { dataset, iKnowWhatImDoing } = ctx.params;
      if (!iKnowWhatImDoing) {
        throw new Error('Please confirm that you know what you are doing by setting `iKnowWhatImDoing` to `true`.');
      }

      // `.`, `..` and slashes would turn into another admin path once the URL is normalised
      if (dataset === '.' || dataset === '..' || /[/\\]/.test(dataset)) {
        throw new MoleculerError(`Invalid dataset name "${dataset}"`, 400, 'INVALID_DATASET_NAME', { dataset });
      }

      const response = await fetch(urlJoin(this.settings.url, '$/datasets', encodeURIComponent(dataset)), {
        method: 'DELETE',
        headers: this.headers
      });
      // 404: already gone (a retried job, or deleted by hand); still clear the cache and any Fuseki leftovers
      if (!response.ok && response.status !== 404) {
        throw new MoleculerError(
          `Failed to delete dataset ${dataset}: ${response.status} ${response.statusText}`,
          500,
          'DATASET_DELETE_FAILED',
          { dataset, status: response.status }
        );
      }
      this.existingDatasets?.delete(dataset);

      const { fusekiBase } = this.settings;
      if (kind !== 'fuseki' || !fusekiBase) return { dataset, deleted: response.ok, filesRemoved: false };
      if (!SAFE_FOLDER_NAME.test(dataset)) {
        this.logger.warn(`Not removing Fuseki folders for dataset "${dataset}": the name is not a safe folder name`);
        return { dataset, deleted: response.ok, filesRemoved: false };
      }
      await Promise.all(
        fusekiLeftovers(fusekiBase, dataset).map(target => fs.promises.rm(target, { recursive: true, force: true }))
      );
      return { dataset, deleted: response.ok, filesRemoved: true };
    }
  };
};

const resolveStoreKind = value => {
  const kind = (value || 'fuseki').trim().toLowerCase();
  if (!STORE_KINDS.includes(kind)) {
    throw new Error(`SEMAPPS_TRIPLESTORE_KIND must be ${STORE_KINDS.join(' or ')}, got "${value}"`);
  }
  return kind;
};

module.exports = { datasetDeleteAction, resolveStoreKind, STORE_KINDS, SAFE_FOLDER_NAME };
