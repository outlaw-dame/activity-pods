'use strict';

// Deletes a Pod dataset through the triplestore's admin API, for both Jena Fuseki and Oxigraph.
//
// SemApps 1.3.6 `triplestore.dataset.delete` treats any dataset with triples in the WebACL graph (every Pod) as a
// "secure" Fuseki dataset: it refuses to run unless `fusekiBase` is set, then deletes `databases/<name>`,
// `<name>Acl`, `<name>Mirror` and `configuration/<name>.ttl` from disk itself. That breaks two ways:
// - without SEMAPPS_FUSEKI_BASE (Railway sets none) deleting a Pod throws, so its data stays;
// - on Oxigraph the store deletes its own files, so ours would race it, and could remove a store that a new Pod
//   with the same name had just created.
// Both stores remove a plain dataset's files themselves when it is deleted through `DELETE $/datasets/<name>`
// (measured in CI on the production Fuseki image and on activitypods/oxigraph:1: the folder is gone and a new Pod
// with the same name starts empty), and our Pods are plain datasets, so the admin API alone is enough.

const fetch = require('node-fetch');
const urlJoin = require('url-join');
const { MoleculerError } = require('moleculer').Errors;

/**
 * The `delete` action for a SemApps DatasetService. Uses the service's own `settings.url`, `headers` and
 * `existingDatasets` (set up by DatasetService's `started`).
 */
const datasetDeleteAction = () => ({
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
    // 404: already gone (a retried job, or deleted by hand)
    if (!response.ok && response.status !== 404) {
      throw new MoleculerError(
        `Failed to delete dataset ${dataset}: ${response.status} ${response.statusText}`,
        500,
        'DATASET_DELETE_FAILED',
        { dataset, status: response.status }
      );
    }
    this.existingDatasets?.delete(dataset);
    return { dataset, deleted: response.ok };
  }
});

module.exports = { datasetDeleteAction };
