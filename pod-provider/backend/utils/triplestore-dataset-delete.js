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

// A store that stops answering must fail the deletion job, not hold it forever: Bull keeps renewing the lock of a job
// whose worker is alive, so a hung request would leave the Pod's data in place with the job "active".
const DEFAULT_TIMEOUT_MS = 30000;

/**
 * The `delete` action for a SemApps DatasetService. Uses the service's own `settings.url`, `headers` and
 * `existingDatasets` (set up by DatasetService's `started`).
 */
const datasetDeleteAction = ({ timeoutMs = DEFAULT_TIMEOUT_MS } = {}) => ({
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

    const failed = (reason, status) =>
      new MoleculerError(`Failed to delete dataset ${dataset}: ${reason}`, 500, 'DATASET_DELETE_FAILED', {
        dataset,
        status
      });
    const request = async (method, ...path) => {
      try {
        return await fetch(urlJoin(this.settings.url, '$/datasets', ...path), {
          method,
          headers: this.headers,
          timeout: timeoutMs
        });
      } catch (error) {
        throw failed(
          `${method} ${error.type === 'request-timeout' ? `timed out after ${timeoutMs} ms` : error.message}`
        );
      }
    };

    const response = await request('DELETE', encodeURIComponent(dataset));
    if (response.status === 404) {
      // Already gone (a retried job, or deleted by hand), unless the URL is wrong (a mis-set endpoint path, a proxy):
      // a 404 counts as deleted only when the store's dataset list answers at the same base URL.
      const list = await request('GET');
      if (!list.ok) throw failed(`DELETE answered 404 and the dataset list answered ${list.status}`, 404);
      this.logger?.warn(`Dataset ${dataset} was already deleted`);
    } else if (!response.ok) {
      throw failed(`${response.status} ${response.statusText}`, response.status);
    }
    this.existingDatasets?.delete(dataset);
    return { dataset, deleted: response.ok };
  }
});

module.exports = { datasetDeleteAction, DEFAULT_TIMEOUT_MS };
