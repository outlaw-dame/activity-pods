const { TripleStoreService, DatasetService } = require('@semapps/triplestore');
const { MoleculerError } = require('moleculer').Errors;
const CONFIG = require('../../config/config');
const { assertNativeProtectedStorageReleased } = require('../utils/atproto-production-release-gate');
const { datasetDeleteAction } = require('../../utils/triplestore-dataset-delete.mts');
const { TriplestoreMirrorMixin } = require('../../mixins/triplestore-mirror');

// Verify the release boundary before the generic RDF update service exists.
assertNativeProtectedStorageReleased();

const { localPodData } = require('../../candidates/local-pod-data');
const podData = localPodData();

module.exports = {
  // Don't specify name/dependencies - the mixin provides them
  mixins: [TripleStoreService, TriplestoreMirrorMixin],
  settings: {
    url: CONFIG.SPARQL_ENDPOINT,
    user: CONFIG.JENA_USER,
    password: CONFIG.JENA_PASSWORD,
    fusekiBase: CONFIG.FUSEKI_BASE,
    // Off in local Pod data mode, where this process has no admin access to copy Pods with
    mirror: podData ? null : CONFIG.TRIPLESTORE_MIRROR,
    ...(podData && podData.settings),
    // The dataset subservice is created below, so that Pod deletion goes through the store's admin API
    dataset: false
  },
  created() {
    if (podData) {
      this.subservices.dataset = this.broker.createService({
        mixins: [DatasetService],
        settings: podData.settings,
        actions: {
          async exist(ctx) {
            return podData.exists(ctx.params.dataset);
          },
          async waitForCreation(ctx) {
            // The separate administrator verified the signed dataset before acknowledging.
            if (!(await podData.exists(ctx.params.dataset))) throw new Error('Signed Pod dataset missing');
          },
          async delete() {
            // This process has no admin access to the store in this mode (assertIsolated checks it), and SemApps'
            // own delete would try to remove folders on disk: deleting a Pod belongs to the separate administrator.
            throw new MoleculerError('Pod deletion is not available in local Pod data mode', 501, 'NOT_SUPPORTED');
          }
        },
        started: podData.assertIsolated
      });
      return;
    }
    const { url, user, password } = this.settings;
    const deleteAction = datasetDeleteAction();
    const mirror = () => this.mirror;
    this.subservices.dataset = this.broker.createService({
      mixins: [DatasetService],
      settings: { url, user, password },
      actions: {
        delete: {
          ...deleteAction,
          handler(ctx) {
            const primaryDelete = () => deleteAction.handler.call(this, ctx);
            // With the mirror on, the Pod goes from the mirror too, and under its lock (mixins/triplestore-mirror.js)
            return mirror() ? mirror().deleted(ctx.params.dataset, primaryDelete) : primaryDelete();
          }
        }
      }
    });
  }
};
