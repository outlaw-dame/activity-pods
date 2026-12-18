import { createRequire } from 'node:module';
import { TripleStoreService, DatasetService } from '@semapps/triplestore';
import moleculer from 'moleculer';
import { assertNativeProtectedStorageReleased } from '../utils/atproto-production-release-gate.mts';
import { datasetDeleteAction } from '../../utils/triplestore-dataset-delete.mts';
import type { DatasetDeleteParams } from '../../utils/triplestore-dataset-delete.mts';

const { MoleculerError } = moleculer.Errors;
// config/config.js and the local Pod data candidate are still CommonJS. config/config.js reads the .env files, so it
// loads before the release boundary below reads the environment. The triplestore mirror mixin is required after it, as
// it always has been.
const require = createRequire(import.meta.url);
const CONFIG = require('../../config/config.js') as {
  SPARQL_ENDPOINT: string;
  JENA_USER: string;
  JENA_PASSWORD: string;
  FUSEKI_BASE: string;
  TRIPLESTORE_MIRROR: unknown;
};
const { TriplestoreMirrorMixin } =
  require('../../mixins/triplestore-mirror.mts') as typeof import('../../mixins/triplestore-mirror.mts');

// Verify the release boundary before the generic RDF update service exists.
assertNativeProtectedStorageReleased();

/** The local Pod data mode: the store's scoped data login, and its readiness checks. */
interface LocalPodData {
  settings: { url: string; user: string; password: string };
  assertIsolated: () => Promise<void>;
  exists: (dataset: unknown) => Promise<boolean>;
}
const { localPodData } = require('../../candidates/local-pod-data.js') as {
  localPodData: () => LocalPodData | undefined;
};
const podData = localPodData();

/** The triplestore mirror (mixins/triplestore-mirror.mts), as the dataset subservice uses it. */
interface TriplestoreMirror {
  deleted: (dataset: string, primaryDelete: () => Promise<unknown>) => Promise<unknown>;
}
/** The parts of the service created() uses. */
interface TripleStoreServiceThis {
  settings: { url: string; user: string; password: string };
  subservices: Record<string, unknown>;
  broker: { createService: (schema: Record<string, unknown>) => unknown };
  mirror?: TriplestoreMirror | null;
}
/** The Moleculer Context of a dataset subservice action. */
interface DatasetContext {
  params: DatasetDeleteParams;
}

export const ProviderTripleStoreService = {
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
  created(this: TripleStoreServiceThis) {
    if (podData) {
      this.subservices.dataset = this.broker.createService({
        mixins: [DatasetService],
        settings: podData.settings,
        actions: {
          async exist(ctx: DatasetContext) {
            return podData.exists(ctx.params.dataset);
          },
          async waitForCreation(ctx: DatasetContext) {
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
          handler(this: ThisParameterType<typeof deleteAction.handler>, ctx: DatasetContext) {
            const primaryDelete = () => deleteAction.handler.call(this, ctx);
            // With the mirror on, the Pod goes from the mirror too, and under its lock (mixins/triplestore-mirror.mts)
            return mirror() ? mirror()!.deleted(ctx.params.dataset, primaryDelete) : primaryDelete();
          }
        }
      }
    });
  }
};

// Moleculer's service loader reads the default export.
export default ProviderTripleStoreService;
