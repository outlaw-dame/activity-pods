import { createRequire } from 'node:module';
import moleculer from 'moleculer';
import urlJoin from 'url-join';
import fetch from 'node-fetch';
import { podDatasetNameProblem } from '../../utils/pod-dataset-name.mts';

const { MoleculerError } = moleculer.Errors;

// config/config.js and services/utils/atproto-dataset-admin-delegation.js are still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../../config/config.js') as {
  SPARQL_ENDPOINT: string;
  JENA_USER: string;
  JENA_PASSWORD: string;
  TRIPLESTORE_MIRROR: unknown;
};
const { createDelegatedDisposableDataset } = require('../utils/atproto-dataset-admin-delegation.js') as {
  createDelegatedDisposableDataset: (args: {
    dataset: string;
    ticket: unknown;
  }) => Promise<{ idempotent?: boolean; strategy?: string }>;
};

const WEBACL_GRAPH = 'http://semapps.org/webacl';
const MIRROR_GRAPH = 'http://semapps.org/mirror';

/** The parts of a Moleculer Context the action and the methods use. */
interface DatasetProvisioningContext {
  params: {
    dataset: string;
    datasetAdminTicket?: unknown;
  };
  call: <T = unknown>(action: string, params: Record<string, unknown>, opts?: { timeout?: number }) => Promise<T>;
}
/** The parts of the service the action and the methods use. */
interface DatasetProvisioningServiceThis {
  logger: { warn: (message: string) => void };
  createDatasetViaFusekiAdmin: (dataset: string) => Promise<void>;
  mirrorNewDataset: (ctx: DatasetProvisioningContext, dataset: string) => Promise<void>;
  ensureSemappsNamedGraphs: (ctx: DatasetProvisioningContext, dataset: string) => Promise<void>;
}

export const DatasetProvisioningService = {
  name: 'dataset-provisioning',
  dependencies: ['triplestore'],
  actions: {
    ensureSecureDataset: {
      params: {
        dataset: 'string|min:1',
        // Explicit operation-scoped capability: never use ctx.meta, which
        // Moleculer can propagate to downstream storage and other services.
        datasetAdminTicket: { type: 'object', optional: true }
      },
      async handler(this: DatasetProvisioningServiceThis, ctx: DatasetProvisioningContext) {
        const { dataset } = ctx.params;

        // Only names both Fuseki and Oxigraph accept, so that every Pod can move between them. Checked before the
        // existence check on purpose: that check puts the name in an admin URL, and before launch no Pod has an
        // invalid name to re-provision (the audit script lists any).
        const problem = podDatasetNameProblem(dataset);
        if (problem) {
          throw new MoleculerError(
            `Dataset name "${dataset}" is invalid for provisioning: it ${problem}`,
            400,
            'INVALID_DATASET_NAME',
            { dataset, problem }
          );
        }

        if (dataset.endsWith('Acl') || dataset.endsWith('Mirror')) {
          throw new MoleculerError(
            `Dataset name "${dataset}" is invalid for provisioning`,
            400,
            'INVALID_DATASET_NAME',
            { dataset }
          );
        }

        // The only delegated branch is an explicitly disposable provider
        // test. In particular, never issue a privileged admin request (or
        // return success for an already-existing dataset) before validating
        // the signed pre-account claim. Only the independent sidecar
        // authenticates its Ed25519 signature and PG reservation.
        // Do not use ctx.meta for the ticket: it can be inherited by every
        // nested Moleculer call, including unrelated LDP and WebACL writes.
        // The ordinary backend has no issuer key or Fuseki admin secret.
        if (process.env.APODS_ATPROTO_DATASET_ADMIN_DELEGATION_DISPOSABLE === 'confirmed') {
          const delegated = await createDelegatedDisposableDataset({
            dataset,
            ticket: ctx.params?.datasetAdminTicket
          });
          // The admin process may commit just before the call returns.
          // Keep the established SemApps readiness and WebACL/Mirror graph
          // initialization; do not create a second storage authority.
          await ctx.call('triplestore.dataset.waitForCreation', { dataset },
            { timeout: 5000 });
          await this.ensureSemappsNamedGraphs(ctx, dataset);
          return {
            dataset, created: !delegated.idempotent,
            strategy: delegated.strategy
          };
        }

        const exists = await ctx.call('triplestore.dataset.exist', { dataset });
        if (exists) {
          await this.ensureSemappsNamedGraphs(ctx, dataset);
          return { dataset, created: false, strategy: 'already_exists' };
        }

        try {
          // Prefer Fuseki admin creation to avoid known hangs in secure assembler creation.
          await this.createDatasetViaFusekiAdmin(dataset);
          await ctx.call('triplestore.dataset.waitForCreation', { dataset });
          await this.mirrorNewDataset(ctx, dataset);
          await this.ensureSemappsNamedGraphs(ctx, dataset);

          return { dataset, created: true, strategy: 'fuseki_admin_tdb2' };
        } catch (adminErr) {
          throw new MoleculerError(`Dataset creation failed for "${dataset}"`, 500, 'DATASET_CREATE_FAILED', {
            dataset,
            reason: (adminErr as Error).message
          });
        }
      }
    }
  },
  methods: {
    isAssemblerUploadCompatibilityError(err: { message?: unknown } | null | undefined) {
      const message = String(err?.message || '').toLowerCase();
      return (
        message.includes('error when creating secure dataset') ||
        message.includes('unsupported media type') ||
        message.includes('text/turtle') ||
        message.includes('assembler')
      );
    },

    async createDatasetViaFusekiAdmin(dataset: string) {
      const endpoint = urlJoin(CONFIG.SPARQL_ENDPOINT, '$/datasets');
      const auth = Buffer.from(`${CONFIG.JENA_USER}:${CONFIG.JENA_PASSWORD}`).toString('base64');
      const body = new URLSearchParams({ dbName: dataset, dbType: 'tdb2' }).toString();

      const response = await fetch(endpoint, {
        method: 'POST',
        headers: {
          Authorization: `Basic ${auth}`,
          'Content-Type': 'application/x-www-form-urlencoded'
        },
        body
      });

      if (![200, 201, 204, 409].includes(response.status)) {
        const details = await response.text();
        throw new MoleculerError(
          `Fuseki admin dataset creation failed for "${dataset}"`,
          500,
          'DATASET_ADMIN_CREATE_FAILED',
          { dataset, status: response.status, details }
        );
      }
    },

    // With the triplestore mirror on, a new Pod starts empty on the mirror too, so its writes are mirrored from the
    // first one (mixins/triplestore-mirror.js). The mirror never fails a Pod's creation: it repairs itself.
    async mirrorNewDataset(this: DatasetProvisioningServiceThis, ctx: DatasetProvisioningContext, dataset: string) {
      if (!CONFIG.TRIPLESTORE_MIRROR) return;
      try {
        await ctx.call('triplestore.mirror.datasetCreated', { dataset });
      } catch (error) {
        this.logger.warn(`triplestore mirror: could not register new dataset ${dataset}: ${(error as Error).message}`);
      }
    },

    async ensureSemappsNamedGraphs(ctx: DatasetProvisioningContext, dataset: string) {
      const marker = `urn:semapps:dataset-bootstrap:${dataset}`;
      await ctx.call('triplestore.update', {
        dataset,
        webId: 'system',
        query: `
          INSERT DATA {
            GRAPH <${WEBACL_GRAPH}> {
              <${marker}> <urn:semapps:bootstrapAt> "${new Date().toISOString()}" .
            }
            GRAPH <${MIRROR_GRAPH}> {
              <${marker}> <urn:semapps:bootstrapAt> "${new Date().toISOString()}" .
            }
          }
        `
      });
    }
  }
};

// Moleculer's service loader reads the default export.
export default DatasetProvisioningService;
