import { createRequire } from 'node:module';
import { findScopedRecord } from '../utils/sai-scoped-lookup.mts';
import type { ScopedLookupService } from '../utils/sai-scoped-lookup.mts';
import { ControlledContainerMixin } from '@semapps/ldp';

const require = createRequire(import.meta.url);
// services/utils/atproto-sai-native-fence.js is still CommonJS.
const { beforeSaiMutation } = require('../utils/atproto-sai-native-fence.js') as {
  beforeSaiMutation: (ctx: DataGrantsContext, kind: string, resource: unknown, operation: string) => Promise<unknown>;
};

/** The parameters of the actions and of the ControlledContainerMixin actions the hooks wrap. */
interface DataGrantsParams {
  accessNeedUri?: string;
  dataAuthorizationUri?: string;
  podOwner?: string;
  appUri?: string;
  resource?: Record<string, unknown>;
  resourceUri?: string;
}
/** The parts of a Moleculer Context the actions and the hooks use. */
interface DataGrantsContext {
  params: DataGrantsParams;
  call: <T = unknown>(action: string, params: Record<string, unknown>) => Promise<T>;
}
type LocalAction = <T = unknown>(params: Record<string, unknown>, opts: { parentCtx: DataGrantsContext }) => Promise<T>;
/** The parts of the service the actions and the hooks use. */
interface DataGrantsServiceThis {
  actions: ScopedLookupService['actions'] & {
    getByAccessNeed: LocalAction;
    get: LocalAction;
  };
}

export const DataGrantsService = {
  name: 'data-grants',
  mixins: [ControlledContainerMixin],
  settings: {
    acceptedTypes: ['interop:DataGrant'],
    newResourcesPermissions: {
      anon: {
        read: true
      }
    },
    excludeFromMirror: true,
    activateTombstones: false,
    typeIndex: 'private'
  },
  dependencies: ['ldp', 'ldp.registry'],
  actions: {
    put() {
      throw new Error(`The resources of type interop:DataGrant are immutable`);
    },
    patch() {
      throw new Error(`The resources of type interop:DataGrant are immutable`);
    },
    // Get the DataGrant linked with an AccessNeed
    async getByAccessNeed(this: DataGrantsServiceThis, ctx: DataGrantsContext) {
      return findScopedRecord(this, ctx, 'dataOwner', 'satisfiesAccessNeed', ctx.params.accessNeedUri);
    },
    async getByDataAuthorization(this: DataGrantsServiceThis, ctx: DataGrantsContext) {
      const { dataAuthorizationUri, podOwner, appUri } = ctx.params;

      const dataAuthorization = await ctx.call<Record<string, unknown>>('data-authorizations.get', {
        resourceUri: dataAuthorizationUri,
        webId: podOwner
      });

      if (dataAuthorization['interop:dataOwner'] !== podOwner || dataAuthorization['interop:grantee'] !== appUri) {
        throw new Error('Mismatched SAI data authorization');
      }
      return await this.actions.getByAccessNeed(
        { accessNeedUri: dataAuthorization['interop:satisfiesAccessNeed'], podOwner, appUri },
        { parentCtx: ctx }
      );
    }
  },
  hooks: {
    before: {
      async post(ctx: DataGrantsContext) {
        await beforeSaiMutation(ctx, 'data-grants', ctx.params.resource, 'post');
      },
      async delete(this: DataGrantsServiceThis, ctx: DataGrantsContext) {
        if (process.env.APODS_ATPROTO_SAI_NATIVE_FENCE_ENABLED !== 'true') return;
        const resource = await this.actions.get(
          { resourceUri: ctx.params.resourceUri, webId: 'system' },
          { parentCtx: ctx }
        );
        await beforeSaiMutation(ctx, 'data-grants', resource, 'delete');
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default DataGrantsService;
