import { findScopedRecord, exactScopedAppRecords, hasScopedAppIdentity, requireScopedAppContainer } from '../utils/sai-scoped-lookup.mts';
import type { ScopedLookupService } from '../utils/sai-scoped-lookup.mts';
import { ControlledContainerMixin } from '@semapps/ldp';
import { inPodOf } from '../utils/sai-pod-dataset.mts';
import { beforeSaiMutation } from '../utils/atproto-sai-native-fence.mts';
import type { SaiMutationContext } from '../utils/atproto-sai-native-fence.mts';

/** The parameters of the actions and of the ControlledContainerMixin actions the hooks wrap. */
interface AccessGrantsParams {
  appUri?: string;
  podOwner?: string;
  accessNeedGroupUri?: string;
  resource?: Record<string, unknown>;
  resourceUri?: string;
}
/** The parts of a Moleculer Context the actions and the hooks use. */
interface AccessGrantsContext extends SaiMutationContext {
  params: AccessGrantsParams;
}
type LocalAction = <T = unknown>(params: Record<string, unknown>, opts: { parentCtx: AccessGrantsContext; meta?: { dataset?: string } }) => Promise<T>;
/** The parts of the service the actions and the hooks use. */
interface AccessGrantsServiceThis {
  actions: ScopedLookupService['actions'] & {
    getContainerUri: LocalAction;
    list: LocalAction;
    get: LocalAction;
  };
}

export const AccessGrantsService = {
  name: 'access-grants',
  mixins: [ControlledContainerMixin],
  settings: {
    acceptedTypes: ['interop:AccessGrant'],
    newResourcesPermissions: {
      anon: {
        read: true
      }
    },
    excludeFromMirror: true,
    activateTombstones: false,
    typeIndex: 'private'
  },
  actions: {
    put() {
      throw new Error(`The resources of type interop:AccessGrant are immutable`);
    },
    patch() {
      throw new Error(`The resources of type interop:AccessGrant are immutable`);
    },
    // Get all the AccessGrants granted to an application
    async getForApp(this: AccessGrantsServiceThis, ctx: AccessGrantsContext) {
      const { appUri, podOwner } = ctx.params;
      if (!hasScopedAppIdentity(podOwner, appUri)) return [];

      const storageRoot = await ctx.call('solid-storage.getUrl', { webId: podOwner }, { timeout: 5000 });
      const containerUri = requireScopedAppContainer(await this.actions.getContainerUri({ webId: podOwner }, { parentCtx: ctx }), storageRoot, podOwner);

      const filteredContainer = await this.actions.list<Record<string, unknown>>(
        {
          containerUri,
          filters: {
            'http://www.w3.org/ns/solid/interop#grantedBy': podOwner,
            'http://www.w3.org/ns/solid/interop#grantee': appUri
          },
          webId: 'system'
        },
        inPodOf(podOwner, ctx)
      );

      return exactScopedAppRecords(filteredContainer['ldp:contains'], podOwner, appUri, 'grantedBy', storageRoot);
    },
    // Get the AccessGrant linked with an AccessNeedGroup
    async getByAccessNeedGroup(this: AccessGrantsServiceThis, ctx: AccessGrantsContext) {
      return findScopedRecord(this, ctx, 'grantedBy', 'hasAccessNeedGroup', ctx.params.accessNeedGroupUri);
    }
  },
  hooks: {
    before: {
      async post(ctx: AccessGrantsContext) {
        await beforeSaiMutation(ctx, 'access-grants', ctx.params.resource, 'post');
      },
      async delete(this: AccessGrantsServiceThis, ctx: AccessGrantsContext) {
        if (process.env.APODS_ATPROTO_SAI_NATIVE_FENCE_ENABLED !== 'true') return;
        const resource = await this.actions.get(
          { resourceUri: ctx.params.resourceUri, webId: 'system' },
          { parentCtx: ctx }
        );
        await beforeSaiMutation(ctx, 'access-grants', resource, 'delete');
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default AccessGrantsService;
