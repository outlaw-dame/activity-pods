import {
  isLegacyWholeRegistrationAuthorization,
  requireLegacyWholeRegistrationAuthorization
} from '../utils/sai-v23-policy.mts';
import { findScopedRecord, exactScopedAppRecords, hasScopedAppIdentity, requireScopedAppContainer } from '../utils/sai-scoped-lookup.mts';
import type { ScopedLookupService } from '../utils/sai-scoped-lookup.mts';
import { ControlledContainerMixin, arrayOf } from '@semapps/ldp';
import { inPodOf } from '../utils/sai-pod-dataset.mts';
import { MIME_TYPES } from '@semapps/mime-types';
import { beforeSaiMutation } from '../utils/atproto-sai-native-fence.mts';
import type { SaiMutationContext } from '../utils/atproto-sai-native-fence.mts';

/** A DataAuthorization, an AccessNeed or a DataGrant, as JSON-LD. */
type LdResource = Record<string, unknown> & { id?: string };
/** The parameters of the actions and of the ControlledContainerMixin actions the hooks wrap. */
interface DataAuthorizationsParams {
  accessNeedUri?: string;
  podOwner?: string;
  appUri?: string;
  resource?: LdResource;
  resourceUri?: string;
}
/** The parts of a Moleculer Context the actions and the hooks use. */
interface DataAuthorizationsContext extends SaiMutationContext {
  params: DataAuthorizationsParams;
  meta: { isMigration?: boolean; webId?: unknown; impersonatedUser?: unknown };
  call: <T = unknown>(action: string, params: Record<string, unknown>, opts?: { timeout: number }) => Promise<T>;
}
/** The result of the LDP delete action, as the after-hook reads it. */
interface DeleteResult {
  oldData: LdResource;
}
type LocalAction = <T = unknown>(params: Record<string, unknown>, opts?: { parentCtx: DataAuthorizationsContext; meta?: { dataset?: string } }) =>
  Promise<T>;
/** The parts of the service the actions and the hooks use. */
interface DataAuthorizationsServiceThis {
  actions: ScopedLookupService['actions'] & {
    getByAccessNeed: LocalAction;
    narrowToAccessNeed: LocalAction;
    shapeClasses: <T = string[]>(params: Record<string, unknown>, opts?: { parentCtx: DataAuthorizationsContext }) =>
      Promise<T>;
    getContainerUri: LocalAction;
    list: LocalAction;
    getForApp: LocalAction;
    delete: LocalAction;
    get: LocalAction;
  };
  logger: { info: (message: string) => void };
}

const ACL = 'http://www.w3.org/ns/auth/acl#';
/** Access modes in their short form (acl:Read), whichever form the JSON-LD gives them in. */
const accessModes = (value: unknown) =>
  [
    ...new Set(
      (arrayOf(value) as unknown[])
        .map(mode => (mode && typeof mode === 'object' ? ((mode as LdResource)['@id'] ?? (mode as LdResource).id) : mode))
        .filter((mode): mode is string => typeof mode === 'string')
        .map(mode => (mode.startsWith(ACL) ? `acl:${mode.slice(ACL.length)}` : mode))
    )
  ];

export const DataAuthorizationsService = {
  name: 'data-authorizations',
  mixins: [ControlledContainerMixin],
  settings: {
    acceptedTypes: ['interop:DataAuthorization'],
    excludeFromMirror: true,
    activateTombstones: false,
    typeIndex: 'private'
  },
  actions: {
    put() {
      throw new Error(`The resources of type interop:DataAuthorization are immutable`);
    },
    patch() {
      throw new Error(`The resources of type interop:DataAuthorization are immutable`);
    },
    /**
     * Generate a DataAuthorization based on a AccessNeed, unless it already exists
     */
    async generateFromAccessNeed(this: DataAuthorizationsServiceThis, ctx: DataAuthorizationsContext) {
      const { accessNeedUri, podOwner, appUri } = ctx.params;

      // Check if a data authorization already exist for this access need
      const dataAuthorization = await this.actions.getByAccessNeed<LdResource | undefined>(
        { accessNeedUri, podOwner, appUri },
        { parentCtx: ctx }
      );

      if (dataAuthorization) {
        const narrowed = await this.actions.narrowToAccessNeed<string | null | undefined>(
          { dataAuthorization, accessNeedUri, podOwner, appUri },
          { parentCtx: ctx }
        );
        // null: the need no longer asks for any mode the owner approved, so the grant is gone and nothing replaces it
        if (narrowed !== undefined) return narrowed;
        this.logger.info(`Found data authorization ${dataAuthorization.id} linked with access need ${accessNeedUri}`);
        return dataAuthorization.id;
      } else {
        const accessNeed = await ctx.call<LdResource>('ldp.remote.get', { resourceUri: accessNeedUri });

        const dataRegistrationUri = await ctx.call('data-registrations.generateFromShapeTree', {
          shapeTreeUri: accessNeed['interop:registeredShapeTree'],
          podOwner
        });

        // The classes the owner approves now. The app hosts its shape and can change it later; the Pod goes by
        // these (middlewares/app-control.mts getAllowedTypes), so a wider shape needs a new approval.
        const grantedTypes = await this.actions.shapeClasses(
          { shapeTreeUri: accessNeed['interop:registeredShapeTree'] },
          { parentCtx: ctx }
        );

        const dataAuthorizationUri = await ctx.call('data-authorizations.post', {
          resource: {
            type: 'interop:DataAuthorization',
            'interop:dataOwner': podOwner,
            'interop:grantee': appUri,
            'interop:registeredShapeTree': accessNeed['interop:registeredShapeTree'],
            'interop:hasDataRegistration': dataRegistrationUri,
            'interop:accessMode': accessNeed['interop:accessMode'],
            'interop:scopeOfAuthorization': 'interop:All',
            'interop:satisfiesAccessNeed': accessNeedUri,
            ...(grantedTypes.length > 0 ? { 'apods:grantedTypes': grantedTypes } : {})
          },
          contentType: MIME_TYPES.JSON
        });

        return dataAuthorizationUri;
      }
    },
    /**
     * When the app now asks, in an access need the owner already approved, for fewer access modes than they approved
     * (an upgrade that needs less), replace the grant with one that has only the modes both allow, and return its URI.
     * When it asks only for modes the owner did not approve, remove the grant and return null: the modes it no longer
     * asks for go, and the new ones need a new approval. Otherwise return undefined, and the grant stays as it is: a
     * need that asks for more is never applied without a new approval, since the grant keeps the modes the owner
     * approved. The replacement keeps the classes the owner approved (apods:grantedTypes) and the same data
     * registration.
     */
    async narrowToAccessNeed(this: DataAuthorizationsServiceThis, ctx: DataAuthorizationsContext) {
      const { dataAuthorization, accessNeedUri, podOwner, appUri } = ctx.params as DataAuthorizationsParams & {
        dataAuthorization: LdResource;
      };
      const accessNeed = await ctx.call<LdResource>('ldp.remote.get', { resourceUri: accessNeedUri });
      const approved = accessModes(dataAuthorization['interop:accessMode']);
      const asked = new Set(accessModes(accessNeed?.['interop:accessMode']));
      const kept = approved.filter(mode => asked.has(mode));
      // Nothing to take away, or a need that names no mode at all (left as it is rather than read as "none")
      if (kept.length === approved.length || asked.size === 0) return undefined;

      if (kept.length === 0) {
        this.logger.info(
          `Data authorization ${dataAuthorization.id} removed: access need ${accessNeedUri} no longer asks for a mode the owner approved`
        );
        await this.actions.delete({ resourceUri: dataAuthorization.id, webId: podOwner }, { parentCtx: ctx });
        return null;
      }

      this.logger.info(
        `Data authorization ${dataAuthorization.id} narrowed to ${kept.join(', ')}: access need ${accessNeedUri} asks for less`
      );
      await this.actions.delete({ resourceUri: dataAuthorization.id, webId: podOwner }, { parentCtx: ctx });
      const grantedTypes = arrayOf(dataAuthorization['apods:grantedTypes']);
      return await ctx.call('data-authorizations.post', {
        resource: {
          type: 'interop:DataAuthorization',
          'interop:dataOwner': podOwner,
          'interop:grantee': appUri,
          'interop:registeredShapeTree': dataAuthorization['interop:registeredShapeTree'],
          'interop:hasDataRegistration': dataAuthorization['interop:hasDataRegistration'],
          'interop:accessMode': kept,
          'interop:scopeOfAuthorization': 'interop:All',
          'interop:satisfiesAccessNeed': accessNeedUri,
          ...(grantedTypes.length > 0 ? { 'apods:grantedTypes': grantedTypes } : {})
        },
        contentType: MIME_TYPES.JSON
      });
    },
    /** The classes a shape tree's shape targets, as full IRIs: none for a shape tree without a shape (binaries). */
    async shapeClasses(ctx: DataAuthorizationsContext) {
      const { shapeTreeUri } = ctx.params as { shapeTreeUri?: unknown };
      if (typeof shapeTreeUri !== 'string') return [];
      const shapeUri = await ctx.call<string | undefined>('shape-trees.getShapeUri', { resourceUri: shapeTreeUri });
      if (!shapeUri) return [];
      return (arrayOf(await ctx.call('shacl.getTypes', { resourceUri: shapeUri })) as unknown[]).filter(
        (type): type is string => typeof type === 'string'
      );
    },
    // Get the DataAuthorization linked with an AccessNeed
    async getByAccessNeed(this: DataAuthorizationsServiceThis, ctx: DataAuthorizationsContext) {
      return findScopedRecord(this, ctx, 'dataOwner', 'satisfiesAccessNeed', ctx.params.accessNeedUri);
    },
    // Get all the DataAuthorizations granted to an application
    async getForApp(this: DataAuthorizationsServiceThis, ctx: DataAuthorizationsContext) {
      const { appUri, podOwner } = ctx.params;
      if (!hasScopedAppIdentity(podOwner, appUri)) return [];

      const storageRoot = await ctx.call('solid-storage.getUrl', { webId: podOwner }, { timeout: 5000 });
      const containerUri = requireScopedAppContainer(await this.actions.getContainerUri({ webId: podOwner }, { parentCtx: ctx }), storageRoot, podOwner);

      const filteredContainer = await this.actions.list<LdResource>(
        {
          containerUri,
          filters: {
            'http://www.w3.org/ns/solid/interop#dataOwner': podOwner,
            'http://www.w3.org/ns/solid/interop#grantee': appUri
          },
          webId: 'system'
        },
        inPodOf(podOwner, ctx)
      );

      return exactScopedAppRecords(filteredContainer['ldp:contains'], podOwner, appUri, 'dataOwner', storageRoot);
    },
    // Delete DataAuthorizations which are not linked anymore to an AccessNeed (may happen on app upgrade)
    async deleteOrphans(this: DataAuthorizationsServiceThis, ctx: DataAuthorizationsContext) {
      const { appUri, podOwner } = ctx.params;
      const dataAuthorizations = await this.actions.getForApp<LdResource[]>({ appUri, podOwner }, { parentCtx: ctx });
      for (const dataAuthorization of dataAuthorizations) {
        try {
          await ctx.call('ldp.remote.get', { resourceUri: dataAuthorization['interop:satisfiesAccessNeed'] });
        } catch (e) {
          if ((e as { code?: unknown }).code === 404) {
            this.logger.info(
              `Deleting data authorization ${dataAuthorization.id} as it is not linked anymore with an existing access need...`
            );
            await this.actions.delete({ resourceUri: dataAuthorization.id, webId: podOwner });
          } else {
            throw e;
          }
        }
      }
    }
  },
  hooks: {
    before: {
      async post(ctx: DataAuthorizationsContext) {
        // Reject unsupported scopes before the consent fence or any ACL
        // side effect. Migration imports are nonprojecting below.
        if (ctx.meta.isMigration !== true) requireLegacyWholeRegistrationAuthorization(ctx.params.resource);
        await beforeSaiMutation(ctx, 'data-authorizations', ctx.params.resource, 'post');
        // For migration, we don't want to handle the following side-effects
        if (ctx.meta.isMigration === true) return;

        // The LDP post action requires its resource.
        const { resource } = ctx.params as { resource: LdResource };
        const podOwner = resource['interop:dataOwner'];
        const appUri = resource['interop:grantee'];
        const shapeTreeUri = resource['interop:registeredShapeTree'];
        const accessMode = arrayOf(resource['interop:accessMode']);

        const containerUri = await ctx.call<string>('data-registrations.generateFromShapeTree', { shapeTreeUri, podOwner });

        // await this.broker.call('type-registrations.bindApp', {
        //   containerUri,
        //   appUri,
        //   webId: podOwner
        // });

        // Give read-write permission to the application
        // For details, see https://github.com/assemblee-virtuelle/activitypods/issues/116
        await ctx.call('webacl.resource.addRights', {
          resourceUri: containerUri,
          additionalRights: {
            // Container rights
            user: {
              uri: appUri,
              read: accessMode.includes('acl:Read'),
              // Append on the container itself lets an append-only application POST new resources
              // (middlewares/ldp-write-permissions.mts checks it); default.append only covers contained resources.
              append: accessMode.includes('acl:Append'),
              write: accessMode.includes('acl:Write')
            },
            // Resources default rights
            default: {
              user: {
                uri: appUri,
                read: accessMode.includes('acl:Read'),
                append: accessMode.includes('acl:Append'),
                write: accessMode.includes('acl:Write'),
                control: accessMode.includes('acl:Control')
              }
            }
          },
          webId: 'system'
        });

        // Create a DataGrant with the same data, but replace interop:scopeOfAuthorization with interop:scopeOfGrant
        await ctx.call('data-grants.post', {
          resource: {
            ...ctx.params.resource,
            type: 'interop:DataGrant',
            'interop:scopeOfGrant': (ctx.params.resource as LdResource)['interop:scopeOfAuthorization'],
            'interop:scopeOfAuthorization': undefined
          },
          contentType: MIME_TYPES.JSON
        });
      },
      async delete(this: DataAuthorizationsServiceThis, ctx: DataAuthorizationsContext) {
        // Do not delete a selected-scope record through the old broad ACL
        // remover, even when the ATProto-specific fence is disabled.
        const resource = await this.actions.get(
          { resourceUri: ctx.params.resourceUri, webId: 'system' },
          { parentCtx: ctx }
        );
        requireLegacyWholeRegistrationAuthorization(resource);
        if (process.env.APODS_ATPROTO_SAI_NATIVE_FENCE_ENABLED === 'true') {
          await beforeSaiMutation(ctx, 'data-authorizations', resource, 'delete');
        }
      }
    },
    after: {
      async delete(ctx: DataAuthorizationsContext, res: DeleteResult) {
        requireLegacyWholeRegistrationAuthorization(res.oldData);
        const podOwner = res.oldData['interop:dataOwner'];
        const appUri = res.oldData['interop:grantee'];
        const shapeTreeUri = res.oldData['interop:registeredShapeTree'];

        const containerUri = await ctx.call<string | null | undefined>('data-registrations.getByShapeTree', {
          shapeTreeUri,
          podOwner
        });

        // The modes the app's other grants on the same data registration still give stay: the WebACL triples are the
        // same for each grant, so removing this grant's modes outright would take them from the others too (for
        // example when an upgrade narrows one of two needs on one registration, narrowToAccessNeed).
        const stillGranted = new Set<string>();
        if (containerUri) {
          const others = arrayOf(await ctx.call('data-authorizations.getForApp', { appUri, podOwner })) as LdResource[];
          for (const other of others) {
            // Only whole-registration grants give container-wide rights; a selected-instance one (migration imports)
            // covers single resources and justifies none of them.
            if (!other || other.id === res.oldData.id || !isLegacyWholeRegistrationAuthorization(other)) continue;
            if (
              other['interop:hasDataRegistration'] !== containerUri &&
              other['interop:registeredShapeTree'] !== shapeTreeUri
            ) {
              continue;
            }
            for (const mode of accessModes(other['interop:accessMode'])) stillGranted.add(mode);
          }
        }
        const accessMode = accessModes(res.oldData['interop:accessMode']).filter(mode => !stillGranted.has(mode));

        // In case of a migration, no container will be found so skip this part
        if (containerUri && accessMode.length > 0) {
          // await ctx.call('type-registrations.unbindApp', {
          //   containerUri,
          //   appUri,
          //   webId: podOwner
          // });

          // Mirror of what is done on the above hook
          await ctx.call('webacl.resource.removeRights', {
            resourceUri: containerUri,
            rights: {
              user: {
                uri: appUri,
                read: accessMode.includes('acl:Read'),
                append: accessMode.includes('acl:Append'),
                write: accessMode.includes('acl:Write')
              },
              default: {
                user: {
                  uri: appUri,
                  read: accessMode.includes('acl:Read'),
                  append: accessMode.includes('acl:Append'),
                  write: accessMode.includes('acl:Write'),
                  control: accessMode.includes('acl:Control')
                }
              }
            },
            webId: 'system'
          });
        }

        // Delete DataGrant that match the same AccessNeed
        const dataGrant = await ctx.call<LdResource | undefined>('data-grants.getByAccessNeed', {
          accessNeedUri: res.oldData['interop:satisfiesAccessNeed'],
          appUri,
          podOwner: res.oldData['interop:dataOwner']
        });
        if (dataGrant) {
          await ctx.call('data-grants.delete', {
            resourceUri: dataGrant.id,
            webId: 'system'
          });
        }

        return res;
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default DataAuthorizationsService;
