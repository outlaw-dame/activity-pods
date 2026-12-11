import { findScopedRecord, exactScopedAppRecords, hasScopedAppIdentity, requireScopedAppContainer } from '../utils/sai-scoped-lookup.mts';
import type { ScopedLookupService } from '../utils/sai-scoped-lookup.mts';
import { ControlledContainerMixin, arrayOf } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import { beforeSaiMutation } from '../utils/atproto-sai-native-fence.mts';
import type { SaiMutationContext } from '../utils/atproto-sai-native-fence.mts';

// Provider-owned social Group capability grants are NOT WebACL permissions
// on a person's Pod collections/files. These rights are enforced by the
// provider's collective identity service only.
import { isGroupRight } from '../utils/collective-special-rights.mts';
import { scopesFromSpecialRights } from '../../lib/app-block-permissions.mts';

/** An AccessAuthorization, an AccessNeedGroup or an AccessGrant, as JSON-LD. */
type LdResource = Record<string, unknown> & { id?: string };
/** The parameters of the actions and of the ControlledContainerMixin actions the hooks wrap. */
interface AccessAuthorizationsParams {
  accessNeedGroups?: unknown;
  acceptedAccessNeeds?: string[];
  acceptedSpecialRights?: string[];
  accessNeedGroupUri?: string;
  specialRightsUris?: string[];
  podOwner?: string;
  appUri?: string;
  resource?: LdResource;
  resourceUri?: string;
}
/** The parts of a Moleculer Context the actions and the hooks use. */
interface AccessAuthorizationsContext extends SaiMutationContext {
  params: AccessAuthorizationsParams;
  meta: { isMigration?: boolean; webId?: unknown; impersonatedUser?: unknown };
  call: <T = unknown>(action: string, params: Record<string, unknown>, opts?: { timeout: number }) => Promise<T>;
}
/** The result of the LDP delete action, as the after-hook reads it. */
interface DeleteResult {
  oldData: LdResource;
  resourceUri: string;
}
/** The Group consent fence that a Group-capability mutation holds from its before-hook to its after-hook. */
type HeldGroupMutation = Record<string, unknown> & { principal: unknown; app: unknown; token: string };
type LocalAction = <T = unknown>(params: Record<string, unknown>, opts?: { parentCtx: AccessAuthorizationsContext }) =>
  Promise<T>;
/** The parts of the service the actions and the hooks use. */
interface AccessAuthorizationsServiceThis {
  actions: ScopedLookupService['actions'] & {
    getByAccessNeedGroup: LocalAction;
    getContainerUri: LocalAction;
    list: LocalAction;
    getForApp: LocalAction;
    post: LocalAction;
    delete: LocalAction;
    addPermissionsFromSpecialRights: LocalAction;
    removePermissionsFromSpecialRights: LocalAction;
  };
  logger: { info: (message: string) => void };
}

/**
 * Capability-only special rights (group rights, and apods:WriteBlocks / apods:WriteMutes) are enforced by their own
 * services and carry none of the legacy WebACL grants on the owner's data (activities, WebID, collections, files).
 * An authorization that holds only such rights must not open the owner's files or collections: its consent screen
 * shows none of that. An authorization with no special rights at all keeps the legacy grants, as before.
 */
function isCapabilityOnlyRight(right: unknown) {
  return isGroupRight(right) || scopesFromSpecialRights([right]).length > 0;
}

function onlyCapabilityRights(rights: unknown) {
  return Array.isArray(rights) && rights.length > 0 && rights.every(isCapabilityOnlyRight);
}

// Never store internal mutation tokens in propagating ctx.meta or client data.
const inFlightGroupMutations = new WeakMap<AccessAuthorizationsContext, HeldGroupMutation>();
async function beginGroupMutation(ctx: AccessAuthorizationsContext, resource: LdResource) {
  const principal = resource['interop:grantedBy'];
  const app = resource['interop:grantee'];
  const result = await ctx.call<{ status?: unknown; token?: unknown } | null | undefined>(
    'collective-consent-fence.begin', { principal, app });
  if (!result || result.status !== 'blocked' || typeof result.token !== 'string' ||
      !/^[0-9a-f-]{36}$/u.test(result.token)) {
    throw new Error('COLLECTIVE_CONSENT_FENCE_UNVERIFIED');
  }
  const { token } = result;
  inFlightGroupMutations.set(ctx, { principal, app, token });
}
async function finishGroupMutation(ctx: AccessAuthorizationsContext) {
  const held = inFlightGroupMutations.get(ctx);
  if (!held) return;
  // A failed after-hook intentionally leaves durable pending state blocked.
  await ctx.call('collective-consent-fence.finish', held);
  inFlightGroupMutations.delete(ctx);
}

// Return true if all elements of a1 can be found on a2. Order does not matter.
const arraysEqual = (a1: unknown, a2: unknown) =>
  arrayOf(a1).length === arrayOf(a2).length && arrayOf(a1).every(i => arrayOf(a2).includes(i));

// See https://solid.github.io/data-interoperability-panel/specification/#access-authorization
export const AccessAuthorizationsService = {
  name: 'access-authorizations',
  mixins: [ControlledContainerMixin],
  settings: {
    acceptedTypes: ['interop:AccessAuthorization'],
    excludeFromMirror: true,
    activateTombstones: false,
    typeIndex: 'private'
  },
  actions: {
    put() {
      throw new Error(`The resources of type interop:AccessAuthorization are immutable`);
    },
    patch() {
      throw new Error(`The resources of type interop:AccessAuthorization are immutable`);
    },
    /**
     * Generate AccessAuthorizations based on a provided list of AccessNeedGroups
     */
    async generateFromAccessNeedGroups(this: AccessAuthorizationsServiceThis, ctx: AccessAuthorizationsContext) {
      const { accessNeedGroups, acceptedAccessNeeds, acceptedSpecialRights, podOwner, appUri } = ctx.params;
      const accessAuthorizationsUris: unknown[] = [];

      for (const accessNeedGroupUri of arrayOf(accessNeedGroups)) {
        const accessNeedGroup = await ctx.call<LdResource>('ldp.remote.get', { resourceUri: accessNeedGroupUri });
        const dataAuthorizationsUris: unknown[] = [];
        const specialRightsUris: unknown[] = [];

        if (acceptedAccessNeeds) {
          for (const accessNeedUri of arrayOf(accessNeedGroup['interop:hasAccessNeed'])) {
            if (acceptedAccessNeeds.includes(accessNeedUri)) {
              dataAuthorizationsUris.push(
                await ctx.call('data-authorizations.generateFromAccessNeed', { accessNeedUri, podOwner, appUri })
              );
            }
          }
        }

        if (acceptedSpecialRights) {
          for (const specialRightUri of arrayOf(accessNeedGroup['apods:hasSpecialRights'])) {
            if (acceptedSpecialRights.includes(specialRightUri)) {
              specialRightsUris.push(specialRightUri);
            }
          }
        }

        // Check if an access grant already exist for this AccessNeedGroup
        const accessAuthorization = await this.actions.getByAccessNeedGroup<LdResource | undefined>(
          { accessNeedGroupUri, podOwner, appUri },
          { parentCtx: ctx }
        );

        // Only created the corresponding AccessAuthorization if a right was granted
        if (dataAuthorizationsUris.length > 0 || specialRightsUris.length > 0) {
          if (
            accessAuthorization &&
            arraysEqual(accessAuthorization['interop:hasDataAuthorization'], dataAuthorizationsUris) &&
            arraysEqual(accessAuthorization['apods:hasSpecialRights'], specialRightsUris)
          ) {
            this.logger.info(
              `Found access authorization ${accessAuthorization.id} linked with access need group ${accessNeedGroupUri}`
            );
            accessAuthorizationsUris.push(accessAuthorization.id);
          } else {
            if (accessAuthorization) {
              this.logger.info(
                `Deleting access authorization ${accessAuthorization.id} before recreating one as it does not grant the same rights`
              );
              await this.actions.delete({ resourceUri: accessAuthorization.id, webId: podOwner });
            }
            accessAuthorizationsUris.push(
              await this.actions.post(
                {
                  resource: {
                    type: 'interop:AccessAuthorization',
                    'interop:grantedBy': podOwner,
                    'interop:grantedWith': await ctx.call('auth-agent.getResourceUri', { webId: podOwner }),
                    'interop:grantedAt': new Date().toISOString(),
                    'interop:grantee': appUri,
                    'interop:hasAccessNeedGroup': accessNeedGroupUri,
                    'interop:hasDataAuthorization': dataAuthorizationsUris,
                    'apods:hasSpecialRights': specialRightsUris
                  },
                  contentType: MIME_TYPES.JSON
                },
                { parentCtx: ctx }
              )
            );
          }
        } else if (accessAuthorization) {
          this.logger.info(
            `Deleting access authorization ${accessAuthorization.id} as no related access needs were granted`
          );
          await this.actions.delete({ resourceUri: accessAuthorization.id, webId: podOwner });
        }
      }
    },
    // Get all the AccessAuthorizations granted to an application
    async getForApp(this: AccessAuthorizationsServiceThis, ctx: AccessAuthorizationsContext) {
      const { appUri, podOwner } = ctx.params;
      if (!hasScopedAppIdentity(podOwner, appUri)) return [];

      const storageRoot = await ctx.call('solid-storage.getUrl', { webId: podOwner }, { timeout: 5000 });
      const containerUri = requireScopedAppContainer(await this.actions.getContainerUri({ webId: podOwner }, { parentCtx: ctx }), storageRoot, podOwner);

      const filteredContainer = await this.actions.list<LdResource>(
        {
          containerUri,
          filters: {
            'http://www.w3.org/ns/solid/interop#grantedBy': podOwner,
            'http://www.w3.org/ns/solid/interop#grantee': appUri
          },
          webId: 'system'
        },
        { parentCtx: ctx }
      );

      return exactScopedAppRecords(filteredContainer['ldp:contains'], podOwner, appUri, 'grantedBy', storageRoot);
    },
    // Get the AccessAuthorization linked with an AccessNeedGroup
    async getByAccessNeedGroup(this: AccessAuthorizationsServiceThis, ctx: AccessAuthorizationsContext) {
      return findScopedRecord(this, ctx, 'grantedBy', 'hasAccessNeedGroup', ctx.params.accessNeedGroupUri);
    },
    // Get all the special rights granted to an application
    async getSpecialRights(this: AccessAuthorizationsServiceThis, ctx: AccessAuthorizationsContext) {
      const { appUri, podOwner } = ctx.params;

      const accessAuthorizations = await this.actions.getForApp<LdResource[]>({ appUri, podOwner }, { parentCtx: ctx });

      return accessAuthorizations.reduce((acc: unknown[], cur) => {
        if (cur['apods:hasSpecialRights']) acc.push(...arrayOf(cur['apods:hasSpecialRights']));
        return acc;
      }, []);
    },
    async addPermissionsFromSpecialRights(ctx: AccessAuthorizationsContext) {
      const { podOwner, appUri, specialRightsUris } = ctx.params as AccessAuthorizationsParams & { specialRightsUris: string[] };
      if (onlyCapabilityRights(specialRightsUris)) return;

      // Give read permissions on all activities, if requested
      if (specialRightsUris.includes('apods:ReadInbox') || specialRightsUris.includes('apods:ReadOutbox')) {
        await ctx.call('webacl.resource.addRights', {
          resourceUri: await ctx.call('activitypub.activity.getContainerUri', { webId: podOwner }),
          additionalRights: {
            default: {
              user: {
                uri: appUri,
                read: true
              }
            }
          },
          webId: 'system'
        });
      }

      // Give update permission on user's webId, if requested
      if (specialRightsUris.includes('apods:UpdateWebId')) {
        await ctx.call('webacl.resource.addRights', {
          resourceUri: podOwner,
          additionalRights: {
            user: {
              uri: appUri,
              write: true
            }
          },
          webId: 'system'
        });
      }

      // Give read/write permissions on all existing collections
      // plus permission to create collection, if it was requested
      await ctx.call('webacl.resource.addRights', {
        resourceUri: await ctx.call('activitypub.collection.getContainerUri', { webId: podOwner }),
        additionalRights: {
          default: {
            user: {
              uri: appUri,
              read: true,
              write: true
            }
          },
          user: specialRightsUris.includes('apods:CreateCollection')
            ? {
                uri: appUri,
                write: true
              }
            : undefined
        },
        webId: 'system'
      });

      // Give read/write permissions on the files container
      await ctx.call('webacl.resource.addRights', {
        resourceUri: await ctx.call('files.getContainerUri', { webId: podOwner }),
        additionalRights: {
          user: {
            uri: appUri,
            write: true
          },
          default: {
            user: {
              uri: appUri,
              read: true,
              write: true
            }
          }
        },
        webId: 'system'
      });
    },
    async removePermissionsFromSpecialRights(ctx: AccessAuthorizationsContext) {
      const { podOwner, appUri, specialRightsUris } = ctx.params as AccessAuthorizationsParams & { specialRightsUris: string[] };
      if (onlyCapabilityRights(specialRightsUris)) return;

      // Remove read permissions on all activities, if requested
      if (specialRightsUris.includes('apods:ReadInbox') || specialRightsUris.includes('apods:ReadOutbox')) {
        await ctx.call('webacl.resource.removeRights', {
          resourceUri: await ctx.call('activitypub.activity.getContainerUri', { webId: podOwner }),
          rights: {
            default: {
              user: {
                uri: appUri,
                read: true
              }
            }
          },
          webId: 'system'
        });
      }

      // Remove update permission on user's webId, if requested
      if (specialRightsUris.includes('apods:UpdateWebId')) {
        await ctx.call('webacl.resource.removeRights', {
          resourceUri: podOwner,
          rights: {
            user: {
              uri: appUri,
              write: true
            }
          },
          webId: 'system'
        });
      }

      // Remove read/write permissions on all existing collections
      // plus permission to create collection, if it was requested
      await ctx.call('webacl.resource.removeRights', {
        resourceUri: await ctx.call('activitypub.collection.getContainerUri', { webId: podOwner }),
        rights: {
          default: {
            user: {
              uri: appUri,
              read: true,
              write: true
            }
          },
          user: specialRightsUris.includes('apods:CreateCollection')
            ? {
                uri: appUri,
                write: true
              }
            : undefined
        },
        webId: 'system'
      });

      // Remove read/write permissions on the files container
      await ctx.call('webacl.resource.removeRights', {
        resourceUri: await ctx.call('files.getContainerUri', { webId: podOwner }),
        rights: {
          default: {
            user: {
              uri: appUri,
              read: true,
              write: true
            }
          }
        },
        webId: 'system'
      });
    },
    // Delete AccessAuthorizations which are not linked to an AccessNeedGroup (may happen on app upgrade)
    async deleteOrphans(this: AccessAuthorizationsServiceThis, ctx: AccessAuthorizationsContext) {
      const { appUri, podOwner } = ctx.params;
      const accessAuthorizations = await this.actions.getForApp<LdResource[]>({ appUri, podOwner }, { parentCtx: ctx });
      for (const accessAuthorization of accessAuthorizations) {
        try {
          await ctx.call('ldp.remote.get', { resourceUri: accessAuthorization['interop:hasAccessNeedGroup'] });
        } catch (e) {
          if ((e as { code?: unknown }).code === 404) {
            this.logger.info(
              `Deleting access authorization ${accessAuthorization.id} as it is not linked anymore with an existing access need group...`
            );
            await this.actions.delete({ resourceUri: accessAuthorization.id, webId: podOwner });
          } else {
            throw e;
          }
        }
      }
    }
  },
  hooks: {
    before: {
      // Pre-write barrier: a group-capability mutation must be persisted as
      // blocked BEFORE the native SAI LDP post/delete is allowed to commit.
      // This is deny-first only. There is intentionally no unsafe automatic
      // regrant until all SAI and account mutation paths are serialized.
      async post(ctx: AccessAuthorizationsContext) {
        const resource = ctx.params.resource || {};
        await beforeSaiMutation(ctx, 'access-authorizations', resource, 'post');
        if (process.env.PROVIDER_COLLECTIVES_CONSENT_BRIDGE_ENABLED !== 'true') return;
        const rights = arrayOf(resource['apods:hasSpecialRights']);
        if (!rights.some(isGroupRight)) return;
        await beginGroupMutation(ctx, resource);
      },
      async delete(ctx: AccessAuthorizationsContext) {
        const groupFenceEnabled = process.env.PROVIDER_COLLECTIVES_CONSENT_BRIDGE_ENABLED === 'true';
        const repoFenceEnabled = process.env.APODS_ATPROTO_SAI_NATIVE_FENCE_ENABLED === 'true';
        if (!groupFenceEnabled && !repoFenceEnabled) return;

        // Read the persisted authorization once for both fences. The caller
        // cannot choose which existing permissions need revocation.
        const resource = await ctx.call<LdResource | null | undefined>('access-authorizations.get', {
          resourceUri: ctx.params.resourceUri, webId: 'system'
        });
        if (repoFenceEnabled) {
          await beforeSaiMutation(ctx, 'access-authorizations', resource, 'delete');
        }
        if (groupFenceEnabled &&
            arrayOf(resource?.['apods:hasSpecialRights']).some(isGroupRight)) {
          await beginGroupMutation(ctx, resource as LdResource);
        }
      }
    },
    after: {
      // The LDP post action requires its resource.
      async post(this: AccessAuthorizationsServiceThis, ctx: AccessAuthorizationsContext & {
        params: { resource: LdResource };
      }, res: unknown) {
        const podOwner = ctx.params.resource['interop:grantedBy'];

        // Attach the AccessAuthorization to the AuthorizationRegistry
        await ctx.call('auth-registry.add', {
          podOwner,
          accessAuthorizationUri: res
        });

        // For migration, we don't want this to go further
        if (ctx.meta.isMigration === true) {
          await finishGroupMutation(ctx);
          return;
        }

        // Add permissions based on the special rights
        await this.actions.addPermissionsFromSpecialRights(
          {
            podOwner,
            appUri: ctx.params.resource['interop:grantee'],
            specialRightsUris: arrayOf(ctx.params.resource['apods:hasSpecialRights'])
          },
          { parentCtx: ctx }
        );

        // Get DataGrants corresponding to DataAuthorizations
        const dataGrantsUris = [];
        for (const dataAuthorizationUri of arrayOf(ctx.params.resource['interop:hasDataAuthorization'])) {
          const grant = await ctx.call<LdResource | null | undefined>('data-grants.getByDataAuthorization', {
            dataAuthorizationUri, podOwner, appUri: ctx.params.resource['interop:grantee']
          });
          if (!grant?.id) throw new Error('Missing scoped SAI data grant');
          dataGrantsUris.push(grant.id);
        }

        // Create a AccessGrant with the same data, except interop:grantedWith and interop:hasDataAuthorization
        await ctx.call('access-grants.post', {
          resource: {
            ...ctx.params.resource,
            type: 'interop:AccessGrant',
            'interop:grantedWith': undefined,
            'interop:hasDataAuthorization': undefined,
            'interop:hasDataGrant': dataGrantsUris
          },
          contentType: MIME_TYPES.JSON
        });

        await finishGroupMutation(ctx);
        return res;
      },
      // Mirror of the above hook
      async delete(this: AccessAuthorizationsServiceThis, ctx: AccessAuthorizationsContext, res: DeleteResult) {
        await this.actions.removePermissionsFromSpecialRights(
          {
            podOwner: res.oldData['interop:grantedBy'],
            appUri: res.oldData['interop:grantee'],
            specialRightsUris: arrayOf(res.oldData['apods:hasSpecialRights'])
          },
          { parentCtx: ctx }
        );

        // Detach the AccessAuthorization from the AuthorizationRegistry
        await ctx.call('auth-registry.remove', {
          podOwner: res.oldData['interop:grantedBy'],
          accessAuthorizationUri: res.resourceUri
        });

        // Delete AccessGrant that match the same AccessNeedGroup
        const accessGrant = await ctx.call<LdResource | null | undefined>('access-grants.getByAccessNeedGroup', {
          accessNeedGroupUri: res.oldData['interop:hasAccessNeedGroup'],
          appUri: res.oldData['interop:grantee'],
          podOwner: res.oldData['interop:grantedBy']
        });
        if (accessGrant) {
          await ctx.call('access-grants.delete', {
            resourceUri: accessGrant.id,
            webId: 'system'
          });
        }

        await finishGroupMutation(ctx);
        return res;
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default AccessAuthorizationsService;
