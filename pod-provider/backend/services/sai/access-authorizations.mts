import { findScopedRecord, exactScopedAppRecords, hasScopedAppIdentity, requireScopedAppContainer } from '../utils/sai-scoped-lookup.mts';
import type { ScopedLookupService } from '../utils/sai-scoped-lookup.mts';
import { ControlledContainerMixin, arrayOf } from '@semapps/ldp';
import { inPodOf } from '../utils/sai-pod-dataset.mts';
import { MIME_TYPES } from '@semapps/mime-types';
import { accessAuthorizationRecord } from '../utils/sai-native-records.mts';
import { beforeSaiMutation } from '../utils/atproto-sai-native-fence.mts';
import type { SaiMutationContext } from '../utils/atproto-sai-native-fence.mts';

// Provider-owned social Group capability grants are NOT WebACL permissions
// on a person's Pod collections/files. These rights are enforced by the
// provider's collective identity service only.
import { isGroupRight } from '../utils/collective-special-rights.mts';
import { scopesFromSpecialRights } from '../../lib/app-block-permissions.mts';
import { isOutboxCapabilityRight } from '../../lib/app-outbox-rights.mts';
import { appCollectionsGroupUri, appCreatorGroupUri, podUsername } from '../../utils/app-creator-rights.mts';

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
type LocalAction = <T = unknown>(params: Record<string, unknown>, opts?: { parentCtx: AccessAuthorizationsContext; meta?: { dataset?: string } }) =>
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
    reconcileAppRights: LocalAction;
  };
  logger: { info: (message: string) => void };
}

/**
 * Capability-only special rights (group rights, apods:WriteBlocks / apods:WriteMutes, and apods:Follow /
 * apods:Interact) are enforced by their own services and carry none of the legacy WebACL grants on the owner's data
 * (activities, WebID, collections, files).
 * An authorization that holds only such rights must not open the owner's files or collections: its consent screen
 * shows none of that. An authorization with no special rights at all gets the files rights (grantContainerRights).
 */
function isCapabilityOnlyRight(right: unknown) {
  return isGroupRight(right) || scopesFromSpecialRights([right]).length > 0 || isOutboxCapabilityRight(right);
}

function onlyCapabilityRights(rights: unknown) {
  return Array.isArray(rights) && rights.length > 0 && rights.every(isCapabilityOnlyRight);
}

const call = (ctx: AccessAuthorizationsContext, action: string, params: Record<string, unknown>, opts?: object) =>
  (ctx.call as unknown as (a: string, p: Record<string, unknown>, o?: object) => Promise<unknown>)(action, params, opts);

/**
 * The WebACL rights of an app on the owner's Pod that come from the special rights of its authorizations.
 *
 *  - apods:ReadInbox / apods:ReadOutbox: nothing here. The activities container holds both the activities the owner
 *    sent and those they received, so a right on it gave each of the two read on both. The app reads the activities
 *    of the collection its right covers through middlewares/app-control.mts (ldp.resource.get), and the collection
 *    itself as before. An app approved under the old rule loses its read on the container here.
 *  - apods:UpdateWebId: write on the WebID (unchanged).
 *  - Files: the app joins its creator group for this Pod (utils/app-creator-rights.mts), which has append on the files
 *    container, to upload. Each upload is then readable and writable by that group only
 *    (middlewares/app-creator-rights.mts): the app does not see or change the owner's other files or other apps' files.
 *  - apods:CreateCollection: the app also joins its collections group, which has append on the collections container.
 *    Each collection it makes is readable and writable by its creator group only. Without the right, nothing on the
 *    collections container.
 *
 * Before this, every app that was not capability-only got read and write on everything in the files and collections
 * containers (followers, following, bookmarks, the owner's uploads, other apps' collections and uploads), and kept
 * write on the files container after its removal. Those grants are taken off here too, so an app approved under the
 * old rules loses them when it is next approved or upgraded, or when one of its authorizations is made or removed
 * (repair.reconcileAppRights does it for every installed app at once), unless the owner approved the same rights on
 * that container as a data grant.
 */
async function grantContainerRights(ctx: AccessAuthorizationsContext, podOwner: string, appUri: string, rights: string[]) {
  const [activitiesUri, collectionsUri, filesUri] = await containerUris(ctx, podOwner);
  await removeLegacyContainerRights(ctx, podOwner, appUri, activitiesUri, collectionsUri, filesUri);

  if (rights.includes('apods:UpdateWebId')) {
    await call(ctx, 'webacl.resource.addRights', {
      resourceUri: podOwner,
      additionalRights: { user: { uri: appUri, write: true } },
      webId: 'system'
    });
  }

  const creatorGroup = appCreatorGroupUri(podOwner, appUri);
  await call(ctx, 'webacl.resource.addRights', {
    resourceUri: filesUri,
    additionalRights: { group: { uri: creatorGroup, append: true } },
    webId: 'system'
  });
  await joinGroup(ctx, podOwner, creatorGroup, appUri);

  const collectionsGroup = appCollectionsGroupUri(podOwner, appUri);
  if (rights.includes('apods:CreateCollection')) {
    await call(ctx, 'webacl.resource.addRights', {
      resourceUri: collectionsUri,
      additionalRights: { group: { uri: collectionsGroup, append: true } },
      webId: 'system'
    });
    await joinGroup(ctx, podOwner, collectionsGroup, appUri);
  } else {
    await leaveGroup(ctx, podOwner, collectionsGroup, appUri);
  }
}

/**
 * Takes off the rights given to the app itself for these special rights. The caller then reconciles the rest
 * (reconcileContainerRights): the app's groups, and the rights its other authorizations still give.
 */
async function revokeContainerRights(ctx: AccessAuthorizationsContext, podOwner: string, appUri: string, rights: string[]) {
  if (rights.includes('apods:UpdateWebId')) {
    await call(ctx, 'webacl.resource.removeRights', {
      resourceUri: podOwner,
      rights: { user: { uri: appUri, write: true } },
      webId: 'system'
    });
  }
}

/**
 * The grants of the old rules (see grantContainerRights): write on each container, and read and write on everything in
 * it. A data grant the owner approved on the same container gives the app the same WebACL triples for the modes it
 * names (data-authorizations.mts), so a mode stays when one of the app's data authorizations on that container names it,
 * and goes otherwise.
 */
async function removeLegacyContainerRights(
  ctx: AccessAuthorizationsContext,
  podOwner: string,
  appUri: string,
  activitiesUri: string,
  collectionsUri: string,
  filesUri: string
) {
  const dataAuthorizations = (arrayOf(await call(ctx, 'data-authorizations.getForApp', { appUri, podOwner })) as unknown[])
    .filter((a: unknown): a is LdResource => !!a && typeof a === 'object');
  const modesOn = (resourceUri: string) =>
    new Set(
      dataAuthorizations
        .filter((a: LdResource) => a['interop:hasDataRegistration'] === resourceUri)
        .flatMap((a: LdResource) => arrayOf(a['interop:accessMode']) as string[])
    );
  for (const resourceUri of [collectionsUri, filesUri]) {
    const modes = modesOn(resourceUri);
    const read = !modes.has('acl:Read');
    const write = !modes.has('acl:Write');
    if (!read && !write) continue;
    await call(ctx, 'webacl.resource.removeRights', {
      resourceUri,
      rights: {
        user: { uri: appUri, write },
        default: { user: { uri: appUri, read, write } }
      },
      webId: 'system'
    });
  }
  // The read apods:ReadInbox and apods:ReadOutbox gave on every activity (grantContainerRights).
  if (!modesOn(activitiesUri).has('acl:Read')) {
    await call(ctx, 'webacl.resource.removeRights', {
      resourceUri: activitiesUri,
      rights: { default: { user: { uri: appUri, read: true } } },
      webId: 'system'
    });
  }
}

async function containerUris(ctx: AccessAuthorizationsContext, podOwner: string) {
  return (await Promise.all([
    call(ctx, 'activitypub.activity.getContainerUri', { webId: podOwner }),
    call(ctx, 'activitypub.collection.getContainerUri', { webId: podOwner }),
    call(ctx, 'files.getContainerUri', { webId: podOwner })
  ])) as [string, string, string];
}

async function joinGroup(ctx: AccessAuthorizationsContext, podOwner: string, groupUri: string, appUri: string) {
  const meta = { meta: { dataset: podUsername(podOwner) } };
  if (!(await call(ctx, 'webacl.group.exist', { groupUri, webId: 'system' }, meta))) {
    // Made as the owner: the owner gets control over the group, and nobody else can see who is in it.
    await call(ctx, 'webacl.group.create', { groupUri, webId: podOwner }, meta);
  } else if (await isMember(ctx, podOwner, groupUri, appUri)) {
    // Adding again would only clear every cached right of the app (webacl.group.member-added).
    return;
  }
  await call(ctx, 'webacl.group.addMember', { groupUri, memberUri: appUri, webId: 'system' }, meta);
}

async function leaveGroup(ctx: AccessAuthorizationsContext, podOwner: string, groupUri: string, appUri: string) {
  if (!(await isMember(ctx, podOwner, groupUri, appUri))) return;
  await call(ctx, 'webacl.group.removeMember', { groupUri, memberUri: appUri, webId: 'system' }, {
    meta: { dataset: podUsername(podOwner) }
  });
}

async function isMember(ctx: AccessAuthorizationsContext, podOwner: string, groupUri: string, appUri: string) {
  return (
    (await call(ctx, 'webacl.group.isMember', { groupUri, memberId: appUri, webId: 'system' }, {
      meta: { dataset: podUsername(podOwner) }
    })) === true
  );
}

/** The app is no longer approved for anything but capabilities on this Pod: it leaves both of its groups. */
async function leaveAppGroups(ctx: AccessAuthorizationsContext, podOwner: string, appUri: string) {
  await leaveGroup(ctx, podOwner, appCreatorGroupUri(podOwner, appUri), appUri);
  await leaveGroup(ctx, podOwner, appCollectionsGroupUri(podOwner, appUri), appUri);
}

/**
 * `adding` is the special rights of an authorization being made, counted even if the list of the app's
 * authorizations does not show it yet.
 */
async function reconcileContainerRights(
  ctx: AccessAuthorizationsContext, podOwner: string, appUri: string, adding?: string[]
) {
  const remaining = await call(ctx, 'access-authorizations.getForApp', { appUri, podOwner });
  const full: string[][] = (arrayOf(remaining) as unknown[])
    .filter((a: unknown): a is LdResource => !!a && typeof a === 'object')
    .map((a: LdResource) => arrayOf(a['apods:hasSpecialRights']) as string[]);
  if (adding) full.push(adding);
  const grants = full.filter((rights: string[]) => !onlyCapabilityRights(rights));
  if (grants.length > 0) {
    const rights: string[] = [...new Set(grants.flat())];
    await grantContainerRights(ctx, podOwner, appUri, rights);
  } else {
    const [activitiesUri, collectionsUri, filesUri] = await containerUris(ctx, podOwner);
    await removeLegacyContainerRights(ctx, podOwner, appUri, activitiesUri, collectionsUri, filesUri);
    await leaveAppGroups(ctx, podOwner, appUri);
  }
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
      // One answer per access need for the whole run: two groups can share a need, and once the first visit has
      // removed its grant (data-authorizations.narrowToAccessNeed) the second must not read it as a new approval.
      const dataAuthorizationOf = new Map<unknown, unknown>();

      for (const accessNeedGroupUri of arrayOf(accessNeedGroups)) {
        const accessNeedGroup = await ctx.call<LdResource>('ldp.remote.get', { resourceUri: accessNeedGroupUri });
        const dataAuthorizationsUris: unknown[] = [];
        const specialRightsUris: unknown[] = [];

        if (acceptedAccessNeeds) {
          for (const accessNeedUri of arrayOf(accessNeedGroup['interop:hasAccessNeed'])) {
            if (acceptedAccessNeeds.includes(accessNeedUri)) {
              // None when an upgrade's need no longer asks for any mode the owner approved
              if (!dataAuthorizationOf.has(accessNeedUri)) {
                dataAuthorizationOf.set(
                  accessNeedUri,
                  await ctx.call('data-authorizations.generateFromAccessNeed', { accessNeedUri, podOwner, appUri })
                );
              }
              const dataAuthorizationUri = dataAuthorizationOf.get(accessNeedUri);
              if (dataAuthorizationUri) dataAuthorizationsUris.push(dataAuthorizationUri);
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
                  resource: accessAuthorizationRecord({
                    podOwner, appUri, agentUri: await ctx.call('auth-agent.getResourceUri', { webId: podOwner }),
                    groupUri: accessNeedGroupUri, dataAuthorizationUris: dataAuthorizationsUris, specialRightsUris
                  }),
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
        inPodOf(podOwner, ctx)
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
      // From all of the app's authorizations, this one included: another one may hold a right this one lacks
      // (apods:CreateCollection, say), which must not be taken away here.
      await reconcileContainerRights(ctx, podOwner as string, appUri as string, arrayOf(specialRightsUris) as string[]);
    },
    async removePermissionsFromSpecialRights(ctx: AccessAuthorizationsContext) {
      const { podOwner, appUri, specialRightsUris } = ctx.params as AccessAuthorizationsParams & { specialRightsUris: string[] };
      if (onlyCapabilityRights(specialRightsUris)) return;
      await revokeContainerRights(ctx, podOwner as string, appUri as string, arrayOf(specialRightsUris) as string[]);

      // Rights this authorization shares with the app's other authorizations (each one that is not capability-only
      // gets the files rights, for one) come back from those. With none left, the app leaves its groups, and with
      // them every right on what it added to the Pod; approving it again gives them back.
      await reconcileContainerRights(ctx, podOwner as string, appUri as string);
    },
    /**
     * Brings an app's WebACL rights from special rights in line with all of its authorizations on the Pod: the
     * rights of the ones that are not capability-only, or none (and out of its groups) when there are none. Run when
     * the app is approved or upgraded, so an app approved under the old rules (see grantContainerRights) loses their
     * grants and joins its groups, and by repair.reconcileAppRights for the apps already installed.
     */
    async reconcileAppRights(ctx: AccessAuthorizationsContext) {
      const { podOwner, appUri } = ctx.params;
      if (!hasScopedAppIdentity(podOwner, appUri)) return;
      await reconcileContainerRights(ctx, podOwner as string, appUri as string);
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
