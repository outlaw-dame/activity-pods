import { ControlledContainerMixin, arrayOf } from '@semapps/ldp';
import { inPodOf } from '../utils/sai-pod-dataset.mts';
import { MIME_TYPES } from '@semapps/mime-types';
import { applicationRegistrationRecord } from '../utils/sai-native-records.mts';
import { parseApprovedApps } from '../utils/collective-access-policy.mts';
import { exactNativeAppRegistration, hasNativeAppLookupIdentity } from '../utils/sai-v23-policy.mts';
import { nativeScopedEndpointEnabled } from '../utils/sai-scoped-release.mts';
import { beginScopedLifecycle, finishScopedLifecycle, scopedAppAdmissionOpen } from '../utils/sai-scoped-lifecycle.mts';

/** An ApplicationRegistration, an Application or an authorization, as the actions answer them. */
type LdResource = Record<string, unknown>;
/** The parameters of the actions and of the ControlledContainerMixin actions the hooks wrap. */
interface AppRegistrationsParams {
  appUri?: string;
  agentUri?: string;
  podOwner?: string;
  acceptedAccessNeeds?: unknown;
  acceptedSpecialRights?: unknown;
  resource?: LdResource;
  resourceUri?: string;
}
/** The parts of a Moleculer Context the actions, the hooks and the helpers use. */
interface AppRegistrationsContext {
  params: AppRegistrationsParams;
  meta: { webId?: unknown; impersonatedUser?: unknown; dataset?: unknown };
  call: <T = unknown>(action: string, params: object) => Promise<T>;
}
/** The answer of ldp.resource.delete, as the after hook reads it. */
interface DeleteResult {
  resourceUri: string;
  oldData: LdResource;
}
/** The answer of collective-consent-fence.begin. */
interface FenceBeginResult {
  status?: unknown;
  token?: unknown;
}
/** A registration held while its write is in flight. */
interface HeldRegistration {
  principal: unknown;
  app: unknown;
  token: string;
}
type LocalAction = <T = unknown>(
  params: Record<string, unknown>,
  opts: { parentCtx: AppRegistrationsContext; meta?: { dataset?: string } }
) => Promise<T>;
/** The parts of the service the actions use. */
interface AppRegistrationsServiceThis {
  actions: {
    getForApp: LocalAction;
    getContainerUri: LocalAction;
    list: LocalAction;
    put: LocalAction;
    post: LocalAction;
  };
}

// Do not add a Group consent barrier to every unrelated local SAI app install,
// upgrade or removal. Only apps explicitly eligible to create Groups require
// this extra settings-dataset transaction. Runtime policy changes require the
// documented quiescent allowlist rollout; never infer eligibility from a
// client-provided rights document.
let cachedPolicy: string | null = null;
let cachedApprovedApps = new Set<string>();
function isCollectiveApproved(app: unknown) {
  const policy = process.env.PROVIDER_COLLECTIVES_APPROVED_APPS || '';
  if (cachedPolicy !== policy) {
    cachedApprovedApps = new Set(parseApprovedApps(policy));
    cachedPolicy = policy;
  }
  return typeof app === 'string' && cachedApprovedApps.has(app);
}

// Per-action, non-propagating context. Crashed/failed writes stay blocked.
const inFlightRegistrations = new WeakMap<AppRegistrationsContext, HeldRegistration>();
async function beginRegistrationMutation(ctx: AppRegistrationsContext, resource: LdResource) {
  const principal = resource['interop:registeredBy'];
  const app = resource?.['interop:registeredAgent'];
  if (!isCollectiveApproved(app)) return;
  const result = await ctx.call<FenceBeginResult | null>('collective-consent-fence.begin', { principal, app });
  if (
    !result ||
    result.status !== 'blocked' ||
    typeof result.token !== 'string' ||
    !/^[0-9a-f-]{36}$/u.test(result.token)
  ) {
    throw new Error('COLLECTIVE_CONSENT_FENCE_UNVERIFIED');
  }
  const { token } = result;
  inFlightRegistrations.set(ctx, { principal, app, token });
}
async function finishRegistrationMutation(ctx: AppRegistrationsContext) {
  const held = inFlightRegistrations.get(ctx);
  if (!held) return;
  await ctx.call('collective-consent-fence.finish', held);
  inFlightRegistrations.delete(ctx);
}

export const AppRegistrationsService = {
  name: 'app-registrations',
  mixins: [ControlledContainerMixin],
  settings: {
    acceptedTypes: ['interop:ApplicationRegistration'],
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
    async createOrUpdate(this: AppRegistrationsServiceThis, ctx: AppRegistrationsContext) {
      const { appUri, podOwner, acceptedAccessNeeds, acceptedSpecialRights } = ctx.params;

      // First clean up orphans grants. This will remove all associated rights before they are added back below.
      await ctx.call('data-authorizations.deleteOrphans', { appUri, podOwner });
      await ctx.call('access-authorizations.deleteOrphans', { appUri, podOwner });

      // Get the app from the remote server, not the local cache
      const app = await ctx.call<LdResource>('ldp.remote.getNetwork', { resourceUri: appUri });

      // Generate AccessAuthorizations, DataAuthorizations, AccessGrants and DataGrants, unless they already exists
      await ctx.call('access-authorizations.generateFromAccessNeedGroups', {
        accessNeedGroups: app['interop:hasAccessNeedGroup'],
        acceptedAccessNeeds,
        acceptedSpecialRights,
        podOwner,
        appUri
      });

      // Authorizations that did not change are kept as they are: bring the rights they give in line too
      // (services/sai/access-authorizations.mts grantContainerRights).
      await ctx.call('access-authorizations.reconcileAppRights', { podOwner, appUri });

      // Retrieve the AccessGrants (which may, or may not, have changed)
      const accessGrants = await ctx.call<LdResource[]>('access-grants.getForApp', { appUri, podOwner });

      const appRegistration = await this.actions.getForApp<LdResource | undefined>(
        { appUri, podOwner },
        { parentCtx: ctx }
      );

      if (appRegistration) {
        await this.actions.put(
          {
            resource: {
              ...appRegistration,
              'interop:updatedAt': new Date().toISOString(),
              'interop:hasAccessGrant': accessGrants.map(r => r.id || r['@id'])
            },
            contentType: MIME_TYPES.JSON
          },
          { parentCtx: ctx }
        );

        return appRegistration.id;
      } else {
        const appRegistrationUri = await this.actions.post(
          {
            resource: applicationRegistrationRecord({
              podOwner, appUri, agentUri: await ctx.call('auth-agent.getResourceUri', { webId: podOwner }),
              grantUris: accessGrants.map(r => r.id || r['@id'])
            }),
            contentType: MIME_TYPES.JSON
          },
          { parentCtx: ctx }
        );

        return appRegistrationUri;
      }
    },
    async getForApp(this: AppRegistrationsServiceThis, ctx: AppRegistrationsContext) {
      const { appUri, podOwner } = ctx.params;

      // Native bootstrap and anonymous requests are not application grants.
      // Deny privilege by returning no registration before any lookup.
      if (!hasNativeAppLookupIdentity(podOwner, appUri)) return undefined;

      const containerUri = await this.actions.getContainerUri({ webId: podOwner }, { parentCtx: ctx });

      const filteredContainer = await this.actions.list<{ 'ldp:contains'?: LdResource[] }>(
        {
          containerUri,
          filters: {
            'http://www.w3.org/ns/solid/interop#registeredAgent': appUri,
            'http://www.w3.org/ns/solid/interop#registeredBy': podOwner
          },
          webId: 'system'
        },
        inPodOf(podOwner, ctx)
      );

      return exactNativeAppRegistration(filteredContainer['ldp:contains'], podOwner, appUri);
    },
    // Upstream 2.3 action name, same persisted native registration.
    async getForAgent(this: AppRegistrationsServiceThis, ctx: AppRegistrationsContext) {
      const { agentUri, podOwner } = ctx.params;
      return this.actions.getForApp({ appUri: agentUri, podOwner }, { parentCtx: ctx });
    },
    async isRegistered(this: AppRegistrationsServiceThis, ctx: AppRegistrationsContext) {
      const { appUri, podOwner } = ctx.params;
      if (!await scopedAppAdmissionOpen(ctx,podOwner,appUri)) return false;
      return !!(await this.actions.getForApp({ appUri, podOwner }, { parentCtx: ctx }));
    }
  },
  hooks: {
    before: {
      async post(ctx: AppRegistrationsContext) {
        const resource = ctx.params.resource || {};
        await beginScopedLifecycle(ctx,resource,'post');
        // Preserve the separate collective consent fence.
        if (process.env.PROVIDER_COLLECTIVES_CONSENT_BRIDGE_ENABLED === 'true') await beginRegistrationMutation(ctx, resource);
      },
      async put(ctx: AppRegistrationsContext) {
        if (process.env.PROVIDER_COLLECTIVES_CONSENT_BRIDGE_ENABLED !== 'true' && !nativeScopedEndpointEnabled()) return;
        const resource = ctx.params.resource || {};
        const resourceUri = ctx.params.resourceUri || resource.id || resource['@id'];
        // A client-supplied replacement body is not an authority for changing
        // the registration owner or app identifier. Read the persisted record.
        if (!resourceUri) throw new Error('SAI_REGISTRATION_URI_REQUIRED');
        const stored = await ctx.call<LdResource | null>('app-registrations.get', {
          resourceUri,
          webId: 'system'
        });
        if (
          !stored ||
          stored['interop:registeredBy'] !== resource['interop:registeredBy'] ||
          stored['interop:registeredAgent'] !== resource['interop:registeredAgent']
        ) {
          throw new Error('SAI_REGISTRATION_IDENTITY_IMMUTABLE');
        }
        await beginScopedLifecycle(ctx,stored,'put');
        if (process.env.PROVIDER_COLLECTIVES_CONSENT_BRIDGE_ENABLED === 'true') await beginRegistrationMutation(ctx, stored);
      },
      async delete(ctx: AppRegistrationsContext) {
        const resource = await ctx.call<LdResource>('app-registrations.get', {
          resourceUri: ctx.params.resourceUri,
          webId: 'system'
        });
        // The app's sign-ins until now renew no more, even if it is registered again. Before the delete, so that a
        // failure stops the removal rather than leaving renewals that would come back with a new registration.
        await ctx.call('solid-oidc.fenceAppSignIns', {
          podOwner: resource['interop:registeredBy'],
          appUri: resource['interop:registeredAgent']
        });
        if (process.env.PROVIDER_COLLECTIVES_CONSENT_BRIDGE_ENABLED !== 'true' && !nativeScopedEndpointEnabled()) return;
        await beginScopedLifecycle(ctx,resource,'delete');
        if (process.env.PROVIDER_COLLECTIVES_CONSENT_BRIDGE_ENABLED === 'true') await beginRegistrationMutation(ctx, resource);
      }
    },
    after: {
      async post(ctx: AppRegistrationsContext & { params: { resource: LdResource } }, res: string) {
        const appUri = ctx.params.resource['interop:registeredAgent'];
        const webId = ctx.params.resource['interop:registeredBy'];

        // Keep in cache the Application resource. This is useful for:
        // - Display the application details in the app store even if it's offline
        // - Known when the app must be upgraded by comparing the dc:modified predicate
        await ctx.call('ldp.remote.store', { resourceUri: appUri, webId });
        await ctx.call('applications.attach', { resourceUri: appUri, webId });

        // Add the ApplicationRegistration to the AgentRegistry
        await ctx.call('agent-registry.add', {
          podOwner: webId,
          appRegistrationUri: res
        });

        await finishRegistrationMutation(ctx);
        await finishScopedLifecycle(ctx);
        return res;
      },
      async put(ctx: AppRegistrationsContext & { params: { resource: LdResource } }, res: unknown) {
        // Update the Application resource kept in cache
        const appUri = ctx.params.resource['interop:registeredAgent'];
        const webId = ctx.params.resource['interop:registeredBy'];
        await ctx.call('ldp.remote.store', { resourceUri: appUri, webId });

        await finishRegistrationMutation(ctx);
        await finishScopedLifecycle(ctx);
        return res;
      },
      async delete(ctx: AppRegistrationsContext, res: DeleteResult) {
        const podOwner = res.oldData['interop:registeredBy'];
        const appUri = res.oldData['interop:registeredAgent'];

        // DELETE ALL RELATED AUTHORIZATIONS
        // The related grants will also be deleted as a side effect

        const accessAuthorizations = await ctx.call<LdResource[]>('access-authorizations.getForApp', {
          appUri,
          podOwner
        });

        for (const accessAuthorization of accessAuthorizations) {
          for (const dataAuthorizationUri of arrayOf(accessAuthorization['interop:hasDataAuthorization'])) {
            await ctx.call('data-authorizations.delete', {
              resourceUri: dataAuthorizationUri,
              webId: 'system'
            });
          }

          await ctx.call('access-authorizations.delete', {
            resourceUri: accessAuthorization.id || accessAuthorization['@id'],
            webId: 'system'
          });
        }

        // DELETE APPLICATION RESOURCE KEPT IN CACHE

        await ctx.call('applications.delete', {
          resourceUri: appUri
        });

        // REMOVE APPLICATION REGISTRATION FROM AGENT REGISTRY

        await ctx.call('agent-registry.remove', {
          podOwner,
          appRegistrationUri: res.resourceUri
        });

        await finishRegistrationMutation(ctx);
        await finishScopedLifecycle(ctx);
        return res;
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default AppRegistrationsService;
