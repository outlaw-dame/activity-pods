const { ControlledContainerMixin, arrayOf } = require('@semapps/ldp');
const { MIME_TYPES } = require('@semapps/mime-types');
const { parseApprovedApps } = require('../utils/collective-access-policy.mts');

// Do not add a Group consent barrier to every unrelated local SAI app install,
// upgrade or removal. Only apps explicitly eligible to create Groups require
// this extra settings-dataset transaction. Runtime policy changes require the
// documented quiescent allowlist rollout; never infer eligibility from a
// client-provided rights document.
let cachedPolicy = null;
let cachedApprovedApps = new Set();
function isCollectiveApproved(app) {
  const policy = process.env.PROVIDER_COLLECTIVES_APPROVED_APPS || '';
  if (cachedPolicy !== policy) {
    cachedApprovedApps = new Set(parseApprovedApps(policy));
    cachedPolicy = policy;
  }
  return typeof app === 'string' && cachedApprovedApps.has(app);
}


// Per-action, non-propagating context. Crashed/failed writes stay blocked.
const inFlightRegistrations = new WeakMap();
async function beginRegistrationMutation(ctx, resource) {
  const principal = resource['interop:registeredBy'];
  const app = resource?.['interop:registeredAgent'];
  if (!isCollectiveApproved(app)) return;
  const result = await ctx.call('collective-consent-fence.begin', { principal, app });
  if (!result || result.status !== 'blocked' || typeof result.token !== 'string' ||
      !/^[0-9a-f-]{36}$/u.test(result.token)) {
    throw new Error('COLLECTIVE_CONSENT_FENCE_UNVERIFIED');
  }
  const { token } = result;
  inFlightRegistrations.set(ctx, { principal, app, token });
}
async function finishRegistrationMutation(ctx) {
  const held = inFlightRegistrations.get(ctx);
  if (!held) return;
  await ctx.call('collective-consent-fence.finish', held);
  inFlightRegistrations.delete(ctx);
}

module.exports = {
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
    async createOrUpdate(ctx) {
      const { appUri, podOwner, acceptedAccessNeeds, acceptedSpecialRights } = ctx.params;

      // First clean up orphans grants. This will remove all associated rights before they are added back below.
      await ctx.call('data-authorizations.deleteOrphans', { appUri, podOwner });
      await ctx.call('access-authorizations.deleteOrphans', { appUri, podOwner });

      // Get the app from the remote server, not the local cache
      const app = await ctx.call('ldp.remote.getNetwork', { resourceUri: appUri });

      // Generate AccessAuthorizations, DataAuthorizations, AccessGrants and DataGrants, unless they already exists
      await ctx.call('access-authorizations.generateFromAccessNeedGroups', {
        accessNeedGroups: app['interop:hasAccessNeedGroup'],
        acceptedAccessNeeds,
        acceptedSpecialRights,
        podOwner,
        appUri
      });

      // Retrieve the AccessGrants (which may, or may not, have changed)
      const accessGrants = await ctx.call('access-grants.getForApp', { appUri, podOwner });

      const appRegistration = await this.actions.getForApp({ appUri, podOwner }, { parentCtx: ctx });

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
            resource: {
              type: 'interop:ApplicationRegistration',
              'interop:registeredBy': podOwner,
              'interop:registeredWith': await ctx.call('auth-agent.getResourceUri', { webId: podOwner }),
              'interop:registeredAt': new Date().toISOString(),
              'interop:updatedAt': new Date().toISOString(),
              'interop:registeredAgent': appUri,
              'interop:hasAccessGrant': accessGrants.map(r => r.id || r['@id'])
            },
            contentType: MIME_TYPES.JSON
          },
          { parentCtx: ctx }
        );

        return appRegistrationUri;
      }
    },
    async getForApp(ctx) {
      const { appUri, podOwner } = ctx.params;

      const containerUri = await this.actions.getContainerUri({ webId: podOwner }, { parentCtx: ctx });

      const filteredContainer = await this.actions.list(
        {
          containerUri,
          filters: {
            'http://www.w3.org/ns/solid/interop#registeredAgent': appUri,
            'http://www.w3.org/ns/solid/interop#registeredBy': podOwner
          },
          webId: 'system'
        },
        { parentCtx: ctx }
      );

      return filteredContainer['ldp:contains']?.[0];
    },
    async isRegistered(ctx) {
      const { appUri, podOwner } = ctx.params;
      return !!(await this.actions.getForApp({ appUri, podOwner }, { parentCtx: ctx }));
    }
  },
  hooks: {
    before: {
      async post(ctx) {
        if (process.env.PROVIDER_COLLECTIVES_CONSENT_BRIDGE_ENABLED !== 'true') return;
        const resource = ctx.params.resource || {};
        // Registration creation must be fenced as well as updates/deletes:
        // a direct LDP POST may race with an already approved SAI grant.
        await beginRegistrationMutation(ctx, resource);
      },
      async put(ctx) {
        if (process.env.PROVIDER_COLLECTIVES_CONSENT_BRIDGE_ENABLED !== 'true') return;
        const resource = ctx.params.resource || {};
        const resourceUri = ctx.params.resourceUri || resource.id || resource['@id'];
        // A client-supplied replacement body is not an authority for changing
        // the registration owner or app identifier. Read the persisted record.
        if (!resourceUri) throw new Error('SAI_REGISTRATION_URI_REQUIRED');
        const stored = await ctx.call('app-registrations.get', {
          resourceUri, webId: 'system'
        });
        if (!stored || stored['interop:registeredBy'] !== resource['interop:registeredBy'] ||
            stored['interop:registeredAgent'] !== resource['interop:registeredAgent']) {
          throw new Error('SAI_REGISTRATION_IDENTITY_IMMUTABLE');
        }
        await beginRegistrationMutation(ctx, stored);
      },
      async delete(ctx) {
        if (process.env.PROVIDER_COLLECTIVES_CONSENT_BRIDGE_ENABLED !== 'true') return;
        const resource = await ctx.call('app-registrations.get', {
          resourceUri: ctx.params.resourceUri, webId: 'system'
        });
        await beginRegistrationMutation(ctx, resource);
      }
    },
    after: {
      async post(ctx, res) {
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
        return res;
      },
      async put(ctx, res) {
        // Update the Application resource kept in cache
        const appUri = ctx.params.resource['interop:registeredAgent'];
        const webId = ctx.params.resource['interop:registeredBy'];
        await ctx.call('ldp.remote.store', { resourceUri: appUri, webId });

        await finishRegistrationMutation(ctx);
        return res;
      },
      async delete(ctx, res) {
        const podOwner = res.oldData['interop:registeredBy'];
        const appUri = res.oldData['interop:registeredAgent'];

        // DELETE ALL RELATED AUTHORIZATIONS
        // The related grants will also be deleted as a side effect

        const accessAuthorizations = await ctx.call('access-authorizations.getForApp', { appUri, podOwner });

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
        return res;
      }
    }
  }
};
