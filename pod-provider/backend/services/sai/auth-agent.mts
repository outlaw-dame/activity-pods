import { createRequire } from 'node:module';
import path from 'path';
import urlJoin from 'url-join';
import { Errors } from 'moleculer';
import { SingleResourceContainerMixin } from '@semapps/ldp';
import { ACTIVITY_TYPES } from '@semapps/activitypub';
import { readNativeAppRegistration, resolveNativeRegistrationOwner } from '../utils/sai-v23-policy.mts';
import { nativeScopedEndpointEnabled, mutateNativeScopedResource, discoverNativeScopedResource, discoverNativeScopedRegistry } from '../utils/sai-scoped-endpoint.mts';
import { disposableConsentHttpEnabled, handleDisposableConsentHttp } from '../utils/sai-scoped-consent-http.mts';

/** The parts of the @rdfjs/data-model factory the hook uses. */
interface RdfDataModel {
  namedNode: (value: string) => unknown;
  triple?: (subject: unknown, predicate: unknown, object: unknown) => unknown;
  quad: (subject: unknown, predicate: unknown, object: unknown) => unknown;
}
/** An application registration or an application, as JSON-LD. */
type LdResource = Record<string, unknown> & { id?: string; inbox?: unknown };
/** The parameters of the actions and of the SingleResourceContainerMixin action the hook wraps. */
interface AuthAgentParams {
  appUri?: string;
  acceptedAccessNeeds?: unknown;
  acceptedSpecialRights?: unknown;
  acceptAllRequirements?: boolean;
  agent?: string;
  webId?: string;
  resourceUri?: string;
  shapeTreeUri?: string;
  expectedRevision?: number;
  operationId?: string;
  authorizations?: unknown;
  groupUri?: string;
  selection?: unknown;
  reviewDigest?: unknown;
  previous?: unknown;
}
/** The parts of a Moleculer Context the actions and the hook use. */
interface AuthAgentContext {
  params: AuthAgentParams;
  meta: {
    webId?: unknown;
    impersonatedUser?: unknown;
    dataset?: unknown;
    $responseHeaders?: Record<string, string>;
  };
  // The policy helpers pass call options too.
  call: <T = LdResource>(action: string, params: Record<string, unknown>, opts?: Record<string, unknown>) => Promise<T>;
}
/** The parts of the service the started handler and the actions use. */
interface AuthAgentServiceThis {
  broker: {
    call: <T = unknown>(action: string, params?: Record<string, unknown>) => Promise<T>;
    cacher?: unknown;
  };
}

const { MoleculerError } = Errors;
// @rdfjs/data-model and the configuration are read with require(), as before: under Jest, an .mts file's default
// import of an ES module package gets the whole module instead of its default export.
const require = createRequire(import.meta.url);
const dataModel = (require('@rdfjs/data-model').default || require('@rdfjs/data-model')) as RdfDataModel;
const namedNode = (value: string) => dataModel.namedNode(value);
const triple = (subject: unknown, predicate: unknown, object: unknown) =>
  dataModel.triple ? dataModel.triple(subject, predicate, object) : dataModel.quad(subject, predicate, object);
const CONFIG = require('../../config/config') as { FRONTEND_URL: string };

async function lifecycleOwner(ctx: AuthAgentContext) {
  ctx.meta.$responseHeaders = { ...ctx.meta.$responseHeaders,
    'Cache-Control': 'no-store', Vary: 'Authorization, DPoP' };
  try {
    return await resolveNativeRegistrationOwner(ctx);
  } catch {
    throw new MoleculerError('Application registration unavailable', 403, 'SAI_REGISTRATION_REFUSED');
  }
}

export const AuthAgentService = {
  name: 'auth-agent',
  mixins: [SingleResourceContainerMixin],
  settings: {
    acceptedTypes: ['interop:AuthorizationAgent'],
    initialValue: {
      'interop:hasAuthorizationRedirectEndpoint': urlJoin(CONFIG.FRONTEND_URL, 'authorize')
    },
    podProvider: true,
    newResourcesPermissions: {
      anon: {
        read: true
      }
    }
  },
  dependencies: ['api', 'ldp'],
  async started(this: AuthAgentServiceThis) {
    const basePath = await this.broker.call<string>('ldp.getBasePath');
    await this.broker.call('api.addRoute', {
      route: {
        name: 'auth-agent',
        path: path.join(basePath, '/.auth-agent'),
        authorization: true,
        authentication: false,
        bodyParsers: {
          json: true
        },
        aliases: {
          'POST /register-app': 'auth-agent.registerApp',
          'POST /upgrade-app': 'auth-agent.upgradeApp',
          'POST /remove-app': 'auth-agent.removeApp',
          ...(process.env.APODS_SAI_V23_REGISTRATION_READ_ENABLED === 'true'
            ? { 'GET /app-registrations': 'auth-agent.getAppRegistration' } : {}),
          ...(nativeScopedEndpointEnabled()
            ? { 'POST /resource-authorizations': 'auth-agent.setResourceAuthorizations',
              'GET /resource-authorizations': 'auth-agent.getResourceAuthorization',
              'GET /scoped-grants': 'auth-agent.getScopedGrant' } : {}),
          ...(disposableConsentHttpEnabled()
            ? { 'POST /scoped-consent/review': 'auth-agent.reviewScopedConsent',
              'POST /scoped-consent/confirm': 'auth-agent.confirmScopedConsent' } : {})
        }
      }
    });
  },
  actions: {
    // Action from the ControlledContainerMixin, called when we do GET or HEAD requests on resources
    async getHeaderLinks(ctx: AuthAgentContext) {
      // Only return header if the fetch is made by a registered app
      if (ctx.meta.impersonatedUser) {
        const appUri = ctx.meta.webId;
        const podOwner = ctx.meta.impersonatedUser;

        const appRegistration = await ctx.call<LdResource | null>('app-registrations.getForApp', { appUri, podOwner });

        if (appRegistration) {
          return [
            {
              uri: appRegistration['interop:registeredAgent'],
              anchor: appRegistration.id || appRegistration['@id'],
              rel: 'http://www.w3.org/ns/solid/interop#registeredAgent'
            }
          ];
        }
      }
    },
    // Transitional read endpoint: the existing native record is returned,
    // never a fabricated v2.3 grant projection. No client can use this route
    // to choose a different owner, inspect another Pod, or grant access.
    getAppRegistration: {
      params: { $$strict: true, agent: { type: 'string', max: 2048 } },
      async handler(ctx: AuthAgentContext) {
        ctx.meta.$responseHeaders = {
          ...ctx.meta.$responseHeaders,
          'Cache-Control': 'no-store',
          Vary: 'Authorization, DPoP'
        };
        try {
          return await readNativeAppRegistration(ctx, process.env.APODS_SAI_V23_REGISTRATION_READ_ENABLED === 'true');
        } catch {
          throw new MoleculerError('Application registration unavailable', 403, 'SAI_REGISTRATION_REFUSED');
        }
      }
    },
    // Provider-local experimental endpoint. The guard is checked both when
    // mounting the alias and on every invocation, including broker calls.
    getResourceAuthorization: {
      params: { $$strict:true, shapeTreeUri:{type:'string',max:2048},resourceUri:{type:'string',max:2048},
        agent:{type:'string',max:2048} },
      async handler(ctx:AuthAgentContext) {
        return discoverNativeScopedResource(ctx);
      }
    },
    getScopedGrant: {
      params: { $$strict:true, agent:{type:'string',max:2048},groupUri:{type:'string',max:2048} },
      async handler(ctx:AuthAgentContext) {
        return discoverNativeScopedRegistry(ctx);
      }
    },
    reviewScopedConsent: {
      params: { $$strict:true, shapeTreeUri:{type:'string',max:2048},resourceUri:{type:'string',max:2048},
        expectedRevision:{type:'number',integer:true,min:0},operationId:{type:'string',max:36},
        authorizations:{type:'array',min:1,max:1},selection:{type:'object'} },
      async handler(ctx:AuthAgentContext) {
        return handleDisposableConsentHttp(ctx,false);
      }
    },
    confirmScopedConsent: {
      params: { $$strict:true, shapeTreeUri:{type:'string',max:2048},resourceUri:{type:'string',max:2048},
        expectedRevision:{type:'number',integer:true,min:0},operationId:{type:'string',max:36},
        authorizations:{type:'array',min:1,max:1},selection:{type:'object'},
        reviewDigest:{type:'string',length:64},previous:{type:'object'} },
      async handler(this:AuthAgentServiceThis,ctx:AuthAgentContext) {
        return handleDisposableConsentHttp(ctx,true,Boolean(this.broker.cacher));
      }
    },
    setResourceAuthorizations: {
      params: { $$strict: true, shapeTreeUri: { type: 'string', max: 2048 },
        resourceUri: { type: 'string', max: 2048 },
        expectedRevision: { type: 'number', integer: true, min: 0 },
        operationId: { type: 'string', max: 36 },
        authorizations: { type: 'array', min: 1, max: 64 } },
      async handler(this: AuthAgentServiceThis, ctx: AuthAgentContext) {
        return mutateNativeScopedResource(ctx, Boolean(this.broker.cacher));
      }
    },
    async registerApp(this: AuthAgentServiceThis, ctx: AuthAgentContext) {
      const { appUri, acceptAllRequirements = false } = ctx.params;
      let { acceptedAccessNeeds, acceptedSpecialRights } = ctx.params;

      const webId = await lifecycleOwner(ctx);

      // Force to get through network
      const app = await ctx.call('ldp.remote.getNetwork', { resourceUri: appUri });

      const appRegistration = await ctx.call('app-registrations.getForApp', { appUri, podOwner: webId });

      if (appRegistration) {
        throw new MoleculerError(
          `User already has an application registration. Upgrade or uninstall the app first.`,
          400,
          'BAD REQUEST'
        );
      }

      if (acceptAllRequirements) {
        if (acceptedAccessNeeds || acceptedSpecialRights) {
          throw new Error(
            `If acceptAllRequirements is true, you should not pass acceptedAccessNeeds or acceptedSpecialRights`
          );
        }

        const requirements = await ctx.call('applications.getRequirements', { appUri });
        acceptedAccessNeeds = requirements.accessNeeds;
        acceptedSpecialRights = requirements.specialRights;
      }

      const appRegistrationUri = await ctx.call('app-registrations.createOrUpdate', {
        appUri,
        podOwner: webId,
        acceptedAccessNeeds,
        acceptedSpecialRights
      });

      if (this.broker.cacher) {
        // Invalidate all rights of the application on the Pod as they may now be completely different
        await ctx.call('webacl.cache.invalidateAllUserRightsOnPod', { webId: appUri, podOwner: webId });
      }

      // If the app is an ActivityPub actor, send notification
      if (app.inbox) {
        await ctx.call('activitypub.outbox.post', {
          collectionUri: urlJoin(webId, 'outbox'),
          '@type': ACTIVITY_TYPES.CREATE,
          object: appRegistrationUri,
          to: appUri
        });
      }

      return appRegistrationUri;
    },
    async upgradeApp(this: AuthAgentServiceThis, ctx: AuthAgentContext) {
      const { appUri, acceptAllRequirements = false } = ctx.params;
      let { acceptedAccessNeeds, acceptedSpecialRights } = ctx.params;

      const webId = await lifecycleOwner(ctx);

      // Force to get through network
      const app = await ctx.call('ldp.remote.getNetwork', { resourceUri: appUri });

      if (acceptAllRequirements) {
        if (acceptedAccessNeeds || acceptedSpecialRights) {
          throw new Error(
            `If acceptAllRequirements is true, you should not pass acceptedAccessNeeds or acceptedSpecialRights`
          );
        }

        const requirements = await ctx.call('applications.getRequirements', { appUri });
        acceptedAccessNeeds = requirements.accessNeeds;
        acceptedSpecialRights = requirements.specialRights;
      }

      const appRegistrationUri = await ctx.call('app-registrations.createOrUpdate', {
        appUri,
        podOwner: webId,
        acceptedAccessNeeds,
        acceptedSpecialRights
      });

      if (this.broker.cacher) {
        // Invalidate all rights of the application on the Pod as they may now be completely different
        await ctx.call('webacl.cache.invalidateAllUserRightsOnPod', { webId: appUri, podOwner: webId });
      }

      // If the app is an ActivityPub actor, send notification
      if (app.inbox) {
        await ctx.call('activitypub.outbox.post', {
          collectionUri: urlJoin(webId, 'outbox'),
          '@type': ACTIVITY_TYPES.UPDATE,
          object: appRegistrationUri,
          to: appUri
        });
      }

      return appRegistrationUri;
    },
    async removeApp(this: AuthAgentServiceThis, ctx: AuthAgentContext) {
      const { appUri } = ctx.params;

      const webId = await lifecycleOwner(ctx);

      const app = await ctx.call('applications.get', { appUri, webId });
      const appRegistration = await ctx.call('app-registrations.getForApp', { appUri, podOwner: webId });

      if (appRegistration) {
        // Immediately delete existing webhooks channels to avoid permissions errors later
        await ctx.call('solid-notifications.provider.webhook.deleteAppChannels', { appUri, webId });

        await ctx.call('app-registrations.delete', {
          resourceUri: appRegistration.id,
          webId
        });

        // If the app is an ActivityPub actor, send notification
        if (app.inbox) {
          await ctx.call('activitypub.outbox.post', {
            collectionUri: urlJoin(webId, 'outbox'),
            type: ACTIVITY_TYPES.DELETE,
            object: appRegistration.id || appRegistration['@id'],
            to: appUri
          });
        }

        if (this.broker.cacher) {
          // Invalidate all rights of the application on the Pod as they may now be completely different
          await ctx.call('webacl.cache.invalidateAllUserRightsOnPod', { webId: appUri, podOwner: webId });
        }
      }
    }
  },
  hooks: {
    after: {
      async post(ctx: AuthAgentContext & { params: { webId: string } }, res: string) {
        await ctx.call('ldp.resource.patch', {
          resourceUri: ctx.params.webId,
          triplesToAdd: [
            triple(
              namedNode(ctx.params.webId),
              namedNode('http://www.w3.org/ns/solid/interop#hasAuthorizationAgent'),
              namedNode(res)
            )
          ],
          webId: 'system'
        });
        return res;
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default AuthAgentService;
