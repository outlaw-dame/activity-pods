import urlJoin from 'url-join';
import moleculerWeb from 'moleculer-web';
import moleculer from 'moleculer';
import { arrayOf, hasType, getWebIdFromUri, getParentContainerUri } from '@semapps/ldp';
import { FULL_ACTIVITY_TYPES, FULL_ACTOR_TYPES } from '@semapps/activitypub';
import { MIME_TYPES, negotiateTypeMime } from '@semapps/mime-types';
import { executeAppSparqlQuery } from '../services/utils/app-sparql-sandbox.mts';
import { isLegacyWholeRegistrationAuthorization } from '../services/utils/sai-v23-policy.mts';

type JsonRecord = Record<string, unknown>;

/** The action params the middleware reads, for the actions it wraps. */
interface AppControlParams {
  [key: string]: unknown;
  username: string;
  id?: string;
  method?: string;
  body?: string;
  collectionUri?: string;
  resourceUri?: string;
  webId?: string;
  accept?: string;
  query?: string;
  object?: JsonRecord;
}
/** The parts of a Moleculer Context the middleware reads. */
interface AppControlContext {
  params: AppControlParams;
  meta: { webId?: string; headers?: { accept?: string }; $responseType?: unknown };
  call: (action: string, params?: JsonRecord) => Promise<unknown>;
}
type ActionHandler = (ctx: AppControlContext) => unknown;
/** What signature.proxy.api_query answers, as the middleware reads it. */
interface JsonLdResult {
  '@graph'?: JsonRecord[];
  type?: string | string[];
  '@type'?: string | string[];
  '@context'?: unknown;
}

// moleculer-web's declarations require a second argument (data) that its error classes do not need.
const { Errors: E } = moleculerWeb as unknown as {
  Errors: { ForbiddenError: new (type: string, data?: unknown) => Error };
};
const { MoleculerError } = moleculer.Errors;

const DEFAULT_ALLOWED_TYPES: unknown[] = [
  ...Object.values(FULL_ACTOR_TYPES),
  ...Object.values(FULL_ACTIVITY_TYPES),
  'Collection',
  'OrderedCollection',
  'CollectionPage',
  'OrderedCollectionPage',
  'Tombstone',
  'semapps:File',
  'acl:Authorization',
  'notify:WebSocketChannel2023',
  'notify:WebhookChannel2023'
];

/**
 * The URI of an activity's object, which ActivityStreams lets a sender write as the bare URI or as an object
 * with an id. A Delete usually carries the bare URI.
 */
const getObjectUri = (object: unknown): string | undefined => {
  if (typeof object === 'string') return object;
  if (!object || typeof object !== 'object' || Array.isArray(object)) return undefined;
  const { id, '@id': jsonLdId } = object as JsonRecord;
  return [id, jsonLdId].find((uri): uri is string => typeof uri === 'string' && uri.length > 0);
};

// TODO use cache to improve performances
const getAllowedTypes = async (ctx: AppControlContext, appUri: unknown, podOwner: unknown, accessMode: string) => {
  const dataAuthorizations = (await ctx.call('data-authorizations.getForApp', { appUri, podOwner })) as JsonRecord[];

  const types = [...DEFAULT_ALLOWED_TYPES];
  for (const dataAuthorization of dataAuthorizations) {
    // Selected-instance permissions must never expand into a type-wide grant.
    if (isLegacyWholeRegistrationAuthorization(dataAuthorization) &&
        arrayOf(dataAuthorization['interop:accessMode']).includes(accessMode)) {
      const shapeUri = await ctx.call('shape-trees.getShapeUri', {
        resourceUri: dataAuthorization['interop:registeredShapeTree']
      });
      // Binary resources don't have a shape
      if (shapeUri) {
        types.push(...((await ctx.call('shacl.getTypes', { resourceUri: shapeUri })) as unknown[]));
      }
    }
  }

  return (await ctx.call('jsonld.parser.expandTypes', { types })) as unknown[];
};

export const AppControlMiddleware = ({ baseUrl }: { baseUrl: string }) => ({
  name: 'AppControlMiddleware',
  async started() {
    if (!baseUrl) throw new Error('The baseUrl config is missing for the AppControlMiddleware');
  },
  localAction: (next: ActionHandler, action: { name: string }) => {
    if (action.name === 'signature.proxy.api_query') {
      return async (ctx: AppControlContext) => {
        const podOwner = urlJoin(baseUrl, ctx.params.username);
        const url = ctx.params.id!;

        // Bypass checks if user is querying his own pod
        if (ctx.meta.webId === podOwner) {
          return next(ctx);
        }

        const appUri = ctx.meta.webId!;
        const { origin: appBaseUrl } = new URL(appUri);

        // Bypass checks if user is querying the app backend
        // Can happen if the app needs the user to be authenticated
        if (url.startsWith(appBaseUrl)) {
          ctx.meta.webId = podOwner;
          return next(ctx);
        }

        // Ensure we are fetching remote data (otherwise this could be a security issue)
        if (url.startsWith(podOwner)) {
          throw new E.ForbiddenError(`The proxy cannot be used to fetch local data`);
        }

        // Ensure the webId is a registered application
        if (!(await ctx.call('app-registrations.isRegistered', { appUri, podOwner }))) {
          throw new E.ForbiddenError(`Only registered applications may fetch the proxy endpoint`);
        }

        // Ensure the application has the right to modify this resource
        if (ctx.params.method === 'PUT' || ctx.params.method === 'DELETE') {
          let resourceTypes: string[] = [];
          try {
            // Fetch the resource to have its type
            const resource = (await ctx.call('ldp.remote.get', { resourceUri: url, webId: podOwner })) as JsonRecord;
            resourceTypes = (await ctx.call('jsonld.parser.expandTypes', {
              types: resource.type || resource['@type'],
              context: resource['@context']
            })) as string[];
          } catch (e) {
            // If we can't GET the resource, we won't authorize the call to the proxy
            throw new E.ForbiddenError(`No ${ctx.params.method} call is allowed on the URL ${url}`);
          }

          const allowedTypes = await getAllowedTypes(ctx, appUri, podOwner, 'acl:Write');

          if (!resourceTypes.some(t => allowedTypes.includes(t))) {
            throw new E.ForbiddenError(
              `The type of the resource being modified (${resourceTypes.join(', ')}) doesn't match any authorized types`
            );
          }
        }

        // Ensure the application has the right to create this resource
        if (ctx.params.method === 'POST') {
          const resource = JSON.parse(ctx.params.body!) as JsonRecord;

          const resourceTypes = (await ctx.call('jsonld.parser.expandTypes', {
            types: resource.type || resource['@type'],
            context: resource['@context']
          })) as string[];

          const allowedTypes = await getAllowedTypes(ctx, appUri, podOwner, 'acl:Write');

          if (!resourceTypes.some(t => allowedTypes.includes(t))) {
            throw new E.ForbiddenError(
              `Some of the resources' types being posted (${resourceTypes.join(', ')}) are not authorized`
            );
          }
        }

        // Impersonate the user so that signature.proxy.api_query can be called
        ctx.meta.webId = podOwner;

        const result = (await next(ctx)) as JsonLdResult | null | undefined;

        ctx.meta.webId = appUri;

        // Check if the application has the right to read this type of data
        if (result && ctx.params.method === 'GET') {
          const allowedTypes = await getAllowedTypes(ctx, appUri, podOwner, 'acl:Read');

          // TODO If the resource is a LDP container, ensure that all contained resources types are allowed
          let resourceTypes = result['@graph']
            ? ([] as unknown[]).concat(result['@graph'].map(r => r.type || r['@type']))
            : result.type || result['@type'];

          resourceTypes = (await ctx.call('jsonld.parser.expandTypes', {
            types: arrayOf(resourceTypes),
            context: result['@context']
          })) as string[];

          if (resourceTypes.length > 0 && !resourceTypes.some(t => allowedTypes.includes(t))) {
            throw new E.ForbiddenError(
              `Some of the resources' types being fetched (${resourceTypes.join(', ')}) are not authorized`
            );
          }
        }

        return result;
      };
    } else if (action.name === 'activitypub.outbox.post') {
      return async (ctx: AppControlContext) => {
        const { collectionUri, ...activity } = ctx.params;
        const podOwner = getParentContainerUri(collectionUri);

        // Bypass checks if user is posting to their outbox
        if (ctx.meta.webId === podOwner) {
          return next(ctx);
        }

        const appUri = ctx.meta.webId!;

        // Ensure the webId is a registered application
        if (!(await ctx.call('app-registrations.isRegistered', { appUri, podOwner }))) {
          throw new E.ForbiddenError(`Only registered applications may post to the user outbox`);
        }

        const specialRights = (await ctx.call('access-authorizations.getSpecialRights', {
          appUri,
          podOwner
        })) as string[];
        if (!specialRights.includes('apods:PostOutbox')) {
          throw new E.ForbiddenError(`The application has no permission to post to the outbox (apods:PostOutbox)`);
        }

        if (hasType(activity, 'Create') || hasType(activity, 'Update') || hasType(activity, 'Delete')) {
          const allowedTypes = await getAllowedTypes(ctx, appUri, podOwner, 'acl:Write');
          let resourceTypes: string[];

          if (hasType(activity, 'Create')) {
            resourceTypes = (await ctx.call('jsonld.parser.expandTypes', {
              types: activity.object!.type || activity.object!['@type'],
              context: activity['@context']
            })) as string[];
          } else {
            const resourceUri = getObjectUri(activity.object);
            try {
              const resource = (await ctx.call('ldp.resource.get', {
                resourceUri,
                accept: MIME_TYPES.JSON,
                webId: 'system'
              })) as JsonRecord;

              resourceTypes = (await ctx.call('jsonld.parser.expandTypes', {
                types: resource.type || resource['@type'],
                context: activity['@context']
              })) as string[];
            } catch (e) {
              throw new E.ForbiddenError(`The resource ${resourceUri} doesn't exist`);
            }
          }

          if (!resourceTypes.some(t => allowedTypes.includes(t))) {
            throw new E.ForbiddenError(`The type of the resource doesn't match any authorized types`);
          }
        }

        // Impersonate the user so that signature.proxy.api_query can be called
        ctx.meta.webId = podOwner;

        ctx.params.generator = appUri;

        return await next(ctx);
      };
    } else if (action.name === 'webacl.group.api_create') {
      return async (ctx: AppControlContext) => {
        const { username } = ctx.params;
        const podOwner = urlJoin(baseUrl, username);

        // Bypass checks if user is acting on their own pod
        if (ctx.meta.webId === podOwner) {
          return next(ctx);
        }

        const appUri = ctx.meta.webId;

        // Ensure the webId is a registered application
        if (!(await ctx.call('app-registrations.isRegistered', { appUri, podOwner }))) {
          throw new E.ForbiddenError(`Only registered applications may handle ACL groups`);
        }

        const specialRights = (await ctx.call('access-authorizations.getSpecialRights', {
          appUri,
          podOwner
        })) as string[];
        if (!specialRights.includes('apods:CreateWacGroup')) {
          throw new E.ForbiddenError(`The application has no permission to handle ACL groups (apods:CreateWacGroup)`);
        }

        return await next(ctx);
      };
    } else if (action.name === 'webacl.group.api_addMember') {
      return async (ctx: AppControlContext) => {
        const { username } = ctx.params;
        const podOwner = urlJoin(baseUrl, username);

        // Bypass checks if user is acting on their own Pod
        if (ctx.meta.webId === podOwner) {
          return next(ctx);
        }

        // If the webId is a registered application, use the system webId to bypass WAC checks
        if (await ctx.call('app-registrations.isRegistered', { appUri: ctx.meta.webId, podOwner })) {
          const appUri = ctx.meta.webId;

          const specialRights = (await ctx.call('access-authorizations.getSpecialRights', {
            appUri,
            podOwner
          })) as string[];
          if (!specialRights.includes('apods:CreateWacGroup')) {
            throw new E.ForbiddenError(`The application has no permission to handle ACL groups (apods:CreateWacGroup)`);
          }

          ctx.meta.webId = 'system';

          const result = await next(ctx);

          ctx.meta.webId = appUri;

          return result;
        } else {
          return await next(ctx);
        }
      };
    } else if (action.name === 'sparqlEndpoint.query') {
      return async (ctx: AppControlContext) => {
        const { username } = ctx.params;
        const podOwner = urlJoin(baseUrl, username);
        const caller = ctx.meta.webId;

        // The Pod owner queries their own dataset directly
        if (caller === podOwner) {
          return next(ctx);
        }

        // Everyone else is denied unless it is an application this Pod owner registered and granted
        // apods:QuerySparqlEndpoint. That includes Solid-OIDC clients the owner signed in to without
        // registering them: their token carries the owner as impersonatedUser, which the SemApps
        // endpoint would otherwise accept and run unfiltered.
        if (
          !caller ||
          caller === 'anon' ||
          caller === 'system' ||
          !(await ctx.call('app-registrations.isRegistered', { appUri: caller, podOwner }))
        ) {
          throw new E.ForbiddenError(
            'Only the Pod owner and registered applications granted apods:QuerySparqlEndpoint may query this endpoint'
          );
        }

        const specialRights = (await ctx.call('access-authorizations.getSpecialRights', {
          appUri: caller,
          podOwner
        })) as string[];
        if (!specialRights.includes('apods:QuerySparqlEndpoint')) {
          throw new E.ForbiddenError(
            `The application has no permission to query the SPARQL endpoint (apods:QuerySparqlEndpoint)`
          );
        }

        // Pod datasets are plain TDB2 datasets: Fuseki enforces no WebACL on them. The query is therefore never
        // sent to the Pod dataset. It runs over a copy of what the application may already read over LDP.
        let accept;
        try {
          accept = negotiateTypeMime(ctx.params.accept || ctx.meta.headers?.accept || MIME_TYPES.JSON);
        } catch (e) {
          throw new MoleculerError(`Unsupported accept type for the SPARQL endpoint`, 406, 'NOT_ACCEPTABLE');
        }

        const { body, responseType } = await executeAppSparqlQuery(ctx, {
          appUri: caller,
          podOwner,
          dataset: username,
          query: ctx.params.query || ctx.params.body,
          accept
        });

        if (ctx.meta.$responseType === undefined) ctx.meta.$responseType = responseType;
        return body;
      };
    } else if (action.name === 'activitypub.collection.get') {
      return async (ctx: AppControlContext) => {
        const { resourceUri: collectionUri } = ctx.params;
        const podOwner = getWebIdFromUri(collectionUri)!;

        // Bypass checks if user is acting on their own
        if (ctx.meta.webId === podOwner) {
          return next(ctx);
        }

        // If the webId is a registered application
        if (await ctx.call('app-registrations.isRegistered', { appUri: ctx.meta.webId, podOwner })) {
          const appUri = ctx.meta.webId;

          // If the app is trying to get the outbox or inbox, use webId system to improve performances
          if (collectionUri === urlJoin(podOwner, 'outbox')) {
            const specialRights = (await ctx.call('access-authorizations.getSpecialRights', {
              appUri,
              podOwner
            })) as string[];
            if (specialRights.includes('apods:ReadOutbox')) {
              ctx.params.webId = 'system';
            }
          } else if (collectionUri === urlJoin(podOwner, 'inbox')) {
            const specialRights = (await ctx.call('access-authorizations.getSpecialRights', {
              appUri,
              podOwner
            })) as string[];
            if (specialRights.includes('apods:ReadInbox')) {
              ctx.params.webId = 'system';
            }
          }
        }

        return await next(ctx);
      };
    }

    // Do not use the middleware for this action
    return next;
  }
});
