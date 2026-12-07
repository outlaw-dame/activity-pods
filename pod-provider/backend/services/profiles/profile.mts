import { createRequire } from 'node:module';
import urlJoin from 'url-join';
import { ControlledContainerMixin } from '@semapps/ldp';
import { OBJECT_TYPES, AS_PREFIX } from '@semapps/activitypub';
import { MIME_TYPES } from '@semapps/mime-types';

/** The parts of the @rdfjs/data-model factory the event handler uses. */
interface RdfDataModel {
  namedNode: (value: string) => unknown;
  triple?: (subject: unknown, predicate: unknown, object: unknown) => unknown;
  quad: (subject: unknown, predicate: unknown, object: unknown) => unknown;
}
/** A profile resource, as the put hook reads and changes it. */
type ProfileResource = Record<string, unknown>;
/** The parts of a Moleculer Context the event handler and the hook use. */
interface ProfileContext {
  params: {
    webId: string;
    profileData: { name: string; familyName?: string };
    resource: ProfileResource;
  };
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}
/** Call options of the service's own actions. */
interface ActionOpts {
  parentCtx: ProfileContext;
  meta?: Record<string, unknown>;
}
/** The parts of the service the event handler and the hook use. */
interface ProfileServiceThis {
  actions: {
    getContainerUri: (params: { webId: string }, opts: ActionOpts) => Promise<string>;
    waitForContainerCreation: (params: { containerUri: string }, opts: ActionOpts) => Promise<unknown>;
    post: (params: Record<string, unknown>, opts: ActionOpts) => Promise<string>;
  };
  logger: { warn: (message: string) => void };
}

// @rdfjs/data-model is read with require(), as before: under Jest, an .mts file's default import of an ES module
// package gets the whole module instead of its default export. config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const dataModel = (require('@rdfjs/data-model').default || require('@rdfjs/data-model')) as RdfDataModel;
const namedNode = (value: string) => dataModel.namedNode(value);
const triple = (subject: unknown, predicate: unknown, object: unknown) =>
  dataModel.triple ? dataModel.triple(subject, predicate, object) : dataModel.quad(subject, predicate, object);
const CONFIG = require('../../config/config.js') as { SHAPE_REPOSITORY_URL: string };

export const ProfileService = {
  name: 'profiles.profile',
  mixins: [ControlledContainerMixin],
  settings: {
    // ControlledContainerMixin settings
    path: '/vcard/individual',
    acceptedTypes: ['vcard:Individual', OBJECT_TYPES.PROFILE],
    shapeTreeUri: urlJoin(CONFIG.SHAPE_REPOSITORY_URL, 'shapetrees/as/Profile'),
    permissions: {},
    newResourcesPermissions: {},
    typeIndex: 'public'
  },
  dependencies: ['activitypub', 'webacl'],
  events: {
    async 'auth.registered'(this: ProfileServiceThis, ctx: ProfileContext) {
      const { webId, profileData } = ctx.params;
      const containerUri = await this.actions.getContainerUri({ webId }, { parentCtx: ctx });

      await this.actions.waitForContainerCreation({ containerUri }, { parentCtx: ctx });

      const profileUri = await this.actions.post(
        {
          containerUri,
          resource: {
            '@type': ['vcard:Individual', OBJECT_TYPES.PROFILE],
            'vcard:fn': profileData.familyName
              ? `${profileData.name} ${profileData.familyName.toUpperCase()}`
              : profileData.name,
            'vcard:given-name': profileData.name,
            'vcard:family-name': profileData.familyName,
            describes: webId
          },
          contentType: MIME_TYPES.JSON,
          webId
        },
        {
          meta: {
            skipObjectsWatcher: true // We don't want to trigger a Create action
          },
          parentCtx: ctx
        }
      );

      await ctx.call('ldp.resource.patch', {
        resourceUri: webId,
        triplesToAdd: [triple(namedNode(webId), namedNode(AS_PREFIX + 'url'), namedNode(profileUri))],
        webId
      });

      // TODO put this on the contacts app
      // Create a WebACL group for the user's contact
      const { groupUri: contactsGroupUri } = (await ctx.call('webacl.group.create', {
        groupSlug: new URL(webId).pathname + '/contacts',
        webId
      })) as { groupUri: string };

      // Authorize this group to view the user's profile
      await ctx.call('webacl.resource.addRights', {
        resourceUri: profileUri,
        additionalRights: {
          group: {
            uri: contactsGroupUri,
            read: true
          }
        },
        webId
      });
    }
  },
  hooks: {
    before: {
      async put(this: ProfileServiceThis, ctx: ProfileContext) {
        // Update vcard:hasGeo if vcard:hasAddress is set
        if (ctx.params.resource['vcard:hasAddress']) {
          const location = (await ctx.call('profiles.location.get', {
            resourceUri: ctx.params.resource['vcard:hasAddress'],
            webId: ctx.params.webId
          })) as { 'vcard:hasAddress'?: { 'vcard:hasGeo'?: unknown } } | null | undefined;
          if (location && location['vcard:hasAddress'] && location['vcard:hasAddress']['vcard:hasGeo']) {
            ctx.params.resource['vcard:hasGeo'] = location['vcard:hasAddress']['vcard:hasGeo'];
          } else {
            this.logger.warn(
              `Could not fetch location ${ctx.params.resource['vcard:hasAddress']} when updating profile`
            );
          }
        } else {
          if (ctx.params.resource['vcard:hasGeo']) {
            delete ctx.params.resource['vcard:hasGeo'];
          }
        }
      }
    }
    // TODO give permissions to read home address to all contacts ?
    // The action webacl.group.getUri need to be published first
    //   after: {
    //     async put(ctx, res) {
    //       const { oldData, newData, webId } = res;
    //       if (newData['vcard:hasAddress'] !== oldData['vcard:hasAddress']) {
    //         const contactsGroupUri = await ctx.call('webacl.group.getUri', { groupSlug: new URL(webId).pathname + '/contacts' })
    //         if (newData['vcard:hasAddress']) {
    //           await ctx.call('webacl.resource.addRights', {
    //             resourceUri: newData['vcard:hasAddress'],
    //             additionalRights: {
    //               group: {
    //                 uri: contactsGroupUri,
    //                 read: true,
    //               },
    //             },
    //             webId,
    //           });
    //         }
    //         if (oldData['vcard:hasAddress']) {
    //           await ctx.call('webacl.resource.removeRights', {
    //             resourceUri: oldData['vcard:hasAddress'],
    //             rights: {
    //               group: {
    //                 uri: contactsGroupUri,
    //                 read: true,
    //               },
    //             },
    //             webId,
    //           });
    //         }
    //       }
    //       return res;
    //     }
    //   }
  }
};

// Moleculer's service loader reads the default export.
export default ProfileService;
