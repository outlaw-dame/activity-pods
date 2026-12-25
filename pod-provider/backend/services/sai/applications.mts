import { ControlledContainerMixin, arrayOf } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';

/** A JSON-LD resource, as ldp.remote.get and ldp.resource.get answer. */
type Resource = Record<string, unknown>;
/** The parts of a Moleculer Context the actions use. */
interface ApplicationsContext {
  params: { appUri: string; type: string; podOwner: string };
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}
/** The parts of the service the actions use. */
interface ApplicationsServiceThis {
  actions: {
    get: (params: { appUri: string }, opts: { parentCtx: ApplicationsContext }) => Promise<Resource>;
  };
}

export const ApplicationsService = {
  name: 'applications',
  mixins: [ControlledContainerMixin],
  settings: {
    acceptedTypes: ['interop:Application'],
    typeIndex: 'private'
  },
  actions: {
    async get(ctx: ApplicationsContext) {
      const { appUri } = ctx.params;
      return await ctx.call('ldp.remote.get', { resourceUri: appUri });
    },
    /**
     * Return the required access needs and special rights of the given application
     */
    async getRequirements(ctx: ApplicationsContext) {
      const { appUri } = ctx.params;

      // Force to get through network, so that we have the latest Access Need Group
      const app = (await ctx.call('ldp.remote.getNetwork', { resourceUri: appUri })) as Resource;

      const accessNeeds: unknown[] = [],
        specialRights: unknown[] = [];
      for (const accessNeedGroupUri of arrayOf(app['interop:hasAccessNeedGroup'])) {
        const accessNeedGroup = (await ctx.call('ldp.resource.get', {
          resourceUri: accessNeedGroupUri,
          accept: MIME_TYPES.JSON
        })) as Resource;
        if (accessNeedGroup['interop:accessNecessity'] === 'interop:AccessRequired') {
          accessNeeds.push(...arrayOf(accessNeedGroup['interop:hasAccessNeed']));
          specialRights.push(...arrayOf(accessNeedGroup['apods:hasSpecialRights']));
        }
      }

      return { accessNeeds, specialRights };
    },
    async getClassDescription(this: ApplicationsServiceThis, ctx: ApplicationsContext) {
      const { type, appUri, podOwner } = ctx.params;

      const [expandedType] = (await ctx.call('jsonld.parser.expandTypes', { types: [type] })) as string[];

      const app = await this.actions.get({ appUri }, { parentCtx: ctx });

      if (app['interop:hasAccessDescriptionSet']) {
        const userData = (await ctx.call('ldp.resource.get', {
          resourceUri: podOwner,
          accept: MIME_TYPES.JSON,
          webId: podOwner
        })) as Resource;

        const userLocale = userData['schema:knowsLanguage'];

        let classDescriptionsUris, defaultClassDescriptionsUris;

        for (const setUri of arrayOf(app['interop:hasAccessDescriptionSet'])) {
          const set = (await ctx.call('ldp.remote.get', { resourceUri: setUri, webId: podOwner })) as Resource;
          if (set['interop:usesLanguage'] === userLocale) {
            classDescriptionsUris = arrayOf(set['apods:hasClassDescription']);
          } else if (set['interop:usesLanguage'] === 'en') {
            defaultClassDescriptionsUris = arrayOf(set['apods:hasClassDescription']);
          }
        }

        if (!classDescriptionsUris) classDescriptionsUris = defaultClassDescriptionsUris;

        for (const classDescriptionUri of classDescriptionsUris as unknown[]) {
          const classDescription = (await ctx.call('ldp.remote.get', {
            resourceUri: classDescriptionUri,
            webId: podOwner
          })) as Resource;

          const [appExpandedType] = (await ctx.call('jsonld.parser.expandTypes', {
            types: [classDescription['apods:describedClass']],
            context: classDescription['@context']
          })) as string[];

          if (expandedType === appExpandedType) {
            return classDescription;
          }
        }
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default ApplicationsService;
