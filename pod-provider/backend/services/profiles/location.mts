import { createRequire } from 'node:module';
import urlJoin from 'url-join';
import { ControlledContainerMixin } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';

// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../../config/config.js') as { SHAPE_REPOSITORY_URL: string };

/** The parts of a Moleculer Context the actions and the hook use. */
interface LocationContext {
  params: { webId: string };
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}
/** What the LDP delete action answers, as the after hook reads it. */
interface DeleteResult {
  webId: string;
  resourceUri: string;
}
/** The parts of the service the hook uses. */
interface LocationServiceThis {
  actions: {
    getHomeLocation: (params: { webId: string }, opts: { parentCtx: LocationContext }) => Promise<string | null>;
    clearHomeLocation: (params: { webId: string }, opts: { parentCtx: LocationContext }) => Promise<void>;
  };
}

export const LocationService = {
  name: 'profiles.location',
  mixins: [ControlledContainerMixin],
  settings: {
    acceptedTypes: ['vcard:Location'],
    shapeTreeUri: urlJoin(CONFIG.SHAPE_REPOSITORY_URL, 'shapetrees/vcard/Location'),
    excludeFromMirror: true,
    permissions: {},
    newResourcesPermissions: {},
    typeIndex: 'public'
  },
  actions: {
    async getHomeLocation(ctx: LocationContext) {
      const { webId } = ctx.params;

      const results = (await ctx.call('triplestore.query', {
        query: `
          PREFIX vcard: <http://www.w3.org/2006/vcard/ns#>
          PREFIX as: <https://www.w3.org/ns/activitystreams#>
          SELECT ?homeLocation
          WHERE {
            <${webId}> as:url ?profile .
            ?profile vcard:hasAddress ?homeLocation .
          }
        `,
        accept: MIME_TYPES.JSON,
        webId
      })) as { homeLocation: { value: string } }[];

      return results.length > 0 ? results[0]!.homeLocation.value : null;
    },
    async clearHomeLocation(ctx: LocationContext) {
      const { webId } = ctx.params;
      await ctx.call('triplestore.update', {
        query: `
          PREFIX vcard: <http://www.w3.org/2006/vcard/ns#>
          PREFIX as: <https://www.w3.org/ns/activitystreams#>
          DELETE {
            ?profile vcard:hasAddress ?homeLocation .
            ?hasGeo vcard:latitude ?latitude .
            ?hasGeo vcard:longitude ?longitude .
            ?profile vcard:hasGeo ?hasGeo .
          }
          WHERE {
            <${webId}> as:url ?profile .
            ?profile vcard:hasAddress ?homeLocation .
            ?profile vcard:hasGeo ?hasGeo .
            ?hasGeo vcard:latitude ?latitude .
            ?hasGeo vcard:longitude ?longitude .
          }
        `,
        webId
      });
    }
  },
  hooks: {
    after: {
      async delete(this: LocationServiceThis, ctx: LocationContext, res: DeleteResult) {
        // If the deleted location is the home location of the current user, clear it from profile
        const homeLocation = await this.actions.getHomeLocation({ webId: res.webId }, { parentCtx: ctx });
        if (homeLocation === res.resourceUri) {
          await this.actions.clearHomeLocation({ webId: res.webId }, { parentCtx: ctx });
        }
        return res;
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default LocationService;
