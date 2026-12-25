import { createRequire } from 'node:module';
import path from 'path';
import { sanitizeSparqlQuery } from '@semapps/triplestore';

// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../config/config.js') as { FRONTEND_URL: string };

/** The parts of the service started() uses. */
interface AppOpenerServiceThis {
  broker: { call: (action: string, params?: Record<string, unknown>) => Promise<unknown> };
}
/** The parts of a Moleculer Context the action uses. */
interface AppOpenerContext {
  params: { type?: string; uri?: string; mode?: string; username: string };
  meta: { $statusCode?: number; $location?: string };
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}
/** A row of a SPARQL SELECT answer, as triplestore.query gives it. */
type SparqlRow = Record<string, { value: string }>;

const POD_PROVIDER_TYPES = [
  'https://www.w3.org/ns/activitystreams#Person',
  'http://xmlns.com/foaf/0.1/Person',
  'http://www.w3.org/2006/vcard/ns#Individual',
  'https://www.w3.org/ns/activitystreams#Profile',
  'http://www.w3.org/2006/vcard/ns#Location',
  'http://www.w3.org/ns/solid/interop#ApplicationRegistration'
];

export const AppOpenerService = {
  name: 'app-opener',
  dependencies: ['api', 'ldp'],
  async started(this: AppOpenerServiceThis) {
    const basePath = (await this.broker.call('ldp.getBasePath')) as string;
    await this.broker.call('api.addRoute', {
      route: {
        name: 'open-app-endpoint',
        path: path.join(basePath, '/:username/openApp'),
        authorization: false,
        authentication: false,
        aliases: {
          'GET /': 'app-opener.open'
        }
      }
    });
  },
  actions: {
    async open(ctx: AppOpenerContext) {
      let { type } = ctx.params;
      const { uri, mode, username } = ctx.params;

      // If resource type is not provided, guess it from the resource
      if (!type && uri) {
        const results = (await ctx.call('triplestore.query', {
          query: sanitizeSparqlQuery`
            SELECT ?type
            WHERE {
              <${uri}> a ?type .
            }
          `,
          dataset: username,
          webId: 'system'
        })) as SparqlRow[];

        if (results.length === 0) throw new Error('Resource not found ' + uri);

        // TODO do a search with all types associated with the resource
        type = results[0]!.type!.value;
      }

      if (!type) throw new Error('The type or URI must be provided');

      if (!type.startsWith('http')) {
        [type] = (await ctx.call('jsonld.parser.expandTypes', { types: [type] })) as string[];
      }

      let appUri;
      if (POD_PROVIDER_TYPES.includes(type as string)) {
        appUri = CONFIG.FRONTEND_URL;
      } else {
        const results = (await ctx.call('triplestore.query', {
          query: sanitizeSparqlQuery`
            PREFIX interop: <http://www.w3.org/ns/solid/interop#>
            PREFIX apods: <http://activitypods.org/ns/core#>
            SELECT ?appUri
            WHERE {
              ?registration a interop:DataGrant .
              ?registration apods:registeredClass <${type}> .
              ?registration interop:grantee ?appUri .
            }
          `,
          dataset: username,
          webId: 'system'
        })) as SparqlRow[];

        if (!results.length) throw new Error(`No app associated with type ${type}`);

        appUri = results[0]!.appUri!.value;
      }

      const appBaseUrl = new URL(appUri).origin;

      if (uri) {
        ctx.meta.$statusCode = 302;
        ctx.meta.$location = `${appBaseUrl}/r/?type=${encodeURIComponent(type as string)}&uri=${encodeURIComponent(uri)}&mode=${
          mode || 'show'
        }`;
      } else {
        ctx.meta.$statusCode = 302;
        ctx.meta.$location = `${appBaseUrl}/r/?type=${encodeURIComponent(type as string)}&mode=${mode || 'list'}`;
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default AppOpenerService;
