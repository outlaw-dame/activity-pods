import moleculer from 'moleculer';

const { MoleculerError } = moleculer.Errors;

/** What activitypub.muted answers about the actor's muted collection. */
interface SharingState {
  public?: boolean;
  collectionUri?: string;
  followersCollectionUri?: string;
}
/** The parts of a Moleculer Context the actions and requireAuthenticatedActor read. */
interface SharingApiContext {
  params: { public: boolean };
  meta: { webId?: unknown; $statusCode?: number };
  call: (action: string, params: Record<string, unknown>) => Promise<SharingState | null | undefined>;
}
/** The parts of the service the actions and started() use. */
interface SharingApiServiceThis {
  broker: { call: (action: string, params: Record<string, unknown>) => Promise<unknown> };
  requireAuthenticatedActor: (ctx: SharingApiContext) => string;
}

export const MutedCollectionSharingApiService = {
  name: 'muted-collection-sharing-api',
  dependencies: ['api', 'activitypub.muted'],

  async started(this: SharingApiServiceThis) {
    await this.broker.call('api.addRoute', {
      route: {
        path: '/api/mute-lists',
        authorization: true,
        authentication: true,
        bodyParsers: { json: { strict: false, limit: '16kb' } },
        aliases: {
          'GET /muted/visibility': 'muted-collection-sharing-api.getVisibility',
          'PUT /muted/visibility': 'muted-collection-sharing-api.setVisibility'
        }
      },
      toBottom: false
    });
  },

  actions: {
    getVisibility: {
      async handler(this: SharingApiServiceThis, ctx: SharingApiContext) {
        const actorUri = this.requireAuthenticatedActor(ctx);
        const state = await ctx.call('activitypub.muted.getMutedCollectionSharingState', {
          actorUri
        });

        return {
          public: state?.public === true,
          collectionUri: state?.collectionUri || `${actorUri}/muted`,
          followersCollectionUri: state?.followersCollectionUri || null
        };
      }
    },
    setVisibility: {
      params: {
        public: { type: 'boolean', convert: true }
      },
      async handler(this: SharingApiServiceThis, ctx: SharingApiContext) {
        const actorUri = this.requireAuthenticatedActor(ctx);
        const state = await ctx.call('activitypub.muted.setMutedCollectionPublic', {
          actorUri,
          isPublic: ctx.params.public
        });

        ctx.meta.$statusCode = 200;
        return {
          public: state?.public === true,
          collectionUri: state?.collectionUri || `${actorUri}/muted`,
          followersCollectionUri: state?.followersCollectionUri || null
        };
      }
    }
  },

  methods: {
    requireAuthenticatedActor(ctx: SharingApiContext) {
      const actorUri = typeof ctx.meta?.webId === 'string' ? ctx.meta.webId.trim() : '';
      if (!actorUri || actorUri === 'anon') {
        throw new MoleculerError('Authentication required', 401, 'UNAUTHORIZED');
      }
      return actorUri;
    }
  }
};

// Moleculer's service loader reads the default export.
export default MutedCollectionSharingApiService;
