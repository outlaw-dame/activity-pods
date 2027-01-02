/** An identity binding, as the identitybindings lookups answer. */
interface IdentityBinding {
  canonicalAccountId?: string;
  webId?: string;
  activityPubActorId?: string;
  activityPubHandle?: string;
  atprotoDid?: string;
  atprotoHandle?: string;
  atprotoSource?: string;
  atprotoManaged?: unknown;
  atprotoPdsUrl?: string;
  atSigningKeyRef?: string;
  atRotationKeyRef?: string;
  status?: string;
  repoInitialized?: unknown;
  repoRootCid?: string;
  repoRev?: string;
  createdAt?: string;
  updatedAt?: string;
}
/** The fields of a lookup error that lookupBinding reads. */
interface LookupError {
  code?: unknown;
  type?: string;
}
/** The parts of a Moleculer Context the actions and lookupBinding use. */
interface ProjectionContext {
  params: { canonicalAccountId: string; atprotoDid: string; atprotoHandle: string };
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}
/** The parts of the service the actions and normalize use. */
interface ProjectionServiceThis {
  lookupBinding: (
    ctx: ProjectionContext,
    actionName: string,
    params: Record<string, unknown>
  ) => Promise<IdentityBinding | null>;
  normalize: (binding: IdentityBinding | null) => unknown;
  normalizeStatus: (status: string | undefined) => string;
}

export const InternalIdentityProjectionService = {
  name: 'internal-identity-projection',

  dependencies: ['identitybindings'],

  actions: {
    getByCanonicalAccountId: {
      params: {
        canonicalAccountId: 'string|min:1'
      },
      async handler(this: ProjectionServiceThis, ctx: ProjectionContext) {
        const binding = await this.lookupBinding(
          ctx,
          'identitybindings.getByCanonicalAccountId',
          {
            canonicalAccountId: String(ctx.params.canonicalAccountId).trim()
          }
        );

        return this.normalize(binding);
      }
    },

    getByDid: {
      params: {
        atprotoDid: 'string|min:1'
      },
      async handler(this: ProjectionServiceThis, ctx: ProjectionContext) {
        const binding = await this.lookupBinding(ctx, 'identitybindings.getByDid', {
          atprotoDid: String(ctx.params.atprotoDid).trim()
        });

        return this.normalize(binding);
      }
    },

    getByHandle: {
      params: {
        atprotoHandle: 'string|min:1'
      },
      async handler(this: ProjectionServiceThis, ctx: ProjectionContext) {
        const binding = await this.lookupBinding(ctx, 'identitybindings.getByHandle', {
          atprotoHandle: String(ctx.params.atprotoHandle).trim().toLowerCase()
        });

        return this.normalize(binding);
      }
    }
  },

  methods: {
    async lookupBinding(ctx: ProjectionContext, actionName: string, params: Record<string, unknown>) {
      try {
        return await ctx.call(actionName, params);
      } catch (error) {
        if (error && Number((error as LookupError).code) === 404) {
          return null;
        }
        if (error && (error as LookupError).code !== undefined && (error as LookupError).code !== null) {
          throw error;
        }
        if (error && ['NOT_FOUND', 'IDENTITY_BINDING_NOT_FOUND'].includes((error as LookupError).type as string)) {
          return null;
        }

        throw error;
      }
    },

    normalize(this: ProjectionServiceThis, binding: IdentityBinding | null) {
      if (!binding) return null;

      return {
        canonicalAccountId: binding.canonicalAccountId,
        webId: binding.webId,

        activityPubActorId: binding.activityPubActorId || binding.webId || null,
        activityPubHandle: binding.activityPubHandle || null,

        atprotoDid: binding.atprotoDid,
        atprotoHandle: binding.atprotoHandle,
        atprotoSource: binding.atprotoSource || 'local',
        atprotoManaged:
          typeof binding.atprotoManaged === 'boolean' ? binding.atprotoManaged : true,
        atprotoPdsUrl: binding.atprotoPdsUrl || null,
        atSigningKeyRef: binding.atSigningKeyRef,
        atRotationKeyRef: binding.atRotationKeyRef,
        status: this.normalizeStatus(binding.status),

        repo: {
          initialized: Boolean(binding.repoInitialized),
          rootCid: binding.repoRootCid || null,
          rev: binding.repoRev || null
        },

        createdAt: binding.createdAt,
        updatedAt: binding.updatedAt
      };
    },

    normalizeStatus(status: string | undefined) {
      if (status === 'active') return 'active';
      if (status === 'suspended') return 'disabled';
      // Turned off by its owner, as an account that moved to another server is. Not a takedown.
      if (status === 'deactivated') return 'deactivated';
      return 'pending';
    }
  }
};

// Moleculer's service loader reads the default export.
export default InternalIdentityProjectionService;
