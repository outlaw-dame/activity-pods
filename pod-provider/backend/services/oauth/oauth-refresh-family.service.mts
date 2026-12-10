/** The parts of a Moleculer Context the actions use. */
interface RefreshFamilyContext {
  params: Record<string, unknown>;
  call: (action: string, params: object) => Promise<unknown>;
}

export const OauthRefreshFamilyService = {
  name: 'oauth-refresh-family',
  dependencies: ['oauth-refresh-session'],

  actions: {
    issue: {
      async handler(ctx: RefreshFamilyContext) {
        return ctx.call('oauth-refresh-session.issueRefreshToken', ctx.params);
      }
    },

    rotate: {
      async handler(ctx: RefreshFamilyContext) {
        return ctx.call('oauth-refresh-session.rotateRefreshToken', ctx.params);
      }
    },

    revokeFamily: {
      async handler(ctx: RefreshFamilyContext) {
        return ctx.call('oauth-refresh-session.revokeFamily', ctx.params);
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default OauthRefreshFamilyService;
