import { createRequire } from 'node:module';
import { LdpService, DocumentTaggerMixin } from '@semapps/ldp';
import { assertNotManagedLdpMutation } from '../utils/atproto-ldp-write-barrier.mts';

// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../../config/config.js') as { BASE_URL: string };

/** The Moleculer Context of an LDP resource or container action, as the write barrier reads it. */
type LdpHookContext = Parameters<typeof assertNotManagedLdpMutation>[0];

export const ProviderLdpService = {
  // Don't specify name/dependencies - the mixin provides them
  mixins: [LdpService, DocumentTaggerMixin],
  // SemApps creates the ldp.resource and ldp.container services internally.
  // These hooks run on their *actual* actions, including direct Moleculer
  // calls that bypass our ControlledContainerMixin service.
  hooksResource: {
    before: {
      create(ctx: LdpHookContext) { assertNotManagedLdpMutation(ctx, CONFIG.BASE_URL); },
      put(ctx: LdpHookContext) { assertNotManagedLdpMutation(ctx, CONFIG.BASE_URL); },
      patch(ctx: LdpHookContext) { assertNotManagedLdpMutation(ctx, CONFIG.BASE_URL); },
      delete(ctx: LdpHookContext) { assertNotManagedLdpMutation(ctx, CONFIG.BASE_URL); },
      upload(ctx: LdpHookContext) { assertNotManagedLdpMutation(ctx, CONFIG.BASE_URL); }
    }
  },
  hooksContainer: {
    before: {
      post(ctx: LdpHookContext) { assertNotManagedLdpMutation(ctx, CONFIG.BASE_URL); },
      create(ctx: LdpHookContext) { assertNotManagedLdpMutation(ctx, CONFIG.BASE_URL); },
      createAndAttach(ctx: LdpHookContext) { assertNotManagedLdpMutation(ctx, CONFIG.BASE_URL); },
      delete(ctx: LdpHookContext) { assertNotManagedLdpMutation(ctx, CONFIG.BASE_URL, { protectAncestors: true }); },
      clear(ctx: LdpHookContext) { assertNotManagedLdpMutation(ctx, CONFIG.BASE_URL, { protectAncestors: true }); },
      patch(ctx: LdpHookContext) { assertNotManagedLdpMutation(ctx, CONFIG.BASE_URL); },
      attach(ctx: LdpHookContext) { assertNotManagedLdpMutation(ctx, CONFIG.BASE_URL); },
      detach(ctx: LdpHookContext) { assertNotManagedLdpMutation(ctx, CONFIG.BASE_URL); }
    }
  },
  settings: {
    baseUrl: CONFIG.BASE_URL,
    podProvider: true,
    resourcesWithContainerPath: false,
    defaultContainerOptions: {
      permissions: {},
      newResourcesPermissions: {}
    }
  }
};

// Moleculer's service loader reads the default export.
export default ProviderLdpService;
