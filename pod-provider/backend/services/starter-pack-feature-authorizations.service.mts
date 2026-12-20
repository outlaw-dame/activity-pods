/**
 * FEP-7aa9 FeatureAuthorizations: a member's consent to be featured in a starter pack, kept in the member's own
 * Pod, <pod>/data/feature-authorizations/, the way FEP-044f quote stamps are (quote-authorization-stamps).
 *
 *  - One per (pack, member), made when a local member is added to a pack and accepts (at once, or later when they
 *    review features), deleted when they remove themselves or the curator removes them or deletes the pack.
 *  - Readable by anyone (anonymous read, newResourcesPermissions), so a server showing the pack can check it; the
 *    pack's FeaturedItem names it (featureAuthorization).
 *  - Served with the FEP-7aa9 terms (the `get` of this container frames it with lib/starter-packs' context unless
 *    the request asks for another one).
 *  - Written only by the starter-packs service (as system): a write through the LDP API is refused, since deleting
 *    one there would leave the pack saying the member accepted.
 *
 * The container is created for new Pods when they register, and for older Pods the first time one is stored.
 */

import { ControlledContainerMixin } from '@semapps/ldp';
import {
  AUTHORIZATIONS_PATH,
  AUTHORIZATIONS_SERVICE,
  FEATURE_AUTHORIZATION_TYPE,
  refuseDirectWrites,
  starterPackContext
} from '../lib/starter-packs.mts';

interface AuthorizationsContext {
  params: Record<string, unknown>;
  meta: Record<string, unknown>;
  call: (action: string, params: Record<string, unknown>, opts?: Record<string, unknown>) => Promise<unknown>;
}

export const StarterPackFeatureAuthorizationsService = {
  name: AUTHORIZATIONS_SERVICE,
  mixins: [ControlledContainerMixin],
  settings: {
    path: AUTHORIZATIONS_PATH,
    acceptedTypes: [FEATURE_AUTHORIZATION_TYPE],
    excludeFromMirror: true,
    // The listing is the owner's only; each authorization is public.
    permissions: {},
    newResourcesPermissions: {
      anon: {
        read: true
      }
    }
  },
  actions: {
    get: {
      handler(this: { settings: { accept?: string } }, ctx: AuthorizationsContext) {
        const { jsonContext, ...params } = ctx.params;
        return ctx.call('ldp.resource.get', {
          accept: this.settings.accept,
          ...params,
          jsonContext: jsonContext || starterPackContext()
        });
      }
    },
    ...refuseDirectWrites()
  }
};

export default StarterPackFeatureAuthorizationsService;
