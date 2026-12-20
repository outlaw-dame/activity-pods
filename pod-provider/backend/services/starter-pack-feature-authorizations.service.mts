/**
 * FEP-7aa9 FeatureAuthorizations: a member's consent to be featured in a starter pack, kept in the member's own
 * Pod, <pod>/data/feature-authorizations/, the way FEP-044f quote stamps are (quote-authorization-stamps).
 *
 *  - One per (pack, member), made when a local member is added to a pack and accepts (at once, or later when they
 *    review features), deleted when they remove themselves or the curator removes them or deletes the pack.
 *  - Private when made; readable by anyone (anonymous read) while the pack is discoverable, so that a server
 *    showing the pack can check it (the pack's FeaturedItem names it, featureAuthorization). The starter-packs
 *    service adds and removes that right with the pack's `discoverable`: an authorization for a private pack
 *    says nothing to anyone but the member.
 *  - Served with the FEP-7aa9 terms (the `get` of this container frames it with lib/starter-packs' context unless
 *    the request asks for another one).
 *  - Written only by the starter-packs service (as system): a write through the LDP API is refused, since deleting
 *    one there would leave the pack saying the member accepted.
 *
 * The container is made the first time one is stored (not at sign-up).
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
    // The listing is the owner's only; an authorization is public only while its pack is discoverable.
    permissions: {},
    newResourcesPermissions: {},
    // Made on first use (middlewares/pod-container-bootstrap.mts skips it at sign-up).
    createOnFirstUse: true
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
