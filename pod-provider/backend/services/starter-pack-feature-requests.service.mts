/**
 * Requests to feature the Pod owner in someone else's starter pack, waiting for their answer: one private resource
 * per (pack, member) in the member's own Pod, <pod>/data/feature-requests/.
 *
 * Kept on the member's side because each Pod is its own dataset: the member's list of pending requests is read
 * from their own Pod, not from every curator's. A request is made when a local member who reviews features
 * (moderation preference starter-pack-features = manual) is added to a pack, and deleted when they accept or
 * decline, when they remove themselves, or when the curator removes them or deletes the pack.
 *
 * Only the owner can read them (no anonymous or other rights); only the starter-packs service writes them (as
 * system). Requests from packs on other servers (FEP-7aa9 FeatureRequest) are for a later change; they can be kept
 * here with the same shape.
 */

import { ControlledContainerMixin } from '@semapps/ldp';
import {
  FEATURE_REQUEST_RECORD_TYPE,
  REQUESTS_PATH,
  REQUESTS_SERVICE,
  refuseDirectWrites,
  starterPackContext
} from '../lib/starter-packs.mts';

interface RequestsContext {
  params: Record<string, unknown>;
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}

export const StarterPackFeatureRequestsService = {
  name: REQUESTS_SERVICE,
  mixins: [ControlledContainerMixin],
  settings: {
    path: REQUESTS_PATH,
    acceptedTypes: [FEATURE_REQUEST_RECORD_TYPE],
    excludeFromMirror: true,
    permissions: {},
    newResourcesPermissions: {},
    // Made on first use (middlewares/pod-container-bootstrap.mts skips it at sign-up).
    createOnFirstUse: true
  },
  actions: {
    get: {
      handler(this: { settings: { accept?: string } }, ctx: RequestsContext) {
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

export default StarterPackFeatureRequestsService;
