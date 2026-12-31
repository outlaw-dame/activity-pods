/**
 * The members of a curator's starter packs: one FeaturedItem resource per (pack, account), in the curator's Pod,
 * <pod>/data/starter-pack-items/. Each names its pack (apods:featuredIn), the account (featuredObject), its state
 * (pending, accepted, rejected, revoked), when it was added (published) and last changed (updated), and, when
 * accepted on this provider, the member's FeatureAuthorization.
 *
 * One resource per member, so that adding, answering or removing one member writes that member's item only, never
 * the pack or the other members (services/starter-packs.service.mts).
 *
 *  - Private by default (no rights for anyone but the owner); an accepted item of a discoverable pack gets
 *    anonymous read, so that its id (listed in the pack's orderedItems) can be dereferenced. Pending, rejected and
 *    revoked items never do, whatever reads them.
 *  - Served to anyone but the curator in Mastodon's FeaturedItem shape (id, type, featuredObject,
 *    featureAuthorization, published), and only when accepted; to the curator and system, as stored.
 *  - Written only by the starter-packs service (as system): a write through the LDP API is refused.
 *  - The container is made the first time a pack of the Pod has a member (not at sign-up).
 */

import moleculer from 'moleculer';
import { ControlledContainerMixin } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import { sameIri } from '../lib/actor-binding.mts';
import {
  FEATURED_ITEM_TYPE,
  ITEMS_PATH,
  ITEMS_SERVICE,
  isAtprotoMember,
  memberFromItem,
  publicItemDocument,
  refuseDirectWrites,
  starterPackContext
} from '../lib/starter-packs.mts';

interface ItemsContext {
  params: Record<string, unknown>;
  meta: Record<string, unknown>;
  call: <T = unknown>(action: string, params: Record<string, unknown>) => Promise<T>;
}

const { MoleculerError } = moleculer.Errors;
const notFound = () => new MoleculerError('Not found', 404, 'NOT_FOUND');

export const StarterPackItemsService = {
  name: ITEMS_SERVICE,
  mixins: [ControlledContainerMixin],
  settings: {
    path: ITEMS_PATH,
    acceptedTypes: [FEATURED_ITEM_TYPE],
    excludeFromMirror: true,
    permissions: {},
    newResourcesPermissions: {},
    // Made on first use (middlewares/pod-container-bootstrap.mts skips it at sign-up).
    createOnFirstUse: true
  },
  actions: {
    get: {
      async handler(this: { settings: { accept?: string } }, ctx: ItemsContext) {
        const reader = (ctx.params.webId || ctx.meta.webId || 'anon') as string;
        const { jsonContext, ...params } = ctx.params;
        if (reader === 'system') {
          return ctx.call('ldp.resource.get', {
            accept: this.settings.accept,
            ...params,
            jsonContext: jsonContext || starterPackContext()
          });
        }
        const resource = await ctx.call<Record<string, unknown>>('ldp.resource.get', {
          ...params,
          accept: MIME_TYPES.JSON,
          jsonContext: starterPackContext()
        });
        ctx.meta.$responseType = MIME_TYPES.JSON;
        if (sameIri(resource?.attributedTo, reader)) return resource;
        const member = memberFromItem(resource);
        // Rights should already keep any other item from anyone else; this does not rely on them alone.
        // An ATProto member may hide from signed-out viewers: the pack says who is shown, their item never does.
        if (!member || member.state !== 'accepted' || isAtprotoMember(member.actorUri)) throw notFound();
        return publicItemDocument(member);
      }
    },
    ...refuseDirectWrites()
  }
};

export default StarterPackItemsService;
