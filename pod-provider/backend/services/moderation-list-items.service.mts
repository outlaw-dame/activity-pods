/**
 * The members of an owner's moderation lists: one ModerationListItem resource per (list, account), in the owner's
 * Pod, <pod>/data/moderation-list-items/. Each names its list (apods:listedIn), the account (apods:listMember: an
 * ActivityPub actor URI or an ATProto DID), its protocol and when it was added (published).
 *
 * One resource per member, so that adding or removing one member writes or deletes that member's item only, never
 * the list or the other members (services/moderation-lists.service.mts).
 *
 *  - Private: nobody but the owner (and system) reads an item. The public form of a list names its members
 *    directly (lib/moderation-lists.mts listDocument), so no reader ever needs to dereference one.
 *  - Written only by the moderation-lists service (as system): a write through the LDP API is refused.
 *  - The container is made the first time a list of the Pod has a member (not at sign-up).
 */

import moleculer from 'moleculer';
import { ControlledContainerMixin } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import { sameIri } from '../lib/actor-binding.mts';
import {
  ITEM_TYPE,
  ITEMS_PATH,
  ITEMS_SERVICE,
  moderationListContext,
  refuseDirectListWrites
} from '../lib/moderation-lists.mts';

interface ItemsContext {
  params: Record<string, unknown>;
  meta: Record<string, unknown>;
  call: <T = unknown>(action: string, params: Record<string, unknown>) => Promise<T>;
}

const { MoleculerError } = moleculer.Errors;
const notFound = () => new MoleculerError('Not found', 404, 'NOT_FOUND');

export const ModerationListItemsService = {
  name: ITEMS_SERVICE,
  mixins: [ControlledContainerMixin],
  settings: {
    path: ITEMS_PATH,
    acceptedTypes: [ITEM_TYPE],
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
            jsonContext: jsonContext || moderationListContext()
          });
        }
        const resource = await ctx.call<Record<string, unknown>>('ldp.resource.get', {
          ...params,
          accept: MIME_TYPES.JSON,
          jsonContext: moderationListContext()
        });
        ctx.meta.$responseType = MIME_TYPES.JSON;
        // Rights already keep anyone else out; this does not rely on them alone.
        if (!sameIri(resource?.attributedTo, reader)) throw notFound();
        return resource;
      }
    },
    ...refuseDirectListWrites()
  }
};

export default ModerationListItemsService;
