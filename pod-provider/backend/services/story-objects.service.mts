/**
 * The Pod container of its owner's stories (<pod>/stories/, see lib/stories.mts): the owner's own copy of each, which
 * moves with the Pod and stays after the story is taken down.
 *
 *  - Owner only: others see a story through the forms sent to each network, never this copy.
 *  - Written only through the Stories API (services/stories.service.mts, as system): a write through the LDP API is
 *    refused, since it would change the copy and not the story others see.
 *
 * The container is made the first time a story is posted (not at sign-up).
 */
import { ControlledContainerMixin } from '@semapps/ldp';
import moleculer from 'moleculer';
import { STORY_OBJECTS_PATH, STORY_OBJECTS_SERVICE, STORY_TYPE } from '../lib/stories.mts';

const { MoleculerError } = moleculer.Errors;

interface ForwardContext {
  params: Record<string, unknown>;
  meta: Record<string, unknown>;
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}

function systemOnly(action: string) {
  return {
    handler(ctx: ForwardContext) {
      const caller = ctx.params?.webId || ctx.meta?.webId;
      if (caller !== 'system') {
        throw new MoleculerError('Stories are changed through /api/stories', 403, 'STORIES_DIRECT_WRITE');
      }
      return ctx.call(action, ctx.params);
    }
  };
}

export const StoryObjectsService = {
  name: STORY_OBJECTS_SERVICE,
  mixins: [ControlledContainerMixin],
  settings: {
    path: STORY_OBJECTS_PATH,
    acceptedTypes: [STORY_TYPE],
    excludeFromMirror: true,
    permissions: {},
    newResourcesPermissions: {},
    // Made on first use (middlewares/pod-container-bootstrap.mts skips it at sign-up).
    createOnFirstUse: true
  },
  actions: {
    post: systemOnly('ldp.container.post'),
    put: systemOnly('ldp.resource.put'),
    patch: systemOnly('ldp.resource.patch'),
    delete: systemOnly('ldp.resource.delete')
  }
};

// Moleculer's service loader reads the default export.
export default StoryObjectsService;
