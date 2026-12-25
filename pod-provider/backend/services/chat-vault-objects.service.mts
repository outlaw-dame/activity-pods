/**
 * The Pod container of its owner's chat vault (<pod>/chat-vault/, see lib/chat-vault.mts): locked items the
 * owner's devices keep for each other (history, the recovery key's locked copies, keyword filters). The Pod can't
 * open any of them.
 *
 *  - Owner only: nobody else gets read rights on the container or on an item.
 *  - Written only through the Chat API (services/chat-api.service.mts, as system): a write through the LDP API is
 *    refused, since that would skip the size, kind and version checks.
 *  - Part of the Pod like any container, so it moves with it.
 *
 * The container is made the first time an item is stored (not at sign-up).
 */
import { ControlledContainerMixin } from '@semapps/ldp';
import moleculer from 'moleculer';
import { CHAT_VAULT_ITEM_TYPE, CHAT_VAULT_PATH, CHAT_VAULT_SERVICE } from '../lib/chat-vault.mts';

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
        throw new MoleculerError('The chat vault is changed through /api/chat/vault', 403, 'CHAT_VAULT_DIRECT_WRITE');
      }
      return ctx.call(action, ctx.params);
    }
  };
}

export const ChatVaultObjectsService = {
  name: CHAT_VAULT_SERVICE,
  mixins: [ControlledContainerMixin],
  settings: {
    path: CHAT_VAULT_PATH,
    acceptedTypes: [CHAT_VAULT_ITEM_TYPE],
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
export default ChatVaultObjectsService;
