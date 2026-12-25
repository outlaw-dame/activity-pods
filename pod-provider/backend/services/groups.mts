import { createRequire } from 'node:module';
import path from 'node:path';
import urlJoin from 'url-join';
import moleculerWeb from 'moleculer-web';
import { MIME_TYPES } from '@semapps/mime-types';
import { arrayOf } from '@semapps/ldp';
import { throw403, throw404 } from '@semapps/middlewares';
import { isClaimableGroup, isGroupWebIdSyntax, isSafeGroupSlug } from './utils/group-ownership.mts';

/**
 * moleculer-web's errors, as the actions use them. Its declarations give the constructors a second parameter,
 * which the actions leave out.
 */
interface WebErrorsUsed {
  BadRequestError: new (type: string) => Error;
  ForbiddenError: new () => Error;
}

const require = createRequire(import.meta.url);
const { Errors: E } = moleculerWeb as unknown as { Errors: WebErrorsUsed };
// config/config.js is still CommonJS.
const CONFIG = require('../config/config.js') as { BASE_URL: string; ENABLE_GROUPS?: boolean };

/** An account, as auth.account.findByUsername and auth.account.findByWebId answer it. */
interface Account {
  '@id': string;
  webId: string;
  owns?: string | string[];
  disabled?: boolean;
  deletedAt?: string | null;
}
/** An ActivityPub actor, as activitypub.actor.get answers it. */
interface Actor {
  type?: unknown;
  '@type'?: unknown;
}
/** A container the LDP registry lists, as ldp.registry.list answers it. */
interface RegisteredContainer {
  path: string;
  permissions?: unknown;
}
/** The parameters of the actions. */
interface GroupsParams {
  id: string;
  type: string;
  username: string;
  groupWebId: string;
}
/** The parts of a Moleculer Context the actions use. */
interface GroupsContext {
  params: GroupsParams;
  meta: {
    webId?: string;
    $responseHeaders?: Record<string, string | number>;
    $location?: string;
    $statusCode?: number;
  };
  call: <T = unknown>(action: string, params?: Record<string, unknown>) => Promise<T>;
}
/** The parts of the service started() uses. */
interface GroupsServiceThis {
  broker: { call: <T = unknown>(action: string, params?: Record<string, unknown>) => Promise<T> };
}

export const GroupsService = {
  name: 'groups',
  dependencies: ['api', 'ldp'],
  async started(this: GroupsServiceThis) {
    const basePath = await this.broker.call<string>('ldp.getBasePath');
    this.broker.call('api.addRoute', {
      route: {
        name: 'groups',
        path: path.join(basePath, '/.account'),
        authentication: true,
        aliases: {
          'POST /groups': 'groups.create',
          'GET /groups': 'groups.list',
          'POST /:username/claimGroup': 'groups.claim'
        }
      }
    });
  },
  actions: {
    /**
     * Create a new group
     * @param id Unique identifier for the group
     * @param type
     */
    async create(ctx: GroupsContext) {
      const { id, type } = ctx.params;
      const ownerWebId = ctx.meta.webId;

      // The service stays loaded when groups are disabled, so the provider setting is enforced here and not
      // only by the frontend, which merely hides the menu entry.
      if (CONFIG.ENABLE_GROUPS !== true) throw new E.ForbiddenError();

      // Reject ambiguous or path-bearing identifiers before any account or storage is created.
      if (!isSafeGroupSlug(id)) throw new E.BadRequestError('Invalid group identifier');
      if (!ownerWebId || ownerWebId === 'system') throw new E.ForbiddenError();

      const groupWebId = urlJoin(CONFIG.BASE_URL, id);

      if (!['foaf:Organization', 'foaf:Group'].includes(type))
        throw new E.BadRequestError('Type must be foaf:Organization or foaf:Group');

      // Ensure the owner is a valid WebID
      const owner = await ctx.call<Actor | null | undefined>('activitypub.actor.get', { actorUri: ownerWebId });
      if (!owner || !arrayOf(owner.type || owner['@type']).includes('foaf:Person')) throw new E.ForbiddenError();

      // Create account
      await ctx.call('auth.account.create', {
        username: id,
        webId: groupWebId,
        group: true,
        owner: ownerWebId,
        createdAt: new Date().toISOString()
      });

      // Create storage
      const storageUrl = await ctx.call<string>('solid-storage.create', { username: id });

      // Create containers
      const registeredContainers = await ctx.call<Record<string, RegisteredContainer>>('ldp.registry.list');
      for (const { path, permissions } of Object.values(registeredContainers)) {
        await ctx.call('ldp.container.createAndAttach', {
          containerUri: urlJoin(storageUrl, path),
          permissions, // Used by the WebAclMiddleware
          webId: ownerWebId
        });
      }

      // Create WebID
      await ctx.call('webid.create', {
        resource: {
          '@id': groupWebId,
          '@type': type === 'foaf:Organization' ? ['foaf:Organization', 'as:Organization'] : ['foaf:Group', 'as:Group'],
          'foaf:nick': id,
          'pim:storage': storageUrl
        },
        contentType: MIME_TYPES.JSON,
        webId: 'system'
      });

      // Give full rights to the group owner on the group WebId
      await ctx.call('webacl.resource.addRights', {
        resourceUri: groupWebId,
        additionalRights: {
          user: {
            uri: ownerWebId,
            read: true,
            write: true,
            control: true
          }
        },
        webId: 'system'
      });

      // Give full rights to the group owner on the group storage
      await ctx.call('webacl.resource.addRights', {
        resourceUri: storageUrl,
        additionalRights: {
          user: {
            uri: ownerWebId,
            read: true,
            write: true,
            control: true
          },
          default: {
            user: {
              uri: ownerWebId,
              read: true,
              write: true,
              control: true
            }
          }
        },
        webId: 'system'
      });

      // We need to set the Location twice or we get a Moleculer warning
      ctx.meta.$responseHeaders = {
        Location: groupWebId,
        'Content-Length': 0
      };
      ctx.meta.$location = groupWebId;
      ctx.meta.$statusCode = 201;
    },
    async list(ctx: GroupsContext) {
      const ownerWebId = ctx.meta.webId;
      const ownerAccount = await ctx.call<Account | null | undefined>('auth.account.findByWebId', { webId: ownerWebId });
      if (!ownerAccount) return [];
      return arrayOf(ownerAccount.owns);
    },
    async claim(ctx: GroupsContext) {
      const { username, groupWebId } = ctx.params;
      const webId = ctx.meta.webId;

      const account = await ctx.call<Account | null | undefined>('auth.account.findByUsername', { username });
      if (!account) throw404('Actor not found');
      if (account.disabled === true || (account.deletedAt !== undefined && account.deletedAt !== null)) {
        throw403('You are not allowed to claim a group with this actor.');
      }

      if (!webId || (webId !== 'system' && webId !== account.webId)) {
        throw403('You are not allowed to claim a group with this actor.');
      }

      // Check the untrusted URI before it reaches the account datastore.
      if (!isGroupWebIdSyntax(groupWebId)) throw403('You are not allowed to claim this group.');

      // The URI alone grants nothing: it must name a live group account of this provider whose owner is exactly
      // this account (any existing group, for a system call).
      const groupAccount = await ctx.call<unknown>('auth.account.findByWebId', { webId: groupWebId });
      if (
        !isClaimableGroup({
          groupWebId,
          groupAccount,
          ownerWebId: account.webId,
          trustedProviderCall: webId === 'system'
        })
      ) {
        throw403('You are not allowed to claim this group.');
      }

      // A repeated claim changes nothing. Concurrent claims would still need a transactional update.
      const owns = arrayOf(account.owns);
      if (owns.includes(groupWebId)) return;

      // Attach group to account
      await ctx.call('auth.account.update', {
        id: account['@id'],
        owns: [...owns, groupWebId]
      });
    },
    async undoClaim(ctx: GroupsContext) {
      const { username, groupWebId } = ctx.params;
      const webId = ctx.meta.webId;

      const account = await ctx.call<Account | null | undefined>('auth.account.findByUsername', { username });
      if (!account) throw404('Actor not found');

      if (!webId || (webId !== 'system' && webId !== account.webId)) {
        throw403('You are not allowed to undo a group claim with this actor.');
      }

      // Detach group from account
      await ctx.call('auth.account.update', {
        id: account['@id'],
        owns: arrayOf(account.owns).filter(uri => uri !== groupWebId)
      });
    }
  }
};

// Moleculer's service loader reads the default export.
export default GroupsService;
