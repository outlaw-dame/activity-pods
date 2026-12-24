/**
 * Encrypted Chat API, for the owner's own session and for apps the owner granted Chat (read:chat to read,
 * write:chat to send and to keep the vault). The design is "Encrypted Chat in Paper"; the storage and its rules
 * are in lib/chat-vault.mts.
 *
 * The devices do every bit of encryption. The Pod stores and routes MLS ciphertext (services/activitypub-mls.service
 * .mts) and the vault's locked items, and keeps each conversation's order. It holds no key that opens any of them,
 * so an app with read:chat sees who wrote to whom and when, never what was said.
 *
 *   GET    /api/chat/messages[?limit][&cursor]            the owner's MLS activities, newest first   (read:chat)
 *   GET    /api/chat/key-packages[?limit][&cursor]        the owner's published KeyPackages          (read:chat)
 *   POST   /api/chat/outbox            { activity }       send one MLS activity from the owner        (write:chat)
 *   POST   /api/chat/conversations     { members }        start a conversation's order on this Pod    (write:chat)
 *   GET    /api/chat/conversations/items?conversation=&after=[&limit]
 *                                                         a conversation's messages, in its order     (read:chat)
 *   GET    /api/chat/vault[?kind][&cursor][&limit]        the vault's items, newest change first      (read:chat)
 *   GET    /api/chat/vault/item?itemKey=                  one item, with its ciphertext               (read:chat)
 *   PUT    /api/chat/vault          { item }              store or replace one item                   (write:chat)
 *   DELETE /api/chat/vault?itemKey=[&ifVersion]           remove one item                             (write:chat)
 *   GET    /api/chat/bsky/:method[?...]                   a Bluesky chat read, for a Bluesky-only contact (read:chat)
 *   POST   /api/chat/bsky/:method        { ... }          a Bluesky chat write, for a Bluesky-only contact (write:chat)
 *   GET    /api/chat/identity                             the owner's own Bluesky DID and handle, or null (read:chat)
 *
 * Bluesky chat (chat.bsky.*) isn't encrypted and is kept by Bluesky's chat service, as for any Bluesky account; it is
 * for people who are on Bluesky only. The call goes through the sidecar, which passes it on as the owner's own
 * account (a service-auth token for their DID), the same way a Bluesky app signed in to this server reaches chat.
 *
 * Vault lists leave the ciphertext out unless ?withCiphertext=true, and then return 20 items at most, so a page
 * stays a few MB at worst.
 *
 * Off switch: CHAT_API=false (read at start) leaves the routes out; nothing else depends on them.
 */
import { createRequire } from 'node:module';
import urlJoin from 'url-join';
import moleculer from 'moleculer';
import { getDatasetFromUri } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import {
  APODS_NS,
  CHAT_CONVERSATION_TYPE,
  CHAT_MEMBER_PREDICATE,
  CHAT_SEQUENCE_PREDICATE,
  CHAT_VAULT_CONTEXT,
  CHAT_VAULT_ITEM_TYPE,
  CHAT_VAULT_SERVICE,
  MAX_ITEMS_PER_OWNER,
  MAX_PAGE_SIZE,
  VAULT_KINDS,
  checkConversationMembers,
  checkVaultItem,
  decodeVaultCursor,
  encodeVaultCursor,
  isItemKey,
  isSafeIri,
  vaultSlug
} from '../lib/chat-vault.mts';
import { idOf, isKeyPackage, isMlsMessage, mlsTypeOf, typesOf } from '../lib/mls-activitypub.mts';
import { sidecarBaseUrl } from '../utils/sidecar-base-url.mts';

const { MoleculerError } = moleculer.Errors;
const require = createRequire(import.meta.url);
// config/config.js is still CommonJS.
const CONFIG = require('../config/config.js') as { BASE_URL?: string };

type Json = Record<string, unknown>;
interface CallOpts {
  meta?: Record<string, unknown>;
  parentCtx?: unknown;
}
interface ChatContext {
  params: Json;
  meta: Record<string, unknown> & { $responseHeaders?: Record<string, string> };
  call: <T = unknown>(action: string, params?: object, opts?: CallOpts) => Promise<T>;
}
type Row = Record<string, { value: string } | undefined>;
interface ChatThis {
  settings: {
    routePath: string;
    baseUrl: string;
    enabled: boolean;
    sidecarUrl: string;
    sidecarToken: string;
    bskyTimeoutMs: number;
  };
  broker: { call: (action: string, params: object) => Promise<unknown> };
  logger: { info: (...a: unknown[]) => void; warn: (...a: unknown[]) => void };
  locks: Map<string, Promise<unknown>>;
  sequences: Map<string, number>;
  access: (ctx: ChatContext, permission: 'read:chat' | 'write:chat') => Promise<string>;
  systemOpts: (ownerUri: string) => CallOpts;
  select: (ctx: ChatContext, ownerUri: string, query: string) => Promise<Row[]>;
  ask: (ctx: ChatContext, ownerUri: string, query: string) => Promise<boolean>;
  vaultContainer: (ctx: ChatContext, ownerUri: string, create: boolean) => Promise<string>;
  readVaultItem: (ctx: ChatContext, ownerUri: string, uri: string) => Promise<Json | null>;
  serialize: <T>(key: string, task: () => Promise<T>) => Promise<T>;
  isConversationOf: (ctx: ChatContext, ownerUri: string, conversationUri: string) => Promise<boolean>;
  limitOf: (value: unknown, fallback: number, max: number) => number;
  noStore: (ctx: ChatContext) => void;
  bsky: (ctx: ChatContext, method: 'GET' | 'POST') => Promise<unknown>;
}

/**
 * The Bluesky chat methods Paper and other apps with Chat may use: conversations, messages, reactions, read state,
 * group chats (members, name, lock, join links, join requests) and the account's chat status. The sidecar keeps the
 * same list.
 */
export const BSKY_CHAT_READS: ReadonlySet<string> = new Set([
  'chat.bsky.convo.listConvos',
  'chat.bsky.convo.getConvo',
  'chat.bsky.convo.getConvoForMembers',
  'chat.bsky.convo.getConvoAvailability',
  'chat.bsky.convo.getMessages',
  'chat.bsky.convo.getLog',
  'chat.bsky.convo.getConvoMembers',
  'chat.bsky.convo.listConvoRequests',
  'chat.bsky.actor.getStatus',
  'chat.bsky.group.listJoinRequests',
  'chat.bsky.group.getJoinLinkPreviews'
]);
export const BSKY_CHAT_WRITES: ReadonlySet<string> = new Set([
  'chat.bsky.convo.sendMessage',
  'chat.bsky.convo.sendMessageBatch',
  'chat.bsky.convo.updateRead',
  'chat.bsky.convo.updateAllRead',
  'chat.bsky.convo.acceptConvo',
  'chat.bsky.convo.leaveConvo',
  'chat.bsky.convo.muteConvo',
  'chat.bsky.convo.unmuteConvo',
  'chat.bsky.convo.deleteMessageForSelf',
  'chat.bsky.convo.addReaction',
  'chat.bsky.convo.removeReaction',
  'chat.bsky.convo.lockConvo',
  'chat.bsky.convo.unlockConvo',
  'chat.bsky.group.createGroup',
  'chat.bsky.group.addMembers',
  'chat.bsky.group.removeMembers',
  'chat.bsky.group.editGroup',
  'chat.bsky.group.createJoinLink',
  'chat.bsky.group.editJoinLink',
  'chat.bsky.group.enableJoinLink',
  'chat.bsky.group.disableJoinLink',
  'chat.bsky.group.approveJoinRequest',
  'chat.bsky.group.rejectJoinRequest',
  'chat.bsky.group.updateJoinRequestsRead',
  'chat.bsky.group.requestJoin',
  'chat.bsky.group.withdrawJoinRequest'
]);
const MAX_BSKY_BODY = 64 * 1024;
const DID_PATTERN = /^did:(plc:[a-z2-7]{24}|web:[a-zA-Z0-9.%-]{1,253})$/;
const HANDLE_PATTERN = /^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;

const AS = 'https://www.w3.org/ns/activitystreams#';
const DC_MODIFIED = 'http://purl.org/dc/terms/modified';
const ASC_ORDER = 'http://semapps.org/ns/core#AscOrder';
const XSD_INT = 'http://www.w3.org/2001/XMLSchema#integer';
const MAX_CIPHERTEXT_PAGE = 20;

function httpError(message: string, code: number, type: string): Error {
  return new MoleculerError(message, code, type);
}

/** What a device may send through POST /outbox: a Create of an MLS object, or Add/Remove/Delete of a KeyPackage. */
export function chatActivityKind(activity: unknown): 'create' | 'keyPackage' | null {
  if (!activity || typeof activity !== 'object' || Array.isArray(activity)) return null;
  const record = activity as Json;
  const types = typesOf(record);
  const object = record.object;
  const is = (name: string) => types.includes(name) || types.includes(`${AS}${name}`);
  if (is('Create')) {
    return object && typeof object === 'object' && mlsTypeOf(object) ? 'create' : null;
  }
  if (is('Add') || is('Remove')) {
    return object && typeof object === 'object' && isKeyPackage(object) ? 'keyPackage' : null;
  }
  if (is('Delete')) {
    const uri = idOf(object);
    return uri ? 'keyPackage' : null;
  }
  return null;
}

const ChatApiService = {
  name: 'chat-api',
  settings: {
    routePath: '/api/chat',
    baseUrl: String(CONFIG.BASE_URL || process.env.SEMAPPS_HOME_URL || '').replace(/\/+$/, ''),
    enabled:
      String(process.env.CHAT_API ?? '')
        .trim()
        .toLowerCase() !== 'false',
    sidecarUrl: sidecarBaseUrl(process.env, [
      'CHAT_SIDECAR_URL',
      'MODERATION_LISTS_SIDECAR_URL',
      'STARTER_PACKS_SIDECAR_URL'
    ]),
    sidecarToken: process.env.SIDECAR_TOKEN || '',
    bskyTimeoutMs: 15_000
  },
  dependencies: ['api', 'activitypub.mls', 'user-settings-api'],
  created(this: ChatThis) {
    this.locks = new Map();
    this.sequences = new Map();
  },
  async started(this: ChatThis) {
    if (!this.settings.enabled) {
      this.logger.info('[chat-api] off (CHAT_API=false)');
      return;
    }
    await this.broker.call('api.addRoute', {
      route: {
        name: 'chat-api',
        path: this.settings.routePath,
        authorization: true,
        authentication: true,
        // A vault item is at most 256 KiB of base64 and an MLS message 1 MB (lib/mls-activitypub.mts).
        bodyParsers: { json: { strict: true, limit: '1500kb' } },
        onBeforeCall: (ctx: ChatContext) => this.noStore(ctx),
        aliases: {
          'GET /messages': 'chat-api.messages',
          'GET /key-packages': 'chat-api.keyPackages',
          'POST /outbox': 'chat-api.send',
          'POST /conversations': 'chat-api.startConversation',
          'GET /conversations/items': 'chat-api.conversationItems',
          'GET /vault': 'chat-api.vaultList',
          'GET /vault/item': 'chat-api.vaultGet',
          'PUT /vault': 'chat-api.vaultPut',
          'DELETE /vault': 'chat-api.vaultDelete',
          'GET /bsky/:nsid': 'chat-api.bskyRead',
          'POST /bsky/:nsid': 'chat-api.bskyWrite',
          'GET /identity': 'chat-api.identity'
        }
      },
      toBottom: false
    });
  },
  actions: {
    bskyRead: {
      async handler(this: ChatThis, ctx: ChatContext) {
        return this.bsky(ctx, 'GET');
      }
    },

    bskyWrite: {
      async handler(this: ChatThis, ctx: ChatContext) {
        return this.bsky(ctx, 'POST');
      }
    },

    /**
     * The owner's own Bluesky identity, from their identity binding, so an app can tell which member of a Bluesky
     * conversation is the owner: the WebID profile doesn't list the DID. Both are null for an account with none.
     */
    identity: {
      async handler(this: ChatThis, ctx: ChatContext) {
        const owner = await this.access(ctx, 'read:chat');
        const binding = await ctx
          .call<{ atprotoDid?: unknown; atprotoHandle?: unknown } | null>('identitybindings.getByCanonicalAccountId', {
            canonicalAccountId: owner
          })
          .catch(() => null);
        const did =
          typeof binding?.atprotoDid === 'string' && DID_PATTERN.test(binding.atprotoDid) ? binding.atprotoDid : null;
        const handle =
          did && typeof binding?.atprotoHandle === 'string' && HANDLE_PATTERN.test(binding.atprotoHandle)
            ? binding.atprotoHandle.toLowerCase()
            : null;
        return { did, handle };
      }
    },

    messages: {
      async handler(this: ChatThis, ctx: ChatContext) {
        const owner = await this.access(ctx, 'read:chat');
        return ctx.call('activitypub.mls.listMessages', {
          actorUri: owner,
          limit: this.limitOf(ctx.params.limit, 20, 50),
          ...(typeof ctx.params.cursor === 'string' && ctx.params.cursor ? { cursor: ctx.params.cursor } : {})
        });
      }
    },

    keyPackages: {
      async handler(this: ChatThis, ctx: ChatContext) {
        const owner = await this.access(ctx, 'read:chat');
        return ctx.call('activitypub.mls.listKeyPackages', {
          actorUri: owner,
          limit: this.limitOf(ctx.params.limit, 20, 50),
          ...(typeof ctx.params.cursor === 'string' && ctx.params.cursor ? { cursor: ctx.params.cursor } : {})
        });
      }
    },

    /**
     * One MLS activity from the owner, posted to their outbox as their own (MlsOutboxMiddleware then checks it as it
     * checks a device's direct post). Anything that isn't MLS is refused here, so write:chat can't post a Note.
     */
    send: {
      async handler(this: ChatThis, ctx: ChatContext) {
        const owner = await this.access(ctx, 'write:chat');
        const activity = ctx.params.activity;
        const kind = chatActivityKind(activity);
        if (!kind) {
          throw httpError(
            'Only an MLS message, or adding or removing a KeyPackage, can be sent here',
            400,
            'NOT_A_CHAT_ACTIVITY'
          );
        }
        const record = { ...(activity as Json) };
        delete record.id;
        // The activity is the owner's: a device can't name another actor.
        if (record.actor !== undefined && idOf(record.actor) !== owner) {
          throw httpError('The activity must be the owner’s', 400, 'NOT_A_CHAT_ACTIVITY');
        }
        record.actor = owner;
        if (kind === 'keyPackage' && (typesOf(record).includes('Delete') || typesOf(record).includes(`${AS}Delete`))) {
          // Only the owner's own KeyPackages, in their own Pod, can be deleted through Chat.
          const target = idOf(record.object);
          const storage = await ctx.call<string>('solid-storage.getUrl', { webId: owner });
          if (!target || !isSafeIri(target) || !target.startsWith(urlJoin(storage, '/'))) {
            throw httpError('Only your own KeyPackages can be deleted', 400, 'NOT_A_CHAT_ACTIVITY');
          }
          const stored = await ctx
            .call<Json | null>(
              'ldp.resource.get',
              { resourceUri: target, accept: MIME_TYPES.JSON, webId: 'system' },
              this.systemOpts(owner)
            )
            .catch(() => null);
          if (!stored || !isKeyPackage(stored)) {
            throw httpError('Only your own KeyPackages can be deleted', 400, 'NOT_A_CHAT_ACTIVITY');
          }
        }
        const actor = await ctx.call<Json>('activitypub.actor.get', { actorUri: owner, webId: 'system' });
        const outbox = typeof actor?.outbox === 'string' ? actor.outbox : null;
        if (!outbox) throw httpError('The outbox is unavailable', 503, 'CHAT_UNAVAILABLE');
        const posted = await ctx.call<Json>(
          'activitypub.outbox.post',
          { collectionUri: outbox, ...record },
          // Posted as the owner, as their own device would: the app is not the actor of its user's messages.
          { meta: { webId: owner, impersonatedUser: undefined, dataset: getDatasetFromUri(owner) } }
        );
        return { id: idOf(posted) ?? null };
      }
    },

    /**
     * Start a conversation's order on the owner's Pod (the spec's `conversation` OrderedCollection), readable by its
     * members. The device that starts an MLS group calls this, then names the URI in every message's
     * `conversation`.
     */
    startConversation: {
      async handler(this: ChatThis, ctx: ChatContext) {
        const owner = await this.access(ctx, 'write:chat');
        const checked = checkConversationMembers(ctx.params.members, owner);
        if (!checked.ok) throw httpError(checked.reason, 400, 'INVALID_CONVERSATION');
        const members = checked.value;
        const uri = await ctx.call<string>(
          'activitypub.collection.post',
          {
            resource: {
              '@context': [
                'https://www.w3.org/ns/activitystreams',
                { apods: APODS_NS, semapps: 'http://semapps.org/ns/core#' }
              ],
              type: ['OrderedCollection', 'apods:ChatConversation'],
              attributedTo: owner,
              'apods:chatMember': members.map(member => ({ id: member })),
              'semapps:sortPredicate': { id: CHAT_SEQUENCE_PREDICATE },
              'semapps:sortOrder': { id: ASC_ORDER },
              // Members hold the messages already (each is delivered to every member); the order is what they read.
              'semapps:dereferenceItems': false
            },
            contentType: MIME_TYPES.JSON,
            webId: owner
          },
          this.systemOpts(owner)
        );
        const others = members.filter(member => member !== owner);
        if (others.length > 0) {
          await ctx.call(
            'webacl.resource.addRights',
            { resourceUri: uri, additionalRights: { user: { uri: others, read: true } }, webId: 'system' },
            this.systemOpts(owner)
          );
        }
        return { conversation: uri, members };
      }
    },

    /** A conversation on the owner's Pod, in its order: the activities numbered after `after`, oldest first. */
    conversationItems: {
      async handler(this: ChatThis, ctx: ChatContext) {
        const owner = await this.access(ctx, 'read:chat');
        const conversation = ctx.params.conversation;
        if (!isSafeIri(conversation) || !(await this.isConversationOf(ctx, owner, conversation))) {
          throw httpError('No such conversation on this Pod', 404, 'NOT_FOUND');
        }
        const after = Number(ctx.params.after ?? 0);
        if (!Number.isSafeInteger(after) || after < 0)
          throw httpError('after must be 0 or more', 400, 'INVALID_CURSOR');
        const limit = this.limitOf(ctx.params.limit, 50, MAX_PAGE_SIZE);
        const rows = await this.select(
          ctx,
          owner,
          `SELECT ?item ?seq WHERE {
             <${conversation}> <${AS}items> ?item .
             ?item <${CHAT_SEQUENCE_PREDICATE}> ?seq .
             FILTER(?seq > ${after})
           } ORDER BY ASC(?seq) LIMIT ${limit + 1}`
        );
        const items = rows
          .map(row => ({ id: row.item?.value ?? '', sequence: Number(row.seq?.value) }))
          .filter(item => isSafeIri(item.id) && Number.isSafeInteger(item.sequence));
        const page = items.slice(0, limit);
        const last = page[page.length - 1];
        return { items: page, next: items.length > limit && last ? last.sequence : null };
      }
    },

    /**
     * Internal (activitypub.mls): an MLS activity the owner sent or received. When its object names a conversation
     * kept on the owner's Pod and its actor is a member, it gets the next number in that conversation. The order is
     * the order the Pod saw them in, never a date a device set. Anything else is left alone.
     */
    noteConversationMessage: {
      visibility: 'public',
      params: { ownerUri: { type: 'string', min: 1 }, activity: { type: 'object' } },
      async handler(this: ChatThis, ctx: ChatContext) {
        const owner = ctx.params.ownerUri as string;
        const activity = ctx.params.activity as Json;
        const activityUri = idOf(activity);
        const object = activity.object;
        if (!activityUri || !isSafeIri(activityUri) || activityUri.includes('#')) return { added: false };
        if (!object || typeof object !== 'object' || !isMlsMessage(object)) return { added: false };
        const conversation = idOf((object as Json).conversation);
        if (!isSafeIri(conversation)) return { added: false };
        const actor = idOf(activity.actor);
        if (!isSafeIri(actor)) return { added: false };
        if (!(await this.isConversationOf(ctx, owner, conversation))) return { added: false };
        const member = await this.ask(ctx, owner, `ASK { <${conversation}> <${CHAT_MEMBER_PREDICATE}> <${actor}> }`);
        if (!member) return { added: false };
        return this.serialize(`conversation ${conversation}`, async () => {
          if (await this.ask(ctx, owner, `ASK { <${conversation}> <${AS}items> <${activityUri}> }`)) {
            return { added: false };
          }
          let last = this.sequences.get(conversation);
          if (last === undefined) {
            const rows = await this.select(
              ctx,
              owner,
              `SELECT (MAX(?seq) AS ?last) WHERE { <${conversation}> <${AS}items> ?item . ?item <${CHAT_SEQUENCE_PREDICATE}> ?seq . }`
            );
            last = Number(rows[0]?.last?.value ?? 0) || 0;
          }
          const sequence = last + 1;
          await ctx.call(
            'triplestore.update',
            {
              query: `INSERT DATA { <${activityUri}> <${CHAT_SEQUENCE_PREDICATE}> "${sequence}"^^<${XSD_INT}> . }`,
              dataset: getDatasetFromUri(owner),
              webId: 'system'
            },
            this.systemOpts(owner)
          );
          await ctx.call(
            'activitypub.collection.add',
            { collectionUri: conversation, itemUri: activityUri },
            this.systemOpts(owner)
          );
          this.sequences.set(conversation, sequence);
          return { added: true, sequence };
        });
      }
    },

    vaultList: {
      async handler(this: ChatThis, ctx: ChatContext) {
        const owner = await this.access(ctx, 'read:chat');
        const kind = typeof ctx.params.kind === 'string' && ctx.params.kind ? ctx.params.kind : null;
        if (kind && !VAULT_KINDS.has(kind)) throw httpError('Unknown kind', 400, 'INVALID_VAULT_ITEM');
        const withCiphertext = String(ctx.params.withCiphertext ?? '') === 'true';
        const limit = this.limitOf(ctx.params.limit, 20, withCiphertext ? MAX_CIPHERTEXT_PAGE : MAX_PAGE_SIZE);
        const rawCursor = ctx.params.cursor;
        const cursor = rawCursor ? decodeVaultCursor(rawCursor) : null;
        if (rawCursor && !cursor) throw httpError('Invalid cursor', 400, 'INVALID_CURSOR');
        const container = await this.vaultContainer(ctx, owner, false);
        if (!container) return { items: [], next: null };
        const after = cursor
          ? `FILTER(?modified < "${cursor.modified}"^^<http://www.w3.org/2001/XMLSchema#dateTime>
               || (?modified = "${cursor.modified}"^^<http://www.w3.org/2001/XMLSchema#dateTime> && STR(?item) < "${cursor.uri}"))`
          : '';
        const rows = await this.select(
          ctx,
          owner,
          `SELECT ?item ?itemKey ?kind ?keyId ?version ?modified ${withCiphertext ? '?ciphertext' : ''} WHERE {
             <${container}> <http://www.w3.org/ns/ldp#contains> ?item .
             ?item a <${APODS_NS}ChatVaultItem> ;
                   <${APODS_NS}itemKey> ?itemKey ;
                   <${APODS_NS}vaultKind> ?kind ;
                   <${APODS_NS}keyId> ?keyId ;
                   <${APODS_NS}version> ?version ;
                   <${DC_MODIFIED}> ?modified .
             ${withCiphertext ? `?item <${APODS_NS}ciphertext> ?ciphertext .` : ''}
             ${kind ? `FILTER(?kind = "${kind}")` : ''}
             ${after}
           } ORDER BY DESC(?modified) DESC(STR(?item)) LIMIT ${limit + 1}`
        );
        const items = rows.map(row => ({
          uri: row.item?.value ?? '',
          itemKey: row.itemKey?.value ?? '',
          kind: row.kind?.value ?? '',
          keyId: row.keyId?.value ?? '',
          version: Number(row.version?.value) || 0,
          modified: row.modified?.value ?? '',
          ...(withCiphertext ? { ciphertext: row.ciphertext?.value ?? '' } : {})
        }));
        const page = items.slice(0, limit);
        const last = page[page.length - 1];
        return {
          // eslint-disable-next-line @typescript-eslint/no-unused-vars -- the URI is only the cursor's
          items: page.map(({ uri, ...item }) => item),
          next: items.length > limit && last ? encodeVaultCursor({ modified: last.modified, uri: last.uri }) : null
        };
      }
    },

    vaultGet: {
      async handler(this: ChatThis, ctx: ChatContext) {
        const owner = await this.access(ctx, 'read:chat');
        const itemKey = ctx.params.itemKey;
        if (!isItemKey(itemKey)) throw httpError('itemKey is required', 400, 'INVALID_VAULT_ITEM');
        const container = await this.vaultContainer(ctx, owner, false);
        const item = container
          ? await this.readVaultItem(ctx, owner, urlJoin(container, vaultSlug(owner, itemKey)))
          : null;
        if (!item) throw httpError('No such item', 404, 'NOT_FOUND');
        return item;
      }
    },

    /**
     * Store or replace one item. ifVersion, when sent, must be the item's current version (0: it must not exist yet);
     * otherwise 409 VAULT_VERSION_CONFLICT with the current version, so a device that lost a race reads again and
     * merges. Each write adds one to the version.
     */
    vaultPut: {
      async handler(this: ChatThis, ctx: ChatContext) {
        const owner = await this.access(ctx, 'write:chat');
        const checked = checkVaultItem(ctx.params.item);
        if (!checked.ok) throw httpError(checked.reason, 400, 'INVALID_VAULT_ITEM');
        const input = checked.value;
        const container = await this.vaultContainer(ctx, owner, true);
        const uri = urlJoin(container, vaultSlug(owner, input.itemKey));
        return this.serialize(`vault ${uri}`, async () => {
          const current = await this.readVaultItem(ctx, owner, uri);
          const currentVersion = current ? Number(current.version) || 0 : 0;
          if (input.ifVersion !== null && input.ifVersion !== currentVersion) {
            const error = httpError('The item changed since it was read', 409, 'VAULT_VERSION_CONFLICT');
            Object.assign(error, { data: { version: currentVersion } });
            throw error;
          }
          if (!current) {
            const count = await this.select(
              ctx,
              owner,
              `SELECT (COUNT(?item) AS ?count) WHERE { <${container}> <http://www.w3.org/ns/ldp#contains> ?item . }`
            );
            if ((Number(count[0]?.count?.value) || 0) >= MAX_ITEMS_PER_OWNER) {
              throw httpError(`The vault holds at most ${MAX_ITEMS_PER_OWNER} items`, 413, 'VAULT_FULL');
            }
          }
          const modified = new Date().toISOString();
          const version = currentVersion + 1;
          const resource = {
            '@context': CHAT_VAULT_CONTEXT,
            type: CHAT_VAULT_ITEM_TYPE,
            itemKey: input.itemKey,
            vaultKind: input.kind,
            ciphertext: input.ciphertext,
            keyId: input.keyId,
            version,
            modified
          };
          if (current) {
            await ctx.call(
              'ldp.resource.put',
              { resource: { ...resource, id: uri }, contentType: MIME_TYPES.JSON, webId: 'system' },
              this.systemOpts(owner)
            );
          } else {
            await ctx.call(
              'ldp.container.post',
              {
                containerUri: container,
                resource,
                contentType: MIME_TYPES.JSON,
                webId: 'system',
                forcedResourceUri: uri
              },
              this.systemOpts(owner)
            );
          }
          return { itemKey: input.itemKey, kind: input.kind, keyId: input.keyId, version, modified };
        });
      }
    },

    vaultDelete: {
      async handler(this: ChatThis, ctx: ChatContext) {
        const owner = await this.access(ctx, 'write:chat');
        const itemKey = ctx.params.itemKey;
        if (!isItemKey(itemKey)) throw httpError('itemKey is required', 400, 'INVALID_VAULT_ITEM');
        const ifVersion = ctx.params.ifVersion === undefined ? null : Number(ctx.params.ifVersion);
        if (ifVersion !== null && (!Number.isSafeInteger(ifVersion) || ifVersion < 1)) {
          throw httpError('ifVersion must be 1 or more', 400, 'INVALID_VAULT_ITEM');
        }
        const container = await this.vaultContainer(ctx, owner, false);
        if (!container) return { deleted: false };
        const uri = urlJoin(container, vaultSlug(owner, itemKey));
        return this.serialize(`vault ${uri}`, async () => {
          const current = await this.readVaultItem(ctx, owner, uri);
          if (!current) return { deleted: false };
          if (ifVersion !== null && ifVersion !== Number(current.version)) {
            const error = httpError('The item changed since it was read', 409, 'VAULT_VERSION_CONFLICT');
            Object.assign(error, { data: { version: Number(current.version) || 0 } });
            throw error;
          }
          await ctx.call('ldp.resource.delete', { resourceUri: uri, webId: 'system' }, this.systemOpts(owner));
          return { deleted: true };
        });
      }
    }
  },
  methods: {
    /**
     * One Bluesky chat call for the owner, through the sidecar: a read needs read:chat and a write needs write:chat,
     * and only the methods listed above go. The chat service's answer (and its status) comes back as it is.
     */
    async bsky(this: ChatThis, ctx: ChatContext, method: 'GET' | 'POST') {
      const nsid = String(ctx.params.nsid ?? '');
      const allowed = method === 'GET' ? BSKY_CHAT_READS : BSKY_CHAT_WRITES;
      if (!allowed.has(nsid)) throw httpError('Not a Bluesky chat method Paper may use', 400, 'CHAT_INVALID');
      const owner = await this.access(ctx, method === 'GET' ? 'read:chat' : 'write:chat');
      const { sidecarUrl, sidecarToken, bskyTimeoutMs } = this.settings;
      if (!sidecarUrl || !sidecarToken) throw httpError('Bluesky chat is not available here', 503, 'CHAT_UNAVAILABLE');
      const { nsid: _nsid, ...rest } = ctx.params;
      void _nsid;
      const query: Record<string, string | string[]> = {};
      let body: Json | undefined;
      if (method === 'GET') {
        for (const [key, value] of Object.entries(rest)) {
          if (typeof value === 'string') query[key] = value;
          else if (Array.isArray(value) && value.every(item => typeof item === 'string'))
            query[key] = value as string[];
        }
      } else {
        body = rest as Json;
        if (JSON.stringify(body).length > MAX_BSKY_BODY) throw httpError('Too large', 413, 'CHAT_INVALID');
      }
      let response: Response;
      try {
        response = await fetch(`${sidecarUrl}/internal/atproto/chat`, {
          method: 'POST',
          headers: { 'content-type': 'application/json', authorization: `Bearer ${sidecarToken}` },
          body: JSON.stringify({ webId: owner, method, nsid, query, ...(method === 'POST' ? { body } : {}) }),
          signal: AbortSignal.timeout(bskyTimeoutMs)
        });
      } catch {
        throw httpError('Bluesky chat did not answer', 502, 'CHAT_UPSTREAM');
      }
      const answer = (await response.json().catch(() => null)) as Json | null;
      if (response.status === 401) {
        this.logger.warn('[chat-api] the sidecar refused the token for Bluesky chat');
        throw httpError('Bluesky chat is not available here', 503, 'CHAT_UNAVAILABLE');
      }
      if (response.status === 404 && answer?.error === 'NoBlueskyAccount') {
        throw httpError('This account has no Bluesky identity here', 404, 'NO_BLUESKY_ACCOUNT');
      }
      if (!response.ok) {
        const status =
          response.status === 400 || response.status === 403 || response.status === 404 ? response.status : 502;
        const message =
          typeof answer?.message === 'string' ? answer.message.slice(0, 300) : 'Bluesky chat refused the request';
        const error = typeof answer?.error === 'string' ? answer.error.slice(0, 60) : 'UpstreamFailure';
        throw new MoleculerError(message, status, 'BSKY_CHAT_ERROR', { error });
      }
      return answer ?? {};
    },

    /**
     * The owner a request acts for: their own session, or an app holding `permission` for them (the moderation API's
     * rule, user-settings-api.delegatedAccess). Only accounts of this provider have Chat here.
     */
    async access(this: ChatThis, ctx: ChatContext, permission: 'read:chat' | 'write:chat') {
      const caller = String(ctx.meta?.webId || '').trim();
      if (!caller || caller === 'anon' || caller === 'system') {
        throw httpError('Authentication required', 401, 'LOGIN_REQUIRED');
      }
      // write:chat holds read:chat (a consent can't have one without the other), so a reader accepts either.
      const permissions = permission === 'read:chat' ? ['read:chat', 'write:chat'] : ['write:chat'];
      const { ownerWebId } = await ctx.call<{ ownerWebId: string }>('user-settings-api.delegatedAccess', {
        permissions
      });
      const base = this.settings.baseUrl;
      if (!ownerWebId || !base || !ownerWebId.startsWith(`${base}/`)) {
        throw httpError('Only accounts of this provider have Chat here', 403, 'FORBIDDEN');
      }
      return ownerWebId;
    },
    systemOpts(ownerUri: string): CallOpts {
      return { meta: { webId: 'system', impersonatedUser: undefined, dataset: getDatasetFromUri(ownerUri) } };
    },
    async select(this: ChatThis, ctx: ChatContext, ownerUri: string, query: string) {
      const rows = await ctx.call<Row[]>(
        'triplestore.query',
        { query, accept: MIME_TYPES.JSON, dataset: getDatasetFromUri(ownerUri), webId: 'system' },
        this.systemOpts(ownerUri)
      );
      return Array.isArray(rows) ? rows : [];
    },
    async ask(this: ChatThis, ctx: ChatContext, ownerUri: string, query: string) {
      const answer = await ctx.call<unknown>(
        'triplestore.query',
        { query, accept: MIME_TYPES.JSON, dataset: getDatasetFromUri(ownerUri), webId: 'system' },
        this.systemOpts(ownerUri)
      );
      return answer === true;
    },
    /** The vault's container in the owner's Pod; made when `create` and missing, else '' when missing. */
    async vaultContainer(this: ChatThis, ctx: ChatContext, ownerUri: string, create: boolean) {
      const raw = await ctx.call<string>(`${CHAT_VAULT_SERVICE}.getContainerUri`, { webId: ownerUri });
      const storage = await ctx.call<string>('solid-storage.getUrl', { webId: ownerUri });
      if (typeof raw !== 'string' || !isSafeIri(raw) || !raw.startsWith(urlJoin(storage, '/'))) {
        throw httpError('The chat vault is unavailable', 503, 'CHAT_UNAVAILABLE');
      }
      const container = raw.endsWith('/') ? raw : `${raw}/`;
      const opts = this.systemOpts(ownerUri);
      if (await ctx.call<boolean>('ldp.container.exist', { containerUri: container, webId: 'system' }, opts)) {
        return container;
      }
      if (!create) return '';
      await ctx.call('ldp.container.createAndAttach', { containerUri: container, webId: ownerUri }, opts);
      return container;
    },
    async readVaultItem(this: ChatThis, ctx: ChatContext, ownerUri: string, uri: string) {
      try {
        const resource = await ctx.call<Json>(
          'ldp.resource.get',
          { resourceUri: uri, accept: MIME_TYPES.JSON, jsonContext: CHAT_VAULT_CONTEXT, webId: 'system' },
          this.systemOpts(ownerUri)
        );
        if (!resource || !typesOf(resource).includes(CHAT_VAULT_ITEM_TYPE)) return null;
        return {
          itemKey: resource.itemKey,
          kind: resource.vaultKind,
          keyId: resource.keyId,
          version: Number(resource.version) || 0,
          modified: resource.modified,
          ciphertext: resource.ciphertext
        };
      } catch (error) {
        if ((error as { code?: number }).code === 404) return null;
        throw error;
      }
    },
    /** Runs `task` after every earlier task under the same key, in this process. */
    serialize<T>(this: ChatThis, key: string, task: () => Promise<T>): Promise<T> {
      const previous = this.locks.get(key) ?? Promise.resolve();
      const run = previous.catch(() => undefined).then(task);
      const settled = run.catch(() => undefined);
      this.locks.set(key, settled);
      settled.then(() => {
        if (this.locks.get(key) === settled) this.locks.delete(key);
      });
      return run;
    },
    async isConversationOf(this: ChatThis, ctx: ChatContext, ownerUri: string, conversationUri: string) {
      const storage = await ctx.call<string>('solid-storage.getUrl', { webId: ownerUri });
      if (!conversationUri.startsWith(urlJoin(storage, '/'))) return false;
      return this.ask(
        ctx,
        ownerUri,
        `ASK { <${conversationUri}> a <${CHAT_CONVERSATION_TYPE}> ; <${AS}attributedTo> <${ownerUri}> . }`
      );
    },
    limitOf(value: unknown, fallback: number, max: number) {
      const number = Number(value);
      if (!Number.isSafeInteger(number) || number < 1) return fallback;
      return Math.min(number, max);
    },
    noStore(ctx: ChatContext) {
      ctx.meta.$responseHeaders = {
        ...(ctx.meta.$responseHeaders || {}),
        'Cache-Control': 'no-store',
        Pragma: 'no-cache',
        'X-Content-Type-Options': 'nosniff'
      };
    }
  }
};

export default ChatApiService;
export { ChatApiService };
