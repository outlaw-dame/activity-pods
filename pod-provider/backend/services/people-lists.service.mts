/**
 * The lists of people a person makes to read them (lib/people-lists.mts gives the shapes and limits): one private
 * resource per list in <pod>/data/people-lists/ (this container).
 *
 *  - Only its owner changes a list, through user-settings-api's routes (/api/dashboard/lists/mine), which let in the
 *    owner or an app the owner lets change their feeds, and call here as the owner (ctx.meta.webId). A write through the
 *    LDP API is refused.
 *  - A private list is nobody else's to see. A public one is served to anyone, at its own address, as a Collection
 *    (the `get` action). What is stored stays private either way, so making a list private again takes effect at once.
 *  - A public list is also written to its owner's ATProto repo, by the sidecar (PUT /internal/moderation-lists/atproto,
 *    purpose curatelist), a moment after it changes. A list that is made private or deleted is taken off ATProto first:
 *    when that can't be done now, neither is the change, so nobody is told a list is private while it isn't.
 *  - Changes to an owner's lists run one at a time across the provider's cells (a lock in Valkey/Redis), and so does
 *    everything sent to the sidecar about one list, so that an older state never follows a newer one.
 */
import { randomUUID } from 'node:crypto';
import { createRequire } from 'node:module';
import moleculer from 'moleculer';
import { ControlledContainerMixin, getDatasetFromUri } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import { isOnActorPod, isSparqlSafeIri, sameIri, sameOrigin } from '../lib/actor-binding.mts';
import { listUriOf } from '../lib/atproto-block-enforcement.mts';
import {
  LISTS_MAX,
  LIST_ATPROTO,
  LIST_MEMBERS,
  LIST_PUBLIC,
  LIST_SYNCED,
  ListInputError,
  PEOPLE_LISTS_PATH,
  PEOPLE_LISTS_SERVICE,
  PEOPLE_LIST_TYPE,
  changePeople,
  isDirectChild,
  isListId,
  isOnList,
  membersFromText,
  normalizePeople,
  peopleListContext,
  peopleListDocument,
  peopleListSummary,
  peopleListToResource,
  peopleListView,
  preparePeopleList
} from '../lib/people-lists.mts';
import type { PeopleList, PeopleListFields } from '../lib/people-lists.mts';
import { providerInvitationRedis } from '../utils/provider-invitations.mts';
import { RedisLockBusyError, RedisLockUnavailableError, withRedisLock } from '../utils/redis-lock.mts';
import type { LockRedis } from '../utils/redis-lock.mts';
import { sidecarBaseUrl } from '../utils/sidecar-base-url.mts';
import { enforceUserRateLimit } from '../utils/user-rate-limit.mts';

const { MoleculerError } = moleculer.Errors;
const CONFIG = createRequire(import.meta.url)('../config/config.js') as { BASE_URL?: string };

const AS = 'https://www.w3.org/ns/activitystreams#';
export const RATE_LIMIT_BUCKET = 'people_list_write';
export const LOCK_PREFIX = 'apods:people-lists-lock:';

type JsonObject = Record<string, unknown>;
type SparqlRow = Record<string, { value?: string } | undefined>;
interface CallOpts {
  meta?: Record<string, unknown>;
}
interface ListsContext {
  params: JsonObject;
  meta: Record<string, unknown> & { webId?: string };
  call: <T = unknown>(action: string, params?: object, opts?: CallOpts) => Promise<T>;
}
interface SidecarAnswer {
  state?: unknown;
  listUri?: unknown;
}
interface Self {
  settings: {
    accept?: string;
    baseUrl: string | null;
    maxListsPerOwner: number;
    lockTtlMs: number;
    lockWaitMs: number;
    sidecarUrl: string;
    sidecarToken: string;
    atprotoSync: boolean;
    syncDelayMs: number;
    syncTimeoutMs: number;
    retryDelayMs: number;
    retryAttempts: number;
  };
  logger: { warn: (message: string, detail?: Record<string, unknown>) => void };
  broker: { call: (action: string, params: object) => Promise<unknown> };
  actions: { getContainerUri: (params: { webId: string }, opts: { parentCtx: unknown }) => Promise<unknown> };
  /** Lists waiting to be passed on to ATProto, by address. */
  waiting: Map<string, ReturnType<typeof setTimeout>>;
  systemOpts(uri: string): CallOpts;
  requireOwner(ctx: ListsContext): string;
  checked<T>(read: () => T): T;
  lockRedis(): Promise<LockRedis>;
  withLock<T>(name: string, ttlMs: number, task: () => Promise<T>): Promise<T>;
  withOwnerLock<T>(owner: string, task: () => Promise<T>): Promise<T>;
  containerUriOf(ctx: ListsContext, owner: string): Promise<string>;
  readLists(ctx: ListsContext, owner: string): Promise<PeopleList[]>;
  ownList(ctx: ListsContext, owner: string, id: unknown): Promise<PeopleList>;
  save(ctx: ListsContext, list: PeopleList): Promise<void>;
  change(
    ctx: ListsContext,
    owner: string,
    id: unknown,
    next: (list: PeopleList) => Partial<PeopleListFields>
  ): Promise<JsonObject>;
  syncs(): boolean;
  tellSidecar(body: JsonObject): Promise<SidecarAnswer>;
  takenOffAtproto(list: PeopleList, then: () => Promise<void>): Promise<void>;
  passOn(owner: string, uri: string, delayMs?: number, attempt?: number): void;
}

const notFound = () => new MoleculerError('This list does not exist', 404, 'NOT_FOUND');
const valueOf = (row: SparqlRow, name: string): string => row[name]?.value ?? '';

/** Lists change through the API, which checks them: a write of the LDP API is refused. */
function systemOnly(action: string) {
  return {
    handler(ctx: ListsContext) {
      if ((ctx.params?.webId || ctx.meta?.webId) !== 'system') {
        throw new MoleculerError('Lists are changed through /api/dashboard/lists/mine', 403, 'LIST_DIRECT_WRITE');
      }
      return ctx.call(action, ctx.params);
    }
  };
}

export const PeopleListsService = {
  name: PEOPLE_LISTS_SERVICE,
  mixins: [ControlledContainerMixin],
  settings: {
    path: PEOPLE_LISTS_PATH,
    acceptedTypes: [PEOPLE_LIST_TYPE],
    excludeFromMirror: true,
    permissions: {},
    newResourcesPermissions: {},
    // Made on first use (middlewares/pod-container-bootstrap.mts skips it at sign-up).
    createOnFirstUse: true,
    baseUrl: CONFIG.BASE_URL || null,
    maxListsPerOwner: LISTS_MAX,
    lockTtlMs: 30_000,
    lockWaitMs: 10_000,
    sidecarUrl: sidecarBaseUrl(process.env, [
      'MODERATION_LISTS_SIDECAR_URL',
      'STARTER_PACKS_SIDECAR_URL',
      'FOLLOWED_TAGS_SIDECAR_URL'
    ]),
    sidecarToken: process.env.SIDECAR_TOKEN || '',
    // Off (POD_PEOPLE_LIST_ATPROTO=false): public lists stay on this provider.
    atprotoSync: process.env.POD_PEOPLE_LIST_ATPROTO !== 'false',
    syncDelayMs: 3_000,
    // A first sync of a long list can look up many bridged accounts.
    syncTimeoutMs: 90_000,
    retryDelayMs: 15_000,
    retryAttempts: 6
  },
  dependencies: ['triplestore'],

  created(this: Self) {
    this.waiting = new Map();
  },
  stopped(this: Self) {
    for (const timer of this.waiting.values()) clearTimeout(timer);
    this.waiting.clear();
  },

  actions: {
    /** A GET of a list (LDP API): a public one is a Collection to anyone, a private one only to its owner. */
    get: {
      async handler(this: Self, ctx: ListsContext) {
        const reader = ctx.params.webId || ctx.meta.webId;
        const { jsonContext, ...params } = ctx.params;
        if (reader === 'system') {
          return ctx.call('ldp.resource.get', {
            accept: this.settings.accept,
            ...params,
            jsonContext: jsonContext || peopleListContext()
          });
        }
        const uri = String(params.resourceUri ?? '');
        const { baseUrl } = this.settings;
        const cut = uri.indexOf('/data/people-lists/');
        const owner = cut > 0 ? uri.slice(0, cut) : '';
        if (!owner || !isSparqlSafeIri(uri) || !baseUrl || !sameOrigin(owner, baseUrl)) throw notFound();
        const list = await this.ownList(ctx, owner, uri.slice(uri.lastIndexOf('/') + 1));
        if (list.uri !== uri || (!list.isPublic && !(typeof reader === 'string' && sameIri(reader, owner)))) {
          throw notFound();
        }
        ctx.meta.$responseType = MIME_TYPES.JSON;
        return peopleListDocument(list);
      }
    },

    /** The owner's lists, the last changed first. With `member`, whether that account is on each. */
    listMine: {
      async handler(this: Self, ctx: ListsContext) {
        const owner = this.requireOwner(ctx);
        const lists = await this.readLists(ctx, owner);
        for (const list of lists) {
          // One that was not passed on (the sidecar was away for long, or this cell stopped) is tried again.
          const late = Date.now() - Date.parse(list.updatedAt) > 10 * 60_000;
          if (list.isPublic && list.synced !== list.updatedAt && late) this.passOn(owner, list.uri);
        }
        const { member } = ctx.params;
        return {
          data: {
            max: this.settings.maxListsPerOwner,
            lists: lists.map(list => ({
              ...peopleListSummary(list),
              ...(typeof member === 'string' && member ? { hasMember: isOnList(list, member) } : {})
            }))
          }
        };
      }
    },

    getMine: {
      async handler(this: Self, ctx: ListsContext) {
        return { data: peopleListView(await this.ownList(ctx, this.requireOwner(ctx), ctx.params.id)) };
      }
    },

    createList: {
      async handler(this: Self, ctx: ListsContext) {
        const owner = this.requireOwner(ctx);
        const fields = this.checked(() =>
          preparePeopleList(ctx.params, { localOrigin: new URL(owner).origin })
        ) as PeopleListFields;
        await enforceUserRateLimit(ctx, RATE_LIMIT_BUCKET, owner, this.logger);
        return this.withOwnerLock(owner, async () => {
          const max = this.settings.maxListsPerOwner;
          if ((await this.readLists(ctx, owner)).length >= max) {
            throw new MoleculerError(`You can have up to ${max} lists`, 422, 'LIST_LIMIT_REACHED', { max });
          }
          const containerUri = await this.containerUriOf(ctx, owner);
          const opts = this.systemOpts(owner);
          if (!(await ctx.call('ldp.container.exist', { containerUri }, opts))) {
            await ctx.call('ldp.container.createAndAttach', { containerUri, webId: owner }, opts);
          }
          const now = new Date().toISOString();
          const list: PeopleList = {
            ...fields,
            // Named here: a generated id would sit at the storage root (resourcesWithContainerPath is off).
            uri: `${containerUri}${randomUUID()}`,
            owner,
            atprotoUri: null,
            synced: null,
            createdAt: now,
            updatedAt: now
          };
          const resource = peopleListToResource(list);
          // The container gives it its address (forcedResourceUri).
          delete resource.id;
          await ctx.call(
            'ldp.container.post',
            {
              containerUri,
              resource,
              contentType: MIME_TYPES.JSON,
              webId: 'system',
              forcedResourceUri: list.uri
            },
            opts
          );
          if (list.isPublic) this.passOn(owner, list.uri);
          return { data: peopleListView(list) };
        });
      }
    },

    updateList: {
      async handler(this: Self, ctx: ListsContext) {
        const owner = this.requireOwner(ctx);
        const { id, ...changes } = ctx.params;
        const fields = this.checked(() =>
          preparePeopleList(changes, { partial: true, localOrigin: new URL(owner).origin })
        );
        return this.change(ctx, owner, id, () => fields);
      }
    },

    /** Adds and takes off people: { add: [...], remove: [...] }. Two devices doing so at once each keep their change. */
    changeMembers: {
      async handler(this: Self, ctx: ListsContext) {
        const owner = this.requireOwner(ctx);
        const { id, add = [], remove = [] } = ctx.params;
        const { origin } = new URL(owner);
        const people = this.checked(() => ({
          add: normalizePeople(add, 'add', origin),
          remove: normalizePeople(remove, 'remove', origin)
        }));
        return this.change(ctx, owner, id, list => ({
          members: this.checked(() => changePeople(list.members, people))
        }));
      }
    },

    removeList: {
      async handler(this: Self, ctx: ListsContext) {
        const owner = this.requireOwner(ctx);
        await enforceUserRateLimit(ctx, RATE_LIMIT_BUCKET, owner, this.logger);
        return this.withOwnerLock(owner, async () => {
          const list = await this.ownList(ctx, owner, ctx.params.id);
          const drop = async () => {
            await ctx.call('ldp.resource.delete', { resourceUri: list.uri, webId: 'system' }, this.systemOpts(owner));
          };
          if (list.isPublic) await this.takenOffAtproto(list, drop);
          else await drop();
          return { data: { deleted: true, id: ctx.params.id } };
        });
      }
    },

    /** Internal: writes a public list, as it is now, to its owner's ATProto repo. Tried again when that can't be done. */
    syncToAtproto: {
      visibility: 'protected',
      params: {
        owner: { type: 'string', min: 1 },
        uri: { type: 'string', min: 1 },
        attempt: { type: 'number', optional: true }
      },
      async handler(this: Self, ctx: ListsContext) {
        const owner = String(ctx.params.owner);
        const uri = String(ctx.params.uri);
        const attempt = Number(ctx.params.attempt) || 0;
        if (!this.syncs()) return { state: 'skipped' };
        const read = async () => (await this.readLists(ctx, owner)).find(list => list.uri === uri);
        try {
          const sent = await this.withLock(`sync:${uri}`, this.settings.syncTimeoutMs + 30_000, async () => {
            // In the lock: one that was made private or deleted meanwhile must not be written again.
            const list = await read();
            if (!list?.isPublic) return null;
            const answer = await this.tellSidecar({
              ownerWebId: owner,
              listUri: uri,
              deleted: false,
              name: list.name,
              ...(list.description ? { description: list.description } : {}),
              members: list.members.map(({ value }) => value),
              createdAt: list.createdAt
            });
            return { updatedAt: list.updatedAt, answer };
          });
          if (!sent) return { state: 'gone' };
          await this.withOwnerLock(owner, async () => {
            const list = await read();
            if (!list?.isPublic) return;
            await this.save(ctx, {
              ...list,
              atprotoUri: listUriOf(sent.answer.listUri) || list.atprotoUri,
              synced: sent.updatedAt
            });
          });
          return { state: sent.answer.state ?? 'unknown' };
        } catch (error) {
          this.logger.warn('[people-lists] a list could not be passed on to ATProto', {
            uri,
            attempt,
            error: (error as Error)?.message
          });
          if (attempt < this.settings.retryAttempts) {
            this.passOn(owner, uri, this.settings.retryDelayMs * 2 ** attempt, attempt + 1);
          }
          return { state: 'retry' };
        }
      }
    },

    post: systemOnly('ldp.container.post'),
    put: systemOnly('ldp.resource.put'),
    patch: systemOnly('ldp.resource.patch'),
    delete: systemOnly('ldp.resource.delete')
  },

  methods: {
    systemOpts(uri: string): CallOpts {
      return { meta: { webId: 'system', dataset: getDatasetFromUri(uri), skipObjectsWatcher: true } };
    },

    /** The owner whose lists these are: the WebID of a Pod of this provider. An app is let in by user-settings-api. */
    requireOwner(this: Self, ctx: ListsContext) {
      const { webId } = ctx.meta;
      if (!webId || !isSparqlSafeIri(webId) || !this.settings.baseUrl || !sameOrigin(webId, this.settings.baseUrl)) {
        throw new MoleculerError('Unauthorized', 401, 'UNAUTHORIZED');
      }
      return webId;
    },

    checked<T>(read: () => T): T {
      try {
        return read();
      } catch (error) {
        if (!(error instanceof ListInputError)) throw error;
        throw new MoleculerError(error.message, 400, 'VALIDATION_ERROR', { field: error.field });
      }
    },

    lockRedis() {
      return providerInvitationRedis();
    },

    withLock<T>(this: Self, name: string, ttlMs: number, task: () => Promise<T>): Promise<T> {
      return withRedisLock(() => this.lockRedis(), name, task, {
        ttlMs,
        waitMs: this.settings.lockWaitMs,
        prefix: LOCK_PREFIX
      });
    },

    async withOwnerLock<T>(this: Self, owner: string, task: () => Promise<T>): Promise<T> {
      try {
        return await this.withLock(owner, this.settings.lockTtlMs, task);
      } catch (error) {
        if (error instanceof RedisLockBusyError) {
          throw new MoleculerError('Your lists are being changed, try again in a moment', 409, 'LISTS_BUSY');
        }
        if (error instanceof RedisLockUnavailableError) {
          this.logger.warn('[people-lists] lock store unavailable', { error: error.message });
          throw new MoleculerError('Your lists cannot be changed right now, try again shortly', 503, 'LISTS_LOCK');
        }
        throw error;
      }
    },

    async containerUriOf(this: Self, ctx: ListsContext, owner: string) {
      const uri = await this.actions.getContainerUri({ webId: owner }, { parentCtx: ctx });
      if (typeof uri !== 'string' || !isSparqlSafeIri(uri) || !isOnActorPod(uri, owner)) {
        throw new MoleculerError('The lists of this Pod are unavailable', 503, 'LISTS_STORE');
      }
      return uri.endsWith('/') ? uri : `${uri}/`;
    },

    /** This person's lists, the last changed first, in one query: those directly in their lists container. */
    async readLists(this: Self, ctx: ListsContext, owner: string) {
      const containerUri = await this.containerUriOf(ctx, owner);
      const rows = await ctx.call<SparqlRow[]>(
        'triplestore.query',
        {
          query: `# people-lists:list
            SELECT ?list ?name ?summary ?public ?members ?atproto ?synced ?published ?updated WHERE {
              ?list a <${PEOPLE_LIST_TYPE}> ;
                <${AS}name> ?name ;
                <${LIST_MEMBERS}> ?members ;
                <${AS}published> ?published .
              OPTIONAL { ?list <${AS}summary> ?summary . }
              OPTIONAL { ?list <${LIST_PUBLIC}> ?public . }
              OPTIONAL { ?list <${LIST_ATPROTO}> ?atproto . }
              OPTIONAL { ?list <${LIST_SYNCED}> ?synced . }
              OPTIONAL { ?list <${AS}updated> ?updated . }
              FILTER(STRSTARTS(STR(?list), ${JSON.stringify(containerUri)}))
            }`,
          accept: MIME_TYPES.JSON,
          dataset: getDatasetFromUri(owner),
          webId: 'system'
        },
        this.systemOpts(owner)
      );
      const lists = new Map<string, PeopleList>();
      for (const row of Array.isArray(rows) ? rows : []) {
        const uri = valueOf(row, 'list');
        if (lists.has(uri) || !isDirectChild(uri, containerUri)) continue;
        const members = membersFromText(valueOf(row, 'members'));
        if (!members) this.logger.warn('[people-lists] who is on a list cannot be read', { uri });
        const createdAt = valueOf(row, 'published');
        lists.set(uri, {
          uri,
          owner,
          name: valueOf(row, 'name'),
          description: valueOf(row, 'summary') || null,
          isPublic: valueOf(row, 'public') === 'true',
          members: members ?? [],
          atprotoUri: listUriOf(valueOf(row, 'atproto')) || null,
          synced: valueOf(row, 'synced') || null,
          createdAt,
          updatedAt: valueOf(row, 'updated') || createdAt
        });
      }
      return [...lists.values()].sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
    },

    async ownList(this: Self, ctx: ListsContext, owner: string, id: unknown) {
      if (!isListId(id)) throw notFound();
      const uri = `${await this.containerUriOf(ctx, owner)}${id}`;
      const list = (await this.readLists(ctx, owner)).find(item => item.uri === uri);
      if (!list) throw notFound();
      return list;
    },

    async save(this: Self, ctx: ListsContext, list: PeopleList) {
      await ctx.call(
        'ldp.resource.put',
        { resource: peopleListToResource(list), contentType: MIME_TYPES.JSON, webId: 'system' },
        this.systemOpts(list.owner)
      );
    },

    async change(
      this: Self,
      ctx: ListsContext,
      owner: string,
      id: unknown,
      next: (list: PeopleList) => Partial<PeopleListFields>
    ) {
      await enforceUserRateLimit(ctx, RATE_LIMIT_BUCKET, owner, this.logger);
      return this.withOwnerLock(owner, async () => {
        const old = await this.ownList(ctx, owner, id);
        const list: PeopleList = { ...old, ...next(old), updatedAt: new Date().toISOString() };
        if (old.isPublic && !list.isPublic) {
          Object.assign(list, { atprotoUri: null, synced: null });
          await this.takenOffAtproto(old, () => this.save(ctx, list));
        } else {
          await this.save(ctx, list);
        }
        if (list.isPublic) this.passOn(owner, list.uri);
        return { data: peopleListView(list) };
      });
    },

    syncs(this: Self) {
      return Boolean(this.settings.atprotoSync && this.settings.sidecarUrl && this.settings.sidecarToken);
    },

    async tellSidecar(this: Self, body: JsonObject) {
      const response = await fetch(`${this.settings.sidecarUrl}/internal/moderation-lists/atproto`, {
        method: 'PUT',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${this.settings.sidecarToken}` },
        body: JSON.stringify({ ...body, purpose: 'curatelist' }),
        signal: AbortSignal.timeout(this.settings.syncTimeoutMs)
      });
      if (!response.ok) throw new Error(`the sidecar answered ${response.status}`);
      return (await response.json()) as SidecarAnswer;
    },

    /** Takes a public list off ATProto and then does `then`, with nothing sent about the list in between. */
    async takenOffAtproto(this: Self, list: PeopleList, then: () => Promise<void>) {
      const waiting = this.waiting.get(list.uri);
      if (waiting) clearTimeout(waiting);
      this.waiting.delete(list.uri);
      // One that was passed on has a copy there, also when lists are no longer passed on.
      const passedOn = Boolean(list.atprotoUri || list.synced);
      if (!passedOn && !this.syncs()) return then();
      return this.withLock(`sync:${list.uri}`, this.settings.syncTimeoutMs + 30_000, async () => {
        try {
          if (!this.settings.sidecarUrl || !this.settings.sidecarToken) throw new Error('no sidecar is set');
          await this.tellSidecar({ ownerWebId: list.owner, listUri: list.uri, deleted: true });
        } catch (error) {
          this.logger.warn('[people-lists] a list could not be taken off ATProto', {
            uri: list.uri,
            error: (error as Error)?.message
          });
          throw new MoleculerError(
            'The public copy of this list cannot be removed right now, try again shortly',
            503,
            'LIST_STILL_PUBLIC'
          );
        }
        await then();
      });
    },

    /** Passes a public list on to ATProto a moment later, so that several changes in a row go together. */
    passOn(this: Self, owner: string, uri: string, delayMs?: number, attempt = 0) {
      if (!this.syncs()) return;
      const waiting = this.waiting.get(uri);
      if (waiting) clearTimeout(waiting);
      const timer = setTimeout(() => {
        this.waiting.delete(uri);
        this.broker
          .call(`${PEOPLE_LISTS_SERVICE}.syncToAtproto`, { owner, uri, attempt })
          .catch((error: unknown) =>
            this.logger.warn('[people-lists] could not run a background step', { error: (error as Error)?.message })
          );
      }, delayMs ?? this.settings.syncDelayMs);
      (timer as { unref?: () => void }).unref?.();
      this.waiting.set(uri, timer);
    }
  }
};

// Moleculer's service loader reads the default export.
export default PeopleListsService;
