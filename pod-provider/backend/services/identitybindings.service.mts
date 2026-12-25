import crypto from 'crypto';
import { createRequire } from 'node:module';
import urlJoin from 'url-join';
import { ControlledContainerMixin } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import moleculer from 'moleculer';
import { assertUnfencedIdentityBindingMutation } from '../utils/identitybinding-fence-policy.mts';
import { buildIndexPageQuery, validCursor } from '../utils/identitybinding-index-query.mts';
import type { IndexCursor } from '../utils/identitybinding-index-query.mts';

const { MoleculerError } = moleculer.Errors;

const APODS = 'http://activitypods.org/ns/core#';

const BINDING_TYPE = 'apods:AtprotoIdentityBinding';
const INDEX_TYPE = 'apods:AtprotoIdentityBindingIndex';
const PREDICATES: Record<BindingField, string> = {
  canonicalAccountId: `${APODS}canonicalAccountId`,
  webId: `${APODS}webId`,
  activityPubActorId: `${APODS}activityPubActorId`,
  activityPubHandle: `${APODS}activityPubHandle`,
  atprotoDid: `${APODS}atprotoDid`,
  atprotoHandle: `${APODS}atprotoHandle`,
  atprotoSource: `${APODS}atprotoSource`,
  atprotoManaged: `${APODS}atprotoManaged`,
  atprotoPdsUrl: `${APODS}atprotoPdsUrl`,
  atSigningKeyRef: `${APODS}atSigningKeyRef`,
  atRotationKeyRef: `${APODS}atRotationKeyRef`,
  atKemKeyRef: `${APODS}atKemKeyRef`,
  status: `${APODS}status`,
  repoInitialized: `${APODS}repoInitialized`,
  repoRootCid: `${APODS}repoRootCid`,
  repoRev: `${APODS}repoRev`,
  repoProjectionFence: `${APODS}repoProjectionFence`,
  createdAt: `${APODS}createdAt`,
  updatedAt: `${APODS}updatedAt`
};

// A suspended or deactivated account stays disabled when its linked
// external ATProto account is detached.
const DISABLED_STATUSES = new Set<unknown>(['suspended', 'deactivated']);

/** A field of an identity binding, as PREDICATES names it. */
type BindingField =
  | 'canonicalAccountId'
  | 'webId'
  | 'activityPubActorId'
  | 'activityPubHandle'
  | 'atprotoDid'
  | 'atprotoHandle'
  | 'atprotoSource'
  | 'atprotoManaged'
  | 'atprotoPdsUrl'
  | 'atSigningKeyRef'
  | 'atRotationKeyRef'
  | 'atKemKeyRef'
  | 'status'
  | 'repoInitialized'
  | 'repoRootCid'
  | 'repoRev'
  | 'repoProjectionFence'
  | 'createdAt'
  | 'updatedAt';
/** An identity binding LDP resource (JSON-LD), as the LDP actions read and write it. */
type BindingResource = Record<string, unknown>;
/** An identity binding, as the actions answer it and as the index stores it. */
interface BindingDto {
  id?: unknown;
  canonicalAccountId: string | null;
  webId: string | null;
  activityPubActorId: string | null;
  activityPubHandle: string | null;
  atprotoDid: string | null;
  atprotoHandle: string | null;
  atprotoSource: string;
  atprotoManaged: boolean;
  atprotoPdsUrl: string | null;
  atSigningKeyRef: string | null;
  atRotationKeyRef: string | null;
  atKemKeyRef?: string | null;
  status: string | null;
  repoInitialized: boolean;
  repoRootCid: string | null;
  repoRev: string | null;
  repoProjectionFence?: string | null;
  createdAt: string | null;
  updatedAt: string | null;
}
/** An identity binding, as a row of the index gives it (list). */
type IndexedBinding = Record<Exclude<keyof BindingDto, 'repoProjectionFence' | 'atKemKeyRef'>, string | boolean | null>;
/** A SPARQL SELECT result row, as triplestore.query answers. */
type QueryRow = Record<string, unknown> | null | undefined;
/** A page of the index, as list answers. */
interface BindingPage {
  items: IndexedBinding[];
  nextCursor: string | null;
}
/** An error as Moleculer, SemApps or the fence policy throws it. */
interface ErrorLike {
  message: string;
  code?: unknown;
  status?: unknown;
  type?: unknown;
}
/** The parameters of the actions. */
interface IdentityBindingsParams {
  canonicalAccountId: string;
  webId?: string;
  activityPubActorId?: string;
  activityPubHandle?: string;
  atprotoDid?: string;
  atprotoHandle?: string;
  atprotoSource?: 'local' | 'external';
  atprotoManaged?: boolean;
  atprotoPdsUrl?: string;
  atSigningKeyRef?: string;
  atRotationKeyRef?: string;
  atKemKeyRef?: string;
  status?: string;
  repoInitialized?: boolean;
  repoRootCid?: string;
  repoRev?: string;
  did?: string;
  handle?: string;
  rootCid?: string;
  rev?: string;
  since?: string;
  limit?: number;
}
/** The parts of a Moleculer Context the actions and the methods use. */
interface IdentityBindingsContext {
  params: IdentityBindingsParams;
  call: <T = unknown>(action: string, params: object, opts?: { parentCtx: IdentityBindingsContext }) => Promise<T>;
}
type LocalAction = <T = unknown>(params: Record<string, unknown>, opts: { parentCtx: IdentityBindingsContext }) => Promise<T>;
/** The parts of the service the actions and the methods use. */
interface IdentityBindingsServiceThis {
  actions: {
    get: LocalAction;
    put: LocalAction;
    post: LocalAction;
    delete: LocalAction;
    getContainerUri: LocalAction;
  };
  logger: { warn: (message: string, meta?: Record<string, unknown>) => void };
  _assertUnfencedMutation: (resource: unknown, operation: string) => void;
  _resolveBindingLocation: (
    canonicalAccountId: string,
    ctx: IdentityBindingsContext
  ) => Promise<{ bindingWebId: string; containerUri: string; slug: string; resourceUri: string }>;
  _getBindingResourceOrNull: (resourceUri: string, ctx: IdentityBindingsContext) => Promise<BindingResource | null>;
  _isNotFoundError: (error: ErrorLike | null | undefined) => boolean;
  _bindingSlug: (canonicalAccountId: string) => string;
  _bindingIndexUri: (canonicalAccountId: string) => string;
  _toDto: (resource: BindingResource | null | undefined) => BindingDto | null;
  _readCanonicalRepoFence: (resource: BindingResource | null | undefined) => string | null;
  _readField: (resource: BindingResource, key: BindingField) => unknown;
  _unwrapFieldValue: (value: unknown) => unknown;
  _coerceBoolean: (value: unknown) => boolean | null;
  _findByDidWithSparql: (ctx: IdentityBindingsContext, atprotoDid: string) => Promise<BindingDto | null>;
  _sparqlLiteral: (value: unknown) => string | null;
  _findByIndexedFieldWithSparql: (
    ctx: IdentityBindingsContext,
    field: 'atprotoDid' | 'atprotoHandle',
    expectedValue: string
  ) => Promise<BindingDto | null>;
  _syncBindingIndex: (ctx: IdentityBindingsContext, binding: BindingDto | null) => Promise<void>;
  _removeBindingIndex: (ctx: IdentityBindingsContext, canonicalAccountId: string) => Promise<void>;
  _findByHandleWithSparql: (ctx: IdentityBindingsContext, atprotoHandle: string) => Promise<BindingDto | null>;
  _readQueryBinding: (row: QueryRow, key: string) => string | boolean | null;
  _compactNulls: (objectValue: BindingResource) => BindingResource;
  _parseCursor: (cursor: unknown) => IndexCursor | null;
  _encodeCursor: (entry: IndexedBinding) => string;
  _queryBindingsWithSparql: (
    ctx: IdentityBindingsContext,
    options?: { cursor?: IndexCursor | null; limit?: number }
  ) => Promise<IndexedBinding[]>;
  _listBindingsWithSparql: (
    ctx: IdentityBindingsContext,
    options: { since: string | null; limit: number }
  ) => Promise<BindingPage>;
}

/** The index client of candidates/local-binding-index.js. */
interface LocalBindingIndex {
  request: (action: string, params: IndexRequestParams) => Promise<unknown>;
  assertIsolated: () => Promise<void>;
}
/** The parameters of a triplestore.query or triplestore.update call on the index. */
interface IndexRequestParams {
  query: string;
  dataset: string;
  webId: string;
}

// Only these service-built index requests use the separate disposable index.
// candidates/local-binding-index.js is still CommonJS.
const require = createRequire(import.meta.url);
const localIndex = (
  require('../candidates/local-binding-index.js') as { createLocalBindingIndex: () => LocalBindingIndex | undefined }
).createLocalBindingIndex();
function indexCall(ctx: IdentityBindingsContext, action: string, params: IndexRequestParams) {
  return localIndex ? localIndex.request(action, params) : ctx.call(action, params);
}

export const IdentityBindingsService = {
  name: 'identitybindings',
  ...(localIndex && { started: () => localIndex.assertIsolated() }),
  mixins: [ControlledContainerMixin],
  settings: {
    path: '/identity-bindings',
    acceptedTypes: [BINDING_TYPE],
    readOnly: false,
    excludeFromMirror: true,
    activateTombstones: false,
    podProvider: true,
    newResourcesPermissions: {
      anon: {
        read: false
      },
      user: {
        read: false,
        write: false
      }
    }
  },
  actions: {
    getByCanonicalAccountId: {
      params: {
        canonicalAccountId: { type: 'string', min: 1 }
      },
      async handler(this: IdentityBindingsServiceThis, ctx: IdentityBindingsContext) {
        const canonicalAccountId = String(ctx.params.canonicalAccountId).trim();
        const { resourceUri } = await this._resolveBindingLocation(canonicalAccountId, ctx);
        const resource = await this._getBindingResourceOrNull(resourceUri, ctx);
        return this._toDto(resource);
      }
    },

    upsert: {
      params: {
        canonicalAccountId: { type: 'string', min: 1 },
        webId: { type: 'string', min: 1 },
        activityPubActorId: { type: 'string', optional: true },
        activityPubHandle: { type: 'string', optional: true },
        atprotoDid: { type: 'string', optional: true },
        atprotoHandle: { type: 'string', optional: true },
        atprotoSource: { type: 'enum', values: ['local', 'external'], optional: true },
        atprotoManaged: { type: 'boolean', optional: true },
        atprotoPdsUrl: { type: 'string', optional: true },
        atSigningKeyRef: { type: 'string', optional: true },
        atRotationKeyRef: { type: 'string', optional: true },
        atKemKeyRef: { type: 'string', optional: true },
        status: { type: 'string', optional: true },
        repoInitialized: { type: 'boolean', optional: true },
        repoRootCid: { type: 'string', optional: true },
        repoRev: { type: 'string', optional: true }
      },
      async handler(this: IdentityBindingsServiceThis, ctx: IdentityBindingsContext) {
        const {
          canonicalAccountId,
          webId,
          activityPubActorId,
          activityPubHandle,
          atprotoDid,
          atprotoHandle,
          atprotoSource,
          atprotoManaged,
          atprotoPdsUrl,
          atSigningKeyRef,
          atRotationKeyRef,
          atKemKeyRef,
          status,
          repoInitialized,
          repoRootCid,
          repoRev
        } = ctx.params;

        if (canonicalAccountId !== webId) {
          throw new MoleculerError(
            'canonicalAccountId must equal webId in the current implementation phase',
            400,
            'CANONICAL_ACCOUNT_ID_WEBID_MISMATCH'
          );
        }

        const now = new Date().toISOString();
        const { bindingWebId, slug, resourceUri } = await this._resolveBindingLocation(canonicalAccountId, ctx);
        const existing = await this._getBindingResourceOrNull(resourceUri, ctx);

        // Legacy full-resource PUT would discard the atomic RDF fence or
        // overwrite a newer signed repo projection. Do not mutate fenced
        // bindings through an unfenced method.
        this._assertUnfencedMutation(existing, 'upsert');

        const existingValue = (key: BindingField) => (existing ? this._readField(existing, key) : null);
        const existingBoolean = (key: BindingField) => this._coerceBoolean(existingValue(key));

        const resolvedAtprotoSource = atprotoSource || existingValue('atprotoSource') || 'local';

        const resolvedAtprotoManaged =
          typeof atprotoManaged === 'boolean'
            ? atprotoManaged
            : existingBoolean('atprotoManaged') ?? resolvedAtprotoSource !== 'external';

        const resolvedRepoInitialized =
          typeof repoInitialized === 'boolean' ? repoInitialized : existingBoolean('repoInitialized') ?? false;

        const resource = this._compactNulls({
          '@id': resourceUri,
          '@type': [BINDING_TYPE],
          [PREDICATES.canonicalAccountId]: canonicalAccountId,
          [PREDICATES.webId]: webId,
          [PREDICATES.activityPubActorId]: activityPubActorId || existingValue('activityPubActorId') || webId,
          [PREDICATES.activityPubHandle]: activityPubHandle || existingValue('activityPubHandle') || null,
          [PREDICATES.atprotoDid]: atprotoDid || existingValue('atprotoDid'),
          [PREDICATES.atprotoHandle]: atprotoHandle || existingValue('atprotoHandle'),
          [PREDICATES.atprotoSource]: resolvedAtprotoSource,
          [PREDICATES.atprotoManaged]: resolvedAtprotoManaged,
          [PREDICATES.atprotoPdsUrl]: atprotoPdsUrl || existingValue('atprotoPdsUrl') || null,
          [PREDICATES.atSigningKeyRef]: atSigningKeyRef || existingValue('atSigningKeyRef'),
          [PREDICATES.atRotationKeyRef]: atRotationKeyRef || existingValue('atRotationKeyRef'),
          [PREDICATES.atKemKeyRef]: atKemKeyRef || existingValue('atKemKeyRef'),
          [PREDICATES.status]: status || existingValue('status') || 'pending',
          [PREDICATES.repoInitialized]: resolvedRepoInitialized,
          [PREDICATES.repoRootCid]: repoRootCid || existingValue('repoRootCid') || null,
          [PREDICATES.repoRev]: repoRev || existingValue('repoRev') || null,
          [PREDICATES.createdAt]: existingValue('createdAt') || now,
          [PREDICATES.updatedAt]: now
        });

        if (existing) {
          await this.actions.put(
            {
              resourceUri,
              resource,
              contentType: MIME_TYPES.JSON,
              webId: 'system'
            },
            { parentCtx: ctx }
          );
        } else {
          await this.actions.post(
            {
              webId: bindingWebId,
              slug,
              resource,
              contentType: MIME_TYPES.JSON
            },
            { parentCtx: ctx }
          );
        }

        const saved = await this.actions.get<BindingResource>(
          { resourceUri, webId: 'system', accept: MIME_TYPES.JSON },
          { parentCtx: ctx }
        );
        const dto = this._toDto(saved);
        await this._syncBindingIndex(ctx, dto);
        return dto;
      }
    },

    /**
     * Remove a linked external ATProto account from a binding (account
     * linking is retired). Clears the Bluesky DID, handle, PDS, key and repo
     * fields and returns the binding to the "managed, not yet provisioned"
     * state: atprotoSource 'local', atprotoManaged true, status 'pending'
     * (kept 'suspended'/'deactivated' if the account was disabled). That is
     * the same shape the identity projection reports for an account with no
     * ATProto identity yet, and atproto-provisioning treats it as a fresh
     * account. ActivityPub/WebID fields are kept as they are.
     *
     * Only external, unfenced bindings are accepted; a locally managed
     * identity is never touched here.
     */
    detachExternalAtproto: {
      params: {
        canonicalAccountId: { type: 'string', min: 1 }
      },
      async handler(this: IdentityBindingsServiceThis, ctx: IdentityBindingsContext) {
        const canonicalAccountId = String(ctx.params.canonicalAccountId).trim();
        const { resourceUri } = await this._resolveBindingLocation(canonicalAccountId, ctx);
        const existing = await this._getBindingResourceOrNull(resourceUri, ctx);
        if (!existing) {
          return { detached: false, reason: 'not_found', canonicalAccountId };
        }

        const before = this._toDto(existing) as BindingDto;
        if (before.atprotoSource !== 'external' && before.atprotoManaged !== false) {
          // The scan reads the disposable index; if an earlier run saved the
          // LDP resource but failed before the index write, the index still
          // says "external". Rewrite the index row from the authoritative LDP
          // resource (idempotent) so the stale row stops being reported.
          await this._syncBindingIndex(ctx, before);
          return { detached: false, reason: 'not_external', canonicalAccountId };
        }
        // Detaching is an unfenced full-resource PUT, the same legacy write
        // path as upsert, so it is held to the same fence policy.
        this._assertUnfencedMutation(existing, 'upsert');

        const now = new Date().toISOString();
        const resource = this._compactNulls({
          '@id': resourceUri,
          '@type': [BINDING_TYPE],
          [PREDICATES.canonicalAccountId]: before.canonicalAccountId,
          [PREDICATES.webId]: before.webId,
          [PREDICATES.activityPubActorId]: before.activityPubActorId || before.webId,
          [PREDICATES.activityPubHandle]: before.activityPubHandle || null,
          [PREDICATES.atprotoSource]: 'local',
          [PREDICATES.atprotoManaged]: true,
          [PREDICATES.status]: DISABLED_STATUSES.has(before.status) ? before.status : 'pending',
          [PREDICATES.repoInitialized]: false,
          [PREDICATES.createdAt]: before.createdAt || now,
          [PREDICATES.updatedAt]: now
        });

        await this.actions.put(
          { resourceUri, resource, contentType: MIME_TYPES.JSON, webId: 'system' },
          { parentCtx: ctx }
        );
        const saved = await this.actions.get<BindingResource>(
          { resourceUri, webId: 'system', accept: MIME_TYPES.JSON },
          { parentCtx: ctx }
        );
        const dto = this._toDto(saved);
        await this._syncBindingIndex(ctx, dto);
        return {
          detached: true,
          canonicalAccountId,
          webId: dto?.webId || before.webId || null,
          previousDid: before.atprotoDid || null
        };
      }
    },

    upsertRepoBootstrap: {
      params: {
        canonicalAccountId: { type: 'string', min: 1 },
        did: { type: 'string', min: 1 },
        handle: { type: 'string', min: 1 },
        repoInitialized: { type: 'boolean' },
        rootCid: { type: 'string', min: 1 },
        rev: { type: 'string', min: 1 }
      },
      async handler(this: IdentityBindingsServiceThis, ctx: IdentityBindingsContext) {
        const existing = await ctx.call<BindingDto | null>('identitybindings.getByCanonicalAccountId', {
          canonicalAccountId: ctx.params.canonicalAccountId
        });

        if (!existing) {
          throw new MoleculerError(
            'Cannot attach repo bootstrap to missing identity binding',
            404,
            'IDENTITY_BINDING_NOT_FOUND'
          );
        }

        if (existing.atprotoDid && existing.atprotoDid !== ctx.params.did) {
          throw new MoleculerError('Repo bootstrap DID mismatch', 400, 'ATPROTO_DID_MISMATCH');
        }

        if (existing.atprotoHandle && existing.atprotoHandle !== ctx.params.handle) {
          throw new MoleculerError('Repo bootstrap handle mismatch', 400, 'ATPROTO_HANDLE_MISMATCH');
        }

        return ctx.call(
          'identitybindings.upsert',
          {
            canonicalAccountId: existing.canonicalAccountId,
            webId: existing.webId,
            activityPubActorId: existing.activityPubActorId,
            activityPubHandle: existing.activityPubHandle,
            atprotoDid: existing.atprotoDid || ctx.params.did,
            atprotoHandle: existing.atprotoHandle || ctx.params.handle,
            atprotoSource: existing.atprotoSource,
            atprotoManaged: existing.atprotoManaged,
            atprotoPdsUrl: existing.atprotoPdsUrl,
            atSigningKeyRef: existing.atSigningKeyRef,
            atRotationKeyRef: existing.atRotationKeyRef,
            status: existing.status || 'active',
            repoInitialized: ctx.params.repoInitialized,
            repoRootCid: ctx.params.rootCid,
            repoRev: ctx.params.rev
          },
          { parentCtx: ctx }
        );
      }
    },

    getByDid: {
      params: {
        atprotoDid: { type: 'string', min: 1 }
      },
      async handler(this: IdentityBindingsServiceThis, ctx: IdentityBindingsContext) {
        const atprotoDid = String(ctx.params.atprotoDid).trim();
        const binding = await this._findByDidWithSparql(ctx, atprotoDid);
        return binding;
      }
    },

    getByHandle: {
      params: {
        atprotoHandle: { type: 'string', min: 1 }
      },
      async handler(this: IdentityBindingsServiceThis, ctx: IdentityBindingsContext) {
        const handle = String(ctx.params.atprotoHandle).trim().toLowerCase();
        const binding = await this._findByHandleWithSparql(ctx, handle);
        return binding;
      }
    },

    list: {
      params: {
        since: { type: 'string', optional: true },
        limit: { type: 'number', integer: true, positive: true, optional: true, convert: true }
      },
      async handler(this: IdentityBindingsServiceThis, ctx: IdentityBindingsContext) {
        return this._listBindingsWithSparql(ctx, {
          since: ctx.params.since || null,
          limit: ctx.params.limit || 100
        });
      }
    },

    /**
     * Remove an identity binding (LDP resource + SPARQL index entry).
     * Idempotent: returns { removed:false } if no binding exists.
     * Used by signup rollback paths to avoid orphaned bindings on failure.
     */
    remove: {
      params: {
        canonicalAccountId: { type: 'string', min: 1 }
      },
      async handler(this: IdentityBindingsServiceThis, ctx: IdentityBindingsContext) {
        const canonicalAccountId = String(ctx.params.canonicalAccountId).trim();
        const { resourceUri } = await this._resolveBindingLocation(canonicalAccountId, ctx);

        const exists = await ctx.call('ldp.resource.exist', { resourceUri, webId: 'system' });
        if (!exists) {
          // Still attempt index cleanup in case of partial state.
          await this._removeBindingIndex(ctx, canonicalAccountId).catch(() => undefined);
          return { removed: false, canonicalAccountId };
        }

        // Account deletion and signup rollback must not silently remove a
        // projected, fenced repository identity. Deletion needs coordinated
        // PG native-repo state transition and protected Jena CAS.
        const protectedBinding = await this._getBindingResourceOrNull(resourceUri, ctx);
        if (!protectedBinding) {
          throw new MoleculerError(
            'Identity binding disappeared between existence and guarded deletion checks',
            409,
            'IDENTITY_BINDING_MUTATION_RACE'
          );
        }
        this._assertUnfencedMutation(protectedBinding, 'remove');
        await this.actions.delete({ resourceUri, webId: 'system' }, { parentCtx: ctx });
        await this._removeBindingIndex(ctx, canonicalAccountId).catch(err => {
          // Index cleanup is best-effort; LDP resource is the source of truth.
          this.logger.warn(`[identitybindings] index cleanup failed for ${canonicalAccountId}: ${err.message}`);
        });
        return { removed: true, canonicalAccountId };
      }
    }
  },
  methods: {
    _assertUnfencedMutation(resource: unknown, operation: string) {
      try {
        assertUnfencedIdentityBindingMutation(resource, operation);
      } catch (error) {
        throw new MoleculerError(
          (error as ErrorLike).message,
          Number((error as ErrorLike).status) || 409,
          ((error as ErrorLike).code as string | undefined) || 'IDENTITY_BINDING_MUTATION_INVALID'
        );
      }
    },

    async _resolveBindingLocation(this: IdentityBindingsServiceThis, canonicalAccountId: string, ctx: IdentityBindingsContext) {
      const bindingWebId = canonicalAccountId;
      const containerUri = await this.actions.getContainerUri<string>({ webId: bindingWebId }, { parentCtx: ctx });
      const slug = this._bindingSlug(canonicalAccountId);
      const resourceUri = urlJoin(containerUri, slug);
      return { bindingWebId, containerUri, slug, resourceUri };
    },

    async _getBindingResourceOrNull(this: IdentityBindingsServiceThis, resourceUri: string, ctx: IdentityBindingsContext) {
      try {
        return await this.actions.get<BindingResource>(
          { resourceUri, webId: 'system', accept: MIME_TYPES.JSON },
          { parentCtx: ctx }
        );
      } catch (error) {
        if (this._isNotFoundError(error as ErrorLike)) return null;
        throw error;
      }
    },

    _isNotFoundError(error: ErrorLike | null | undefined) {
      if (!error) return false;
      if (Number(error.code) === 404) return true;
      if (error.code !== undefined && error.code !== null) return false;
      return ['NOT_FOUND', 'RESOURCE_NOT_FOUND', 'LDP_RESOURCE_NOT_FOUND'].includes(error.type as string);
    },

    _bindingSlug(canonicalAccountId: string) {
      const digest = crypto.createHash('sha256').update(canonicalAccountId).digest('hex').slice(0, 24);
      return `atproto-${digest}`;
    },

    _bindingIndexUri(canonicalAccountId: string) {
      const digest = crypto.createHash('sha256').update(canonicalAccountId).digest('hex').slice(0, 24);
      return `urn:identitybindingindex:${digest}`;
    },

    _toDto(this: IdentityBindingsServiceThis, resource: BindingResource | null | undefined): BindingDto | null {
      if (!resource) return null;

      const get = (key: BindingField) => this._readField(resource, key) as string | null | undefined;

      return {
        id: resource.id || resource['@id'],
        canonicalAccountId: get('canonicalAccountId') || null,
        webId: get('webId') || null,
        activityPubActorId: get('activityPubActorId') || get('webId') || null,
        activityPubHandle: get('activityPubHandle') || null,
        atprotoDid: get('atprotoDid') || null,
        atprotoHandle: get('atprotoHandle') || null,
        atprotoSource: get('atprotoSource') || 'local',
        atprotoManaged: this._coerceBoolean(get('atprotoManaged')) ?? true,
        atprotoPdsUrl: get('atprotoPdsUrl') || null,
        atSigningKeyRef: get('atSigningKeyRef') || null,
        atRotationKeyRef: get('atRotationKeyRef') || null,
        atKemKeyRef: get('atKemKeyRef') || null,
        status: get('status') || null,
        repoInitialized: this._coerceBoolean(get('repoInitialized')) ?? false,
        repoRootCid: get('repoRootCid') || null,
        repoRev: get('repoRev') || null,
        repoProjectionFence: this._readCanonicalRepoFence(resource),
        createdAt: get('createdAt') || null,
        updatedAt: get('updatedAt') || null
      };
    },

    /**
     * Reject duplicate, noncanonical or malformed RDF fence terms. Returning
     * an arbitrary first array member would let a stale/hostile graph appear
     * ready. The canonical LDP resource, never the settings index, is read.
     */
    _readCanonicalRepoFence(resource: BindingResource | null | undefined) {
      if (!resource || typeof resource !== 'object') return null;
      const keys = [
        'repoProjectionFence',
        'apods:repoProjectionFence',
        PREDICATES.repoProjectionFence
      ].filter(key => Object.prototype.hasOwnProperty.call(resource, key));
      if (keys.length === 0) return null;
      if (keys.length !== 1) {
        throw new MoleculerError('Ambiguous RDF repository projection epoch', 409,
          'IDENTITY_BINDING_FENCE_INCONSISTENT');
      }
      let value = resource[keys[0] as string];
      if (Array.isArray(value)) {
        if (value.length !== 1) {
          throw new MoleculerError('Duplicate RDF projection epochs', 409,
            'IDENTITY_BINDING_FENCE_INCONSISTENT');
        }
        value = value[0];
      }
      if (value && typeof value === 'object') {
        const declaredType = (value as Record<string, unknown>)['@type'] || (value as Record<string, unknown>).type;
        if (declaredType && !['http://www.w3.org/2001/XMLSchema#integer',
          'http://www.w3.org/2001/XMLSchema#long', 'xsd:integer', 'xsd:long'].includes(declaredType as string)) {
          throw new MoleculerError('Unsupported RDF projection epoch datatype', 409,
            'IDENTITY_BINDING_FENCE_INCONSISTENT');
        }
        value = (value as Record<string, unknown>)['@value'] ?? (value as Record<string, unknown>).value;
      }
      const epoch = typeof value === 'number' && Number.isSafeInteger(value)
        ? String(value) : value;
      if (typeof epoch !== 'string' || !/^[1-9][0-9]{0,18}$/u.test(epoch) ||
          BigInt(epoch) > 9223372036854775807n) {
        throw new MoleculerError('Invalid RDF repository projection epoch', 409,
          'IDENTITY_BINDING_FENCE_INCONSISTENT');
      }
      return epoch;
    },

    _readField(this: IdentityBindingsServiceThis, resource: BindingResource, key: BindingField) {
      return this._unwrapFieldValue(resource[key] ?? resource[`apods:${key}`] ?? resource[PREDICATES[key]]);
    },

    _unwrapFieldValue(this: IdentityBindingsServiceThis, value: unknown): unknown {
      if (Array.isArray(value)) {
        if (value.length === 0) return null;
        return this._unwrapFieldValue(value[0]);
      }

      if (value && typeof value === 'object') {
        if (Object.prototype.hasOwnProperty.call(value, '@value')) {
          return this._unwrapFieldValue((value as Record<string, unknown>)['@value']);
        }
        if (Object.prototype.hasOwnProperty.call(value, 'value')) {
          return this._unwrapFieldValue((value as Record<string, unknown>).value);
        }
        if (Object.prototype.hasOwnProperty.call(value, '@id')) {
          return this._unwrapFieldValue((value as Record<string, unknown>)['@id']);
        }
      }

      return value;
    },

    _coerceBoolean(value: unknown) {
      if (typeof value === 'boolean') return value;
      if (typeof value === 'string') {
        const normalized = value.trim().toLowerCase();
        if (normalized === 'true' || normalized === '1') return true;
        if (normalized === 'false' || normalized === '0') return false;
      }
      if (value === 1) return true;
      if (value === 0) return false;
      return null;
    },

    async _findByDidWithSparql(this: IdentityBindingsServiceThis, ctx: IdentityBindingsContext, atprotoDid: string) {
      return this._findByIndexedFieldWithSparql(ctx, 'atprotoDid', String(atprotoDid).trim());
    },

    _sparqlLiteral(value: unknown) {
      if (value === null || value === undefined) return null;
      return JSON.stringify(String(value));
    },

    async _findByIndexedFieldWithSparql(
      this: IdentityBindingsServiceThis,
      ctx: IdentityBindingsContext,
      field: 'atprotoDid' | 'atprotoHandle',
      expectedValue: string
    ) {
      const predicates: Record<string, string | undefined> = {
        atprotoDid: 'atprotoDid',
        atprotoHandle: 'atprotoHandle'
      };
      const predicate = predicates[field];
      if (!predicate) throw new Error(`Unsupported identity index field: ${field}`);

      let rows: unknown;
      try {
        rows = await indexCall(ctx, 'triplestore.query', {
          query: `
            PREFIX apods: <${APODS}>
            SELECT ?canonicalAccountId
            WHERE {
              ?binding apods:${predicate} ${this._sparqlLiteral(expectedValue)} ;
                       a ${INDEX_TYPE} ;
                       apods:canonicalAccountId ?canonicalAccountId .
            }
            LIMIT 2
          `,
          dataset: 'settings',
          webId: 'system'
        });
      } catch (err) {
        // A broken index is a bounded availability error, not permission to
        // enumerate every account and issue N+1 cross-Pod Moleculer calls.
        this.logger.warn('Selective identity index lookup unavailable', {
          field,
          error: err instanceof Error ? err.message : String(err)
        });
        throw new MoleculerError('Identity binding index unavailable', 503, 'IDENTITY_BINDING_INDEX_UNAVAILABLE');
      }

      if (!Array.isArray(rows) || rows.length > 2) {
        throw new MoleculerError('Malformed identity lookup index result', 503,
          'IDENTITY_BINDING_INDEX_INCONSISTENT');
      }
      // DID and handle must be globally unique. LIMIT 1 silently selected an
      // arbitrary person if two stale/malicious index entries claimed it.
      if (rows.length > 1) {
        throw new MoleculerError('Ambiguous identity index ownership', 409,
          'IDENTITY_BINDING_INDEX_COLLISION');
      }
      const canonicalAccountId = this._readQueryBinding(rows[0], 'canonicalAccountId');
      if (rows.length === 1 && !canonicalAccountId) {
        throw new MoleculerError('Malformed identity lookup index identity', 503,
          'IDENTITY_BINDING_INDEX_INCONSISTENT');
      }
      if (!canonicalAccountId) return null;

      // The LDP binding is authoritative. Do not downgrade an infrastructure or
      // authorization failure here into an expensive population fallback.
      const binding = await ctx.call<BindingDto | null>(
        'identitybindings.getByCanonicalAccountId',
        { canonicalAccountId },
        { parentCtx: ctx }
      );
      if (!binding) return null;

      const normalize = (value: unknown) => {
        const normalized = String(value || '').trim();
        return field === 'atprotoHandle' ? normalized.toLowerCase() : normalized;
      };
      if (normalize(binding[field]) !== normalize(expectedValue)) return null;
      return binding;
    },

    async _syncBindingIndex(this: IdentityBindingsServiceThis, ctx: IdentityBindingsContext, binding: BindingDto | null) {
      if (!binding?.canonicalAccountId) return;

      const indexUri = this._bindingIndexUri(binding.canonicalAccountId);
      const triples = [
        `<${indexUri}> a ${INDEX_TYPE} ;`,
        `  apods:canonicalAccountId ${this._sparqlLiteral(binding.canonicalAccountId)} ;`,
        `  apods:webId ${this._sparqlLiteral(binding.webId || binding.canonicalAccountId)} ;`,
        `  apods:activityPubActorId ${this._sparqlLiteral(binding.activityPubActorId || binding.webId || binding.canonicalAccountId)} ;`,
        `  apods:repoInitialized ${this._sparqlLiteral(binding.repoInitialized ? 'true' : 'false')} ;`,
        `  apods:updatedAt ${this._sparqlLiteral(binding.updatedAt || new Date().toISOString())} ;`,
        `  apods:createdAt ${this._sparqlLiteral(binding.createdAt || new Date().toISOString())}`
      ];

      const optionalTriples = [
        ['activityPubHandle', binding.activityPubHandle],
        ['atprotoDid', binding.atprotoDid],
        ['atprotoHandle', binding.atprotoHandle],
        ['atprotoSource', binding.atprotoSource],
        ['atprotoManaged', typeof binding.atprotoManaged === 'boolean' ? String(binding.atprotoManaged) : null],
        ['atprotoPdsUrl', binding.atprotoPdsUrl],
        ['atSigningKeyRef', binding.atSigningKeyRef],
        ['atRotationKeyRef', binding.atRotationKeyRef],
        ['status', binding.status],
        ['repoRootCid', binding.repoRootCid],
        ['repoRev', binding.repoRev]
      ];

      for (const [predicate, value] of optionalTriples) {
        const literal = this._sparqlLiteral(value);
        if (literal) {
          triples.splice(triples.length - 1, 0, `  apods:${predicate} ${literal} ;`);
        }
      }

      const insertBody = `${triples.join('\n')}\n.`;

      await indexCall(ctx, 'triplestore.update', {
        query: `
          PREFIX apods: <${APODS}>
          DELETE {
            <${indexUri}> ?p ?o .
          }
          INSERT {
${insertBody}
          }
          WHERE {
            OPTIONAL { <${indexUri}> ?p ?o . }
          }
        `,
        dataset: 'settings',
        webId: 'system'
      });
    },

    async _removeBindingIndex(this: IdentityBindingsServiceThis, ctx: IdentityBindingsContext, canonicalAccountId: string) {
      if (!canonicalAccountId) return;
      const indexUri = this._bindingIndexUri(canonicalAccountId);
      await indexCall(ctx, 'triplestore.update', {
        query: `
          DELETE { <${indexUri}> ?p ?o . }
          WHERE  { <${indexUri}> ?p ?o . }
        `,
        dataset: 'settings',
        webId: 'system'
      });
    },

    async _findByHandleWithSparql(this: IdentityBindingsServiceThis, ctx: IdentityBindingsContext, atprotoHandle: string) {
      return this._findByIndexedFieldWithSparql(
        ctx,
        'atprotoHandle',
        String(atprotoHandle).trim().toLowerCase()
      );
    },

    _readQueryBinding(row: QueryRow, key: string) {
      const value = row?.[key];
      if (typeof value === 'string' || typeof value === 'boolean') return value;
      if (value && typeof value === 'object' && typeof (value as { value?: unknown }).value === 'string') {
        return (value as { value: string }).value;
      }
      return null;
    },

    _compactNulls(objectValue: BindingResource) {
      return Object.fromEntries(
        Object.entries(objectValue).filter(([, value]) => value !== null && value !== undefined)
      );
    },

    _parseCursor(cursor: unknown) {
      if (!cursor) return null;

      try {
        if (typeof cursor !== 'string' || cursor.length > 4096 ||
            !/^[A-Za-z0-9_-]+$/u.test(cursor)) throw new Error('Invalid cursor encoding');
        const parsed = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8'));
        return validCursor(parsed);
      } catch (_err) {
        throw new MoleculerError('Invalid cursor', 400, 'INVALID_CURSOR');
      }
    },

    _encodeCursor(entry: IndexedBinding) {
      return Buffer.from(
        JSON.stringify({
          updatedAt: entry.updatedAt,
          canonicalAccountId: entry.canonicalAccountId
        }),
        'utf8'
      ).toString('base64url');
    },

    async _queryBindingsWithSparql(
      this: IdentityBindingsServiceThis,
      ctx: IdentityBindingsContext,
      { cursor = null, limit = 101 }: { cursor?: IndexCursor | null; limit?: number } = {}
    ): Promise<IndexedBinding[]> {
      const results = (await indexCall(ctx, 'triplestore.query', {
        query: buildIndexPageQuery({ cursor, limit }),
        dataset: 'settings',
        webId: 'system'
      })) as QueryRow[] | null | undefined;

      return (results || []).map(row => ({
        id: this._readQueryBinding(row, 'binding'),
        canonicalAccountId: this._readQueryBinding(row, 'canonicalAccountId'),
        webId: this._readQueryBinding(row, 'webId'),
        activityPubActorId:
          this._readQueryBinding(row, 'activityPubActorId') || this._readQueryBinding(row, 'webId') || null,
        activityPubHandle: this._readQueryBinding(row, 'activityPubHandle'),
        atprotoDid: this._readQueryBinding(row, 'atprotoDid'),
        atprotoHandle: this._readQueryBinding(row, 'atprotoHandle'),
        atprotoSource: this._readQueryBinding(row, 'atprotoSource') || 'local',
        atprotoManaged: this._coerceBoolean(this._readQueryBinding(row, 'atprotoManaged')) ?? true,
        atprotoPdsUrl: this._readQueryBinding(row, 'atprotoPdsUrl'),
        atSigningKeyRef: this._readQueryBinding(row, 'atSigningKeyRef'),
        atRotationKeyRef: this._readQueryBinding(row, 'atRotationKeyRef'),
        status: this._readQueryBinding(row, 'status'),
        repoInitialized: this._coerceBoolean(this._readQueryBinding(row, 'repoInitialized')) ?? false,
        repoRootCid: this._readQueryBinding(row, 'repoRootCid'),
        repoRev: this._readQueryBinding(row, 'repoRev'),
        createdAt: this._readQueryBinding(row, 'createdAt'),
        updatedAt: this._readQueryBinding(row, 'updatedAt')
      }));
    },

    async _listBindingsWithSparql(
      this: IdentityBindingsServiceThis,
      ctx: IdentityBindingsContext,
      { since, limit }: { since: string | null; limit: number }
    ): Promise<BindingPage> {
      const safeLimit = Math.max(1, Math.min(Number(limit) || 100, 500));
      const cursor = this._parseCursor(since);
      let rows: IndexedBinding[];
      try {
        // The expensive ordering and keyset filter run in Fuseki, not in
        // Node.js. Only one bounded query is issued per page.
        rows = await this._queryBindingsWithSparql(ctx, {
          cursor,
          limit: safeLimit + 1
        });
      } catch (err) {
        this.logger.warn('Identity binding page query unavailable', {
          error: err instanceof Error ? err.message : String(err)
        });
        throw new MoleculerError('Identity binding index unavailable', 503, 'IDENTITY_BINDING_INDEX_UNAVAILABLE');
      }

      // An index corruption or duplicate optional values must NOT silently
      // expand an unbounded fallback over every user's Pod.
      if (!Array.isArray(rows) || rows.length > safeLimit + 1 ||
          rows.some(b => !b.canonicalAccountId || !b.updatedAt) ||
          new Set(rows.map(b => b.canonicalAccountId)).size !== rows.length) {
        throw new MoleculerError('Identity binding index contains inconsistent results', 503,
          'IDENTITY_BINDING_INDEX_INCONSISTENT');
      }
      const hasNextPage = rows.length > safeLimit;
      const items = rows.slice(0, safeLimit);
      const last = items[items.length - 1];

      return {
        items,
        nextCursor: hasNextPage && last ? this._encodeCursor(last) : null
      };
    }
  }
};

// Moleculer's service loader reads the default export.
export default IdentityBindingsService;
