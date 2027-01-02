import moleculer from 'moleculer';

/** An identity binding, as identitybindings.list or the index query gives it. */
type IdentityBinding = Record<string, unknown>;
/** A decoded change cursor. */
interface ChangeCursor {
  version: number;
  updatedAt: string;
  canonicalAccountId: string;
}
/** The parts of a Moleculer Context the action and selectChangePage use. */
interface IdentityChangesContext {
  params: { since?: string; limit?: number };
  call: (action: string, params: Record<string, unknown>, opts?: Record<string, unknown>) => Promise<unknown>;
}
/** The parts of the service the action and the methods use. */
interface IdentityChangesServiceThis {
  parseCursor: (value: unknown) => ChangeCursor | null;
  legacyCheckpoint: (nextCursor: unknown, items: IdentityBinding[], since: unknown) => unknown;
  encodeCursor: (entry: IdentityBinding) => string;
  sparqlLiteral: (value: unknown) => string;
  readBinding: (row: unknown, key: string) => string | boolean | null;
  coerceBoolean: (value: unknown) => boolean | null;
  selectChangePage: (
    ctx: IdentityChangesContext,
    cursor: ChangeCursor | null,
    limit: number
  ) => Promise<IdentityBinding[]>;
  normalize: (binding: IdentityBinding | null | undefined) => Record<string, unknown> | null;
  normalizeStatus: (status: unknown) => string;
}

const { MoleculerError } = moleculer.Errors;

const APODS = 'http://activitypods.org/ns/core#';
const DEFAULT_LIMIT = 100;
const MAX_LIMIT = 500;
const CURSOR_VERSION = 2;
const MAX_CURSOR_LENGTH = 4096;

export const InternalIdentityChangesService = {
  name: 'internal-identity-changes',

  dependencies: ['identitybindings', 'triplestore'],

  actions: {
    listChanges: {
      params: {
        since: { type: 'string', optional: true },
        limit: { type: 'number', integer: true, positive: true, optional: true, convert: true }
      },
      async handler(this: IdentityChangesServiceThis, ctx: IdentityChangesContext) {
        const limit = Math.max(1, Math.min(Number(ctx.params.limit) || DEFAULT_LIMIT, MAX_LIMIT));
        const cursor = this.parseCursor(ctx.params.since || null);

        // Existing opaque cursors were created with JavaScript localeCompare for
        // equal timestamps. Fuseki's RDF lexical ordering is not equivalent for
        // all valid account IDs, so legacy cursors must remain on the old path.
        // New drains (no cursor) and v2 cursors use the bounded SPARQL page.
        if (cursor && cursor.version !== CURSOR_VERSION) {
          const legacy = (await ctx.call(
            'identitybindings.list',
            { since: ctx.params.since || null, limit },
            { parentCtx: ctx }
          )) as { items?: unknown; nextCursor?: unknown } | null | undefined;
          const legacyItems: IdentityBinding[] = Array.isArray(legacy?.items) ? legacy.items : [];
          return {
            items: legacyItems.map(binding => this.normalize(binding)),
            nextCursor: this.legacyCheckpoint(legacy?.nextCursor, legacyItems, ctx.params.since)
          };
        }

        const rows = await this.selectChangePage(ctx, cursor, limit);
        const items = rows.map(row => this.normalize(row));
        const last = rows[rows.length - 1] || null;

        return {
          items,
          nextCursor: last ? this.encodeCursor(last) : ctx.params.since || null
        };
      }
    }
  },

  methods: {
    parseCursor(value: unknown) {
      if (!value) return null;
      try {
        // Buffer.from(..., 'base64url') silently skips characters outside the
        // alphabet, so a corrupted cursor would otherwise still decode and run
        // a query. Every cursor this feed or identitybindings has issued is
        // unpadded base64url.
        if (typeof value !== 'string' || value.length > MAX_CURSOR_LENGTH || !/^[A-Za-z0-9_-]+$/u.test(value)) {
          throw new Error('invalid cursor encoding');
        }
        const parsed = JSON.parse(Buffer.from(String(value), 'base64url').toString('utf8'));
        if (
          typeof parsed?.updatedAt !== 'string' ||
          !parsed.updatedAt ||
          typeof parsed?.canonicalAccountId !== 'string' ||
          !parsed.canonicalAccountId
        ) {
          throw new Error('invalid cursor payload');
        }
        return {
          version: parsed.v === CURSOR_VERSION ? CURSOR_VERSION : 1,
          updatedAt: parsed.updatedAt,
          canonicalAccountId: parsed.canonicalAccountId
        };
      } catch {
        throw new MoleculerError('Invalid cursor', 400, 'INVALID_CURSOR');
      }
    },

    // identitybindings.list returns nextCursor null on its terminal page,
    // because a repair drain stops there. This feed's contract is a checkpoint
    // the consumer polls again: the last item on a final page, or the input
    // cursor on an empty poll. Dropping it would send the consumer's next poll
    // down the cursorless v2 path and replay the whole index. The checkpoint
    // stays in the unversioned legacy encoding so the consumer stays on the
    // ordering its earlier cursors came from.
    legacyCheckpoint(nextCursor: unknown, items: IdentityBinding[], since: unknown) {
      if (typeof nextCursor === 'string' && nextCursor) return nextCursor;
      const last = items[items.length - 1];
      if (last?.updatedAt && last?.canonicalAccountId) {
        return Buffer.from(
          JSON.stringify({ updatedAt: last.updatedAt, canonicalAccountId: last.canonicalAccountId }),
          'utf8'
        ).toString('base64url');
      }
      return since || null;
    },

    encodeCursor(entry: IdentityBinding) {
      return Buffer.from(
        JSON.stringify({
          v: CURSOR_VERSION,
          updatedAt: entry.updatedAt,
          canonicalAccountId: entry.canonicalAccountId
        }),
        'utf8'
      ).toString('base64url');
    },

    sparqlLiteral(value: unknown) {
      return JSON.stringify(String(value));
    },

    readBinding(row: unknown, key: string) {
      const value = (row as Record<string, unknown> | null | undefined)?.[key];
      if (typeof value === 'string' || typeof value === 'boolean') return value;
      if (value && typeof value === 'object' && typeof (value as { value?: unknown }).value === 'string')
        return (value as { value: string }).value;
      return null;
    },

    coerceBoolean(value: unknown) {
      if (typeof value === 'boolean') return value;
      const normalized = String(value ?? '')
        .trim()
        .toLowerCase();
      if (normalized === 'true' || normalized === '1') return true;
      if (normalized === 'false' || normalized === '0') return false;
      return null;
    },

    async selectChangePage(
      this: IdentityChangesServiceThis,
      ctx: IdentityChangesContext,
      cursor: ChangeCursor | null,
      limit: number
    ) {
      const cursorFilter = cursor
        ? `FILTER(\n              ?updatedAt > ${this.sparqlLiteral(cursor.updatedAt)} ||\n              (?updatedAt = ${this.sparqlLiteral(cursor.updatedAt)} &&\n               ?canonicalAccountId > ${this.sparqlLiteral(cursor.canonicalAccountId)})\n            )`
        : '';

      const rows = await ctx.call('triplestore.query', {
        query: `
          PREFIX apods: <${APODS}>
          SELECT ?canonicalAccountId ?webId ?activityPubActorId ?activityPubHandle
                 ?atprotoDid ?atprotoHandle ?atprotoSource ?atprotoManaged ?atprotoPdsUrl
                 ?atSigningKeyRef ?atRotationKeyRef ?status
                 ?repoInitialized ?repoRootCid ?repoRev ?createdAt ?updatedAt
          WHERE {
            {
              # Pick the bounded page on the ordering key alone, then join the
              # optional metadata for those rows only. Joining every optional
              # for every index entry before ORDER BY ... LIMIT made Fuseki
              # materialize the whole population on each poll.
              SELECT ?binding ?canonicalAccountId ?updatedAt
              WHERE {
                ?binding a apods:AtprotoIdentityBindingIndex ;
                         apods:updatedAt ?updatedAt ;
                         apods:canonicalAccountId ?canonicalAccountId .
                ${cursorFilter}
              }
              ORDER BY ?updatedAt ?canonicalAccountId
              LIMIT ${limit}
            }
            OPTIONAL { ?binding apods:webId ?webId . }
            OPTIONAL { ?binding apods:activityPubActorId ?activityPubActorId . }
            OPTIONAL { ?binding apods:activityPubHandle ?activityPubHandle . }
            OPTIONAL { ?binding apods:atprotoDid ?atprotoDid . }
            OPTIONAL { ?binding apods:atprotoHandle ?atprotoHandle . }
            OPTIONAL { ?binding apods:atprotoSource ?atprotoSource . }
            OPTIONAL { ?binding apods:atprotoManaged ?atprotoManaged . }
            OPTIONAL { ?binding apods:atprotoPdsUrl ?atprotoPdsUrl . }
            OPTIONAL { ?binding apods:atSigningKeyRef ?atSigningKeyRef . }
            OPTIONAL { ?binding apods:atRotationKeyRef ?atRotationKeyRef . }
            OPTIONAL { ?binding apods:status ?status . }
            OPTIONAL { ?binding apods:repoInitialized ?repoInitialized . }
            OPTIONAL { ?binding apods:repoRootCid ?repoRootCid . }
            OPTIONAL { ?binding apods:repoRev ?repoRev . }
            OPTIONAL { ?binding apods:createdAt ?createdAt . }
          }
          ORDER BY ?updatedAt ?canonicalAccountId
        `,
        dataset: 'settings',
        webId: 'system'
      });

      // The settings index is a coherent snapshot written from the saved LDP DTO.
      // Returning that bounded snapshot keeps item fields and the cursor on the
      // same ordering key and avoids an LDP re-read race between selection and
      // emission. Normal point lookups still revalidate against authoritative LDP.
      return (Array.isArray(rows) ? rows : [])
        .map(row => ({
          canonicalAccountId: this.readBinding(row, 'canonicalAccountId'),
          webId: this.readBinding(row, 'webId'),
          activityPubActorId: this.readBinding(row, 'activityPubActorId'),
          activityPubHandle: this.readBinding(row, 'activityPubHandle'),
          atprotoDid: this.readBinding(row, 'atprotoDid'),
          atprotoHandle: this.readBinding(row, 'atprotoHandle'),
          atprotoSource: this.readBinding(row, 'atprotoSource') || 'local',
          atprotoManaged: this.coerceBoolean(this.readBinding(row, 'atprotoManaged')) ?? true,
          atprotoPdsUrl: this.readBinding(row, 'atprotoPdsUrl'),
          atSigningKeyRef: this.readBinding(row, 'atSigningKeyRef'),
          atRotationKeyRef: this.readBinding(row, 'atRotationKeyRef'),
          status: this.readBinding(row, 'status'),
          repoInitialized: this.coerceBoolean(this.readBinding(row, 'repoInitialized')) ?? false,
          repoRootCid: this.readBinding(row, 'repoRootCid'),
          repoRev: this.readBinding(row, 'repoRev'),
          createdAt: this.readBinding(row, 'createdAt'),
          updatedAt: this.readBinding(row, 'updatedAt')
        }))
        .filter(entry => entry.canonicalAccountId && entry.updatedAt);
    },

    normalize(this: IdentityChangesServiceThis, binding: IdentityBinding | null | undefined) {
      if (!binding) return null;

      return {
        canonicalAccountId: binding.canonicalAccountId,
        webId: binding.webId,
        activityPubActorId: binding.activityPubActorId || binding.webId || null,
        activityPubHandle: binding.activityPubHandle || null,
        atprotoDid: binding.atprotoDid,
        atprotoHandle: binding.atprotoHandle,
        atprotoSource: binding.atprotoSource || 'local',
        atprotoManaged: typeof binding.atprotoManaged === 'boolean' ? binding.atprotoManaged : true,
        atprotoPdsUrl: binding.atprotoPdsUrl || null,
        atSigningKeyRef: binding.atSigningKeyRef,
        atRotationKeyRef: binding.atRotationKeyRef,
        status: this.normalizeStatus(binding.status),
        repo: {
          initialized: Boolean(binding.repoInitialized),
          rootCid: binding.repoRootCid || null,
          rev: binding.repoRev || null
        },
        createdAt: binding.createdAt || null,
        updatedAt: binding.updatedAt || null
      };
    },

    normalizeStatus(status: unknown) {
      if (status === 'active') return 'active';
      if (status === 'suspended') return 'disabled';
      // Turned off by its owner, as an account that moved to another server is. Not a takedown.
      if (status === 'deactivated') return 'deactivated';
      return 'pending';
    }
  }
};

// Moleculer's service loader reads the default export.
export default InternalIdentityChangesService;
