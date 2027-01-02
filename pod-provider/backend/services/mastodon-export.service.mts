/**
 * The lists an account takes along to another fediverse server, for the files Mastodon's "Import" page reads (and
 * mastodon-import.service.mts here). Followers need no file: they follow by themselves (fediverse-move.service.mts).
 *
 *   GET /api/mastodon-export/:type?after=<cursor>   type: following | blocks | mutes | domain_blocks
 *       -> { rows: string[], unnamed: string[], next: string | null }
 *
 * Rows are addresses (user@server) or domains. Mastodon takes no profile URLs, so each account's address is read from
 * its profile; that may ask its server, so the lists come in pages, and the page in Settings puts the file together.
 * Accounts whose server does not answer are in `unnamed`, by their URL. Accounts of other networks are left out.
 */
import moleculer from 'moleculer';
import { sanitizeSparqlQuery } from '@semapps/triplestore';
import { enforceUserRateLimit } from '../utils/user-rate-limit.mts';
import { IMPORT_TYPES, mapWithConcurrency, normalizeDomain, type ImportType } from '../utils/mastodon-csv.mts';
import { idOf, normalizeHttpIri, parseAccountHandle } from '../utils/fediverse-move.mts';

const { MoleculerError } = moleculer.Errors;

/** subjectProtocol of the Settings entries about fediverse accounts. */
const AP_PROTOCOL = 'ap';
const PAGE_SIZE = 100;
const CONCURRENCY = 6;
/** Servers that do not answer must not hold up a page: after this, what is left of it goes to `unnamed`. */
const PAGE_BUDGET_MS = 20_000;

interface Actor {
  following?: unknown;
  preferredUsername?: unknown;
  [key: string]: unknown;
}
interface ExportContext {
  params: { type: ImportType; after?: string };
  meta: { webId?: string };
  call: <T = unknown>(action: string, params: Record<string, unknown>, opts?: object) => Promise<T>;
}
interface ExportPage {
  rows: string[];
  unnamed: string[];
  next: string | null;
}
interface MastodonExportThis {
  broker: { call: (action: string, params: Record<string, unknown>) => Promise<unknown> };
  logger: { info: (message: string, details?: Record<string, unknown>) => void };
  listFollowing(ctx: ExportContext, webId: string, after: string): Promise<string[]>;
  listSettings(ctx: ExportContext, type: ImportType): Promise<string[]>;
  addressOf(ctx: ExportContext, webId: string, subject: string): Promise<string | null>;
}

/** What `work` answers before `until`; null after that, or without starting when it has passed. */
async function within<T>(until: number, work: () => Promise<T>): Promise<T | null> {
  const left = until - Date.now();
  if (left <= 0) return null;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<null>(resolve => {
    timer = setTimeout(() => resolve(null), left);
  });
  try {
    return await Promise.race([work(), late]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * The address a profile states for itself (FEP-2c59), for servers whose addresses name another domain than their
 * profiles. Anyone can write anyone's address there, so it counts only once that address leads back to the profile.
 */
export function statedAddressOf(actor: Actor | null | undefined): string | null {
  return typeof actor?.webfinger === 'string' ? (parseAccountHandle(actor.webfinger)?.acct ?? null) : null;
}

/** user@server by this actor's URL and name, or null where they make no address. */
export function addressOfActor(actorUri: string, actor: Actor | null | undefined): string | null {
  if (typeof actor?.preferredUsername !== 'string') return null;
  return parseAccountHandle(`${actor.preferredUsername}@${new URL(actorUri).host}`)?.acct ?? null;
}

export const MastodonExportService = {
  name: 'mastodon-export',
  dependencies: ['api', 'user-settings-api', 'fediverse-move'],

  async started(this: MastodonExportThis) {
    await this.broker.call('api.addRoute', {
      route: {
        path: '/api/mastodon-export',
        authorization: true,
        authentication: true,
        aliases: { 'GET /:type': 'mastodon-export.page' }
      },
      toBottom: false
    });
  },

  actions: {
    page: {
      params: {
        type: { type: 'enum', values: IMPORT_TYPES },
        after: { type: 'string', max: 2048, optional: true }
      },
      async handler(this: MastodonExportThis, ctx: ExportContext): Promise<ExportPage> {
        const webId = ctx.meta.webId;
        if (!webId || webId === 'anon' || webId === 'system') {
          throw new MoleculerError('Authentication required', 401, 'UNAUTHORIZED');
        }
        await enforceUserRateLimit(ctx, 'mastodon_export', webId, this.logger as never);
        const { type, after = '' } = ctx.params;
        const until = Date.now() + PAGE_BUDGET_MS;

        // One more than a page, to know whether another one follows.
        const found =
          type === 'following'
            ? await this.listFollowing(ctx, webId, after)
            : (await this.listSettings(ctx, type)).filter(item => item > after).slice(0, PAGE_SIZE + 1);
        const subjects = found.slice(0, PAGE_SIZE);
        const next = found.length > PAGE_SIZE ? subjects[subjects.length - 1]! : null;
        if (type === 'domain_blocks') return { rows: subjects, unnamed: [], next };

        const addresses = await mapWithConcurrency(subjects, CONCURRENCY, subject =>
          within(until, () => this.addressOf(ctx, webId, subject))
        );
        return {
          rows: addresses.filter((address): address is string => typeof address === 'string'),
          unnamed: subjects.filter((_subject, index) => typeof addresses[index] !== 'string'),
          next
        };
      }
    }
  },

  methods: {
    async listFollowing(this: MastodonExportThis, ctx: ExportContext, webId: string, after: string) {
      const account = await ctx.call<{ username?: string } | null>('auth.account.findByWebId', { webId });
      const dataset = account?.username;
      if (!dataset) throw new MoleculerError('No local account', 404, 'ACCOUNT_NOT_FOUND');
      const actor = await ctx.call<Actor | null>(
        'activitypub.actor.get',
        { actorUri: webId, webId: 'system' },
        { meta: { dataset } }
      );
      const collection = idOf(actor?.following);
      if (!collection) return [];
      // The cursor is one of the URLs this answered before.
      if (after && !/^https?:\/\/[^\s<>"\\{}|^`]+$/.test(after)) {
        throw new MoleculerError('Unknown place in the list', 400, 'INVALID_CURSOR');
      }
      const rows = await ctx.call<{ item?: { value?: string } }[]>('triplestore.query', {
        query: sanitizeSparqlQuery`
          PREFIX as: <https://www.w3.org/ns/activitystreams#>
          SELECT DISTINCT ?item
          WHERE {
            <${collection}> as:items ?item .
            FILTER(STRSTARTS(STR(?item), "http"))
            FILTER(STR(?item) > ${JSON.stringify(after)})
          }
          ORDER BY STR(?item)
          LIMIT ${PAGE_SIZE + 1}
        `,
        webId: 'system',
        dataset
      });
      return (rows || []).map(row => row.item?.value).filter((value): value is string => typeof value === 'string');
    },

    /** What the owner blocked or muted in Settings, in one order, so that a page can go on where the last one ended. */
    async listSettings(this: MastodonExportThis, ctx: ExportContext, type: ImportType) {
      const listed = await ctx.call<{ data?: Record<string, unknown>[] } | null>('user-settings-api.list', {
        container: type === 'domain_blocks' ? 'trust-sources' : type
      });
      const found = new Set<string>();
      for (const item of listed?.data || []) {
        if (type === 'domain_blocks') {
          const domain = item?.sourceType === 'domain-blocklist' ? normalizeDomain(item.source) : null;
          if (domain) found.add(domain);
        } else if (String(item?.subjectProtocol || '').toLowerCase() === AP_PROTOCOL) {
          const subject = String(item.subjectCanonicalId || '').trim();
          if (subject) found.add(subject);
        }
      }
      return [...found].sort();
    },

    async addressOf(this: MastodonExportThis, ctx: ExportContext, webId: string, subject: string) {
      const actorUri = normalizeHttpIri(subject, { allowHttp: true });
      // Entries added by hand can be addresses already.
      if (!actorUri) return parseAccountHandle(subject)?.acct ?? null;
      try {
        const { actor } = await ctx.call<{ actor: Actor }>('fediverse-move.resolveActor', {
          identifier: actorUri,
          signAs: webId
        });
        const plain = addressOfActor(actorUri, actor);
        const stated = statedAddressOf(actor);
        if (!stated || stated === plain) return plain;
        const named = await ctx
          .call<{ actorUri: string }>('fediverse-move.resolveActor', { identifier: stated, signAs: webId })
          .catch(() => null);
        return named?.actorUri === actorUri ? stated : plain;
      } catch {
        return null;
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default MastodonExportService;
