import { getDatasetFromUri } from '@semapps/ldp';
import { sanitizeSparqlQuery } from '@semapps/triplestore';

/**
 * When each Pod was created, for the provider dashboard.
 *
 * Accounts store `createdAt` since services/core/auth.mts and services/groups.mts set it. Older accounts do not, but
 * SemApps stamped dc:created on their WebID document when signup wrote it, in the Pod's own dataset. That is one small
 * query per Pod, so it is asked only for accounts without a date, a few at a time, within a time budget, and the
 * answer is kept: a creation date does not change. A Pod with no such date stays without one.
 */

/** The account fields read here. */
export interface DatedAccount {
  webId?: string;
  '@id'?: string;
  createdAt?: string;
  'dc:created'?: string;
  created_at?: string;
}
/** Answers found in Pods, by WebID; undefined for a Pod known to hold no usable date. */
export type PodDateCache = Map<string, string | undefined>;

type Call = <T>(action: string, params: Record<string, unknown>, opts?: Record<string, unknown>) => Promise<T>;
interface Options {
  call: Call;
  cache: PodDateCache;
  onError?: (webId: string, error: unknown) => void;
  concurrency?: number;
  /** No lookup starts after this long; the Pods left are looked up by the next request. */
  budgetMs?: number;
  /** How long one lookup may take. */
  timeoutMs?: number;
}

/** `value` as an ISO 8601 UTC date, or undefined when it is not a date or is in the future. */
function pastDate(value: unknown): string | undefined {
  if (typeof value !== 'string' || !value) return undefined;
  const time = Date.parse(value);
  return Number.isFinite(time) && time <= Date.now() ? new Date(time).toISOString() : undefined;
}

/** The accounts' creation dates, in the same order; undefined where none is known. */
export async function podCreationDates(
  accounts: DatedAccount[],
  { call, cache, onError, concurrency = 8, budgetMs = 5000, timeoutMs = 3000 }: Options
): Promise<(string | undefined)[]> {
  const dates = accounts.map(a => pastDate(a.createdAt || a['dc:created'] || a.created_at));
  const missing = accounts.flatMap(({ webId }, index) => (!dates[index] && webId ? [{ index, webId }] : []));
  const deadline = Date.now() + budgetMs;

  const worker = async () => {
    for (let next = missing.shift(); next; next = missing.shift()) {
      const { index, webId } = next;
      if (!cache.has(webId)) {
        if (Date.now() >= deadline) continue;
        try {
          const rows = await call<{ created?: { value?: string } }[]>(
            'triplestore.query',
            {
              query: sanitizeSparqlQuery`
                SELECT ?created
                WHERE { <${webId}> <http://purl.org/dc/terms/created> ?created . }
                ORDER BY ?created
                LIMIT 1
              `,
              dataset: getDatasetFromUri(webId),
              webId: 'system'
            },
            { timeout: timeoutMs }
          );
          cache.set(webId, pastDate(rows[0]?.created?.value));
        } catch (error) {
          // Not kept: the next request asks this Pod again.
          onError?.(webId, error);
        }
      }
      dates[index] = cache.get(webId);
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, missing.length) }, worker));
  return dates;
}
