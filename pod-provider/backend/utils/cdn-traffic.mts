/**
 * What the CDN served to readers from the media address, for the provider's Bandwidth card. It is Cloudflare's own
 * figure, which it estimates from a sample of the requests on a busy address.
 *
 *   CLOUDFLARE_ANALYTICS_TOKEN   an API token with Zone > Analytics > Read and Zone > Zone > Read
 *   CLOUDFLARE_ANALYTICS_HOSTS   the media addresses, comma-separated; default: the media settings that are set here
 *                                (MEDIA_PUBLIC_ORIGINS, S3_PUBLIC_BASE_URL, CLOUDFLARE_MEDIA_DOMAIN)
 *
 * The addresses must be custom domains on Cloudflare: it reports nothing about r2.dev addresses.
 */
import { readMediaOrigins } from './media-delivery-binding.mts';
import type { TrafficPeriod } from './usage-sources.mts';

const API = 'https://api.cloudflare.com/client/v4';
const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;
const HOURS = 24;
const DAYS = 30;
const TIMEOUT_MS = 5_000;
/** The card asks every five minutes for each open page; Cloudflare is asked at most this often. */
const KEEP_MS = 5 * 60_000;
const KEEP_FAILURE_MS = 60_000;

export interface CdnTraffic {
  /** The last 24 hours and 30 days (UTC), oldest first. Only what was sent: Cloudflare doesn't say what it received. */
  hours: TrafficPeriod[];
  days: TrafficPeriod[];
}
export type CdnFetch = (
  url: string,
  init: { method?: string; headers: Record<string, string>; body?: string; signal: AbortSignal }
) => Promise<{ ok: boolean; status: number; json: () => Promise<unknown> }>;

const QUERY = `query MediaServed($zone: string, $hours: filter, $days: filter) {
  viewer {
    zones(filter: { zoneTag: $zone }) {
      hours: httpRequestsAdaptiveGroups(limit: 100, filter: $hours) { sum { edgeResponseBytes } dimensions { datetimeHour } }
      days: httpRequestsAdaptiveGroups(limit: 100, filter: $days) { sum { edgeResponseBytes } dimensions { date } }
    }
  }
}`;

interface Group {
  sum?: { edgeResponseBytes?: unknown };
  dimensions?: { datetimeHour?: unknown; date?: unknown };
}

export function readCdnSettings(env: NodeJS.ProcessEnv = process.env): { token: string; hosts: string[] } {
  const named = (env.CLOUDFLARE_ANALYTICS_HOSTS || '')
    .split(',')
    .map(host =>
      host
        .trim()
        .toLowerCase()
        .replace(/^https?:\/\//, '')
        .replace(/\/.*$/, '')
    )
    .filter(Boolean);
  const hosts = named.length > 0 ? named : [...readMediaOrigins(env).publicOrigins].map(origin => new URL(origin).host);
  return { token: env.CLOUDFLARE_ANALYTICS_TOKEN?.trim() || '', hosts: [...new Set(hosts)] };
}

const inZone = (host: string, zone: string) => host === zone || host.endsWith(`.${zone}`);

/** null when it isn't set up. Anything Cloudflare refuses or leaves out is an error, never a zero. */
export async function readCdnTraffic({
  token,
  hosts,
  fetchImpl = fetch,
  now = Date.now()
}: {
  token: string;
  hosts: string[];
  fetchImpl?: CdnFetch;
  now?: number;
}): Promise<CdnTraffic | null> {
  if (!token || hosts.length === 0) return null;
  const signal = AbortSignal.timeout(TIMEOUT_MS);
  const ask = async (path: string, body?: unknown) => {
    const response = await fetchImpl(`${API}${path}`, {
      headers: { authorization: `Bearer ${token}`, ...(body ? { 'content-type': 'application/json' } : {}) },
      ...(body ? { method: 'POST', body: JSON.stringify(body) } : {}),
      signal
    });
    if (!response.ok) throw new Error(`Cloudflare answered ${response.status} to ${path.split('?')[0]}`);
    return response.json();
  };

  const { result } = (await ask('/zones?per_page=50')) as { result?: { id?: string; name?: string }[] | null };
  const byZone = new Map<string, string[]>();
  for (const host of hosts) {
    const zone = (result ?? [])
      .filter(({ id, name }) => id && name && inZone(host, name))
      .sort((a, b) => (b.name as string).length - (a.name as string).length)[0];
    if (!zone) throw new Error(`the Cloudflare token can't read the domain of ${host}`);
    byZone.set(zone.id as string, [...(byZone.get(zone.id as string) ?? []), host]);
  }

  const firstHour = Math.floor(now / HOUR_MS) * HOUR_MS - (HOURS - 1) * HOUR_MS;
  const firstDay = Math.floor(now / DAY_MS) * DAY_MS - (DAYS - 1) * DAY_MS;
  const hours = Array.from({ length: HOURS }, (_, index) => ({
    at: new Date(firstHour + index * HOUR_MS).toISOString(),
    sent: 0,
    received: 0
  }));
  const days = Array.from({ length: DAYS }, (_, index) => ({
    at: new Date(firstDay + index * DAY_MS).toISOString(),
    sent: 0,
    received: 0
  }));
  const addTo = (periods: TrafficPeriod[], first: number, length: number, at: unknown, bytes: unknown) => {
    const period = periods[Math.floor((Date.parse(String(at)) - first) / length)];
    if (!period || typeof bytes !== 'number' || !Number.isFinite(bytes) || bytes < 0) {
      throw new Error('unexpected answer from Cloudflare');
    }
    period.sent += bytes;
  };

  await Promise.all(
    [...byZone].map(async ([zone, zoneHosts]) => {
      // Readers only, not what Cloudflare's own services ask for.
      const filter = {
        clientRequestHTTPHost_in: zoneHosts,
        requestSource: 'eyeball',
        datetime_lt: new Date(now).toISOString()
      };
      const answer = (await ask('/graphql', {
        query: QUERY,
        variables: {
          zone,
          hours: { ...filter, datetime_geq: new Date(firstHour).toISOString() },
          days: { ...filter, datetime_geq: new Date(firstDay).toISOString() }
        }
      })) as {
        data?: { viewer?: { zones?: { hours?: Group[]; days?: Group[] }[] } } | null;
        errors?: { message?: string }[] | null;
      };
      if (answer.errors?.length) throw new Error(`Cloudflare: ${String(answer.errors[0]?.message).slice(0, 200)}`);
      const read = answer.data?.viewer?.zones?.[0];
      if (!Array.isArray(read?.hours) || !Array.isArray(read?.days))
        throw new Error('unexpected answer from Cloudflare');
      for (const { sum, dimensions } of read.hours) {
        addTo(hours, firstHour, HOUR_MS, dimensions?.datetimeHour, sum?.edgeResponseBytes);
      }
      for (const { sum, dimensions } of read.days) {
        addTo(days, firstDay, DAY_MS, dimensions?.date, sum?.edgeResponseBytes);
      }
    })
  );
  return { hours, days };
}

/** Keeps an answer for five minutes, and a failure for one, however many pages are open. */
export function keepingCdnTraffic(
  read: () => Promise<CdnTraffic | null>,
  now: () => number = () => Date.now()
): () => Promise<CdnTraffic | null> {
  let kept: { until: number; answer: Promise<CdnTraffic | null> } | null = null;
  return () => {
    if (kept && now() < kept.until) return kept.answer;
    const entry = { until: now() + KEEP_MS, answer: read() };
    entry.answer.catch(() => {
      entry.until = now() + KEEP_FAILURE_MS;
    });
    kept = entry;
    return entry.answer;
  };
}

export const currentCdnTraffic = keepingCdnTraffic(() => readCdnTraffic(readCdnSettings()));
