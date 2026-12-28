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
/** One file on the CDN (every size and format of it), by the SHA-256 its name starts with; null for other addresses. */
export interface CdnFile {
  sha256: string | null;
  /** The bytes served in each of the last 24 hours, as `CdnTraffic.hours`. */
  hours: number[];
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

/**
 * The files that were served most, by hour. A longer list is cut at the end, among the smallest: what is missing is still
 * in the totals, as media of no known Pod.
 */
const MAX_ROWS = 5_000;
const FILES_QUERY = `query FilesServed($zone: string, $hours: filter) {
  viewer {
    zones(filter: { zoneTag: $zone }) {
      files: httpRequestsAdaptiveGroups(limit: ${MAX_ROWS}, filter: $hours, orderBy: [sum_edgeResponseBytes_DESC]) {
        sum { edgeResponseBytes }
        dimensions { clientRequestPath datetimeHour }
      }
    }
  }
}`;
/** `<sha256>.webp`, `<sha256>-thumb.webp`, `<sha256>/dash/stream.mpd`, below any folder of the address. */
const FILE_NAME = /(?:^|\/)([0-9a-f]{64})(?=[./-]|$)/;

interface Group {
  sum?: { edgeResponseBytes?: unknown };
  dimensions?: { datetimeHour?: unknown; date?: unknown; clientRequestPath?: unknown };
}
interface CdnQuestion {
  token: string;
  hosts: string[];
  fetchImpl?: CdnFetch;
  now?: number;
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

const unexpected = () => new Error('unexpected answer from Cloudflare');
const firstHourOf = (now: number) => Math.floor(now / HOUR_MS) * HOUR_MS - (HOURS - 1) * HOUR_MS;

/** Asks each zone the addresses are in, and gives its answer. Anything Cloudflare refuses or leaves out is an error. */
async function askZones(
  { token, hosts, fetchImpl = fetch }: CdnQuestion,
  query: string,
  /** The filters of the query, for these addresses. */
  variables: (hosts: string[]) => Record<string, unknown>
): Promise<Record<string, Group[] | undefined>[]> {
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

  return Promise.all(
    [...byZone].map(async ([zone, zoneHosts]) => {
      const answer = (await ask('/graphql', { query, variables: { zone, ...variables(zoneHosts) } })) as {
        data?: { viewer?: { zones?: Record<string, Group[]>[] } } | null;
        errors?: { message?: string }[] | null;
      };
      if (answer.errors?.length) throw new Error(`Cloudflare: ${String(answer.errors[0]?.message).slice(0, 200)}`);
      const read = answer.data?.viewer?.zones?.[0];
      if (!read) throw unexpected();
      return read;
    })
  );
}

/** Readers only, not what Cloudflare's own services ask for. */
const servedSince = (hosts: string[], from: number, now: number) => ({
  clientRequestHTTPHost_in: hosts,
  requestSource: 'eyeball',
  datetime_geq: new Date(from).toISOString(),
  datetime_lt: new Date(now).toISOString()
});

const bytesOf = ({ sum }: Group): number => {
  const bytes = sum?.edgeResponseBytes;
  if (typeof bytes !== 'number' || !Number.isFinite(bytes) || bytes < 0) throw unexpected();
  return bytes;
};

/** null when it isn't set up. Anything Cloudflare refuses or leaves out is an error, never a zero. */
export async function readCdnTraffic(question: CdnQuestion): Promise<CdnTraffic | null> {
  const { token, hosts, now = Date.now() } = question;
  if (!token || hosts.length === 0) return null;
  const firstHour = firstHourOf(now);
  const firstDay = Math.floor(now / DAY_MS) * DAY_MS - (DAYS - 1) * DAY_MS;
  const empty = (length: number, first: number, step: number): TrafficPeriod[] =>
    Array.from({ length }, (_, index) => ({ at: new Date(first + index * step).toISOString(), sent: 0, received: 0 }));
  const hours = empty(HOURS, firstHour, HOUR_MS);
  const days = empty(DAYS, firstDay, DAY_MS);
  const addTo = (periods: TrafficPeriod[], first: number, length: number, at: unknown, group: Group) => {
    const period = periods[Math.floor((Date.parse(String(at)) - first) / length)];
    if (!period) throw unexpected();
    period.sent += bytesOf(group);
  };

  const answers = await askZones(question, QUERY, zoneHosts => ({
    hours: servedSince(zoneHosts, firstHour, now),
    days: servedSince(zoneHosts, firstDay, now)
  }));
  for (const read of answers) {
    if (!Array.isArray(read.hours) || !Array.isArray(read.days)) throw unexpected();
    for (const group of read.hours) addTo(hours, firstHour, HOUR_MS, group.dimensions?.datetimeHour, group);
    for (const group of read.days) addTo(days, firstDay, DAY_MS, group.dimensions?.date, group);
  }
  return { hours, days };
}

/** Which files were served in the last 24 hours. Kept apart from the totals, which stand without it. */
export async function readCdnFiles(question: CdnQuestion): Promise<CdnFile[]> {
  const { now = Date.now() } = question;
  const firstHour = firstHourOf(now);
  const files = new Map<string | null, CdnFile>();
  const answers = await askZones(question, FILES_QUERY, zoneHosts => ({
    hours: servedSince(zoneHosts, firstHour, now)
  }));
  for (const read of answers) {
    if (!Array.isArray(read.files)) throw unexpected();
    for (const group of read.files) {
      const hour = Math.floor((Date.parse(String(group.dimensions?.datetimeHour)) - firstHour) / HOUR_MS);
      if (!(hour >= 0 && hour < HOURS)) throw unexpected();
      const sha256 = FILE_NAME.exec(String(group.dimensions?.clientRequestPath))?.[1] ?? null;
      const file = files.get(sha256) ?? { sha256, hours: Array.from({ length: HOURS }, () => 0) };
      file.hours[hour] = (file.hours[hour] as number) + bytesOf(group);
      files.set(sha256, file);
    }
  }
  return [...files.values()];
}

/** Keeps an answer for five minutes, and a failure for one, however many pages are open. */
export function keepingForMinutes<T>(read: () => Promise<T>, now: () => number = () => Date.now()): () => Promise<T> {
  let kept: { until: number; answer: Promise<T> } | null = null;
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
