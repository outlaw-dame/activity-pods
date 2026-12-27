/**
 * What the other servers of this deployment hold and move, for the provider's Bandwidth and Storage cards.
 *
 * - The triplestore gives the size of each dataset: a Pod's posts and profile (our Oxigraph, patch 0006).
 * - The media service gives the size of its buckets: the pictures and videos on the CDN, stored once however many Pods
 *   use them, so never per Pod.
 * - The federation server gives what it sent to and received from other servers and apps. It leaves out what it
 *   exchanges with this server, which pod-traffic.mts counts here.
 *
 * null means that the server isn't set up or can't tell (an older version, or Fuseki); a server that should answer and
 * doesn't is an error.
 */
import type { TriplestoreSettings } from './triplestore-config.mts';
import { readRemoteMediaSettings } from './remote-media-links.mts';

export type Fetch = (
  url: string,
  init: { headers: Record<string, string>; signal: AbortSignal }
) => Promise<{ ok: boolean; status: number; json: () => Promise<unknown> }>;

async function read(url: string, authorization: string, timeoutMs: number, fetchImpl: Fetch): Promise<unknown> {
  const response = await fetchImpl(url, { headers: { authorization }, signal: AbortSignal.timeout(timeoutMs) });
  if (response.status === 404 || response.status === 405) return null;
  if (!response.ok) throw new Error(`${new URL(url).pathname} answered ${response.status}`);
  return response.json();
}

const isSize = (value: unknown): value is number => typeof value === 'number' && Number.isFinite(value) && value >= 0;

/** The bytes each dataset takes on the triplestore's disk. */
export async function readDatabaseSizes(
  { url, user, password }: TriplestoreSettings,
  fetchImpl: Fetch = fetch
): Promise<Map<string, number> | null> {
  if (!url) return null;
  const authorization = `Basic ${Buffer.from(`${user}:${password}`).toString('base64')}`;
  // A folder walk over every dataset.
  const answer = (await read(`${url.replace(/\/+$/, '')}/$/sizes`, authorization, 60_000, fetchImpl)) as {
    sizes?: Record<string, unknown>;
  } | null;
  if (!answer?.sizes) return null;
  return new Map(Object.entries(answer.sizes).filter((entry): entry is [string, number] => isSize(entry[1])));
}

/** The bytes in the media buckets. */
export async function readStoredMedia(
  env: NodeJS.ProcessEnv = process.env,
  fetchImpl: Fetch = fetch
): Promise<number | null> {
  const { pipelineOrigin, token } = readRemoteMediaSettings(env);
  if (!pipelineOrigin || !token) return null;
  const answer = (await read(`${pipelineOrigin}/internal/storage-usage`, `Bearer ${token}`, 15_000, fetchImpl)) as {
    usage?: { bytes?: unknown } | null;
  } | null;
  if (!answer) return null;
  // The first listing of a large bucket is still under way.
  if (!isSize(answer.usage?.bytes)) throw new Error('the media service has no reading yet');
  return answer.usage.bytes;
}

export interface TrafficPeriod {
  at: string;
  sent: number;
  received: number;
}
export interface FederationTraffic {
  /** As in pod-traffic.mts: 24 hours and 30 days (UTC), oldest first; null before anything was counted. */
  hours: (TrafficPeriod | null)[];
  days: (TrafficPeriod | null)[];
}

const isPeriods = (value: unknown, length: number): value is (TrafficPeriod | null)[] =>
  Array.isArray(value) &&
  value.length === length &&
  value.every(
    period => period === null || (typeof period?.at === 'string' && isSize(period.sent) && isSize(period.received))
  );

export async function readFederationTraffic({
  baseUrl,
  token,
  fetchImpl = fetch
}: {
  baseUrl: string;
  token: string;
  fetchImpl?: Fetch;
}): Promise<FederationTraffic | null> {
  if (!baseUrl || !token) return null;
  const answer = (await read(`${baseUrl}/internal/admin/traffic`, `Bearer ${token}`, 3_000, fetchImpl)) as {
    traffic?: { hours?: unknown; days?: unknown } | null;
  } | null;
  const traffic = answer?.traffic;
  if (!traffic) return null;
  if (!isPeriods(traffic.hours, 24) || !isPeriods(traffic.days, 30)) throw new Error('unexpected traffic report');
  return { hours: traffic.hours, days: traffic.days };
}
