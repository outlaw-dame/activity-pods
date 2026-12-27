/** What the provider's Bandwidth and Storage cards show: the totals, their history, and the Pods that use the most. */
import type { Traffic, TrafficDay, TrafficHour } from '../utils/pod-traffic.mts';
import type { Storage } from '../utils/pod-storage.mts';
import type { FederationTraffic, TrafficPeriod } from '../utils/usage-sources.mts';

const TOP_PODS = 5;
const HOUR_MS = 3_600_000;

export interface PodUsage {
  webId: string;
  name: string;
  bytes: number;
  history: (number | null)[];
}
export interface UsageOfSource {
  day: number;
  month: number;
}
export interface ProviderUsage {
  /** null when nothing was measured yet, or it couldn't be read. */
  bandwidth: {
    /** `total`, `averagePerHour` and `pods` are about these hours. Everything but `pods` includes the federation server. */
    hours: (TrafficHour | null)[];
    total: number;
    averagePerHour: number;
    pods: PodUsage[];
    days: (TrafficDay | null)[];
    /** The parts, in the last 24 hours and 30 days; null for a server that couldn't tell. */
    sources: { pods: UsageOfSource; federation: UsageOfSource | null };
  } | null;
  storage:
    | (Pick<Storage, 'measuredAt' | 'used' | 'total' | 'repositories' | 'bytes' | 'sources' | 'days'> & {
        pods: PodUsage[];
        /** What was measured that belongs to no single current Pod: the media, and what deleted Pods left. */
        other: number;
      })
    | null;
}

type Periods = (TrafficPeriod | null)[];
const sumOf = (periods: Periods) =>
  periods.reduce((total, period) => total + (period ? period.sent + period.received : 0), 0);
/** Two histories of the same hours or days; a period is null only when neither has it. */
const together = (left: Periods, right: Periods): Periods =>
  left.map((period, index) => {
    const other = right[index];
    if (!period || !other) return period ?? other ?? null;
    return { at: period.at, sent: period.sent + other.sent, received: period.received + other.received };
  });

/** `accounts` maps the name in a Pod's address to its WebID; names of no Pod (a page, a deleted account) are left out. */
export async function describeUsage(
  accounts: Map<string, string>,
  traffic: Traffic | null,
  storage: Storage | null,
  federation: FederationTraffic | null = null,
  now = Date.now()
): Promise<ProviderUsage> {
  const top = (sizes: Iterable<[string, number]>) =>
    [...sizes]
      .filter(([name, bytes]) => bytes > 0 && accounts.has(name))
      .sort(([a, left], [b, right]) => right - left || a.localeCompare(b))
      .slice(0, TOP_PODS);
  const describe = ([name, bytes]: [string, number], history: (number | null)[]): PodUsage => ({
    webId: accounts.get(name) as string,
    name,
    bytes,
    history
  });

  let bandwidth: ProviderUsage['bandwidth'] = null;
  if (traffic) {
    const { hours, total, averagePerHour, pods, days } = traffic;
    const sums = [...pods].map(([name, row]): [string, number] => [name, row.reduce((sum, bytes) => sum + bytes, 0)]);
    const outside = federation && { day: sumOf(federation.hours), month: sumOf(federation.days) };
    // The federation server may have begun counting later: its average is over its own hours.
    const since = federation?.hours.find(hour => hour !== null)?.at;
    const outsideHours = since ? Math.max(1, (now - Date.parse(since)) / HOUR_MS) : 1;
    bandwidth = {
      hours: federation ? together(hours, federation.hours) : hours,
      total: total + (outside?.day ?? 0),
      averagePerHour: averagePerHour + Math.round((outside?.day ?? 0) / outsideHours),
      days: federation ? together(days, federation.days) : days,
      sources: { pods: { day: total, month: sumOf(days) }, federation: outside },
      pods: top(sums).map(entry =>
        describe(
          entry,
          (pods.get(entry[0]) as number[]).map((bytes, index) => (hours[index] ? bytes : null))
        )
      )
    };
  }

  let disk: ProviderUsage['storage'] = null;
  if (storage) {
    const { measuredAt, used, total, repositories, bytes, sources, days, pods } = storage;
    const leaders = top(pods);
    const history = await storage.history(leaders.map(([name]) => name));
    let ofPods = 0;
    for (const [name, size] of pods) if (accounts.has(name)) ofPods += size;
    disk = {
      measuredAt,
      used,
      total,
      repositories,
      bytes,
      sources,
      days,
      pods: leaders.map(entry => describe(entry, history.get(entry[0]) as (number | null)[])),
      other: Math.max(0, bytes - ofPods)
    };
  }
  return { bandwidth, storage: disk };
}
