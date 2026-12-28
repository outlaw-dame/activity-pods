/** What the provider's Bandwidth and Storage cards show: the totals, their history, and the Pods that use the most. */
import type { Traffic, TrafficDay, TrafficHour } from '../utils/pod-traffic.mts';
import type { Storage } from '../utils/pod-storage.mts';
import type { CdnUsage } from '../utils/cdn-owners.mts';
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
    /** `total`, `averagePerHour` and `pods` are about these hours. `pods` is this server's part and, with `media`,
     *  each Pod's own media on the CDN. */
    hours: (TrafficHour | null)[];
    total: number;
    averagePerHour: number;
    pods: PodUsage[];
    days: (TrafficDay | null)[];
    /** The parts, in the last 24 hours and 30 days; null for one that couldn't tell. */
    sources: { pods: UsageOfSource; federation: UsageOfSource | null; cdn: UsageOfSource | null };
    /** What the CDN served in these hours that is no current Pod's own; null when it couldn't be told whose it was. */
    media: { remote: number; other: number } | null;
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

/**
 * The CDN's history reaches back to before anything was counted here. Those hours and days stay empty: with one part
 * alone they would read as quiet ones. Matched by time, since its answer is kept for minutes and can be an hour behind.
 */
const within = (periods: Periods, counted: Periods): Periods => {
  const byTime = new Map(periods.map(period => [period?.at, period]));
  return counted.map(period => byTime.get(period?.at) ?? null);
};

/** `accounts` maps the name in a Pod's address to its WebID; names of no Pod (a page, a deleted account) are left out. */
export async function describeUsage(
  accounts: Map<string, string>,
  traffic: Traffic | null,
  storage: Storage | null,
  { federation = null, cdn = null }: { federation?: FederationTraffic | null; cdn?: CdnUsage | null } = {},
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
    let allHours: Periods = federation ? together(hours, federation.hours) : hours;
    let allDays: Periods = federation ? together(days, federation.days) : days;
    const served = cdn && { hours: within(cdn.hours, allHours), days: within(cdn.days, allDays) };
    if (served) {
      allHours = together(allHours, served.hours);
      allDays = together(allDays, served.days);
    }
    const usageOf = (part: { hours: Periods; days: Periods } | null) =>
      part && { day: sumOf(part.hours), month: sumOf(part.days) };
    // Another server may have begun counting later: its average is over its own hours.
    const averageOf = (part: { hours: Periods } | null) => {
      const since = part?.hours.find(hour => hour !== null)?.at;
      return part && since ? Math.round(sumOf(part.hours) / Math.max(1, (now - Date.parse(since)) / HOUR_MS)) : 0;
    };
    const sources = { pods: { day: total, month: sumOf(days) }, federation: usageOf(federation), cdn: usageOf(served) };

    // Each Pod's row: what this server moved for it, and its media on the CDN in the hours that are counted.
    const rows = new Map([...pods].map(([name, row]) => [name, [...row]]));
    let media: { remote: number; other: number } | null = null;
    if (cdn?.files && served) {
      const indexOf = new Map(served.hours.map((hour, index) => [hour?.at, index]));
      let ofPods = 0;
      let remote = 0;
      for (const file of cdn.files) {
        // Several Pods with the same file share it: it is one file on the CDN.
        const owners = file.pods.filter(name => accounts.has(name));
        file.hours.forEach((bytes, hour) => {
          const index = indexOf.get(cdn.hours[hour]?.at);
          if (index === undefined || bytes === 0) return;
          if (owners.length > 0) ofPods += bytes;
          else if (file.remote) remote += bytes;
          for (const name of owners) {
            const row = rows.get(name) ?? hours.map(() => 0);
            row[index] = (row[index] ?? 0) + bytes / owners.length;
            rows.set(name, row);
          }
        });
      }
      media = { remote, other: Math.max(0, sumOf(served.hours) - ofPods - remote) };
    }
    const sums = [...rows].map(([name, row]): [string, number] => [
      name,
      Math.round(row.reduce((sum, bytes) => sum + bytes, 0))
    ]);
    bandwidth = {
      hours: allHours,
      total: total + (sources.federation?.day ?? 0) + (sources.cdn?.day ?? 0),
      averagePerHour: averagePerHour + averageOf(federation) + averageOf(served),
      days: allDays,
      sources,
      media,
      pods: top(sums).map(entry =>
        describe(
          entry,
          (rows.get(entry[0]) as number[]).map((bytes, index) => (allHours[index] ? Math.round(bytes) : null))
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
