/** What the provider's Bandwidth and Storage cards show: the totals, their history, and the Pods that use the most. */
import type { Traffic, TrafficDay, TrafficHour } from '../utils/pod-traffic.mts';
import type { Storage } from '../utils/pod-storage.mts';

const TOP_PODS = 5;

export interface PodUsage {
  webId: string;
  name: string;
  bytes: number;
  history: (number | null)[];
}
export interface ProviderUsage {
  /** null when nothing was measured yet, or it couldn't be read. */
  bandwidth: {
    /** `total`, `averagePerHour` and `pods` are about these hours. */
    hours: (TrafficHour | null)[];
    total: number;
    averagePerHour: number;
    pods: PodUsage[];
    days: (TrafficDay | null)[];
  } | null;
  storage:
    | (Pick<Storage, 'measuredAt' | 'used' | 'total' | 'repositories' | 'days'> & {
        pods: PodUsage[];
        /** What the disk holds that belongs to no current Pod. */
        other: number;
      })
    | null;
}

/** `accounts` maps the name in a Pod's address to its WebID; names of no Pod (a page, a deleted account) are left out. */
export async function describeUsage(
  accounts: Map<string, string>,
  traffic: Traffic | null,
  storage: Storage | null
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
    bandwidth = {
      hours,
      total,
      averagePerHour,
      days,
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
    const { measuredAt, used, total, repositories, days, pods } = storage;
    const leaders = top(pods);
    const history = await storage.history(leaders.map(([name]) => name));
    let ofPods = 0;
    for (const [name, bytes] of pods) if (accounts.has(name)) ofPods += bytes;
    disk = {
      measuredAt,
      used,
      total,
      repositories,
      days,
      pods: leaders.map(entry => describe(entry, history.get(entry[0]) as (number | null)[])),
      other: Math.max(0, used - ofPods)
    };
  }
  return { bandwidth, storage: disk };
}
