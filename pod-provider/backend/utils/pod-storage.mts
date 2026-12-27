/**
 * How much room the Pods take on this server's disk, for the provider's Storage card.
 *
 * A Pod's files are its uploads (<uploads>/<username>/...) and its ATProto repository (<repositories>/<vshard>/<did>/,
 * whose pod.json names the Pod). services/pod-storage.service.mts measures them now and then and keeps one reading per
 * day in Redis for a month, so opening the page never walks the disk.
 *
 * Not measured here: posts and profiles, which are in the triplestore on its own disk, and the processed copies of
 * media, which are on the CDN's storage.
 */
import fs from 'node:fs';
import path from 'node:path';
import { providerInvitationRedis } from './provider-invitations.mts';

export const STORAGE_KEY_PREFIX = 'apods:storage:';
export const STORAGE_DAYS = 30;
const DAY_MS = 86_400_000;
const KEEP_SECONDS = 32 * 86_400;
const FIELDS_PER_WRITE = 1000;
const VSHARD = /^[0-9a-f]{2}$/;

interface StorageMulti {
  del: (key: string) => StorageMulti;
  hset: (key: string, ...fieldsAndValues: string[]) => StorageMulti;
  expire: (key: string, seconds: number) => StorageMulti;
  exec: () => Promise<unknown>;
}
export interface StorageRedis {
  multi: () => StorageMulti;
  hgetall: (key: string) => Promise<Record<string, string>>;
  hmget: (key: string, ...fields: string[]) => Promise<(string | null)[]>;
}
type Connect = () => Promise<StorageRedis>;
const sharedRedis: Connect = async () => (await providerInvitationRedis()) as unknown as StorageRedis;

export const storageKey = (at: number): string => `${STORAGE_KEY_PREFIX}${new Date(at).toISOString().slice(0, 10)}`;

/** The name a Pod's address ends with: https://pods.example/alice is alice. */
export function podNameOf(webId: string | undefined): string | null {
  try {
    return new URL(webId as string).pathname.split('/')[1] || null;
  } catch {
    return null;
  }
}

const isMissing = (error: unknown) => (error as NodeJS.ErrnoException)?.code === 'ENOENT';

/** The entries of a folder, or none when it doesn't exist (a Pod deleted meanwhile, or no uploads yet). */
async function entries(dir: string): Promise<fs.Dirent[]> {
  try {
    return await fs.promises.readdir(dir, { withFileTypes: true });
  } catch (error) {
    if (isMissing(error)) return [];
    throw error;
  }
}

/** The size of every file under a folder. Links aren't followed. */
export async function folderSize(dir: string): Promise<number> {
  let bytes = 0;
  const folders = [dir];
  while (folders.length > 0) {
    const folder = folders.pop() as string;
    for (const entry of await entries(folder)) {
      const file = path.join(folder, entry.name);
      if (entry.isDirectory()) folders.push(file);
      else if (entry.isFile()) {
        try {
          bytes += (await fs.promises.lstat(file)).size;
        } catch (error) {
          if (!isMissing(error)) throw error;
        }
      }
    }
  }
  return bytes;
}

/** A folder with its links resolved, or, while it doesn't exist yet, the nearest folder above it: the same disk. */
async function existing(dir: string): Promise<string> {
  try {
    return await fs.promises.realpath(dir);
  } catch (error) {
    const parent = path.dirname(dir);
    if (!isMissing(error) || parent === dir) throw error;
    return existing(parent);
  }
}

export interface StorageReading {
  used: number;
  total: number;
  /** Whether the ATProto repositories are in it; they aren't when other processes hold them. */
  repositories: boolean;
  pods: Map<string, number>;
}

export async function measureStorage({
  uploadsDir,
  repositoriesDir,
  statfs = dir => fs.promises.statfs(dir),
  deviceOf = async dir => (await fs.promises.stat(dir)).dev
}: {
  uploadsDir: string;
  /** null when this process holds no ATProto repositories. */
  repositoriesDir: string | null;
  statfs?: (dir: string) => Promise<{ bsize: number; blocks: number; bfree: number; bavail: number }>;
  /** Which filesystem a folder is on. */
  deviceOf?: (dir: string) => Promise<number>;
}): Promise<StorageReading> {
  const pods = new Map<string, number>();
  const add = (pod: string, bytes: number) => pods.set(pod, (pods.get(pod) ?? 0) + bytes);
  for (const entry of await entries(uploadsDir)) {
    if (entry.isDirectory()) add(entry.name, await folderSize(path.join(uploadsDir, entry.name)));
  }
  for (const shard of repositoriesDir ? await entries(repositoriesDir) : []) {
    if (!shard.isDirectory() || !VSHARD.test(shard.name)) continue;
    const shardDir = path.join(repositoriesDir as string, shard.name);
    for (const repo of await entries(shardDir)) {
      if (!repo.isDirectory()) continue;
      const dir = path.join(shardDir, repo.name);
      let pod: string | null = null;
      try {
        const info = JSON.parse(await fs.promises.readFile(path.join(dir, 'pod.json'), 'utf8')) as {
          canonicalAccountId?: string;
        };
        pod = podNameOf(info.canonicalAccountId);
      } catch {
        // Being created or deleted: it still counts in what the disk holds.
      }
      if (pod) add(pod, await folderSize(dir));
    }
  }
  // The repositories may be on a disk of their own. One that holds both counts once.
  // The uploads folder may be a link to the volume (utils/persistent-uploads.mts).
  const uploads = await existing(uploadsDir);
  const disks = new Map([[await deviceOf(uploads), uploads]]);
  if (repositoriesDir) {
    const device = await deviceOf(repositoriesDir);
    if (!disks.has(device)) disks.set(device, repositoriesDir);
  }
  let used = 0;
  let total = 0;
  for (const dir of disks.values()) {
    const disk = await statfs(dir);
    // As df counts it: the part kept back for the system is neither used nor available.
    const taken = (disk.blocks - disk.bfree) * disk.bsize;
    used += taken;
    total += taken + disk.bavail * disk.bsize;
  }
  return { used, total, repositories: repositoriesDir !== null, pods };
}

/** Keeps a reading as its day's; a later one the same day replaces it. */
export async function saveStorageReading(
  { used, total, repositories, pods }: StorageReading,
  { redis = sharedRedis, now = () => Date.now() }: { redis?: Connect; now?: () => number } = {}
): Promise<void> {
  const at = now();
  const key = storageKey(at);
  const fields = [':used', String(used), ':total', String(total), ':at', new Date(at).toISOString()];
  fields.push(':repositories', String(repositories));
  for (const [pod, bytes] of pods) fields.push(pod, String(bytes));
  const multi = (await redis()).multi();
  multi.del(key);
  for (let start = 0; start < fields.length; start += FIELDS_PER_WRITE * 2) {
    multi.hset(key, ...fields.slice(start, start + FIELDS_PER_WRITE * 2));
  }
  multi.expire(key, KEEP_SECONDS);
  await multi.exec();
}

export interface Storage {
  measuredAt: string;
  used: number;
  total: number;
  repositories: boolean;
  /** Oldest first, one per day; null for a day without a reading. */
  days: ({ at: string; used: number; total: number } | null)[];
  pods: Map<string, number>;
  /** The days of some Pods, as `days`. */
  history: (names: string[]) => Promise<Map<string, (number | null)[]>>;
}

/** The latest reading and the last 30 days; null when there is none. Redis errors are thrown. */
export async function readStorage({
  redis = sharedRedis,
  now = () => Date.now()
}: { redis?: Connect; now?: () => number } = {}): Promise<Storage | null> {
  const client = await redis();
  const today = Math.floor(now() / DAY_MS) * DAY_MS;
  const starts = Array.from({ length: STORAGE_DAYS }, (_, index) => today - (STORAGE_DAYS - 1 - index) * DAY_MS);
  const days = await Promise.all(
    starts.map(async start => {
      const [used, total] = await client.hmget(storageKey(start), ':used', ':total');
      return used && total ? { at: new Date(start).toISOString(), used: Number(used), total: Number(total) } : null;
    })
  );
  // Just after midnight the latest reading is yesterday's.
  const latest = days.reduce((found, day, index) => (day ? index : found), -1);
  if (latest < 0) return null;
  const hash = await client.hgetall(storageKey(starts[latest] as number));
  if (!hash[':used'] || !hash[':total'] || !hash[':at']) return null;
  const pods = new Map(
    Object.entries(hash)
      .filter(([field]) => !field.startsWith(':'))
      .map(([field, value]): [string, number] => [field, Number(value) || 0])
  );
  return {
    measuredAt: hash[':at'],
    used: Number(hash[':used']),
    total: Number(hash[':total']),
    repositories: hash[':repositories'] === 'true',
    days,
    pods,
    async history(names) {
      const rows = new Map(names.map(name => [name, new Array<number | null>(STORAGE_DAYS).fill(null)]));
      if (names.length === 0) return rows;
      await Promise.all(
        starts.map(async (start, index) => {
          if (!days[index]) return;
          const values = await client.hmget(storageKey(start), ...names);
          names.forEach((name, position) => {
            (rows.get(name) as (number | null)[])[index] = Number(values[position]) || 0;
          });
        })
      );
      return rows;
    }
  };
}
