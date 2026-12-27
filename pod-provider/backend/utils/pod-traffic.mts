/**
 * How much data this server sends and receives, in all and per Pod, for the provider's Bandwidth card.
 *
 * services/api.mts hands every HTTP request to the meter, which reads the bytes that went over its connection (headers
 * included, both ways) once the answer ends. A request counts for a Pod when its path is under that Pod's address and
 * it was answered without an error; every other request (sign-in, the web app, /api, a path that doesn't exist)
 * counts only in the total. Requests that name another host aren't counted: those are this deployment's own servers,
 * health checks, and the small handle lookups on Pods' own domains.
 *
 * Not seen here: open WebSockets, media the CDN serves, and what the federation server sends and receives itself.
 *
 * Counts are added up in memory and written to Redis every 30 seconds, one hash per hour that is kept a little over a
 * day. Each write also adds up the hours of the day (UTC) again and keeps that total for 30 days. A crash loses those seconds at most, and so does a shutdown while Redis doesn't answer: the last write gets half a
 * second (stop). Without Redis the card says it can't be read, and nothing else depends on it.
 */
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Socket } from 'node:net';
import { providerInvitationRedis } from './provider-invitations.mts';

export const TRAFFIC_KEY_PREFIX = 'apods:traffic:';
export const TRAFFIC_SINCE_KEY = 'apods:traffic-since';
export const TRAFFIC_DAY_KEY_PREFIX = 'apods:traffic-day:';
/** The first day with a total: hours were counted before days were kept. */
export const TRAFFIC_FIRST_DAY_KEY = 'apods:traffic-first-day';
export const TRAFFIC_HOURS = 24;
export const TRAFFIC_DAYS = 30;
const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;
/** Longer than a day plus the hours kept in memory, so that a late write still finds every hour of its day. */
const KEEP_SECONDS = 30 * 3600;
const KEEP_DAY_SECONDS = (TRAFFIC_DAYS + 1) * 24 * 3600;
const FLUSH_MS = 30_000;
/** How long a shutdown waits for the last write. The process manager kills the server 1.6 s after asking it to stop. */
const STOP_MS = 500;
/** Pod names kept per hour between two writes; past it, requests count only in the total. */
const MAX_PODS = 10_000;
/** Hours kept in memory while Redis is down. */
const MAX_PENDING_HOURS = 3;
const USERNAME = /^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}$/;

interface TrafficMulti {
  hincrby: (key: string, field: string, by: number) => TrafficMulti;
  expire: (key: string, seconds: number) => TrafficMulti;
  set: (key: string, value: string, mode: 'NX') => TrafficMulti;
  exec: () => Promise<unknown>;
}
export interface TrafficRedis {
  multi: () => TrafficMulti;
  get: (key: string) => Promise<string | null>;
  hgetall: (key: string) => Promise<Record<string, string>>;
  hmget: (key: string, ...fields: string[]) => Promise<(string | null)[]>;
  eval: (script: string, keyCount: number, ...args: (string | number)[]) => Promise<unknown>;
}
type Connect = () => Promise<TrafficRedis>;
const sharedRedis: Connect = async () => (await providerInvitationRedis()) as unknown as TrafficRedis;

/** The Redis key of the hour `at` falls in. */
export const trafficKey = (at: number): string => `${TRAFFIC_KEY_PREFIX}${new Date(at).toISOString().slice(0, 13)}`;

/** The Redis key of the day (UTC) `at` falls in. */
export const trafficDayKey = (at: number): string =>
  `${TRAFFIC_DAY_KEY_PREFIX}${new Date(at).toISOString().slice(0, 10)}`;

/**
 * Adds up a day's hours and keeps the sum as its total, as one step: several servers may do so at the same time. A total
 * never goes down, since a very late write can find hours of its day already gone.
 */
const KEEP_DAY = `
local sent, received = 0, 0
for i = 3, #KEYS do
  local hour = redis.call('HMGET', KEYS[i], ':sent', ':received')
  sent = sent + (tonumber(hour[1] or 0) or 0)
  received = received + (tonumber(hour[2] or 0) or 0)
end
local kept = redis.call('HMGET', KEYS[1], ':sent', ':received')
if sent + received < (tonumber(kept[1] or 0) or 0) + (tonumber(kept[2] or 0) or 0) then return 0 end
redis.call('HSET', KEYS[1], ':sent', string.format('%.0f', sent), ':received', string.format('%.0f', received))
redis.call('EXPIRE', KEYS[1], ARGV[1])
redis.call('SET', KEYS[2], ARGV[2], 'NX')
return 1`;

async function keepDay(client: TrafficRedis, day: string): Promise<void> {
  const start = Date.parse(`${day}T00:00:00Z`);
  const hours = Array.from({ length: 24 }, (_, hour) => trafficKey(start + hour * HOUR_MS));
  const keys = [trafficDayKey(start), TRAFFIC_FIRST_DAY_KEY, ...hours];
  await client.eval(KEEP_DAY, keys.length, ...keys, KEEP_DAY_SECONDS, day);
}

const hostOf = (host: string | undefined): string => (host || '').toLowerCase().replace(/:\d+$/, '');

/** The first segment of the path, when it can be a Pod's name. */
export function podNameInPath(url: string | undefined): string | null {
  const segment = (url || '').split(/[?#]/u)[0]?.split('/')[1] ?? '';
  return USERNAME.test(segment) ? segment : null;
}

/** The bytes a request takes on its connection: its head and declared body, or no limit for a body of unknown size. */
export function requestSize(req: IncomingMessage): number {
  if (req.headers['transfer-encoding']) return Infinity;
  // "GET /alice HTTP/1.1", then "Name: value" for each header and an empty line, each ended by two bytes.
  let head = (req.method || '').length + (req.url || '').length + 14;
  for (const part of req.rawHeaders) head += part.length + 2;
  return head + (Number(req.headers['content-length']) || 0);
}

export interface TrafficMeter {
  track: (req: IncomingMessage, res: ServerResponse) => void;
  flush: () => Promise<void>;
  /** The last write before the server stops; false when it didn't end in time. Never waits longer than that. */
  stop: () => Promise<boolean>;
}

/** Counts the requests to `baseUrl`'s host and its subdomains (a Pod's handle). */
export function createTrafficMeter({
  baseUrl,
  redis = sharedRedis,
  now = () => Date.now(),
  flushMs = FLUSH_MS,
  stopMs = STOP_MS
}: {
  baseUrl: string;
  redis?: Connect;
  now?: () => number;
  flushMs?: number;
  stopMs?: number;
}): TrafficMeter {
  const baseHost = new URL(baseUrl).hostname.toLowerCase();
  // What was already counted on each connection: one carries many requests.
  const counted = new WeakMap<Socket, { read: number; written: number }>();
  let pending = new Map<string, Map<string, number>>();
  let timer: NodeJS.Timeout | null = null;
  let writing: Promise<void> = Promise.resolve();
  /** Days whose hours changed since their total was kept. */
  const unkept = new Set<string>();

  const add = (key: string, field: string, bytes: number, into = pending) => {
    let hour = into.get(key);
    if (!hour) {
      if (into.size >= MAX_PENDING_HOURS) into.delete([...into.keys()].sort()[0] as string);
      hour = new Map();
      into.set(key, hour);
    }
    if (!hour.has(field) && hour.size >= MAX_PODS) return;
    hour.set(field, (hour.get(field) ?? 0) + bytes);
  };

  const write = async () => {
    if (pending.size === 0 && unkept.size === 0) return;
    const batch = pending;
    pending = new Map();
    let client: TrafficRedis;
    try {
      client = await redis();
      const multi = client.multi();
      multi.set(TRAFFIC_SINCE_KEY, new Date(now()).toISOString(), 'NX');
      for (const [key, fields] of batch) {
        for (const [field, bytes] of fields) multi.hincrby(key, field, bytes);
        multi.expire(key, KEEP_SECONDS);
      }
      await multi.exec();
    } catch {
      // Kept for the next write.
      for (const [key, fields] of batch) for (const [field, bytes] of fields) add(key, field, bytes);
      return;
    }
    for (const key of batch.keys()) unkept.add(key.slice(TRAFFIC_KEY_PREFIX.length, -3));
    try {
      for (const day of unkept) {
        await keepDay(client, day);
        unkept.delete(day);
      }
    } catch {
      // The hours are saved; the day is added up again soon, also when no request comes.
      flushLater();
    }
  };
  const flushLater = () => {
    if (timer) return;
    timer = setTimeout(() => void flush(), flushMs);
    timer.unref();
  };
  const flush = (): Promise<void> => {
    if (timer) clearTimeout(timer);
    timer = null;
    writing = writing.then(write);
    return writing;
  };

  const stop = async (): Promise<boolean> => {
    let limit: NodeJS.Timeout | undefined;
    const late = new Promise<false>(resolve => {
      limit = setTimeout(() => resolve(false), stopMs);
    });
    const saved = await Promise.race([flush().then(() => true), late]);
    clearTimeout(limit);
    return saved;
  };

  return {
    flush,
    stop,
    track(req, res) {
      const { socket } = req;
      const host = hostOf(req.headers.host);
      const ours = host === baseHost || host.endsWith(`.${baseHost}`);
      const pod = host === baseHost ? podNameInPath(req.url) : null;
      // Before Node's own handler, which starts writing the next pipelined answer on this connection.
      let written: number | null = null;
      res.prependOnceListener('finish', () => {
        written = socket.bytesWritten;
      });
      res.once('close', () => {
        const before = counted.get(socket) ?? { read: 0, written: 0 };
        written ??= socket.bytesWritten;
        // What is left over is the start of the next request, already on its way.
        const received = Math.min(Math.max(0, socket.bytesRead - before.read), requestSize(req));
        const sent = Math.max(0, written - before.written);
        counted.set(socket, { read: before.read + received, written: before.written + sent });
        if (!ours) return;
        const key = trafficKey(now());
        add(key, ':sent', sent);
        add(key, ':received', received);
        if (pod && res.statusCode < 400) add(key, pod, sent + received);
        flushLater();
      });
    }
  };
}

export interface TrafficHour {
  /** The start of the hour. */
  at: string;
  sent: number;
  received: number;
}
export interface TrafficDay {
  /** The start of the day (UTC). */
  at: string;
  sent: number;
  received: number;
}
export interface Traffic {
  /** Oldest first, one per hour; null for an hour before anything was measured. */
  hours: (TrafficHour | null)[];
  total: number;
  averagePerHour: number;
  /** Bytes per hour of each Pod, oldest first. */
  pods: Map<string, number[]>;
  /** The last 30 days, today included, oldest first; null for a day before totals were kept. */
  days: (TrafficDay | null)[];
}

/** The last 24 hours and 30 days, the current ones included; null when nothing was measured yet. Redis errors are thrown. */
export async function readTraffic({
  redis = sharedRedis,
  now = () => Date.now()
}: { redis?: Connect; now?: () => number } = {}): Promise<Traffic | null> {
  const client = await redis();
  const since = Date.parse((await client.get(TRAFFIC_SINCE_KEY)) ?? '');
  if (!Number.isFinite(since)) return null;
  const at = now();
  const first = Math.floor(at / HOUR_MS) * HOUR_MS - (TRAFFIC_HOURS - 1) * HOUR_MS;
  const starts = Array.from({ length: TRAFFIC_HOURS }, (_, index) => first + index * HOUR_MS);
  const hashes = await Promise.all(starts.map(start => client.hgetall(trafficKey(start))));
  const today = Math.floor(at / DAY_MS) * DAY_MS;
  const firstDay = Date.parse((await client.get(TRAFFIC_FIRST_DAY_KEY)) ?? '');
  const days = await Promise.all(
    Array.from({ length: TRAFFIC_DAYS }, async (_, index): Promise<TrafficDay | null> => {
      const start = today - (TRAFFIC_DAYS - 1 - index) * DAY_MS;
      if (!(start >= firstDay)) return null;
      const [sent, received] = await client.hmget(trafficDayKey(start), ':sent', ':received');
      return { at: new Date(start).toISOString(), sent: Number(sent) || 0, received: Number(received) || 0 };
    })
  );

  const pods = new Map<string, number[]>();
  let total = 0;
  const hours = hashes.map((hash, index): TrafficHour | null => {
    const start = starts[index] as number;
    if (start + HOUR_MS <= since) return null;
    for (const [field, value] of Object.entries(hash)) {
      if (field.startsWith(':')) continue;
      const row = pods.get(field) ?? new Array<number>(TRAFFIC_HOURS).fill(0);
      row[index] = Number(value) || 0;
      pods.set(field, row);
    }
    const sent = Number(hash[':sent']) || 0;
    const received = Number(hash[':received']) || 0;
    total += sent + received;
    return { at: new Date(start).toISOString(), sent, received };
  });
  // Over the time measured, and at least one hour, so the first minutes don't read as a full hour's rate.
  const measuredHours = Math.max(1, (at - Math.max(since, first)) / HOUR_MS);
  return { hours, total, averagePerHour: Math.round(total / measuredHours), pods, days };
}
