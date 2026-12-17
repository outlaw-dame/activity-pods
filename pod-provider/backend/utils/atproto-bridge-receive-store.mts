import crypto from 'node:crypto';

/**
 * State for POST /api/internal/atproto-bridge/receive:
 *
 *  - intents: the sidecar delivers at least once (Kafka), so one canonical intent can arrive several times. The
 *    first delivery claims the intent (SET NX with a short TTL), posts it to the Pod's outbox and then stores the
 *    result; a repeat gets the stored result back, and a repeat that comes while the first is still posting is
 *    told to retry. A failed post releases the claim so that the sidecar's retry posts it.
 *  - aliases: the id the sidecar gave an activity or object it projected, mapped to the id the Pod minted for it,
 *    so that a later Delete, Update or Undo naming the sidecar's id acts on the Pod's resource.
 *
 * Redis (SEMAPPS_REDIS_CACHE_URL) when configured, so every process of the provider shares it; otherwise a
 * bounded in-memory map, which only covers one process.
 */

export interface ReceiveResult {
  activityId: string;
  objectId?: string;
  canonicalIntentId: string;
}

export type ClaimOutcome =
  | { state: 'claimed'; token: string }
  | { state: 'done'; result: ReceiveResult }
  | { state: 'pending' };

/** The ioredis commands the store uses. */
export interface RedisLike {
  set(key: string, value: string, ...args: (string | number)[]): Promise<string | null>;
  get(key: string): Promise<string | null>;
  mget(...keys: string[]): Promise<(string | null)[]>;
  eval(script: string, numKeys: number, ...args: string[]): Promise<unknown>;
}

const RELEASE_SCRIPT =
  "if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) end return 0";

const PREFIX = 'atproto-bridge-receive:v1';

const hash = (value: string) => crypto.createHash('sha256').update(value, 'utf8').digest('hex');

export function intentKey(actorUri: string, canonicalIntentId: string) {
  return `${PREFIX}:intent:${hash(`${actorUri}\n${canonicalIntentId}`)}`;
}

export function aliasKey(sourceId: string) {
  return `${PREFIX}:alias:${hash(sourceId)}`;
}

function parseEntry(raw: string | null): { state?: unknown; token?: unknown; result?: unknown } | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

function isReceiveResult(value: unknown): value is ReceiveResult {
  if (!value || typeof value !== 'object') return false;
  const result = value as Record<string, unknown>;
  return typeof result.activityId === 'string' && typeof result.canonicalIntentId === 'string' &&
    (result.objectId === undefined || typeof result.objectId === 'string');
}

export interface ReceiveStoreOptions {
  claimTtlSec: number;
  resultTtlSec: number;
  aliasTtlSec: number;
  maxMemoryEntries?: number;
}

export class AtprotoBridgeReceiveStore {
  private readonly memory = new Map<string, { value: string; expiresAt: number }>();
  private readonly redis: RedisLike | null;
  private readonly options: ReceiveStoreOptions;

  constructor(redis: RedisLike | null, options: ReceiveStoreOptions) {
    this.redis = redis;
    this.options = options;
  }

  get backend() {
    return this.redis ? 'redis' : 'memory';
  }

  async claim(key: string): Promise<ClaimOutcome> {
    const token = crypto.randomUUID();
    const pending = JSON.stringify({ state: 'pending', token });
    // Two rounds: the entry can expire between a refused SET NX and the GET.
    for (let round = 0; round < 2; round += 1) {
      if (await this.setIfAbsent(key, pending, this.options.claimTtlSec)) return { state: 'claimed', token };
      const entry = parseEntry(await this.read(key));
      if (!entry) continue;
      if (entry.state === 'done' && isReceiveResult(entry.result)) return { state: 'done', result: entry.result };
      return { state: 'pending' };
    }
    return { state: 'pending' };
  }

  async complete(key: string, result: ReceiveResult) {
    await this.write(key, JSON.stringify({ state: 'done', result }), this.options.resultTtlSec);
  }

  /** Releases the claim, only while it is still this claim (it may have expired and been taken by another). */
  async release(key: string, token: string) {
    const pending = JSON.stringify({ state: 'pending', token });
    if (this.redis) {
      await this.redis.eval(RELEASE_SCRIPT, 1, key, pending);
      return;
    }
    if (this.readMemory(key) === pending) this.memory.delete(key);
  }

  async getAliases(sourceIds: string[]): Promise<Map<string, string>> {
    const found = new Map<string, string>();
    const unique = [...new Set(sourceIds)];
    if (unique.length === 0) return found;
    const keys = unique.map(aliasKey);
    const values = this.redis ? await this.redis.mget(...keys) : keys.map(key => this.readMemory(key));
    unique.forEach((sourceId, index) => {
      const value = values[index];
      if (typeof value === 'string' && value.length > 0) found.set(sourceId, value);
    });
    return found;
  }

  async putAliases(aliases: Map<string, string>) {
    for (const [sourceId, storedId] of aliases) {
      if (sourceId === storedId) continue;
      await this.write(aliasKey(sourceId), storedId, this.options.aliasTtlSec);
    }
  }

  private async setIfAbsent(key: string, value: string, ttlSec: number) {
    if (this.redis) return (await this.redis.set(key, value, 'EX', ttlSec, 'NX')) === 'OK';
    if (this.readMemory(key) !== null) return false;
    this.writeMemory(key, value, ttlSec);
    return true;
  }

  private async read(key: string) {
    return this.redis ? this.redis.get(key) : this.readMemory(key);
  }

  private async write(key: string, value: string, ttlSec: number) {
    if (this.redis) await this.redis.set(key, value, 'EX', ttlSec);
    else this.writeMemory(key, value, ttlSec);
  }

  private readMemory(key: string): string | null {
    const entry = this.memory.get(key);
    if (!entry) return null;
    if (entry.expiresAt <= Date.now()) {
      this.memory.delete(key);
      return null;
    }
    return entry.value;
  }

  private writeMemory(key: string, value: string, ttlSec: number) {
    this.memory.delete(key);
    this.memory.set(key, { value, expiresAt: Date.now() + ttlSec * 1000 });
    const max = this.options.maxMemoryEntries ?? 10_000;
    while (this.memory.size > max) {
      const oldest = this.memory.keys().next().value;
      if (oldest === undefined) break;
      this.memory.delete(oldest);
    }
  }
}
