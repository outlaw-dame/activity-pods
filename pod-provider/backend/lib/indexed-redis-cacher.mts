/**
 * Moleculer Redis cacher whose prefix cleans do not scan the whole keyspace.
 *
 * SemApps invalidates its LDP cache with cacher.clean('<action>:<uri>**') several times per
 * write (ldp.resource.get / getTypes / ldp.container.get ...). Moleculer's RedisCacher turns
 * every clean into SCAN MATCH over the entire cache database, so each clean costs O(all cached
 * keys). Local ActivityPub delivery runs about five of them per recipient; in the local fan-out
 * CPU profile, ioredis ScanStream writes were the single largest CPU cost, and in production the
 * cost grows with the size of the cache, not with the work done.
 *
 * This cacher keeps, per action, a sorted set (all scores 0, so Redis orders members
 * lexicographically) of the key suffixes after '<action>:'. A clean of '<action>:<prefix>**'
 * becomes ZRANGEBYLEX over exactly the members that start with <prefix>, i.e. the same keys the
 * SCAN glob would match, then DEL + ZREM. Cost is O(log n + matches).
 *
 * Semantics kept identical to RedisCacher:
 * - set and an indexed clean each run as one Lua script, so a set either completes before a
 *   clean (and is deleted by it) or after it (and is found by the next clean); the index can
 *   never miss a key that exists.
 * - patterns that are not exactly '<action>:<literal prefix>**' (globs elsewhere, '?', '[',
 *   or a whole-cache clean) fall back to the upstream SCAN clean.
 * - get, TTLs, serialization and locking are inherited unchanged.
 * Index members of keys that expire by TTL are pruned by a periodic, bounded sweep driven by a
 * second sorted set scored by expiry time.
 *
 * Rollout and mixed fleets: this cacher uses its own key prefix (INDEXED_PREFIX_SUFFIX), so it only
 * ever holds keys written through the index, and it flushes that namespace atomically at startup.
 * Brokers advertise their cache kind in node metadata (CACHE_METADATA_KEY). While any available
 * node is not known to use the indexed cache (an older version during a rolling deploy, or a node
 * with the kill switch set), that node's writes only invalidate its own SCAN-cleaned namespace, so
 * this cacher serves no hits and stores nothing until the node is gone, then flushes its namespace
 * once and resumes. Correctness never depends on every node switching at once; the cost of a mixed
 * fleet is a cold cache on the new nodes for the length of the rollout.
 *
 * The legacy namespace (legacyPrefix, the upstream 'action-' keys) is kept consistent too:
 * - while a legacy node is present, every clean on an indexed node is also applied, by SCAN, to the
 *   legacy namespace, so writes handled by new nodes invalidate what old nodes cache;
 * - at startup and whenever the last legacy node leaves, the legacy namespace is emptied as well, so a
 *   later rollback (kill switch or an older release) never reads entries nobody invalidated;
 * - a node stays "legacy" until it disconnects: Moleculer announces an empty service list when a
 *   broker starts stopping, while it may still be finishing writes.
 * With the kill switch set, the same class runs in 'scan' mode: upstream SCAN cleans on the legacy
 * namespace, but no hits or stores for a short grace period after start (so indexed nodes notice it
 * and start cleaning the legacy namespace), then one flush of that namespace before caching resumes.
 *
 * If a flush fails (Redis unreachable), the cacher serves no hits and stores nothing until a retried
 * flush succeeds. Not supported on Redis Cluster (scripts touch keys in several hash slots).
 *
 * Read guard (indexed mode, default on; readGuard: false turns it off): cache-aside has a race that the
 * index alone cannot close. A cache miss reads the store, a write lands and its clean runs, and only then
 * does the slow read store what it read: the old copy, kept for the whole TTL. SemApps cleans on
 * asynchronous ldp.resource.* events, so the window is real: a new account's WebID document was cached as
 * its creation-time copy (no storage, inbox or type index) and sign-up never completed. With the guard,
 * every clean first replaces a generation token (one per action and URI, one per action, one for the
 * namespace), a cache miss reads the tokens before it calls the handler, and the set is one script that
 * stores nothing if any token moved. The clean by URI (cacher.cleanByUri, which SemApps' ldp.cache uses)
 * is one script too, so a set lands either before the clean (and is deleted by it) or after it (and is
 * refused). Cache actions with a lock keep Moleculer's own path (SemApps declares none).
 */

import { randomUUID } from 'node:crypto';
import moleculer from 'moleculer';
import type { LoggerInstance, RedisCacherOptions, Serializer, ServiceBroker } from 'moleculer';

export interface IndexedRedisCacherOptions extends RedisCacherOptions {
  mode?: unknown;
  indexSweepIntervalMs?: unknown;
  flushOnStart?: unknown;
  mixedFleetCheck?: unknown;
  legacyPrefix?: unknown;
  scanModeGraceMs?: unknown;
  readGuard?: unknown;
}
export interface IndexablePattern {
  action: string;
  prefix: string;
}
/** A node as the registry lists it, as far as the mixed-fleet check reads it. */
interface RegistryNode {
  id: string;
  metadata?: Record<string, unknown> | null;
  services?: unknown;
}
/** The parts of the broker the cacher reads (ServiceRegistry.getNodeList is not in moleculer's types). */
interface CacherBroker {
  nodeID: string;
  registry?: {
    getNodeList(opts: { onlyAvailable: boolean; withServices: boolean }): RegistryNode[];
  } | null;
}
type RedisKey = string | Buffer;
/** The ioredis client, with the commands that init() defines. */
interface IndexedRedisClient {
  defineCommand(name: string, definition: { numberOfKeys: number; lua: string }): void;
  scan(cursor: string, ...args: (string | number)[]): Promise<[string, string[]]>;
  del(...keys: string[]): Promise<number>;
  apdmIndexedSet(...args: RedisKey[]): Promise<unknown>;
  apdmIndexedClean(...args: RedisKey[]): Promise<unknown>;
  apdmIndexedDeleteMembers(...args: string[]): Promise<unknown>;
  apdmIndexedSweep(...args: string[]): Promise<unknown>;
  apdmGuardedSet(...args: RedisKey[]): Promise<unknown>;
  apdmCleanUri(...args: RedisKey[]): Promise<unknown>;
  set(key: string, value: string): Promise<unknown>;
  mget(...keys: string[]): Promise<(string | null)[]>;
}
/** The parts of an action and its context that the guarded cacher middleware reads. */
interface CachedActionDef {
  name: string;
  cache?: unknown;
}
interface CacheOptions {
  enabled?: unknown;
  keys?: string[];
  keygen?: unknown;
  ttl?: number;
  lock?: unknown;
}
interface CacherContext {
  params: unknown;
  meta: Record<string, unknown>;
  service?: unknown;
  cachedResult?: boolean;
}
type ActionHandler = (ctx: CacherContext) => Promise<unknown>;
interface CacherMiddlewareShape {
  name?: string;
  localAction(handler: ActionHandler, action: CachedActionDef): ActionHandler;
}

const RedisCacher = moleculer.Cachers.Redis;
const INDEX_TAG = '__lexidx__';
const EXPIRY_TAG = '__expidx__';
const GEN_TAG = '__gen__';
// Per-URI generation tokens only need to outlive any read in flight.
const URI_GEN_TTL_SECONDS = 24 * 60 * 60;
// The per-URI key set that @semapps/webacl's CacherMiddleware keeps: cacher prefix + this + '<action>:<uri>'.
const WEBACL_INDEX_PREFIX = 'index:';
const DELETE_BATCH = 500;
const CLEAN_CHUNK = 1000;
const MAX_CHUNK_ROUNDS = 10000;
const DEFAULT_SWEEP_INTERVAL_MS = 10 * 60 * 1000;
const SWEEP_BATCH = 1000;
const MAX_SWEEP_ROUNDS = 100;
const FLUSH_RETRY_MS = 5000;
const DEFAULT_SCAN_MODE_GRACE_MS = 15000;
export const CACHE_METADATA_KEY = 'apdmActionCache';
const LEGACY_CHECK_INTERVAL_MS = 1000;
// The indexed cacher must use its own key prefix (see moleculer.config.js): legacy nodes never
// read or write it, so it only ever holds keys written through the index.
export const INDEXED_PREFIX_SUFFIX = '-ix1';
export const INDEXED_CACHE_KIND = 'indexed-v1';
// Kinds that never write keys this cacher would need to clean by SCAN.
const COMPATIBLE_CACHE_KINDS: ReadonlySet<unknown> = new Set([INDEXED_CACHE_KIND, 'none']);

// KEYS[1]=cache key, KEYS[2]=lex index, KEYS[3]=expiry index
// ARGV[1]=member, ARGV[2]=value, ARGV[3]=ttl seconds ('0' = none)
// The expiry score comes from the Redis clock, the same clock that expires the key, so a sweep on any
// node never drops the member of a key that is still alive.
const SET_SCRIPT = `
local ttl = tonumber(ARGV[3])
local score = '+inf'
if ttl > 0 then
  local t = redis.call('TIME')
  score = tostring(tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000) + ttl * 1000)
end
redis.call('ZADD', KEYS[2], 0, ARGV[1])
redis.call('ZADD', KEYS[3], score, ARGV[1])
if ttl > 0 then
  return redis.call('SET', KEYS[1], ARGV[2], 'EX', ARGV[3])
end
return redis.call('SET', KEYS[1], ARGV[2])
`;

// KEYS[1]=lex index, KEYS[2]=expiry index
// ARGV[1]=min ('[prefix'), ARGV[2]=max ('[prefix\\xff'), ARGV[3]=cache key prefix incl. action and ':',
// ARGV[4]=chunk size. Deletes at most one chunk per call so a large clean never blocks Redis for long;
// the caller repeats until a call returns less than a full chunk.
const CLEAN_SCRIPT = `
local members = redis.call('ZRANGEBYLEX', KEYS[1], ARGV[1], ARGV[2], 'LIMIT', 0, tonumber(ARGV[4]))
local batch = ${DELETE_BATCH}
for i = 1, #members, batch do
  local keys = {}
  local last = math.min(i + batch - 1, #members)
  for j = i, last do keys[#keys + 1] = ARGV[3] .. members[j] end
  redis.call('DEL', unpack(keys))
  redis.call('ZREM', KEYS[1], unpack(members, i, last))
  redis.call('ZREM', KEYS[2], unpack(members, i, last))
end
return #members
`;

// KEYS[1]=lex index, KEYS[2]=expiry index; ARGV[1]=cache key prefix incl. action and ':', ARGV[2..]=members.
// Deletes the given keys and their index members in one step (used after a SCAN-matched clean, so the
// index never keeps members of deleted keys and never loses the member of a key that exists).
const DELETE_MEMBERS_SCRIPT = `
for i = 2, #ARGV do redis.call('DEL', ARGV[1] .. ARGV[i]) end
redis.call('ZREM', KEYS[1], unpack(ARGV, 2))
redis.call('ZREM', KEYS[2], unpack(ARGV, 2))
return #ARGV - 1
`;

// KEYS[1]=lex index, KEYS[2]=expiry index; ARGV[1]=now ms ('' = Redis clock), ARGV[2]=batch size.
// Atomic, so a member re-set (new expiry score) between read and removal cannot be dropped.
// The SET_SCRIPT, guarded: stores nothing (returns 0) unless every generation token still has the value
// read before the handler ran ('' = no token). Also adds the key to webacl's per-URI key set, so a node
// that cleans through webacl's cleanByUri (read guard off) still finds it.
// KEYS[1]=cache key, KEYS[2]=lex index, KEYS[3]=expiry index, KEYS[4..6]=generation keys,
// KEYS[7]=webacl key set ('' = none). ARGV[1]=member, ARGV[2]=value, ARGV[3]=ttl seconds ('0' = none),
// ARGV[4..6]=expected tokens, ARGV[7]=key without the cacher prefix (webacl set member).
const GUARDED_SET_SCRIPT = `
for i = 4, 6 do
  if (redis.call('GET', KEYS[i]) or '') ~= ARGV[i] then return 0 end
end
local ttl = tonumber(ARGV[3])
local score = '+inf'
if ttl > 0 then
  local t = redis.call('TIME')
  score = tostring(tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000) + ttl * 1000)
end
redis.call('ZADD', KEYS[2], 0, ARGV[1])
redis.call('ZADD', KEYS[3], score, ARGV[1])
if ttl > 0 then
  redis.call('SET', KEYS[1], ARGV[2], 'EX', ARGV[3])
else
  redis.call('SET', KEYS[1], ARGV[2])
end
if KEYS[7] ~= '' then
  redis.call('SADD', KEYS[7], ARGV[7])
  if ttl > 0 and redis.call('TTL', KEYS[7]) < ttl then redis.call('EXPIRE', KEYS[7], ttl) end
end
return 1
`;

// Clean by URI, first round: replace the URI's generation token, delete '<action>:<uri>', every key in
// webacl's key set for the URI and the set itself, then up to one chunk of '<action>:<uri>|...'.
// KEYS[1]=lex index, KEYS[2]=expiry index, KEYS[3]=URI generation key, KEYS[4]=webacl key set.
// ARGV[1]=exact member (the URI), ARGV[2]=min, ARGV[3]=max, ARGV[4]=cache key prefix incl. action and ':',
// ARGV[5]=new token, ARGV[6]=token ttl seconds, ARGV[7]=chunk size, ARGV[8]=cacher prefix,
// ARGV[9]=action and ':' (turns a webacl set member into an index member).
// Returns the number of range members deleted, so the caller knows whether a full chunk was hit.
const CLEAN_URI_SCRIPT = `
redis.call('SET', KEYS[3], ARGV[5], 'EX', ARGV[6])
redis.call('DEL', ARGV[4] .. ARGV[1])
redis.call('ZREM', KEYS[1], ARGV[1])
redis.call('ZREM', KEYS[2], ARGV[1])
local listed = redis.call('SMEMBERS', KEYS[4])
local plen = string.len(ARGV[9])
for _, key in ipairs(listed) do
  redis.call('DEL', ARGV[8] .. key)
  if string.sub(key, 1, plen) == ARGV[9] then
    local member = string.sub(key, plen + 1)
    redis.call('ZREM', KEYS[1], member)
    redis.call('ZREM', KEYS[2], member)
  end
end
redis.call('DEL', KEYS[4])
local members = redis.call('ZRANGEBYLEX', KEYS[1], ARGV[2], ARGV[3], 'LIMIT', 0, tonumber(ARGV[7]))
local batch = ${DELETE_BATCH}
for i = 1, #members, batch do
  local keys = {}
  local last = math.min(i + batch - 1, #members)
  for j = i, last do keys[#keys + 1] = ARGV[4] .. members[j] end
  redis.call('DEL', unpack(keys))
  redis.call('ZREM', KEYS[1], unpack(members, i, last))
  redis.call('ZREM', KEYS[2], unpack(members, i, last))
end
return #members
`;

const SWEEP_SCRIPT = `
local now = ARGV[1]
if now == '' then
  local t = redis.call('TIME')
  now = tostring(tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000))
end
local expired = redis.call('ZRANGEBYSCORE', KEYS[2], '-inf', now, 'LIMIT', 0, tonumber(ARGV[2]))
if #expired > 0 then
  redis.call('ZREM', KEYS[1], unpack(expired))
  redis.call('ZREM', KEYS[2], unpack(expired))
end
return #expired
`;

// Prefix pattern accepted by the indexed path: '<action>:<literal>**', with no other glob syntax.
const INDEXABLE_PATTERN = /^([^:*?[\]\\]+):([^*?[\]\\]*)\*\*$/u;

export function parseIndexablePattern(pattern: unknown): IndexablePattern | null {
  if (typeof pattern !== 'string') return null;
  const match = INDEXABLE_PATTERN.exec(pattern);
  return match ? { action: match[1]!, prefix: match[2]! } : null;
}

export function splitKey(key: unknown): { action: string; member: string } | null {
  if (typeof key !== 'string') return null;
  const index = key.indexOf(':');
  if (index <= 0) return null;
  const action = key.slice(0, index);
  if (/[*?[\]\\]/u.test(action)) return null;
  return { action, member: key.slice(index + 1) };
}

/**
 * Only a node that hosts services can write to or clean an action cache: the cacher middleware
 * runs on the node that serves the action. A client-only broker (a CLI, a measurement script, a
 * REPL) that joins the transporter hosts nothing but the internal $node service, so it never
 * counts as a legacy cache writer. When the service list is unknown, assume it hosts services.
 */
function hostsServices(node: RegistryNode): boolean {
  if (!Array.isArray(node.services)) return true;
  return node.services.some(
    (service: { name?: unknown } | null | undefined) =>
      !(service && typeof service.name === 'string' && service.name.startsWith('$'))
  );
}

function isIndexKey(prefix: string, key: string): boolean {
  return (
    key.startsWith(`${prefix}${INDEX_TAG}:`) ||
    key.startsWith(`${prefix}${EXPIRY_TAG}:`) ||
    key === `${prefix}${GEN_TAG}` ||
    key.startsWith(`${prefix}${GEN_TAG}:`)
  );
}

/** The URI a cache key is about, as webacl indexes it: the first key param, if it is an http(s) URI. */
export function keyUri(member: string): string | null {
  const first = member.split('|')[0] ?? '';
  return first.startsWith('http://') || first.startsWith('https://') ? first : null;
}

/** The action a clean pattern targets, or null when the pattern may span actions. */
export function patternAction(pattern: unknown): string | null {
  if (typeof pattern !== 'string') return null;
  const index = pattern.indexOf(':');
  if (index <= 0) return null;
  const action = pattern.slice(0, index);
  return /[*?[\]\\]/u.test(action) ? null : action;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export class IndexedRedisCacher extends RedisCacher {
  // Declared only: the base classes and the constructor set them, in the same order as before.
  declare opts: IndexedRedisCacherOptions;
  declare broker: CacherBroker | undefined;
  declare logger: LoggerInstance;
  declare serializer: Serializer;
  declare client: IndexedRedisClient;
  declare prefix: string;
  declare ready: Promise<unknown>;
  declare mode: 'scan' | 'indexed';
  declare readGuard: boolean;
  declare connected: boolean | undefined;
  declare cleanByUri: ((action: string, uri: string) => Promise<void>) | undefined;
  declare indexedActions: Set<string>;
  declare sweepIntervalMs: number;
  declare flushOnStart: boolean;
  declare mixedFleetCheck: boolean;
  declare legacyPrefix: string | null;
  declare scanModeGraceMs: number;
  declare legacyWriterSeen: boolean;
  declare legacyNodeIds: Set<string>;
  declare legacyCheckedAt: number;
  declare legacyCached: boolean;
  declare flushFailed: boolean;
  declare flushRetryAt: number;
  declare scanReady: boolean;
  declare sweepHandle: ReturnType<typeof setInterval> | null;

  constructor(opts?: IndexedRedisCacherOptions) {
    super(opts);
    this.mode = this.opts.mode === 'scan' ? 'scan' : 'indexed';
    this.readGuard = this.mode === 'indexed' && this.opts.readGuard !== false;
    this.indexedActions = new Set();
    this.sweepIntervalMs =
      Number.isInteger(this.opts.indexSweepIntervalMs) && (this.opts.indexSweepIntervalMs as number) > 0
        ? (this.opts.indexSweepIntervalMs as number)
        : DEFAULT_SWEEP_INTERVAL_MS;
    this.flushOnStart = this.opts.flushOnStart !== false;
    this.mixedFleetCheck = this.opts.mixedFleetCheck !== false;
    // The upstream cacher's namespace ('<legacyPrefix>-'), written by older nodes and kill-switch nodes.
    this.legacyPrefix =
      typeof this.opts.legacyPrefix === 'string' && this.opts.legacyPrefix ? `${this.opts.legacyPrefix}-` : null;
    this.scanModeGraceMs =
      Number.isInteger(this.opts.scanModeGraceMs) && (this.opts.scanModeGraceMs as number) >= 0
        ? (this.opts.scanModeGraceMs as number)
        : DEFAULT_SCAN_MODE_GRACE_MS;
    this.legacyWriterSeen = false;
    this.legacyNodeIds = new Set();
    this.legacyCheckedAt = 0;
    this.legacyCached = false;
    this.flushFailed = false;
    this.flushRetryAt = 0;
    this.scanReady = this.mode === 'indexed';
    this.sweepHandle = null;
  }

  /**
   * True while any other node that hosts services is not known to use only the indexed cache (or no
   * cache). Nodes from older versions advertise no cache kind and count as legacy. A legacy node stays
   * legacy until it is no longer available (disconnected), even after it announces an empty service
   * list on its way down. Memoized for 1 s.
   */
  hasLegacyCacheWriter(): boolean {
    if (!this.mixedFleetCheck || !this.broker || !this.broker.registry) return false;
    const now = Date.now();
    if (now - this.legacyCheckedAt < LEGACY_CHECK_INTERVAL_MS) return this.legacyCached;
    let legacy: boolean;
    try {
      const nodes = this.broker.registry
        .getNodeList({ onlyAvailable: true, withServices: true })
        .filter(node => node.id !== this.broker!.nodeID);
      const available = new Set(nodes.map(node => node.id));
      for (const node of nodes) {
        if (!COMPATIBLE_CACHE_KINDS.has(node.metadata && node.metadata[CACHE_METADATA_KEY]) && hostsServices(node)) {
          this.legacyNodeIds.add(node.id);
        }
      }
      for (const id of this.legacyNodeIds) if (!available.has(id)) this.legacyNodeIds.delete(id);
      legacy = this.legacyNodeIds.size > 0;
    } catch (error) {
      this.logger.warn('Indexed cacher could not read the node list; treating the fleet as mixed', error);
      legacy = true;
    }
    this.legacyCheckedAt = now;
    this.legacyCached = legacy;
    return legacy;
  }

  /**
   * True while this cacher must serve no hits and store nothing: a legacy node is present, or the last
   * flush failed (retried at most every FLUSH_RETRY_MS). When the last legacy node is gone, entries
   * cached before it appeared may be stale, so both namespaces are flushed once before caching resumes.
   */
  async legacyMode(): Promise<boolean> {
    // Scan mode never waits: it serves nothing until its grace period and startup flush are over.
    if (this.mode === 'scan') return !this.scanReady;
    await this.ready;
    const legacy = this.hasLegacyCacheWriter();
    if (legacy && !this.legacyWriterSeen) {
      this.legacyWriterSeen = true;
      this.logger.info('Indexed cacher: a node without the indexed cache is present; caching paused');
    } else if (!legacy && this.legacyWriterSeen) {
      this.legacyWriterSeen = false;
      this.logger.info('Indexed cacher: no legacy cache node left; flushing the cache namespaces once');
      this.ready = this.ready.then(() => this.flushNamespace());
    } else if (this.flushFailed && Date.now() >= this.flushRetryAt) {
      this.ready = this.ready.then(() => this.flushNamespace());
    }
    await this.ready;
    return legacy || this.flushFailed;
  }

  override init(broker: ServiceBroker): void {
    super.init(broker);
    this.client.defineCommand('apdmIndexedSet', { numberOfKeys: 3, lua: SET_SCRIPT });
    this.client.defineCommand('apdmIndexedClean', { numberOfKeys: 2, lua: CLEAN_SCRIPT });
    this.client.defineCommand('apdmIndexedDeleteMembers', { numberOfKeys: 2, lua: DELETE_MEMBERS_SCRIPT });
    this.client.defineCommand('apdmIndexedSweep', { numberOfKeys: 2, lua: SWEEP_SCRIPT });
    this.client.defineCommand('apdmGuardedSet', { numberOfKeys: 7, lua: GUARDED_SET_SCRIPT });
    this.client.defineCommand('apdmCleanUri', { numberOfKeys: 4, lua: CLEAN_URI_SCRIPT });
    if (this.mode === 'scan') {
      // Kill switch: upstream SCAN cleans on the legacy namespace. Serve nothing for a grace period, so
      // indexed nodes see this node and start cleaning that namespace too, then flush it once.
      this.scanReady = false;
      this.ready = this.flushOnStart
        ? new Promise<void>(resolve => {
            const timer = setTimeout(resolve, this.scanModeGraceMs);
            if (typeof timer.unref === 'function') timer.unref();
          })
            .then(() => this.flushPrefix(this.prefix))
            .then(() => {
              this.scanReady = true;
            })
            .catch(error => {
              // Never serve entries nobody invalidated: stay without a cache until the process restarts.
              this.logger.warn('Scan-mode cacher startup flush failed; caching stays off', error);
            })
        : Promise.resolve().then(() => {
            this.scanReady = true;
          });
      return;
    }
    // Entries left from before this start may be stale (for example after running with the kill
    // switch on), so start from empty namespaces.
    this.ready = this.flushOnStart ? this.flushNamespace() : Promise.resolve();
    this.sweepHandle = setInterval(() => {
      this.sweepExpired().catch(error => this.logger.warn('Indexed cacher sweep failed', error));
    }, this.sweepIntervalMs);
    if (typeof this.sweepHandle.unref === 'function') this.sweepHandle.unref();
  }

  override close(): Promise<unknown> {
    if (this.sweepHandle) clearInterval(this.sweepHandle);
    this.sweepHandle = null;
    return super.close();
  }

  indexKeys(action: string): [string, string] {
    return [`${this.prefix}${INDEX_TAG}:${action}`, `${this.prefix}${EXPIRY_TAG}:${action}`];
  }

  async scanKeys(pattern: string): Promise<string[]> {
    const keys: string[] = [];
    let cursor = '0';
    do {
      const [next, batch] = await this.client.scan(cursor, 'MATCH', pattern, 'COUNT', 1000);
      cursor = next;
      keys.push(...batch);
    } while (cursor !== '0');
    return keys;
  }

  /** Deletes every key under `prefix` except this cacher's own indexed namespace and index sets. */
  async flushPrefix(prefix: string): Promise<void> {
    // Never touch an indexed namespace here: its keys are only removed together with their index members.
    const indexed = this.mode === 'indexed' ? this.prefix : `${this.opts.prefix}${INDEXED_PREFIX_SUFFIX}-`;
    const keys = (await this.scanKeys(`${prefix}*`)).filter(
      key => !key.startsWith(indexed) && !isIndexKey(prefix, key)
    );
    for (let i = 0; i < keys.length; i += DELETE_BATCH) await this.client.del(...keys.slice(i, i + DELETE_BATCH));
  }

  /**
   * Empties this cacher's namespace without racing concurrent sets from other nodes: every indexed
   * action is cleaned by the same atomic script as an ordinary clean, then any data key that was
   * never indexed is deleted. Index sets themselves are never deleted by SCAN, so a key set while
   * the flush runs is either removed with its index entry or stays fully indexed. The legacy
   * namespace, if configured, is emptied too.
   */
  async flushNamespace(): Promise<void> {
    try {
      // Refuse every set whose read started before this flush.
      if (this.readGuard) await this.client.set(this.nsGenKey(), randomUUID());
      const indexPrefix = `${this.prefix}${INDEX_TAG}:`;
      for (const lexIndex of await this.scanKeys(`${indexPrefix}*`)) {
        const action = lexIndex.slice(indexPrefix.length);
        this.indexedActions.add(action);
        await this.cleanChunked(action, '-', '+');
      }
      const stray = (await this.scanKeys(`${this.prefix}*`)).filter(key => !isIndexKey(this.prefix, key));
      for (let i = 0; i < stray.length; i += DELETE_BATCH) await this.client.del(...stray.slice(i, i + DELETE_BATCH));
      if (this.legacyPrefix) await this.flushPrefix(this.legacyPrefix);
      this.flushFailed = false;
    } catch (error) {
      this.logger.warn(
        'Indexed cacher flush failed; serving and storing nothing until a retried flush succeeds',
        error
      );
      this.flushFailed = true;
      this.flushRetryAt = Date.now() + FLUSH_RETRY_MS;
    }
  }

  override async get(key: string): Promise<null | Record<string, unknown>> {
    if (await this.legacyMode()) return null;
    return super.get(key);
  }

  override async getWithTTL(key: string): Promise<null | Record<string, unknown>> {
    if (await this.legacyMode()) return { data: null, ttl: null };
    return super.getWithTTL(key);
  }

  override async set(key: string, data: unknown, ttl?: number): Promise<unknown> {
    if (await this.legacyMode()) return undefined;
    if (this.mode === 'scan') return super.set(key, data, ttl);
    const parts = splitKey(key);
    if (!parts) return super.set(key, data, ttl);
    const effectiveTtl = ttl == null ? this.opts.ttl : ttl;
    const ttlSeconds = effectiveTtl ? Math.max(1, Math.ceil(Number(effectiveTtl))) : 0;
    const [lexIndex, expiryIndex] = this.indexKeys(parts.action);
    this.indexedActions.add(parts.action);
    return this.client.apdmIndexedSet(
      this.prefix + key,
      lexIndex,
      expiryIndex,
      parts.member,
      this.serializer.serialize(data as Record<string, unknown>),
      String(ttlSeconds)
    );
  }

  override async clean(match: string | string[] = '*'): Promise<void> {
    const patterns = Array.isArray(match) ? match : [match];
    if (this.mode === 'scan') {
      for (const pattern of patterns) await super.clean(pattern);
      return;
    }
    const legacy = await this.legacyMode();
    if (this.readGuard) await this.bumpForPatterns(patterns);
    for (const pattern of patterns) {
      if (pattern === '*' || pattern === '**') {
        // A whole-cache clean: the atomic flush, never a SCAN that could delete index sets.
        await this.flushNamespace();
        continue;
      }
      const parsed = parseIndexablePattern(pattern);
      if (parsed) await this.indexedClean(parsed);
      else await this.scanClean(pattern);
      // While older or kill-switch nodes are present, their namespace must see the same invalidation.
      if (legacy && this.legacyPrefix) await this.scanCleanPrefix(this.legacyPrefix, pattern);
    }
  }

  async cleanChunked(action: string, min: RedisKey, max: RedisKey): Promise<void> {
    const [lexIndex, expiryIndex] = this.indexKeys(action);
    for (let round = 0; round < MAX_CHUNK_ROUNDS; round += 1) {
      const deleted = Number(
        await this.client.apdmIndexedClean(
          lexIndex,
          expiryIndex,
          min,
          max,
          `${this.prefix}${action}:`,
          String(CLEAN_CHUNK)
        )
      );
      if (deleted < CLEAN_CHUNK) return;
    }
    this.logger.warn(`Indexed cacher: clean of ${action} stopped after ${MAX_CHUNK_ROUNDS} chunks`);
  }

  async indexedClean(parsed: IndexablePattern): Promise<void> {
    const min = Buffer.from(`[${parsed.prefix}`, 'utf8');
    const max = Buffer.concat([Buffer.from(`[${parsed.prefix}`, 'utf8'), Buffer.from([0xff])]);
    await this.cleanChunked(parsed.action, min, max);
  }

  /** A pattern the index cannot serve: SCAN this namespace, then delete keys and index members together. */
  async scanClean(pattern: string): Promise<void> {
    const byAction = new Map<string, string[]>();
    const plain: string[] = [];
    for (const key of await this.scanKeys(`${this.prefix}${pattern}`)) {
      if (isIndexKey(this.prefix, key)) continue;
      const parts = splitKey(key.slice(this.prefix.length));
      if (!parts) {
        plain.push(key);
        continue;
      }
      if (!byAction.has(parts.action)) byAction.set(parts.action, []);
      byAction.get(parts.action)!.push(parts.member);
    }
    for (const [action, members] of byAction) {
      const [lexIndex, expiryIndex] = this.indexKeys(action);
      for (let i = 0; i < members.length; i += DELETE_BATCH) {
        await this.client.apdmIndexedDeleteMembers(
          lexIndex,
          expiryIndex,
          `${this.prefix}${action}:`,
          ...members.slice(i, i + DELETE_BATCH)
        );
      }
    }
    for (let i = 0; i < plain.length; i += DELETE_BATCH) await this.client.del(...plain.slice(i, i + DELETE_BATCH));
  }

  /** The upstream SCAN clean, applied to another namespace (the legacy one). */
  async scanCleanPrefix(prefix: string, pattern: string): Promise<void> {
    const keys = (await this.scanKeys(`${prefix}${pattern}`)).filter(key => !key.startsWith(this.prefix));
    for (let i = 0; i < keys.length; i += DELETE_BATCH) await this.client.del(...keys.slice(i, i + DELETE_BATCH));
  }

  nsGenKey(): string {
    return `${this.prefix}${GEN_TAG}`;
  }

  /** Generation keys for a cache key: namespace, action, and action plus URI (the action key again if none). */
  genKeys(key: string): [string, string, string] | null {
    const parts = splitKey(key);
    if (!parts) return null;
    const actionKey = `${this.prefix}${GEN_TAG}:${parts.action}`;
    const uri = keyUri(parts.member);
    return [this.nsGenKey(), actionKey, uri ? `${actionKey}:${uri}` : actionKey];
  }

  /** Before a clean by pattern: replace the token of each targeted action, or the namespace token. */
  async bumpForPatterns(patterns: string[]): Promise<void> {
    const keys = new Set<string>();
    for (const pattern of patterns) {
      const action = pattern === '*' || pattern === '**' ? null : patternAction(pattern);
      keys.add(action ? `${this.prefix}${GEN_TAG}:${action}` : this.nsGenKey());
    }
    for (const key of keys) await this.client.set(key, randomUUID());
  }

  /** The tokens a cache miss records before it calls the handler ('' = none yet). */
  async readGenerations(key: string): Promise<string[] | null> {
    const keys = this.genKeys(key);
    if (!keys) return null;
    const values = await this.client.mget(...keys);
    return values.map(value => (value == null ? '' : String(value)));
  }

  /** Stores a handler result only if no clean that covers it ran since `generations` were read. */
  async guardedSet(key: string, data: unknown, ttl: number | undefined, generations: string[] | null): Promise<boolean> {
    if (await this.legacyMode()) return false;
    const parts = splitKey(key);
    const keys = this.genKeys(key);
    if (!parts || !keys || !generations) return false;
    const effectiveTtl = ttl == null ? this.opts.ttl : ttl;
    const ttlSeconds = effectiveTtl ? Math.max(1, Math.ceil(Number(effectiveTtl))) : 0;
    const [lexIndex, expiryIndex] = this.indexKeys(parts.action);
    const uri = keyUri(parts.member);
    this.indexedActions.add(parts.action);
    const stored = await this.client.apdmGuardedSet(
      this.prefix + key,
      lexIndex,
      expiryIndex,
      ...keys,
      uri ? `${this.prefix}${WEBACL_INDEX_PREFIX}${parts.action}:${uri}` : '',
      parts.member,
      this.serializer.serialize(data as Record<string, unknown>),
      String(ttlSeconds),
      ...generations,
      key
    );
    return Number(stored) === 1;
  }

  /**
   * Deletes every key an action cached for a URI ('<action>:<uri>' and '<action>:<uri>|...') after
   * replacing the URI's generation token in the same script. Takes the place of webacl's cleanByUri.
   */
  async cleanByUriGuarded(action: string, uri: string): Promise<void> {
    const legacy = await this.legacyMode();
    const [lexIndex, expiryIndex] = this.indexKeys(action);
    const min = Buffer.from(`[${uri}|`, 'utf8');
    const max = Buffer.concat([Buffer.from(`[${uri}|`, 'utf8'), Buffer.from([0xff])]);
    const deleted = Number(
      await this.client.apdmCleanUri(
        lexIndex,
        expiryIndex,
        `${this.prefix}${GEN_TAG}:${action}:${uri}`,
        `${this.prefix}${WEBACL_INDEX_PREFIX}${action}:${uri}`,
        uri,
        min,
        max,
        `${this.prefix}${action}:`,
        randomUUID(),
        String(URI_GEN_TTL_SECONDS),
        String(CLEAN_CHUNK),
        this.prefix,
        `${action}:`
      )
    );
    if (deleted >= CLEAN_CHUNK) await this.cleanChunked(action, min, max);
    // While older or kill-switch nodes are present, their namespace must see the same invalidation.
    if (legacy && this.legacyPrefix) {
      await this.scanCleanPrefix(this.legacyPrefix, `${action}:${uri}`);
      await this.scanCleanPrefix(this.legacyPrefix, `${action}:${uri}|**`);
    }
  }

  /**
   * Moleculer's cacher middleware with the read guard on the unlocked path. Also takes over cleanByUri,
   * which @semapps/webacl's CacherMiddleware defines on this instance just before it calls middleware().
   */
  middleware(): CacherMiddlewareShape {
    // Moleculer's typings omit middleware() and the keygen argument of getCacheKey.
    const base = (RedisCacher.prototype as unknown as { middleware(this: unknown): CacherMiddlewareShape }).middleware.call(
      this
    );
    if (!this.readGuard) return base;
    const getCacheKey = this.getCacheKey as unknown as (...args: unknown[]) => string;
    this.cleanByUri = (action: string, uri: string) => this.cleanByUriGuarded(action, uri);
    const guarded: CacherMiddlewareShape = {
      ...base,
      // Arrow functions keep `this` bound to the cacher whatever Moleculer calls them on.
      localAction: (handler: ActionHandler, action: CachedActionDef): ActionHandler => {
        const opts: CacheOptions = isPlainObject(action.cache)
          ? { ...(action.cache as CacheOptions) }
          : { enabled: !!action.cache };
        const lockEnabled = isPlainObject(opts.lock) ? opts.lock.enabled !== false : !!opts.lock;
        if (opts.enabled === false || lockEnabled) return base.localAction(handler, action);
        const enabledFn = typeof opts.enabled === 'function' ? (opts.enabled as (ctx: CacherContext) => unknown) : null;
        return (ctx: CacherContext): Promise<unknown> => {
          // The same checks, in the same order, as Moleculer's cacher middleware.
          if (enabledFn && !enabledFn.call(ctx.service, ctx)) return handler(ctx);
          if (ctx.meta.$cache === false) return handler(ctx);
          if (this.connected === false) return handler(ctx);
          const cacheKey = getCacheKey.call(this, action.name, ctx.params, ctx.meta, opts.keys, opts.keygen);
          return this.get(cacheKey).then(content => {
            if (content != null) {
              ctx.cachedResult = true;
              return content;
            }
            return this.readGenerations(cacheKey).then(
              generations =>
                handler(ctx).then(result => {
                  this
                    .guardedSet(cacheKey, result, opts.ttl, generations)
                    .catch(error => this.logger.warn('Indexed cacher: guarded set failed', error));
                  return result;
                }),
              // Without the tokens a set could store a stale copy: serve the result and cache nothing.
              () => handler(ctx)
            );
          });
        };
      }
    };
    return guarded;
  }

  async sweepExpired(now?: number): Promise<number> {
    let pruned = 0;
    for (const action of this.indexedActions) {
      const [lexIndex, expiryIndex] = this.indexKeys(action);
      for (let round = 0; round < MAX_SWEEP_ROUNDS; round += 1) {
        const removed = Number(
          await this.client.apdmIndexedSweep(
            lexIndex,
            expiryIndex,
            now === undefined ? '' : String(now),
            String(SWEEP_BATCH)
          )
        );
        pruned += removed;
        if (removed < SWEEP_BATCH) break;
      }
    }
    return pruned;
  }
}
