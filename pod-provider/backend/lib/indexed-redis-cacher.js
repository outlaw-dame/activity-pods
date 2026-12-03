'use strict';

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
 */

const { Cachers } = require('moleculer');

const RedisCacher = Cachers.Redis;
const INDEX_TAG = '__lexidx__';
const EXPIRY_TAG = '__expidx__';
const DELETE_BATCH = 500;
const DEFAULT_SWEEP_INTERVAL_MS = 10 * 60 * 1000;
const SWEEP_BATCH = 1000;
const CACHE_METADATA_KEY = 'apdmActionCache';
const LEGACY_CHECK_INTERVAL_MS = 1000;
// The indexed cacher must use its own key prefix (see moleculer.config.js): legacy nodes never
// read or write it, so it only ever holds keys written through the index.
const INDEXED_PREFIX_SUFFIX = '-ix1';
const INDEXED_CACHE_KIND = 'indexed-v1';
// Kinds that never write keys this cacher would need to clean by SCAN.
const COMPATIBLE_CACHE_KINDS = new Set([INDEXED_CACHE_KIND, 'none']);

// KEYS[1]=cache key, KEYS[2]=lex index, KEYS[3]=expiry index
// ARGV[1]=member, ARGV[2]=value, ARGV[3]=ttl seconds ('0' = none), ARGV[4]=expiry score
const SET_SCRIPT = `
redis.call('ZADD', KEYS[2], 0, ARGV[1])
redis.call('ZADD', KEYS[3], ARGV[4], ARGV[1])
if tonumber(ARGV[3]) > 0 then
  return redis.call('SET', KEYS[1], ARGV[2], 'EX', ARGV[3])
end
return redis.call('SET', KEYS[1], ARGV[2])
`;

// KEYS[1]=lex index, KEYS[2]=expiry index
// ARGV[1]=min ('[prefix'), ARGV[2]=max ('[prefix\\xff'), ARGV[3]=cache key prefix incl. action and ':'
const CLEAN_SCRIPT = `
local members = redis.call('ZRANGEBYLEX', KEYS[1], ARGV[1], ARGV[2])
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

// KEYS[1]=lex index, KEYS[2]=expiry index; ARGV[1]=now ms, ARGV[2]=batch size.
// Atomic, so a member re-set (new expiry score) between read and removal cannot be dropped.
const SWEEP_SCRIPT = `
local expired = redis.call('ZRANGEBYSCORE', KEYS[2], '-inf', ARGV[1], 'LIMIT', 0, tonumber(ARGV[2]))
if #expired > 0 then
  redis.call('ZREM', KEYS[1], unpack(expired))
  redis.call('ZREM', KEYS[2], unpack(expired))
end
return #expired
`;

// Prefix pattern accepted by the indexed path: '<action>:<literal>**', with no other glob syntax.
const INDEXABLE_PATTERN = /^([^:*?[\]\\]+):([^*?[\]\\]*)\*\*$/u;

function parseIndexablePattern(pattern) {
  if (typeof pattern !== 'string') return null;
  const match = INDEXABLE_PATTERN.exec(pattern);
  return match ? { action: match[1], prefix: match[2] } : null;
}

function splitKey(key) {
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
function hostsServices(node) {
  if (!Array.isArray(node.services)) return true;
  return node.services.some(service => !(service && typeof service.name === 'string' && service.name.startsWith('$')));
}

class IndexedRedisCacher extends RedisCacher {
  constructor(opts) {
    super(opts);
    this.indexedActions = new Set();
    this.sweepIntervalMs =
      Number.isInteger(this.opts.indexSweepIntervalMs) && this.opts.indexSweepIntervalMs > 0
        ? this.opts.indexSweepIntervalMs
        : DEFAULT_SWEEP_INTERVAL_MS;
    this.flushOnStart = this.opts.flushOnStart !== false;
    this.mixedFleetCheck = this.opts.mixedFleetCheck !== false;
    this.legacyWriterSeen = false;
    this.legacyCheckedAt = 0;
    this.legacyCached = false;
    this.sweepHandle = null;
  }

  /**
   * True while any other available node is not known to use only the indexed cache (or no cache).
   * Nodes from older versions advertise no cache kind and count as legacy. Memoized for 1 s.
   */
  hasLegacyCacheWriter() {
    if (!this.mixedFleetCheck || !this.broker || !this.broker.registry) return false;
    const now = Date.now();
    if (now - this.legacyCheckedAt < LEGACY_CHECK_INTERVAL_MS) return this.legacyCached;
    let legacy;
    try {
      legacy = this.broker.registry
        .getNodeList({ onlyAvailable: true, withServices: true })
        .some(
          node =>
            node.id !== this.broker.nodeID &&
            !COMPATIBLE_CACHE_KINDS.has(node.metadata && node.metadata[CACHE_METADATA_KEY]) &&
            hostsServices(node)
        );
    } catch (error) {
      this.logger.warn('Indexed cacher could not read the node list; treating the fleet as mixed', error);
      legacy = true;
    }
    this.legacyCheckedAt = now;
    this.legacyCached = legacy;
    return legacy;
  }

  /**
   * Tracks mixed-fleet transitions. While a legacy node is present this cacher serves no hits and
   * stores nothing, because that node's writes invalidate only its own (SCAN-cleaned) namespace.
   * When the last legacy node is gone, entries cached before it appeared may be stale, so this
   * namespace is flushed once before caching resumes.
   */
  async legacyMode() {
    const legacy = this.hasLegacyCacheWriter();
    if (legacy && !this.legacyWriterSeen) {
      this.legacyWriterSeen = true;
      this.logger.info('Indexed cacher: a node without the indexed cache is present; caching paused');
    } else if (!legacy && this.legacyWriterSeen) {
      this.legacyWriterSeen = false;
      this.logger.info('Indexed cacher: no legacy cache node left; flushing this cache namespace once');
      this.ready = this.ready.then(() => this.flushNamespace());
    }
    await this.ready;
    return legacy;
  }

  init(broker) {
    super.init(broker);
    this.client.defineCommand('apdmIndexedSet', { numberOfKeys: 3, lua: SET_SCRIPT });
    this.client.defineCommand('apdmIndexedClean', { numberOfKeys: 2, lua: CLEAN_SCRIPT });
    this.client.defineCommand('apdmIndexedSweep', { numberOfKeys: 2, lua: SWEEP_SCRIPT });
    // Entries left from before this start may be stale (for example after running with the kill
    // switch on), so start from an empty namespace.
    this.ready = this.flushOnStart ? this.flushNamespace() : Promise.resolve();
    this.sweepHandle = setInterval(() => {
      this.sweepExpired().catch(error => this.logger.warn('Indexed cacher sweep failed', error));
    }, this.sweepIntervalMs);
    if (typeof this.sweepHandle.unref === 'function') this.sweepHandle.unref();
  }

  close() {
    if (this.sweepHandle) clearInterval(this.sweepHandle);
    this.sweepHandle = null;
    return super.close();
  }

  indexKeys(action) {
    return [`${this.prefix}${INDEX_TAG}:${action}`, `${this.prefix}${EXPIRY_TAG}:${action}`];
  }

  async scanKeys(pattern) {
    const keys = [];
    let cursor = '0';
    do {
      const [next, batch] = await this.client.scan(cursor, 'MATCH', pattern, 'COUNT', 1000);
      cursor = next;
      keys.push(...batch);
    } while (cursor !== '0');
    return keys;
  }

  /**
   * Empties this cacher's namespace without racing concurrent sets from other nodes: every indexed
   * action is cleaned by the same atomic script as an ordinary clean, then any data key that was
   * never indexed is deleted. Index sets themselves are never deleted by SCAN, so a key set while
   * the flush runs is either removed with its index entry or stays fully indexed.
   */
  async flushNamespace() {
    try {
      const indexPrefix = `${this.prefix}${INDEX_TAG}:`;
      for (const lexIndex of await this.scanKeys(`${indexPrefix}*`)) {
        const action = lexIndex.slice(indexPrefix.length);
        const [, expiryIndex] = this.indexKeys(action);
        await this.client.apdmIndexedClean(lexIndex, expiryIndex, '-', '+', `${this.prefix}${action}:`);
      }
      const stray = (await this.scanKeys(`${this.prefix}*`)).filter(
        key => !key.startsWith(`${this.prefix}${INDEX_TAG}:`) && !key.startsWith(`${this.prefix}${EXPIRY_TAG}:`)
      );
      for (let i = 0; i < stray.length; i += DELETE_BATCH) await this.client.del(...stray.slice(i, i + DELETE_BATCH));
      this.flushFailed = false;
    } catch (error) {
      this.logger.warn('Indexed cacher flush failed; cleans fall back to SCAN until a flush succeeds', error);
      this.flushFailed = true;
    }
  }

  async get(key) {
    if (await this.legacyMode()) return null;
    return super.get(key);
  }

  async getWithTTL(key) {
    if (await this.legacyMode()) return { data: null, ttl: null };
    return super.getWithTTL(key);
  }

  async set(key, data, ttl) {
    if (await this.legacyMode()) return undefined;
    const parts = splitKey(key);
    if (!parts) return super.set(key, data, ttl);
    const effectiveTtl = ttl == null ? this.opts.ttl : ttl;
    const ttlSeconds = effectiveTtl ? Math.max(1, Math.ceil(Number(effectiveTtl))) : 0;
    const expiry = ttlSeconds ? Date.now() + ttlSeconds * 1000 : '+inf';
    const [lexIndex, expiryIndex] = this.indexKeys(parts.action);
    this.indexedActions.add(parts.action);
    return this.client.apdmIndexedSet(
      this.prefix + key,
      lexIndex,
      expiryIndex,
      parts.member,
      this.serializer.serialize(data),
      String(ttlSeconds),
      String(expiry)
    );
  }

  async clean(match = '*') {
    const patterns = Array.isArray(match) ? match : [match];
    await this.legacyMode();
    for (const pattern of patterns) {
      const parsed = this.flushFailed ? null : parseIndexablePattern(pattern);
      if (!parsed) {
        await super.clean(pattern);
        continue;
      }
      await this.indexedClean(parsed);
    }
  }

  async indexedClean(parsed) {
    const [lexIndex, expiryIndex] = this.indexKeys(parsed.action);
    const min = Buffer.from(`[${parsed.prefix}`, 'utf8');
    const max = Buffer.concat([Buffer.from(`[${parsed.prefix}`, 'utf8'), Buffer.from([0xff])]);
    await this.client.apdmIndexedClean(lexIndex, expiryIndex, min, max, `${this.prefix}${parsed.action}:`);
  }

  async sweepExpired(now = Date.now()) {
    let pruned = 0;
    for (const action of this.indexedActions) {
      const [lexIndex, expiryIndex] = this.indexKeys(action);
      pruned += Number(await this.client.apdmIndexedSweep(lexIndex, expiryIndex, String(now), String(SWEEP_BATCH)));
    }
    return pruned;
  }
}

module.exports = {
  IndexedRedisCacher,
  parseIndexablePattern,
  splitKey,
  CACHE_METADATA_KEY,
  INDEXED_CACHE_KIND,
  INDEXED_PREFIX_SUFFIX
};
