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
 * Rollout: every broker that writes this cache must use it, and the cache is flushed once at
 * startup so that no pre-existing unindexed key can survive a later indexed clean.
 */

const { Cachers } = require('moleculer');

const RedisCacher = Cachers.Redis;
const INDEX_TAG = '__lexidx__';
const EXPIRY_TAG = '__expidx__';
const DELETE_BATCH = 500;
const DEFAULT_SWEEP_INTERVAL_MS = 10 * 60 * 1000;
const SWEEP_BATCH = 1000;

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

class IndexedRedisCacher extends RedisCacher {
  constructor(opts) {
    super(opts);
    this.indexedActions = new Set();
    this.sweepIntervalMs =
      Number.isInteger(this.opts.indexSweepIntervalMs) && this.opts.indexSweepIntervalMs > 0
        ? this.opts.indexSweepIntervalMs
        : DEFAULT_SWEEP_INTERVAL_MS;
    this.flushOnStart = this.opts.flushOnStart !== false;
    this.sweepHandle = null;
  }

  init(broker) {
    super.init(broker);
    this.client.defineCommand('apdmIndexedSet', { numberOfKeys: 3, lua: SET_SCRIPT });
    this.client.defineCommand('apdmIndexedClean', { numberOfKeys: 2, lua: CLEAN_SCRIPT });
    this.client.defineCommand('apdmIndexedSweep', { numberOfKeys: 2, lua: SWEEP_SCRIPT });
    this.ready = this.flushOnStart
      ? super.clean('**').catch(error => {
          this.logger.warn('Indexed cacher startup flush failed; falling back to SCAN cleans until it succeeds', error);
          this.flushFailed = true;
        })
      : Promise.resolve();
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

  async set(key, data, ttl) {
    const parts = splitKey(key);
    if (!parts) return super.set(key, data, ttl);
    await this.ready;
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
    await this.ready;
    for (const pattern of patterns) {
      const parsed = this.flushFailed ? null : parseIndexablePattern(pattern);
      if (!parsed) {
        await super.clean(pattern);
        continue;
      }
      const [lexIndex, expiryIndex] = this.indexKeys(parsed.action);
      const min = Buffer.from(`[${parsed.prefix}`, 'utf8');
      const max = Buffer.concat([Buffer.from(`[${parsed.prefix}`, 'utf8'), Buffer.from([0xff])]);
      await this.client.apdmIndexedClean(lexIndex, expiryIndex, min, max, `${this.prefix}${parsed.action}:`);
    }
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

module.exports = { IndexedRedisCacher, parseIndexablePattern, splitKey };
