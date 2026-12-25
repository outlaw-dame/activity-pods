/**
 * Which process owns a DID's repository, and how callers reach it.
 *
 * The 256 virtual shards (see repo-paths.mts) are assigned to physical shards by one shard map,
 * ATPROTO_REPO_SHARDS, a JSON object `{"<shardId>": {"vshards": "00-7f,90", "url": "http://..."}}` that the pod and
 * the sidecar share (the url is the shard's internal HTTP endpoint, used by the sidecar; Moleculer callers don't need
 * it). Unset, one shard "0" owns all 256. A vshard may have no owner (its Pods then get 503), never two.
 *
 * Each process that owns a shard registers the `atproto-repo` Moleculer service with `metadata.atprotoRepo` naming
 * its shard and the vshards it was configured with. The router sends a call to the node whose shard owns the DID's
 * vshard, by nodeID. Moleculer's Shard strategy is not used: it re-hashes keys when nodes come and go, which would send
 * a DID to a node without its file. When no node owns the vshard, or the owner's map disagrees with the caller's, the
 * call fails closed with 503.
 */
import { assertRepoDid, repoError, vshardOf, VSHARD_COUNT } from './repo-paths.mts';

export const REPO_SERVICE_NAME = 'atproto-repo';
const SHARD_ID_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;

/** One physical shard of the map. */
export interface ShardEntry {
  shardId: string;
  vshards: string[];
  /** Canonical text of the vshard set, compared between processes. */
  ranges: string;
  url: string | null;
}

/** The parsed shard map. */
export interface ShardMap {
  shards: ShardEntry[];
  ownerOf: (vshard: string) => ShardEntry | null;
}

/** The metadata an owning `atproto-repo` service registers. */
export interface RepoServiceMetadata {
  shardId: string | null;
  ranges: string | null;
  /** Whether this process owns the firehose sequencer (sequencer-client.mts). */
  sequencer?: boolean;
}

function hexByte(value: number): string {
  return value.toString(16).padStart(2, '0');
}

function parseRanges(spec: unknown, shardId: string): string[] {
  if (typeof spec !== 'string' || !spec.trim()) {
    throw new Error(`ATPROTO_REPO_SHARDS: shard ${shardId} needs a "vshards" string such as "00-ff"`);
  }
  const out = new Set<string>();
  for (const part of spec.split(',')) {
    const match = /^\s*([0-9a-f]{2})(?:-([0-9a-f]{2}))?\s*$/.exec(part);
    if (!match) throw new Error(`ATPROTO_REPO_SHARDS: shard ${shardId} has an invalid vshard range "${part}"`);
    const from = parseInt(match[1] as string, 16);
    const to = match[2] === undefined ? from : parseInt(match[2], 16);
    if (to < from) throw new Error(`ATPROTO_REPO_SHARDS: shard ${shardId} has a reversed range "${part}"`);
    for (let value = from; value <= to; value += 1) out.add(hexByte(value));
  }
  return [...out].sort();
}

function canonicalRanges(vshards: string[]): string {
  const values = vshards.map(v => parseInt(v, 16)).sort((a, b) => a - b);
  const parts: string[] = [];
  let start = -1;
  let prev = -1;
  for (const value of [...values, -2]) {
    if (start >= 0 && value === prev + 1) {
      prev = value;
      continue;
    }
    if (start >= 0) parts.push(start === prev ? hexByte(start) : `${hexByte(start)}-${hexByte(prev)}`);
    start = value;
    prev = value;
  }
  return parts.join(',');
}

function parseUrl(value: unknown, shardId: string): string | null {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value !== 'string') throw new Error(`ATPROTO_REPO_SHARDS: shard ${shardId} url must be a string`);
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error(`ATPROTO_REPO_SHARDS: shard ${shardId} url is not a URL`);
  }
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password || parsed.search) {
    throw new Error(`ATPROTO_REPO_SHARDS: shard ${shardId} url must be http(s) with no credentials or query`);
  }
  return value.replace(/\/+$/, '');
}

/** Parse ATPROTO_REPO_SHARDS; unset means one shard "0" owning every vshard. Throws on overlap or bad syntax. */
export function parseShardMap(raw: string | undefined): ShardMap {
  let config: Record<string, unknown>;
  if (raw === undefined || raw.trim() === '') {
    config = { 0: { vshards: '00-ff' } };
  } else {
    try {
      config = JSON.parse(raw);
    } catch {
      throw new Error('ATPROTO_REPO_SHARDS must be a JSON object');
    }
    if (!config || typeof config !== 'object' || Array.isArray(config)) {
      throw new Error('ATPROTO_REPO_SHARDS must be a JSON object');
    }
  }
  const owners = new Map<string, ShardEntry>();
  const shards: ShardEntry[] = [];
  for (const [shardId, entry] of Object.entries(config)) {
    if (!SHARD_ID_RE.test(shardId)) throw new Error(`ATPROTO_REPO_SHARDS: invalid shard id "${shardId}"`);
    const spec = typeof entry === 'string' ? { vshards: entry } : (entry as { vshards?: unknown; url?: unknown });
    if (!spec || typeof spec !== 'object') throw new Error(`ATPROTO_REPO_SHARDS: shard ${shardId} must be an object`);
    const vshards = parseRanges(spec.vshards, shardId);
    const shard: ShardEntry = { shardId, vshards, ranges: canonicalRanges(vshards), url: parseUrl(spec.url, shardId) };
    for (const vshard of vshards) {
      const other = owners.get(vshard);
      if (other)
        throw new Error(`ATPROTO_REPO_SHARDS: vshard ${vshard} is owned by both ${other.shardId} and ${shardId}`);
      owners.set(vshard, shard);
    }
    shards.push(shard);
  }
  if (owners.size > VSHARD_COUNT) throw new Error('ATPROTO_REPO_SHARDS: too many vshards');
  return { shards, ownerOf: vshard => owners.get(vshard) || null };
}

/** The parts of a Moleculer broker the router reads. */
export interface RouterBroker {
  registry: {
    getServiceList: (opts: { onlyAvailable?: boolean; withActions?: boolean }) => {
      name: string;
      nodeID: string;
      available?: boolean;
      metadata?: { atprotoRepo?: RepoServiceMetadata };
    }[];
  };
}

/** The nodeID of the process that owns the DID's repository; throws 503 when no process owns it. */
export function resolveRepoNode(broker: RouterBroker, did: string, shardMap: ShardMap = defaultShardMap()): string {
  assertRepoDid(did);
  const shard = shardMap.ownerOf(vshardOf(did));
  if (!shard) {
    throw repoError('No repository shard is configured for this account', 503, 'ShardUnavailable', { retryable: true });
  }
  const candidates = broker.registry
    .getServiceList({ onlyAvailable: true, withActions: false })
    .filter(svc => svc.name === REPO_SERVICE_NAME && svc.metadata?.atprotoRepo?.shardId === shard.shardId);
  if (candidates.length === 0) {
    throw repoError('The repository shard for this account is unavailable', 503, 'ShardUnavailable', {
      retryable: true,
      shardId: shard.shardId
    });
  }
  // Two live processes claiming one shard, or a process configured with another map, is a misconfiguration: refuse
  // rather than pick one. (The owner also holds an exclusive lock on its shard index, so a second process on the same
  // volume cannot start.)
  if (candidates.length > 1 || candidates[0]?.metadata?.atprotoRepo?.ranges !== shard.ranges) {
    throw repoError('Repository shard ownership is ambiguous', 503, 'ShardUnavailable', {
      retryable: true,
      shardId: shard.shardId
    });
  }
  return (candidates[0] as { nodeID: string }).nodeID;
}

/** Whether any `atproto-repo` service is registered (in a deployment without one there is no repository to check). */
export function hasRepoService(broker: RouterBroker): boolean {
  return broker.registry
    .getServiceList({ onlyAvailable: false, withActions: false })
    .some(svc => svc.name === REPO_SERVICE_NAME && Boolean(svc.metadata?.atprotoRepo?.shardId));
}

let cachedMap: { raw: string | undefined; map: ShardMap } | null = null;

/** The shard map of this process's environment (re-parsed when ATPROTO_REPO_SHARDS changes). */
export function defaultShardMap(): ShardMap {
  const raw = process.env.ATPROTO_REPO_SHARDS;
  if (!cachedMap || cachedMap.raw !== raw) cachedMap = { raw, map: parseShardMap(raw) };
  return cachedMap.map;
}

/** The parts of a Moleculer Context (or broker) used to call the repository service. */
export interface RepoCaller {
  call: <T = unknown>(
    action: string,
    params: Record<string, unknown>,
    opts?: { meta?: Record<string, unknown>; nodeID?: string }
  ) => Promise<T>;
}

/** Call an `atproto-repo` action on the process that owns `did`. */
export function callRepo<T = unknown>(
  broker: RouterBroker,
  caller: RepoCaller,
  action: string,
  params: Record<string, unknown> & { did: string },
  opts: { meta?: Record<string, unknown> } = {}
): Promise<T> {
  const nodeID = resolveRepoNode(broker, params.did);
  return caller.call<T>(`${REPO_SERVICE_NAME}.${action}`, params, { ...opts, nodeID });
}

/**
 * Delete the repository of an account that is being deleted (management.deleteAccount). Answers whether one was
 * deleted. Nothing to do when no repository service is deployed, the account has no DID, its identity is hosted
 * elsewhere, or its DID is one the repository service cannot store. Any other failure (its shard unavailable) throws,
 * so the account deletion stops before it changes anything and can be retried.
 */
export async function deleteAccountRepo(
  broker: RouterBroker,
  caller: RepoCaller,
  canonicalAccountId: string
): Promise<boolean> {
  if (!broker.registry || !hasRepoService(broker)) return false;
  const binding = await caller.call<{ atprotoDid?: string | null; atprotoSource?: string } | null>(
    'identitybindings.getByCanonicalAccountId',
    { canonicalAccountId }
  );
  if (!binding?.atprotoDid || binding.atprotoSource === 'external') return false;
  try {
    await callRepo(broker, caller, 'deleteRepo', { did: binding.atprotoDid });
  } catch (error) {
    if ((error as { type?: string }).type === 'InvalidDid') return false;
    throw error;
  }
  return true;
}
