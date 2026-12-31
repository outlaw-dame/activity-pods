/**
 * atproto-repo: each Pod's ATProto repository, one SQLite file per Pod (plan v2 §2, Phase 1a).
 *
 * The process that owns a shard of the repository directory (ATPROTO_REPO_SHARD_ID, see lib/atproto-repo/repo-router.mts)
 * opens the files, commits, and serves reads; it registers `metadata.atprotoRepo` so callers route each DID to it with
 * `callRepo`. Every other process that loads this service (pod-cell replicas in distributed mode) owns no shard and
 * refuses calls with 503; callers never reach it, because the router sends calls by nodeID.
 *
 * In single-process mode (the default and self-hosted Compose) the backend owns shard "0" itself. In distributed mode a
 * shard is a dedicated process: SEMAPPS_MOLECULER_SERVICE_GROUP=atproto-repo, ATPROTO_REPO_SHARD_ID set, its own volume.
 *
 * Commits are signed by the signing service (signing.signAtprotoCommit); keys never enter this service or its files.
 *
 * Environment:
 *   ATPROTO_REPO_BACKEND      storage backend; only `sqlite` (the default) exists
 *   ATPROTO_REPO_DIR          directory of the shard (default ./data/atproto-repo; required in production)
 *   ATPROTO_REPO_SHARDS       shard map JSON (default: shard "0" owns vshards 00-ff)
 *   ATPROTO_REPO_SHARD_ID     the shard this process owns (default "0" in single-process mode, none when distributed)
 *   ATPROTO_REPO_MAX_OPEN     open Pod files kept (default 2000, about 3 file descriptors each)
 *   ATPROTO_REPO_IDLE_CLOSE_MS  close a Pod file unused this long (default 600000)
 *   ATPROTO_REPO_CACHE_KIB    SQLite page cache per open file (default 512)
 *   ATPROTO_REPO_IMPORT_MAX_BYTES  largest repository taken in from another server (default 1 GiB)
 *   ATPROTO_REPO_HTTP_PORT    internal HTTP endpoint for the sidecar (off when unset); ATPROTO_REPO_HTTP_HOST its address
 *   ATPROTO_SEQUENCER         `false` turns off the firehose sequencer and the outbox drainers (default on)
 *   ATPROTO_SEQUENCER_SHARD   the shard whose process owns the sequencer (`sequencer.sqlite` in its directory; default "0")
 *   ATPROTO_SEQUENCER_RETENTION_HOURS  frames kept by the sequencer (default 72)
 *
 * Firehose (Phase 3): every shard runs an outbox drainer (lib/atproto-repo/outbox-drainer.mts) that sends its Pods'
 * outbox rows, account events and deletions to the one sequencer (lib/atproto-repo/sequencer.mts), in-process on the
 * sequencer's shard and over Moleculer (`sequencerAppend`, by nodeID) from the others. The sequencer's process serves
 * the frames on the internal HTTP endpoint (`events`).
 */
import type { Server } from 'node:http';
import path from 'node:path';
import { Readable } from 'node:stream';
import moleculer from 'moleculer';
import { readInternalToken } from '../../lib/internal-bearer-token.mts';
import { createRepoHttpServer } from '../../lib/atproto-repo/repo-http.mts';
import { repoError, vshardOf } from '../../lib/atproto-repo/repo-paths.mts';
import { parseShardMap, REPO_SERVICE_NAME } from '../../lib/atproto-repo/repo-router.mts';
import type { RepoServiceMetadata, ShardEntry } from '../../lib/atproto-repo/repo-router.mts';
import { DEFAULT_MAX_IMPORT_BYTES } from '../../lib/atproto-repo/repo-import.mts';
import { RepoWriter } from '../../lib/atproto-repo/repo-writer.mts';
import type { CommitSigner } from '../../lib/atproto-repo/repo-writer.mts';
import { SqliteRepoStore } from '../../lib/atproto-repo/sqlite-repo-store.mts';
import { OutboxDrainer } from '../../lib/atproto-repo/outbox-drainer.mts';
import { SqliteEventSequencer } from '../../lib/atproto-repo/sequencer.mts';
import type { EventSequencer } from '../../lib/atproto-repo/sequencer.mts';
import { fromWire, readSequencerConfig, RemoteSequencer } from '../../lib/atproto-repo/sequencer-client.mts';
import type { SequencerConfig, WireSequenceEvent } from '../../lib/atproto-repo/sequencer-client.mts';

const { MoleculerError } = moleculer.Errors;

/** This process's repository configuration, read from the environment. */
export interface RepoServiceConfig {
  backend: string;
  dir: string;
  shard: ShardEntry | null;
  maxOpen: number;
  idleCloseMs: number;
  cacheKib: number;
  /** Bytes of one repository taken in from another server, at most. */
  maxImportBytes: number;
  httpPort: number | null;
  httpHost: string;
  sequencer: SequencerConfig;
  /** Whether this process owns the sequencer (it owns the sequencer's shard and the sequencer is on). */
  ownsSequencer: boolean;
}

function positiveInt(value: string | undefined, name: string, fallback: number): number {
  if (value === undefined || value.trim() === '') return fallback;
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed <= 0) throw new Error(`${name} must be a positive integer`);
  return parsed;
}

/** Read and check the configuration; throws on a malformed or contradictory one. */
export function readRepoServiceConfig(env: NodeJS.ProcessEnv = process.env): RepoServiceConfig {
  const backend = (env.ATPROTO_REPO_BACKEND || 'sqlite').trim();
  if (backend !== 'sqlite') throw new Error(`ATPROTO_REPO_BACKEND=${backend} is not supported (only sqlite)`);
  const map = parseShardMap(env.ATPROTO_REPO_SHARDS);
  const explicit = env.ATPROTO_REPO_SHARD_ID?.trim();
  const distributed = (env.SEMAPPS_MOLECULER_MODE || '').trim() === 'distributed';
  let shard: ShardEntry | null = null;
  if (explicit) {
    shard = map.shards.find(s => s.shardId === explicit) || null;
    if (!shard) throw new Error(`ATPROTO_REPO_SHARD_ID=${explicit} is not in ATPROTO_REPO_SHARDS`);
  } else if (!distributed) {
    shard = map.shards.find(s => s.shardId === '0') || null;
  }
  // In production a shard is opened only on a directory named on purpose (a persistent volume), never on the
  // default path inside the image.
  if (shard && (env.NODE_ENV || '').trim() === 'production' && !env.ATPROTO_REPO_DIR?.trim()) shard = null;
  const port = env.ATPROTO_REPO_HTTP_PORT?.trim();
  const sequencer = readSequencerConfig(env);
  return {
    backend,
    dir: (env.ATPROTO_REPO_DIR || './data/atproto-repo').trim(),
    shard,
    maxOpen: positiveInt(env.ATPROTO_REPO_MAX_OPEN, 'ATPROTO_REPO_MAX_OPEN', 2000),
    idleCloseMs: positiveInt(env.ATPROTO_REPO_IDLE_CLOSE_MS, 'ATPROTO_REPO_IDLE_CLOSE_MS', 10 * 60 * 1000),
    cacheKib: positiveInt(env.ATPROTO_REPO_CACHE_KIB, 'ATPROTO_REPO_CACHE_KIB', 512),
    maxImportBytes: positiveInt(
      env.ATPROTO_REPO_IMPORT_MAX_BYTES,
      'ATPROTO_REPO_IMPORT_MAX_BYTES',
      DEFAULT_MAX_IMPORT_BYTES
    ),
    httpPort: port ? positiveInt(port, 'ATPROTO_REPO_HTTP_PORT', 3100) : null,
    httpHost: (env.ATPROTO_REPO_HTTP_HOST || '127.0.0.1').trim(),
    sequencer,
    ownsSequencer: Boolean(shard && sequencer.enabled && shard.shardId === sequencer.shardId)
  };
}

/** The registry metadata; a broken configuration registers no shard (and `created` then refuses to start). */
function metadataFor(env: NodeJS.ProcessEnv): RepoServiceMetadata {
  try {
    const { shard, ownsSequencer } = readRepoServiceConfig(env);
    return { shardId: shard?.shardId ?? null, ranges: shard?.ranges ?? null, sequencer: ownsSequencer };
  } catch {
    return { shardId: null, ranges: null, sequencer: false };
  }
}

interface RepoActionContext {
  params: Record<string, unknown>;
  meta: Record<string, unknown>;
}

interface AtprotoRepoServiceThis {
  name: string;
  metadata: { atprotoRepo?: RepoServiceMetadata };
  config: RepoServiceConfig;
  store: SqliteRepoStore | null;
  writer: RepoWriter | null;
  httpServer: Server | null;
  sequencer: SqliteEventSequencer | null;
  drainer: OutboxDrainer | null;
  retentionTimer: NodeJS.Timeout | null;
  broker: {
    call: (action: string, params: Record<string, unknown>, opts?: Record<string, unknown>) => Promise<unknown>;
  };
  logger: { info: (message: string) => void; warn: (message: string) => void };
  requireWriter: () => RepoWriter;
  requireSequencer: () => SqliteEventSequencer;
  startFirehose: () => void;
  createSigner: () => CommitSigner;
}

export const AtprotoRepoService = {
  name: REPO_SERVICE_NAME,

  metadata: { atprotoRepo: metadataFor(process.env) },

  created(this: AtprotoRepoServiceThis) {
    // Fail at start on a malformed configuration rather than at the first write.
    this.config = readRepoServiceConfig(process.env);
    // Read again here: the environment files may have been loaded after this module. The registry publishes this
    // same object when the service starts.
    this.metadata.atprotoRepo = {
      shardId: this.config.shard?.shardId ?? null,
      ranges: this.config.shard?.ranges ?? null,
      sequencer: this.config.ownsSequencer
    };
    this.store = null;
    this.writer = null;
    this.httpServer = null;
    this.sequencer = null;
    this.drainer = null;
    this.retentionTimer = null;
  },

  async started(this: AtprotoRepoServiceThis) {
    const { shard } = this.config;
    if (!shard) {
      this.logger.info('[atproto-repo] this process owns no repository shard; calls are routed to the owner');
      return;
    }
    // Throws when another process holds the directory (exclusive lock on shard.sqlite): one writer per shard.
    this.store = new SqliteRepoStore({
      dir: this.config.dir,
      maxOpen: this.config.maxOpen,
      idleCloseMs: this.config.idleCloseMs,
      cacheKib: this.config.cacheKib
    });
    const owned = new Set(shard.vshards);
    this.writer = new RepoWriter({
      store: this.store,
      signer: this.createSigner(),
      ownsDid: did => owned.has(vshardOf(did)),
      maxImportBytes: this.config.maxImportBytes
    });
    this.startFirehose();
    if (this.config.httpPort) {
      const token = readInternalToken(['ACTIVITYPODS_TOKEN']);
      if (!token)
        this.logger.warn(
          '[atproto-repo] ACTIVITYPODS_TOKEN is not set: the internal HTTP endpoint refuses every request'
        );
      const server = createRepoHttpServer({
        writer: this.writer,
        token,
        sequencer: this.sequencer,
        logger: this.logger
      });
      await new Promise<void>((resolve, reject) => {
        server.once('error', reject);
        server.listen(this.config.httpPort as number, this.config.httpHost, () => resolve());
      });
      this.httpServer = server;
    }
    this.logger.info(
      `[atproto-repo] shard ${shard.shardId} (vshards ${shard.ranges}) at ${this.config.dir}` +
        (this.httpServer ? `, internal HTTP on ${this.config.httpHost}:${this.config.httpPort}` : '') +
        (this.config.sequencer.enabled
          ? this.sequencer
            ? ', firehose sequencer here'
            : `, firehose sequencer on shard ${this.config.sequencer.shardId}`
          : ', firehose sequencer off (ATPROTO_SEQUENCER=false)')
    );
  },

  async stopped(this: AtprotoRepoServiceThis) {
    if (this.httpServer) {
      const server = this.httpServer;
      this.httpServer = null;
      await new Promise<void>(resolve => server.close(() => resolve()));
    }
    this.drainer?.stop();
    this.drainer = null;
    if (this.retentionTimer) clearInterval(this.retentionTimer);
    this.retentionTimer = null;
    this.sequencer?.close();
    this.sequencer = null;
    this.store?.close();
    this.store = null;
    this.writer = null;
  },

  actions: {
    createRepo: {
      params: { did: 'string', canonicalAccountId: 'string', handle: { type: 'string', optional: true } },
      handler(this: AtprotoRepoServiceThis, ctx: RepoActionContext) {
        return this.requireWriter().createRepo(ctx.params as never);
      }
    },
    /** Make room for an account that moves here with its DID; nothing is announced until activateRepo. */
    beginImport: {
      params: { did: 'string', canonicalAccountId: 'string' },
      handler(this: AtprotoRepoServiceThis, ctx: RepoActionContext) {
        return this.requireWriter().beginImport(ctx.params as never);
      }
    },
    /**
     * Take in the repository of such an account: the params are the CAR itself, as a stream (Moleculer passes it on
     * between processes), and `meta.repoImport` says whose it is.
     */
    importRepo(this: AtprotoRepoServiceThis, ctx: RepoActionContext) {
      const { did, signingKey } = (ctx.meta as { repoImport?: { did?: string; signingKey?: string } }).repoImport ?? {};
      if (!(ctx.params instanceof Readable)) throw repoError('A CAR stream is required', 400, 'InvalidRequest');
      return this.requireWriter().importRepo({ did: did as string, car: ctx.params, signingKey });
    },
    listRecordBlobs: {
      params: {
        did: 'string',
        limit: { type: 'number', optional: true },
        cursor: { type: 'string', optional: true }
      },
      handler(this: AtprotoRepoServiceThis, ctx: RepoActionContext) {
        return this.requireWriter().listRecordBlobs(ctx.params as never);
      }
    },
    /** Announce the account once its DID document names this server. */
    activateRepo: {
      params: { did: 'string', handle: { type: 'string', optional: true } },
      handler(this: AtprotoRepoServiceThis, ctx: RepoActionContext) {
        return this.requireWriter().activateRepo(ctx.params as never);
      }
    },
    getImportState: {
      params: { did: 'string' },
      handler(this: AtprotoRepoServiceThis, ctx: RepoActionContext) {
        return this.requireWriter().getImportState(ctx.params as never);
      }
    },
    applyWrites: {
      params: {
        did: 'string',
        writes: { type: 'array', items: 'object' },
        swapCommit: { type: 'string', optional: true },
        idempotencyKey: { type: 'string', optional: true },
        internal: { type: 'object', optional: true }
      },
      handler(this: AtprotoRepoServiceThis, ctx: RepoActionContext) {
        return this.requireWriter().applyWrites(ctx.params as never);
      }
    },
    getHead: {
      params: { did: 'string' },
      handler(this: AtprotoRepoServiceThis, ctx: RepoActionContext) {
        return this.requireWriter().getHead(ctx.params as never);
      }
    },
    getRecord: {
      params: { did: 'string', collection: 'string', rkey: 'string', cid: { type: 'string', optional: true } },
      handler(this: AtprotoRepoServiceThis, ctx: RepoActionContext) {
        return this.requireWriter().getRecord(ctx.params as never);
      }
    },
    listRecords: {
      params: {
        did: 'string',
        collection: 'string',
        limit: { type: 'number', optional: true, convert: true },
        cursor: { type: 'string', optional: true },
        reverse: { type: 'boolean', optional: true, convert: true }
      },
      handler(this: AtprotoRepoServiceThis, ctx: RepoActionContext) {
        return this.requireWriter().listRecords(ctx.params as never);
      }
    },
    describeRepo: {
      params: { did: 'string' },
      handler(this: AtprotoRepoServiceThis, ctx: RepoActionContext) {
        return this.requireWriter().describeRepo(ctx.params as never);
      }
    },
    /** A streamed CAR (Node Readable); `ctx.meta.atprotoRepo` gets its root and rev. */
    getRepo: {
      params: { did: 'string', since: { type: 'string', optional: true } },
      async handler(this: AtprotoRepoServiceThis, ctx: RepoActionContext) {
        const stream = await this.requireWriter().openCarStream(ctx.params as never);
        ctx.meta.atprotoRepo = { root: stream.root, rev: stream.rev };
        const readable = Readable.from(stream.chunks);
        readable.on('close', () => void stream.chunks.return(undefined));
        return readable;
      }
    },
    /** Export the repository and verify it with verifyRepoCar against the DID's commit key. */
    verifyRepo: {
      params: { did: 'string' },
      handler(this: AtprotoRepoServiceThis, ctx: RepoActionContext) {
        return this.requireWriter().verifyRepo(ctx.params as never);
      }
    },
    deleteRepo: {
      params: { did: 'string' },
      handler(this: AtprotoRepoServiceThis, ctx: RepoActionContext) {
        return this.requireWriter().deleteRepo(ctx.params as never);
      }
    },
    /** Queue an `#identity` event (handle change, key rotation). */
    emitIdentity: {
      params: { did: 'string', handle: { type: 'string', optional: true } },
      handler(this: AtprotoRepoServiceThis, ctx: RepoActionContext) {
        return this.requireWriter().emitIdentity(ctx.params as never);
      }
    },
    /** Set the account status and queue its `#account` event. */
    setAccountStatus: {
      params: { did: 'string', active: 'boolean', status: { type: 'string', optional: true } },
      handler(this: AtprotoRepoServiceThis, ctx: RepoActionContext) {
        return this.requireWriter().setAccountStatus(ctx.params as never);
      }
    },
    getRepoStatus: {
      params: { did: 'string' },
      handler(this: AtprotoRepoServiceThis, ctx: RepoActionContext) {
        return this.requireWriter().getRepoStatus(ctx.params as never);
      }
    },
    // The sequencer, on the process that owns it; called by the other shards' drainers (sequencer-client.mts).
    sequencerAppend: {
      params: { events: { type: 'array', items: 'object', max: 1000 } },
      async handler(this: AtprotoRepoServiceThis, ctx: RepoActionContext) {
        const events = (ctx.params.events as WireSequenceEvent[]).map(fromWire);
        return { seqs: await this.requireSequencer().append(events) };
      }
    },
    sequencerHasEvents: {
      params: { did: 'string' },
      async handler(this: AtprotoRepoServiceThis, ctx: RepoActionContext) {
        return { has: await this.requireSequencer().hasEvents(ctx.params.did as string) };
      }
    },
    sequencerMeta: {
      params: { key: { type: 'string', min: 1, max: 200 }, value: { type: 'string', optional: true, max: 2000 } },
      async handler(this: AtprotoRepoServiceThis, ctx: RepoActionContext) {
        const sequencer = this.requireSequencer();
        const key = ctx.params.key as string;
        if (typeof ctx.params.value === 'string') await sequencer.setMeta(key, ctx.params.value);
        return { value: await sequencer.getMeta(key) };
      }
    }
  },

  methods: {
    /** The sequencer (on its shard), the retention sweep, and this shard's outbox drainer; nothing when turned off. */
    startFirehose(this: AtprotoRepoServiceThis) {
      const { sequencer: config, shard } = this.config;
      if (!config.enabled || !this.store || !this.writer || !shard) return;
      if (this.config.ownsSequencer) {
        const sequencer = new SqliteEventSequencer({
          file: path.join(this.store.dir, 'sequencer.sqlite'),
          retentionHours: config.retentionHours
        });
        this.sequencer = sequencer;
        const sweep = () => {
          try {
            sequencer.sweep();
          } catch (error) {
            this.logger.warn(`[atproto-repo] sequencer retention sweep failed: ${(error as Error).message}`);
          }
        };
        sweep();
        this.retentionTimer = setInterval(sweep, 10 * 60 * 1000);
        this.retentionTimer.unref();
      }
      const client: EventSequencer =
        this.sequencer ??
        new RemoteSequencer({
          broker: this.broker as never,
          caller: this.broker as never,
          shardId: config.shardId
        });
      const drainer = new OutboxDrainer({
        store: this.store,
        sequencer: client,
        shardId: shard.shardId,
        logger: this.logger,
        resolveHandle: async (did, canonicalAccountId) => {
          const binding = (await this.broker.call('identitybindings.getByCanonicalAccountId', {
            canonicalAccountId
          })) as { atprotoDid?: string | null; atprotoHandle?: string | null } | null;
          return binding?.atprotoDid === did && binding.atprotoHandle ? binding.atprotoHandle : null;
        }
      });
      this.drainer = drainer;
      this.writer.events = {
        onCommit: did => drainer.wake(did),
        afterDelete: () => drainer.wake()
      };
      // In the background: a sequencer on another shard may not be reachable yet; the drainer retries.
      void drainer.start();
    },

    requireSequencer(this: AtprotoRepoServiceThis): SqliteEventSequencer {
      if (!this.sequencer) {
        throw repoError('This process does not own the firehose sequencer', 503, 'SequencerUnavailable', {
          retryable: true
        });
      }
      return this.sequencer;
    },

    requireWriter(this: AtprotoRepoServiceThis): RepoWriter {
      if (!this.writer) {
        throw repoError('This process owns no repository shard', 503, 'ShardUnavailable', { retryable: true });
      }
      return this.writer;
    },

    /** Commit signing through the signing service, with the internal token it requires. */
    createSigner(this: AtprotoRepoServiceThis): CommitSigner {
      const meta = () => {
        const token = readInternalToken(['ACTIVITYPODS_TOKEN']);
        if (!token) throw new MoleculerError('ACTIVITYPODS_TOKEN is not set', 503, 'KEY_UNAVAILABLE');
        return { meta: { $headers: { authorization: `Bearer ${token}` } } };
      };
      return {
        commitDidKey: async ({ canonicalAccountId }) => {
          const result = (await this.broker.call(
            'signing.getAtprotoPublicKey',
            { canonicalAccountId, purpose: 'commit' },
            meta()
          )) as { publicKeyMultibase?: string };
          if (typeof result?.publicKeyMultibase !== 'string' || !result.publicKeyMultibase.startsWith('z')) {
            throw new MoleculerError('Commit public key unavailable', 502, 'KEY_UNAVAILABLE');
          }
          return `did:key:${result.publicKeyMultibase}`;
        },
        signCommit: async ({ did, canonicalAccountId, bytes, rev }) => {
          const result = (await this.broker.call(
            'signing.signAtprotoCommit',
            { canonicalAccountId, did, rev, unsignedCommitBytesBase64: Buffer.from(bytes).toString('base64') },
            meta()
          )) as { signatureBase64Url?: string };
          if (typeof result?.signatureBase64Url !== 'string') {
            throw new MoleculerError('Commit signature unavailable', 502, 'SIGNING_FAILED');
          }
          return new Uint8Array(Buffer.from(result.signatureBase64Url, 'base64url'));
        },
        spaceMac: async ({ canonicalAccountId, acceptSignature, profile, commit, record }) => {
          const result = (await this.broker.call(
            'signing.atprotoSpaceMac',
            {
              canonicalAccountId,
              acceptSignature,
              profile,
              ...(commit ? { commit } : {}),
              ...(record ? { record } : {})
            },
            meta()
          )) as { headers?: Record<string, string> } | null;
          return result?.headers ?? null;
        }
      };
    }
  }
};

// Moleculer's service loader reads the default export.
export default AtprotoRepoService;
