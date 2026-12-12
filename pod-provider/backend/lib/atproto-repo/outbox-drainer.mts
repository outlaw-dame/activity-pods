/**
 * The outbox drainer of one repository shard (plan v2 §2.5, Phase 3 contract §2 and §3).
 *
 * Every commit writes its `#commit` body into the Pod's `outbox` in the commit's own transaction, and the writer marks
 * the DID in the shard index's `pending` table before (and again after) that transaction. The drainer sends a DID's
 * outbox rows to the sequencer in `id` order, then deletes them once the sequencer has confirmed them. Delivery is
 * at least once; the sequencer's unique keys make it exactly once (a resend answers the first seq). A DID leaves
 * `pending` once its outbox is empty. It is woken by each commit and also sweeps `pending` periodically, and on start
 * it drains only the DIDs in `pending`.
 *
 * Besides commits it sequences:
 *  - after a genesis `#commit` (since = null), a `#sync` at that commit, so a relay can start from either;
 *  - for each deleted repository in the shard index's `deleted_repo`, `#account {active: false, status: "deleted"}`;
 *  - once per shard (recorded in the sequencer's meta as `bootstrap:<shardId>`), for every indexed repository that has
 *    no sequenced frame yet: `#identity` (with its handle), `#account` and `#sync` at its current head. Outbox rows
 *    written before the sequencer existed are dropped then: the `#sync` at the head supersedes them. Draining waits
 *    until the bootstrap is done, so no older frame of a bootstrapped DID follows its `#sync`.
 */
import { BlockMap, blocksToCarFile, readCarWithRoot } from '@atproto/car';
import { decode, encode } from '@atproto/lex-cbor';
import type { Cid, LexValue } from '@atproto/lex-data';
import { isLexMap, parseCid } from '@atproto/lex-data';
import { KeyedMutex } from './repo-writer.mts';
import { ACCOUNT_STATUSES } from './sequencer.mts';
import type { EventSequencer, FrameKind, SequenceEvent } from './sequencer.mts';
import type { RepoStore } from './sqlite-repo-store.mts';

export interface OutboxDrainerOptions {
  store: RepoStore;
  sequencer: EventSequencer;
  shardId: string;
  /** The account's current handle, for the bootstrap `#identity` (null when unknown). */
  resolveHandle?: (did: string, canonicalAccountId: string) => Promise<string | null>;
  /** Periodic sweep of `pending` and `deleted_repo` (default 60 s); also the retry delay after a failure. */
  sweepMs?: number;
  /** Outbox rows sent per sequencer call (default 100). */
  batchSize?: number;
  now?: () => number;
  logger?: { info: (message: string) => void; warn: (message: string) => void };
}

interface OutboxRow {
  id: number;
  kind: string;
  rev: string;
  commit_cid: string | null;
  frame_body: Buffer;
}

const KINDS = new Set(['#commit', '#sync', '#identity', '#account']);

/** The `#sync` body of a commit: its DID, revision and a CAR holding only the signed commit block. */
export async function syncBody(
  did: string,
  rev: string,
  commitCid: Cid,
  commitBytes: Uint8Array,
  time: string
): Promise<Uint8Array> {
  const blocks = new BlockMap();
  blocks.set(commitCid, commitBytes);
  return encode({ did, rev, blocks: await blocksToCarFile(commitCid, blocks), time });
}

export class OutboxDrainer {
  private readonly store: RepoStore;
  private readonly sequencer: EventSequencer;
  readonly shardId: string;
  private readonly resolveHandle: (did: string, canonicalAccountId: string) => Promise<string | null>;
  private readonly sweepMs: number;
  private readonly batchSize: number;
  private readonly now: () => number;
  private readonly logger: { info: (message: string) => void; warn: (message: string) => void };
  private readonly mutex = new KeyedMutex();
  private readonly queued = new Set<string>();
  private timer: NodeJS.Timeout | null = null;
  private retryTimer: NodeJS.Timeout | null = null;
  private retries = 0;
  private bootstrapped = false;
  private stopped = false;
  private sweeping: Promise<void> | null = null;

  constructor(options: OutboxDrainerOptions) {
    this.store = options.store;
    this.sequencer = options.sequencer;
    this.shardId = options.shardId;
    this.resolveHandle = options.resolveHandle ?? (async () => null);
    this.sweepMs = Math.max(10, options.sweepMs ?? 60_000);
    this.batchSize = Math.max(1, options.batchSize ?? 100);
    this.now = options.now ?? Date.now;
    this.logger = options.logger ?? { info: () => undefined, warn: () => undefined };
  }

  get bootstrapKey(): string {
    return `bootstrap:${this.shardId}`;
  }

  /** Start: bootstrap (once per shard), then drain `pending` and `deleted_repo`, then sweep periodically. */
  start(): Promise<void> {
    this.stopped = false;
    this.timer = setInterval(() => void this.sweep(), this.sweepMs);
    this.timer.unref();
    return this.sweep();
  }

  stop() {
    this.stopped = true;
    if (this.timer) clearInterval(this.timer);
    if (this.retryTimer) clearTimeout(this.retryTimer);
    this.timer = null;
    this.retryTimer = null;
  }

  /** Whether the once-per-shard bootstrap is done (draining starts after it). */
  get ready(): boolean {
    return this.bootstrapped;
  }

  /** Wake for one DID (after its commit), or for the deleted repositories. */
  wake(did?: string) {
    if (this.stopped) return;
    if (!this.bootstrapped) {
      // Drained after the bootstrap (`pending` holds it meanwhile); try the bootstrap now.
      void this.sweep();
      return;
    }
    if (!did) {
      void this.drainDeleted().catch(error => this.warn('deleted repositories', error));
      return;
    }
    if (this.queued.has(did)) return;
    this.queued.add(did);
    void this.drainDid(did)
      .catch(error => this.warn(did, error))
      .finally(() => this.queued.delete(did));
  }

  /** One pass: bootstrap if needed, every pending DID, every deleted repository. Never throws. */
  sweep(): Promise<void> {
    if (this.sweeping) return this.sweeping;
    this.sweeping = (async () => {
      try {
        if (this.stopped) return;
        if (!this.bootstrapped) {
          await this.bootstrap();
          this.bootstrapped = true;
        }
        for (const did of this.store.pendingDids()) {
          if (this.stopped) return;
          await this.drainDid(did).catch(error => this.warn(did, error));
        }
        await this.drainDeleted();
        this.retries = 0;
      } catch (error) {
        this.warn('sweep', error);
        // Retried sooner than the next sweep (a sequencer on another shard may just be starting): 1 s, 2 s, 4 s, ...
        if (!this.stopped && !this.retryTimer) {
          const delay = Math.min(this.sweepMs, 1000 * 2 ** Math.min(this.retries, 10));
          this.retries += 1;
          this.retryTimer = setTimeout(() => {
            this.retryTimer = null;
            void this.sweep();
          }, delay);
          this.retryTimer.unref();
        }
      } finally {
        this.sweeping = null;
      }
    })();
    return this.sweeping;
  }

  private warn(what: string, error: unknown) {
    this.logger.warn(`[atproto-repo] outbox drain (${what}) failed, retried later: ${(error as Error).message}`);
  }

  /**
   * Sequence the DID's outbox in `id` order, deleting rows once confirmed, and clear `pending` when it is empty.
   * Throws when the sequencer is unreachable (the rows stay and are retried).
   */
  async drainDid(did: string): Promise<void> {
    await this.mutex.run(did, async () => {
      for (;;) {
        let rows: OutboxRow[];
        try {
          rows = await this.store.use(did, handle => {
            const batch = handle.db
              .prepare('SELECT id, kind, rev, commit_cid, frame_body FROM outbox ORDER BY id LIMIT ?')
              .all(this.batchSize) as OutboxRow[];
            // Cleared in the same synchronous step that saw the outbox empty: a commit marks the DID again after its
            // transaction, so a row written after this read is never left without its mark.
            if (batch.length === 0) this.store.clearPending(did);
            return batch;
          });
        } catch (error) {
          if ((error as { type?: string }).type === 'RepoNotFound') {
            this.store.clearPending(did);
            return;
          }
          throw error;
        }
        if (rows.length === 0) return;
        const events: SequenceEvent[] = [];
        for (const row of rows) events.push(...(await this.eventsOf(did, row)));
        await this.sequencer.append(events);
        const lastId = (rows[rows.length - 1] as OutboxRow).id;
        await this.store.use(did, handle => {
          handle.db.prepare('DELETE FROM outbox WHERE id <= ?').run(lastId);
        });
      }
    });
  }

  /** The sequencer events of one outbox row (a genesis `#commit` is followed by its `#sync`). */
  private async eventsOf(did: string, row: OutboxRow): Promise<SequenceEvent[]> {
    if (!KINDS.has(row.kind)) throw new Error(`outbox row ${row.id} has an unknown kind ${row.kind}`);
    const kind = row.kind as FrameKind;
    const body = new Uint8Array(row.frame_body);
    if (kind === '#identity' || kind === '#account') {
      // Unique per row: a repository deleted and created again starts with another genesis revision.
      return [{ did, kind, eventId: `outbox:${did}:${row.rev}:${row.id}`, body }];
    }
    const event: SequenceEvent = { did, kind, rev: row.rev, commitCid: row.commit_cid, body };
    if (kind !== '#commit') return [event];
    const decoded = decode(body) as Record<string, LexValue>;
    if (!isLexMap(decoded) || decoded.since !== null) return [event];
    const car = await readCarWithRoot(decoded.blocks as Uint8Array);
    const commitBytes = car.blocks.get(car.root);
    if (!commitBytes) throw new Error(`genesis commit of ${did} is not in its CAR`);
    const time = typeof decoded.time === 'string' ? decoded.time : new Date(this.now()).toISOString();
    return [
      event,
      {
        did,
        kind: '#sync',
        rev: row.rev,
        commitCid: row.commit_cid,
        body: await syncBody(did, row.rev, car.root, commitBytes, time)
      }
    ];
  }

  /** `#account {active: false, status: "deleted"}` for every deleted repository not yet announced. */
  async drainDeleted(): Promise<void> {
    for (const deleted of this.store.deletedRepos()) {
      if (this.stopped) return;
      await this.sequencer.append([
        {
          did: deleted.did,
          kind: '#account',
          eventId: `deleted:${deleted.did}:${deleted.deletedAt}`,
          body: encode({ did: deleted.did, time: deleted.deletedAt, active: false, status: 'deleted' })
        }
      ]);
      this.store.clearDeleted(deleted.did, deleted.deletedAt);
    }
  }

  /** Once per shard: `#identity`, `#account` and `#sync` at the head of every repository with no sequenced frame. */
  async bootstrap(): Promise<{ bootstrapped: number; skipped: number } | null> {
    if (await this.sequencer.getMeta(this.bootstrapKey)) return null;
    let after: string | undefined;
    let bootstrapped = 0;
    let skipped = 0;
    for (;;) {
      const page = this.store.listIndex({ limit: 200, after });
      for (const entry of page) {
        if (this.stopped) throw new Error('stopped');
        const done = await this.bootstrapDid(entry.did, entry.canonicalAccountId, entry.status);
        if (done) bootstrapped += 1;
        else skipped += 1;
      }
      const last = page[page.length - 1];
      if (!last || page.length < 200) break;
      after = last.did;
    }
    await this.sequencer.setMeta(this.bootstrapKey, new Date(this.now()).toISOString());
    this.logger.info(
      `[atproto-repo] firehose bootstrap of shard ${this.shardId}: ${bootstrapped} repositories announced, ${skipped} skipped`
    );
    return { bootstrapped, skipped };
  }

  private async bootstrapDid(did: string, canonicalAccountId: string, status: string): Promise<boolean> {
    return this.mutex.run(did, async () => {
      if (await this.sequencer.hasEvents(did)) return false;
      let state: { head: { cid: string; rev: string }; commitBytes: Uint8Array; handle: string | null } | null;
      try {
        // Synchronous, in one transaction: no commit can land between reading the head and dropping the rows.
        state = await this.store.use(did, handle =>
          handle.db
            .transaction(() => {
              const head = handle.storage.head();
              if (!head) return null;
              const block = handle.db.prepare('SELECT content FROM repo_block WHERE cid = ?').get(head.cid) as
                | { content: Buffer }
                | undefined;
              if (!block) throw new Error(`head commit block of ${did} is missing`);
              // The handle the account was created with, in case the binding has none.
              const identityRow = handle.db
                .prepare("SELECT frame_body FROM outbox WHERE kind = '#identity' ORDER BY id DESC LIMIT 1")
                .get() as { frame_body: Buffer } | undefined;
              let outboxHandle: string | null = null;
              if (identityRow) {
                const body = decode(new Uint8Array(identityRow.frame_body)) as Record<string, LexValue>;
                if (typeof body?.handle === 'string') outboxHandle = body.handle;
              }
              // The rows written before the sequencer existed: superseded by the `#sync` at the head. Dropped before
              // the events are sent, so a crash in between bootstraps this DID again at its (then) head.
              handle.db.prepare('DELETE FROM outbox').run();
              return { head, commitBytes: new Uint8Array(block.content), handle: outboxHandle };
            })
            .immediate()
        );
      } catch (error) {
        if ((error as { type?: string }).type === 'RepoNotFound') return false;
        throw error;
      }
      if (!state) return false;
      let handleName: string | null = null;
      try {
        handleName = (await this.resolveHandle(did, canonicalAccountId)) ?? state.handle;
      } catch {
        handleName = state.handle;
      }
      const time = new Date(this.now()).toISOString();
      const identity: Record<string, LexValue> = { did, time };
      if (handleName) identity.handle = handleName;
      const active = status === 'active';
      const account: Record<string, LexValue> = { did, time, active };
      if (!active) account.status = ACCOUNT_STATUSES.includes(status) ? status : 'deactivated';
      await this.sequencer.append([
        { did, kind: '#identity', eventId: `bootstrap:${did}:identity:${state.head.rev}`, body: encode(identity) },
        { did, kind: '#account', eventId: `bootstrap:${did}:account:${state.head.rev}`, body: encode(account) },
        {
          did,
          kind: '#sync',
          rev: state.head.rev,
          commitCid: state.head.cid,
          body: await syncBody(did, state.head.rev, parseCid(state.head.cid), state.commitBytes, time)
        }
      ]);
      return true;
    });
  }
}
