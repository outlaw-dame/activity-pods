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
 *  - for each deleted repository in the shard index's `deleted_repo`, `#account {active: false, status: "deleted"}`.
 *    A deletion does not wait for the sequencer: rows still in the outbox are dropped with the repository (the final
 *    `#account deleted` supersedes them), and that event waits in `deleted_repo` until the sequencer takes it;
 *  - once per shard (recorded in the sequencer's meta as `bootstrap:<shardId>`), for every indexed repository that has
 *    no sequenced frame yet: `#identity` (with its handle), `#account` and `#sync` at its current head. Outbox rows
 *    written before the sequencer existed are dropped then: the `#sync` at the head supersedes them. Draining waits
 *    until the bootstrap is done, so no older frame of a bootstrapped DID follows its `#sync`.
 *
 * Batches are capped by rows (batchSize) and by bytes (maxBatchBytes, at least one row), so one `sequencerAppend`
 * never carries more than a few MB over the transporter.
 *
 * A row the sequencer keeps refusing (it fails validation, or its body cannot be decoded here) must not stall its DID
 * forever. After a refused batch the DID is drained one row at a time, so the refused row is known; after
 * maxRowAttempts consecutive refusals of the same row it is moved to the shard index's `outbox_quarantine` (its data
 * kept), an error is logged with the DID and row id, and the DID goes on:
 *  - a `#identity`/`#account` row is simply skipped (a later event of its kind supersedes it);
 *  - a `#commit`/`#sync` row cannot be skipped silently: the next `#commit` would name a `since`/`prevData` the relays
 *    never saw. So, in one transaction of the Pod file, the remaining `#commit`/`#sync` rows are dropped and a `#sync`
 *    at the repository's current head is queued in their place (Sync 1.1: a relay resynchronises the repository from a
 *    `#sync`); later commits follow that head.
 * A sequencer that is unreachable is not a refusal: the rows stay and are retried, however long it takes.
 */
import { BlockMap, blocksToCarFile, readCarWithRoot } from '@atproto/car';
import { decode, encode } from '@atproto/lex-cbor';
import type { Cid, LexValue } from '@atproto/lex-data';
import { isLexMap, parseCid } from '@atproto/lex-data';
import { KeyedMutex } from './repo-writer.mts';
import { ACCOUNT_STATUSES } from './sequencer.mts';
import type { EventSequencer, FrameKind, SequenceEvent } from './sequencer.mts';
import { IMPORTING_STATUS } from './sqlite-repo-store.mts';
import type { RepoStore } from './sqlite-repo-store.mts';

export interface OutboxDrainerOptions {
  store: RepoStore;
  sequencer: EventSequencer;
  shardId: string;
  /** The account's current handle, for the bootstrap `#identity` (null when unknown). */
  resolveHandle?: (did: string, canonicalAccountId: string) => Promise<string | null>;
  /** Periodic sweep of `pending` and `deleted_repo` (default 60 s); also the retry delay after a failure. */
  sweepMs?: number;
  /** Outbox rows sent per sequencer call, at most (default 100). */
  batchSize?: number;
  /** Bytes of outbox bodies sent per sequencer call, about (default 3 MiB, ~4 MiB as base64; at least one row). */
  maxBatchBytes?: number;
  /** Consecutive refusals of one row before it is quarantined (default 5). */
  maxRowAttempts?: number;
  now?: () => number;
  logger?: DrainerLogger;
}

export interface DrainerLogger {
  info: (message: string) => void;
  warn: (message: string) => void;
  error?: (message: string) => void;
}

interface OutboxRow {
  id: number;
  kind: string;
  rev: string;
  commit_cid: string | null;
  frame_body: Buffer;
  internal: string | null;
  created_at: string | null;
}

/** An outbox row whose events could not be built here (its body does not decode, or its kind is unknown). */
class BadRowError extends Error {
  readonly index: number;
  constructor(index: number, cause: unknown) {
    super((cause as Error)?.message ?? String(cause));
    this.index = index;
  }
}

/** Whether the sequencer refused the events themselves (as opposed to being unreachable or failing for a while). */
export function isRefusal(error: unknown): boolean {
  if (error instanceof BadRowError) return true;
  const { code, type } = (error ?? {}) as { code?: unknown; type?: unknown };
  return code === 400 || code === 413 || code === 422 || type === 'InvalidRequest' || type === 'VALIDATION_ERROR';
}

const COMMIT_KINDS = new Set(['#commit', '#sync']);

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
  private readonly maxBatchBytes: number;
  private readonly maxRowAttempts: number;
  private readonly now: () => number;
  private readonly logger: DrainerLogger;
  private readonly mutex = new KeyedMutex();
  private readonly queued = new Set<string>();
  /** DIDs woken while their drain was running: drained once more when it ends (a wake must never be lost). */
  private readonly rewake = new Set<string>();
  /** DIDs drained one row at a time after a refused batch, until the refused row is found and dealt with. */
  private readonly singleRow = new Set<string>();
  /** Per DID: the row refused last and how many times in a row. */
  private readonly refusals = new Map<string, { rowId: number; count: number }>();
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
    this.maxBatchBytes = Math.max(1, options.maxBatchBytes ?? 3 * 1024 * 1024);
    this.maxRowAttempts = Math.max(1, options.maxRowAttempts ?? 5);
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
    if (this.queued.has(did)) {
      // The running drain may already have seen the outbox empty (and cleared `pending`): drain again after it.
      this.rewake.add(did);
      return;
    }
    this.queued.add(did);
    void this.drainDid(did)
      .catch(error => this.warn(did, error))
      .finally(() => {
        this.queued.delete(did);
        if (this.rewake.delete(did)) this.wake(did);
      });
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
   * Throws when the sequencer is unreachable (the rows stay and are retried), and when it refused a row that is not
   * yet quarantined (see the module comment).
   */
  async drainDid(did: string): Promise<void> {
    await this.mutex.run(did, async () => {
      for (;;) {
        const batch = await this.readBatch(did, this.singleRow.has(did) ? 1 : this.batchSize);
        const rows = batch?.rows ?? null;
        if (batch === null || rows === null || rows.length === 0) {
          this.singleRow.delete(did);
          this.refusals.delete(did);
          return;
        }
        let sent: OutboxRow[] = rows;
        try {
          const events: SequenceEvent[] = [];
          for (let index = 0; index < rows.length; index += 1) {
            try {
              events.push(...(await this.eventsOf(did, rows[index] as OutboxRow)));
            } catch (error) {
              if (index === 0) {
                sent = rows.slice(0, 1);
                throw new BadRowError(0, error);
              }
              // Send the rows before it (their events are built); the bad one is then first on the next round.
              sent = rows.slice(0, index);
              break;
            }
          }
          await this.sequencer.append(events);
        } catch (error) {
          if (!isRefusal(error)) throw error;
          if (sent.length > 1) {
            // Which row was refused is unknown: go one row at a time until the refused one is first.
            this.singleRow.add(did);
            continue;
          }
          const row = sent[0] as OutboxRow;
          const last = this.refusals.get(did);
          const count = last && last.rowId === row.id ? last.count + 1 : 1;
          this.refusals.set(did, { rowId: row.id, count });
          if (count < this.maxRowAttempts) throw error;
          await this.quarantine(did, row, error, count, batch.incarnation);
          this.refusals.delete(did);
          this.singleRow.delete(did);
          continue;
        }
        const lastId = (sent[sent.length - 1] as OutboxRow).id;
        // Outbox ids restart in a recreated repository: acknowledge only in the incarnation the rows were read from.
        const deleted = await this.store
          .use(did, handle => {
            if (handle.info.createdAt !== batch.incarnation) return false;
            handle.db.prepare('DELETE FROM outbox WHERE id <= ?').run(lastId);
            return true;
          })
          .catch(error => {
            // Deleted meanwhile: its `#account deleted` follows (drainDeleted waits for this drain).
            if ((error as { type?: string }).type === 'RepoNotFound') return false;
            throw error;
          });
        if (this.refusals.get(did)?.rowId === (sent[0] as OutboxRow).id) this.refusals.delete(did);
        if (!deleted) {
          this.store.clearPending(did);
          return;
        }
      }
    });
  }

  /**
   * The next outbox rows of the DID: at most `limit` and about maxBatchBytes of bodies (at least one). Clears `pending`
   * when the outbox is empty; null when the repository is gone.
   */
  private async readBatch(did: string, limit: number): Promise<{ rows: OutboxRow[]; incarnation: string } | null> {
    try {
      return await this.store.use(did, handle => {
        const iterator = handle.db
          .prepare('SELECT id, kind, rev, commit_cid, frame_body, internal, created_at FROM outbox ORDER BY id LIMIT ?')
          .iterate(limit) as IterableIterator<OutboxRow>;
        const batch: OutboxRow[] = [];
        let bytes = 0;
        try {
          for (const row of iterator) {
            if (batch.length > 0 && bytes + row.frame_body.length > this.maxBatchBytes) break;
            batch.push(row);
            bytes += row.frame_body.length;
          }
        } finally {
          iterator.return?.();
        }
        // Cleared in the same synchronous step that saw the outbox empty: a commit marks the DID again after its
        // transaction, so a row written after this read is never left without its mark.
        if (batch.length === 0) this.store.clearPending(did);
        // The Pod file's creation time names this incarnation of the repository (a deleted and recreated DID has a
        // new one), so rows read here are never acknowledged in a later repository whose ids restarted.
        return { rows: batch, incarnation: handle.info.createdAt };
      });
    } catch (error) {
      if ((error as { type?: string }).type === 'RepoNotFound') {
        this.store.clearPending(did);
        return null;
      }
      throw error;
    }
  }

  /**
   * Give up on a row the sequencer keeps refusing: keep it in `outbox_quarantine`, log an error, and take it out of
   * the outbox. A `#commit`/`#sync` row is replaced by a `#sync` at the current head (see the module comment).
   */
  private async quarantine(
    did: string,
    row: OutboxRow,
    error: unknown,
    attempts: number,
    incarnation: string
  ): Promise<void> {
    const message = (error as Error)?.message ?? String(error);
    this.store.quarantineOutboxRow(did, {
      rowId: row.id,
      kind: row.kind,
      rev: row.rev,
      commitCid: row.commit_cid,
      frameBody: new Uint8Array(row.frame_body),
      internal: row.internal,
      createdAt: row.created_at,
      error: message,
      attempts
    });
    const replace = COMMIT_KINDS.has(row.kind);
    (this.logger.error ?? this.logger.warn)(
      `[atproto-repo] outbox row ${row.id} of ${did} (${row.kind} rev ${row.rev}) was refused ${attempts} times and ` +
        `is quarantined in outbox_quarantine: ${message}` +
        (replace ? '; its commit chain is replaced by a #sync at the current head' : '')
    );
    if (!replace) {
      await this.store.use(did, handle => {
        if (handle.info.createdAt !== incarnation) return;
        handle.db.prepare('DELETE FROM outbox WHERE id = ?').run(row.id);
      });
      return;
    }
    // The #sync body is built outside the transaction (async); the transaction checks the head did not move meanwhile.
    for (let attempt = 0; attempt < 5; attempt += 1) {
      const state = await this.store.use(did, handle => {
        const head = handle.storage.head();
        if (!head) return null;
        const block = handle.db.prepare('SELECT content FROM repo_block WHERE cid = ?').get(head.cid) as
          | { content: Buffer }
          | undefined;
        if (!block) throw new Error(`head commit block of ${did} is missing`);
        return { head, commitBytes: new Uint8Array(block.content) };
      });
      const time = new Date(this.now()).toISOString();
      const body = state
        ? await syncBody(did, state.head.rev, parseCid(state.head.cid), state.commitBytes, time)
        : null;
      const done = await this.store.use(did, handle =>
        handle.db
          .transaction(() => {
            // Recreated meanwhile: the row is not in this repository, whose own events stay queued.
            if (handle.info.createdAt !== incarnation) return true;
            const head = handle.storage.head();
            if ((head?.cid ?? null) !== (state?.head.cid ?? null)) return false;
            handle.db.prepare('DELETE FROM outbox WHERE id = ?').run(row.id);
            // Every #commit/#sync still queued is older than (or at) the head: superseded by the #sync below.
            const dropped = handle.db.prepare("DELETE FROM outbox WHERE kind IN ('#commit', '#sync')").run().changes;
            // A refused #sync of this very head would only be refused again.
            const sameSync = row.kind === '#sync' && row.commit_cid === state?.head.cid;
            if (state && body && !sameSync) {
              handle.db
                .prepare(
                  'INSERT INTO outbox (kind, rev, commit_cid, frame_body, internal, created_at) VALUES (?, ?, ?, ?, ?, ?)'
                )
                .run(
                  '#sync',
                  state.head.rev,
                  state.head.cid,
                  Buffer.from(body),
                  JSON.stringify({ did, supersedes: row.id, dropped }),
                  time
                );
            }
            return true;
          })
          .immediate()
      );
      if (done) return;
    }
    throw new Error(`the head of ${did} kept moving while replacing quarantined row ${row.id}; retried later`);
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
      // After any drain of the DID still running (it may be sending commits read before the deletion).
      await this.mutex.run(deleted.did, async () => {
        await this.sequencer.append([
          {
            did: deleted.did,
            kind: '#account',
            eventId: `deleted:${deleted.did}:${deleted.deletedAt}`,
            body: encode({ did: deleted.did, time: deleted.deletedAt, active: false, status: 'deleted' })
          }
        ]);
        this.store.clearDeleted(deleted.did, deleted.deletedAt);
      });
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

  private async bootstrapDid(did: string, canonicalAccountId: string, listedStatus: string): Promise<boolean> {
    return this.mutex.run(did, async () => {
      if (await this.sequencer.hasEvents(did)) return false;
      // An account that is moving in is announced when it is activated, not before.
      if (this.store.indexEntry(did)?.status === IMPORTING_STATUS) return false;
      let state: {
        head: { cid: string; rev: string };
        commitBytes: Uint8Array;
        handle: string | null;
        status: string;
      } | null;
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
              // The status as of this step (the listed page may be stale): a status change writes the index and its
              // outbox row in one synchronous step, so the row just dropped is never newer than the status read here.
              const current = this.store.indexEntry(did);
              return {
                head,
                commitBytes: new Uint8Array(block.content),
                handle: outboxHandle,
                status: current?.status ?? listedStatus
              };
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
      const status = state.status;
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
