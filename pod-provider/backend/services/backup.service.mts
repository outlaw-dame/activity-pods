/**
 * backup: encrypted backups of the Pod provider to S3-compatible object storage (Backblaze B2, Cloudflare R2,
 * Railway buckets, AWS S3).
 *
 * What a run copies (see lib/backup/run.mts):
 *   - every Oxigraph dataset (each Pod and `settings`) as N-Quads from one snapshot, checked by the completion line of
 *     our Oxigraph patch 0005 (`GET /<dataset>/data?backup=1`);
 *   - each Pod's ATProto repository (repo.sqlite, through SQLite's online backup) with its pod.json, and the shard's
 *     shard.sqlite and sequencer.sqlite, when this process owns the shard;
 *   - the login keys folder (utils/jwt-key-dir.mts) and the uploads folder (POD_UPLOADS_DIR).
 * Every object is compressed (zstd) and encrypted (age) to BACKUP_AGE_RECIPIENTS before it leaves the process:
 * the datasets hold the actors' private keys. The server has public keys only; the key that decrypts is the
 * operator's, kept offline, and given to scripts/backup-restore.mts at restore time.
 * Not covered here: Postgres (Railway point-in-time recovery, then a pg_dump job) and the R2 media bucket.
 *
 * Schedule: BACKUP_CRON (UTC, default 03:30 daily); the run on BACKUP_FULL_WEEKDAY (default Sunday) uploads
 * everything, the other days only what changed since it. Retention is the bucket's job (lifecycle rules, Object
 * Lock): this service never deletes or overwrites an object.
 *
 * Off until a target exists: every one of BACKUP_S3_ENDPOINT, BACKUP_S3_REGION, BACKUP_S3_BUCKET,
 * BACKUP_S3_ACCESS_KEY_ID, BACKUP_S3_SECRET_ACCESS_KEY and BACKUP_AGE_RECIPIENTS must be set (one log line says
 * which are missing). In distributed mode it runs on one node only, the one named by BACKUP_NODE_ID.
 * See docs/deploy/staging-and-production.md, "Backups".
 *
 * A run still going after BACKUP_RUN_TIMEOUT_MINUTES (default 360) is aborted and reported failed; stopping the
 * service aborts a run in progress too (waiting up to 30 s for it to wind down).
 *
 * Actions: backup.run ({ full? }) runs now, backup.status reports the last run, backup.deleteDataset (called when
 * an account is deleted) forgets the Pod's copy reference; the copies already stored expire with the bucket's
 * retention. Event: backup.failed ({ runId, runClass, failed, error }) after a failed run, a run that threw, and a
 * scheduled run skipped because the previous one was still going (runId null in the last two).
 */
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import moleculer from 'moleculer';
import { readBackupConfig } from '../lib/backup/config.mts';
import type { BackupConfig, BackupConfigResult } from '../lib/backup/config.mts';
import type { ObjectStore } from '../lib/backup/object-store.mts';
import { createOxigraphSource } from '../lib/backup/oxigraph-source.mts';
import { runBackup } from '../lib/backup/run.mts';
import type { RunResult, RunSources } from '../lib/backup/run.mts';
import { nextRun } from '../lib/backup/schedule.mts';
import { assertRecipients } from '../lib/backup/seal.mts';
import { createS3ObjectStore } from '../lib/backup/s3-object-store.mts';
import { emptyState, loadState, saveState, targetFingerprint } from '../lib/backup/state.mts';
import type { BackupState, RunSummary } from '../lib/backup/state.mts';
import { REPO_SERVICE_NAME } from '../lib/atproto-repo/repo-router.mts';
import { resolveJwtKeyDir } from '../utils/jwt-key-dir.mts';

// config.js is CommonJS; it loads the .env files and resolves the triplestore settings. It is read when the service
// is created, not when this module loads, so tests can load the module without a full environment.
const require = createRequire(import.meta.url);

const {
  Errors: { MoleculerError }
} = moleculer;

const WEEKDAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
/** setTimeout's limit; a later run is reached in steps. */
const MAX_TIMER_MS = 2 ** 31 - 1;
/** How long stopping the service waits for an aborted run to wind down. */
const STOP_WAIT_MS = 30_000;
/** The prefix of each run's temporary folder (lib/backup/run.mts). */
const TEMP_DIR_PREFIX = 'activitypods-backup-';

const formatDuration = (ms: number) => (ms >= 60_000 ? `${Math.round(ms / 60_000)} min` : `${ms} ms`);

/** The fingerprint of the target weekly copies are reused in (lib/backup/state.mts). */
export function configFingerprint(config: BackupConfig): string {
  return targetFingerprint({
    endpoint: config.s3.endpoint,
    bucket: config.s3.bucket,
    prefix: config.prefix,
    recipients: config.recipients,
    weeklyLockDays: config.objectLockDays.weekly,
    weeklyExpiryDays: config.objectExpiryDays.weekly
  });
}

/** Remove run folders left by a process that stopped mid-run (they hold sealed objects, never plaintext dumps). */
async function removeStaleTempDirs(tempRoot: string): Promise<number> {
  let names: string[];
  try {
    names = await fs.promises.readdir(tempRoot);
  } catch {
    return 0;
  }
  let removed = 0;
  for (const name of names) {
    if (!name.startsWith(TEMP_DIR_PREFIX)) continue;
    await fs.promises.rm(path.join(tempRoot, name), { recursive: true, force: true });
    removed += 1;
  }
  return removed;
}

/** The configuration from the environment and the backend's own settings. */
export function backupConfigFromEnv(env: NodeJS.ProcessEnv = process.env): BackupConfigResult {
  const CONFIG = require('../config/config.js');
  return readBackupConfig(env, {
    triplestore: { url: CONFIG.SPARQL_ENDPOINT, user: CONFIG.JENA_USER, password: CONFIG.JENA_PASSWORD },
    jwtDir: resolveJwtKeyDir(env, path.resolve(import.meta.dirname, '../jwt')),
    uploadsDir: env.POD_UPLOADS_DIR?.trim() || path.resolve(import.meta.dirname, '../uploads'),
    tempRoot: os.tmpdir()
  });
}

interface LocalRepoService {
  store?: { dir: string; backupShardIndex: (dest: string) => Promise<void> } | null;
}

/** The backup.failed event. */
interface FailedPayload {
  runId: string | null;
  runClass: string;
  failed: number | null;
  error: string | null;
}

interface BackupServiceThis {
  configResult: BackupConfigResult;
  state: BackupState | null;
  running: Promise<RunResult> | null;
  /** Aborts the run in progress. */
  runAbort: AbortController | null;
  /** Datasets forgotten (account deleted) while the current run was going. */
  forgottenDuringRun: Set<string>;
  stopping: boolean;
  timer: ReturnType<typeof setTimeout> | null;
  nextAt: Date | null;
  broker: {
    nodeID: string;
    emit: (event: string, payload: Record<string, unknown>) => Promise<void> | void;
    getLocalService: (name: string) => unknown;
  };
  logger: { info: (...a: unknown[]) => void; warn: (...a: unknown[]) => void; error: (...a: unknown[]) => void };
  readConfig: () => BackupConfigResult;
  createObjectStore: (config: BackupConfig) => ObjectStore;
  createSources: (config: BackupConfig) => RunSources;
  currentState: (config: BackupConfig) => Promise<BackupState>;
  scheduleNext: () => void;
  runScheduled: (full: boolean) => Promise<void>;
  startRun: (full: boolean) => Promise<RunResult>;
  emitFailed: (payload: FailedPayload) => Promise<void>;
}

export const BackupService = {
  name: 'backup',

  created(this: BackupServiceThis) {
    this.state = null;
    this.running = null;
    this.runAbort = null;
    this.forgottenDuringRun = new Set();
    this.stopping = false;
    this.timer = null;
    this.nextAt = null;
    this.configResult = this.readConfig();
    if (this.configResult.enabled) {
      try {
        assertRecipients(this.configResult.config.recipients);
      } catch (error) {
        this.configResult = { enabled: false, reason: `BACKUP_AGE_RECIPIENTS: ${(error as Error).message}` };
      }
    }
    const distributed = (process.env.SEMAPPS_MOLECULER_MODE || '').trim() === 'distributed';
    const runner = (process.env.BACKUP_NODE_ID || '').trim();
    if (this.configResult.enabled && distributed && runner !== this.broker.nodeID) {
      this.configResult = {
        enabled: false,
        reason: runner
          ? `runs on node ${runner}, not on this one`
          : 'distributed mode runs it on one node only: set BACKUP_NODE_ID to that node'
      };
    }
  },

  async started(this: BackupServiceThis) {
    const result = this.configResult;
    if (!result.enabled) {
      this.logger.info(`[backup] off: ${result.reason}`);
      return;
    }
    const { config } = result;
    const stale = await removeStaleTempDirs(config.tempRoot);
    if (stale > 0) this.logger.info(`[backup] removed ${stale} temporary folder(s) left by an interrupted run`);
    this.state = await this.currentState(config);
    this.scheduleNext();
    this.logger.info(
      `[backup] on: ${config.schedule.expression} (UTC), everything on ${WEEKDAYS[config.fullWeekday]}, to ` +
        `${new URL(config.s3.endpoint).host}/${config.s3.bucket}/${config.prefix}, ` +
        `${config.recipients.length} recipient(s), object lock (days, daily/weekly) ` +
        `${config.objectLockDays.daily ?? 'off'}/${config.objectLockDays.weekly ?? 'off'}; ` +
        `next run ${this.nextAt?.toISOString() ?? 'never'}`
    );
  },

  async stopped(this: BackupServiceThis) {
    this.stopping = true;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    // A run in progress is aborted: it writes no manifest, its temporary files are removed and it is reported failed.
    const running = this.running;
    if (running) {
      this.runAbort?.abort(new Error('the service is stopping'));
      let timer: ReturnType<typeof setTimeout> | undefined;
      const waited = new Promise<'timeout'>(resolve => {
        timer = setTimeout(() => resolve('timeout'), STOP_WAIT_MS);
      });
      const outcome = await Promise.race([
        running.then(
          () => 'ended' as const,
          () => 'ended' as const
        ),
        waited
      ]);
      clearTimeout(timer);
      if (outcome === 'timeout') this.logger.warn('[backup] the aborted run did not end in time; stopping anyway');
    }
  },

  actions: {
    run: {
      params: { full: { type: 'boolean', optional: true } },
      async handler(this: BackupServiceThis, ctx: { params: { full?: boolean } }): Promise<RunSummary> {
        if (!this.configResult.enabled) {
          throw new MoleculerError(`Backups are off: ${this.configResult.reason}`, 409, 'BACKUP_OFF');
        }
        if (this.running) throw new MoleculerError('A backup run is in progress', 409, 'BACKUP_RUNNING');
        return (await this.startRun(Boolean(ctx.params.full))).summary;
      }
    },

    async status(this: BackupServiceThis) {
      const result = this.configResult;
      if (!result.enabled) return { enabled: false, reason: result.reason };
      const { config } = result;
      const state = await this.currentState(config);
      return {
        enabled: true,
        running: Boolean(this.running),
        schedule: { cron: config.schedule.expression, fullOn: WEEKDAYS[config.fullWeekday], next: this.nextAt },
        target: { host: new URL(config.s3.endpoint).host, bucket: config.s3.bucket, prefix: config.prefix },
        lastRun: state.lastRun,
        lastSuccess: state.lastSuccess
      };
    },

    deleteDataset: {
      params: { dataset: { type: 'string', min: 1 } },
      async handler(this: BackupServiceThis, ctx: { params: { dataset: string } }) {
        const result = this.configResult;
        if (!result.enabled) return { forgotten: false };
        const state = await this.currentState(result.config);
        const id = `oxigraph:${ctx.params.dataset}`;
        const forgotten = id in state.weekly;
        if (this.running) this.forgottenDuringRun.add(id);
        // One dataset fewer is expected in the next listing (runBackup refuses one that shrinks suddenly).
        const counted = typeof state.weeklyDatasetCount === 'number' && state.weeklyDatasetCount > 0;
        if (counted) state.weeklyDatasetCount! -= 1;
        if (forgotten || counted) {
          delete state.weekly[id];
          // An account's deletion waits on this call; a state file that cannot be written must not stop it.
          await saveState(result.config.stateFile, state).catch((error: unknown) =>
            this.logger.warn(`[backup] state file not saved: ${(error as Error).message}`)
          );
        }
        this.logger.info(
          '[backup] a Pod dataset was deleted; its stored copies expire with the bucket retention (no backup is deleted)'
        );
        return { forgotten };
      }
    }
  },

  methods: {
    readConfig(): BackupConfigResult {
      return backupConfigFromEnv(process.env);
    },

    createObjectStore(config: BackupConfig): ObjectStore {
      return createS3ObjectStore(config.s3);
    },

    createSources(this: BackupServiceThis, config: BackupConfig): RunSources {
      // The ATProto repository files are on the volume of the process that owns the shard; in single-process mode
      // that is this one. Its store is the only connection that can read shard.sqlite (exclusive locking mode).
      const repo = this.broker.getLocalService(REPO_SERVICE_NAME) as LocalRepoService | undefined;
      const store = repo?.store;
      return {
        oxigraph: createOxigraphSource(config.triplestore),
        atproto: store
          ? { dir: store.dir, backupShardIndex: (dest: string) => store.backupShardIndex(dest) }
          : { dir: null, reason: 'this process owns no ATProto repository shard' },
        jwtDir: config.jwtDir,
        uploadsDir: config.uploadsDir
      };
    },

    async currentState(this: BackupServiceThis, config: BackupConfig): Promise<BackupState> {
      if (!this.state) {
        try {
          this.state = await loadState(config.stateFile);
        } catch (error) {
          this.logger.warn(`[backup] state file unreadable, starting afresh: ${(error as Error).message}`);
          this.state = emptyState();
        }
      }
      return this.state;
    },

    scheduleNext(this: BackupServiceThis) {
      const result = this.configResult;
      if (!result.enabled || this.stopping) return;
      const { config } = result;
      this.nextAt = nextRun(config.schedule, new Date());
      if (!this.nextAt) return;
      const at = this.nextAt;
      const wait = () => {
        const delay = at.getTime() - Date.now();
        if (delay > MAX_TIMER_MS) {
          this.timer = setTimeout(wait, MAX_TIMER_MS);
          return;
        }
        this.timer = setTimeout(
          () => {
            this.timer = null;
            this.runScheduled(at.getUTCDay() === config.fullWeekday)
              .catch((error: unknown) =>
                this.logger.error(`[backup] scheduled run failed: ${(error as Error).message}`)
              )
              .finally(() => this.scheduleNext());
          },
          Math.max(0, delay)
        );
        this.timer.unref?.();
      };
      wait();
    },

    /** The scheduled run: skipped, and reported, while the previous one is still going. */
    async runScheduled(this: BackupServiceThis, full: boolean): Promise<void> {
      if (this.stopping) return;
      const runClass = full ? 'weekly' : 'daily';
      if (this.running) {
        this.logger.warn('[backup] the previous run is still going; this one is skipped');
        await this.emitFailed({
          runId: null,
          runClass,
          failed: 0,
          error: 'skipped: the previous run was still going'
        });
        return;
      }
      await this.startRun(full);
    },

    async emitFailed(this: BackupServiceThis, payload: FailedPayload) {
      try {
        await this.broker.emit('backup.failed', { ...payload });
      } catch (error) {
        this.logger.warn(`[backup] backup.failed not emitted: ${(error as Error).message}`);
      }
    },

    startRun(this: BackupServiceThis, full: boolean): Promise<RunResult> {
      const result = this.configResult;
      if (!result.enabled) return Promise.reject(new Error(result.reason));
      const { config } = result;
      const runClass = full ? 'weekly' : 'daily';
      const abort = new AbortController();
      const deadline = setTimeout(
        () => abort.abort(new Error(`the run passed its deadline of ${formatDuration(config.runTimeoutMs)}`)),
        config.runTimeoutMs
      );
      deadline.unref?.();
      this.runAbort = abort;
      this.forgottenDuringRun = new Set();
      // Set before the first await, so a second call sees the run in progress.
      const running = (async () => {
        const outcome = await runBackup({
          runClass,
          prefix: config.prefix,
          recipients: config.recipients,
          store: this.createObjectStore(config),
          sources: this.createSources(config),
          state: await this.currentState(config),
          objectLockDays: config.objectLockDays,
          objectExpiryDays: config.objectExpiryDays,
          concurrency: config.concurrency,
          retries: config.retries,
          retryDelayMs: config.retryDelayMs,
          tempRoot: config.tempRoot,
          logger: this.logger,
          signal: abort.signal,
          targetFingerprint: configFingerprint(config)
        });
        // An account deleted during the run must not get its reference back from the run's new state.
        for (const id of this.forgottenDuringRun) delete outcome.state.weekly[id];
        this.state = outcome.state;
        await saveState(config.stateFile, outcome.state);
        const { summary } = outcome;
        const counts = summary.counts;
        if (summary.status === 'complete') {
          this.logger.info(
            `[backup] ${summary.runId} (${runClass}) complete: ${counts.uploaded} uploaded, ${counts.reused} unchanged, ` +
              `${counts.bytesUploaded} bytes`
          );
        } else {
          this.logger.error(
            `[backup] ${summary.runId} (${runClass}) FAILED: ${counts.failed} item(s) failed` +
              `${summary.error ? `, ${summary.error}` : ''}`
          );
          await this.emitFailed({
            runId: summary.runId,
            runClass,
            failed: counts.failed ?? null,
            error: summary.error ?? null
          });
        }
        if (Object.keys(summary.skipped).length > 0) {
          this.logger.warn(`[backup] ${summary.runId} did not cover: ${JSON.stringify(summary.skipped)}`);
        }
        return outcome;
      })().catch(async (error: unknown) => {
        this.logger.error(`[backup] ${runClass} run FAILED: ${(error as Error)?.message}`);
        await this.emitFailed({ runId: null, runClass, failed: null, error: (error as Error)?.message ?? 'unknown' });
        throw error;
      });
      this.running = running;
      return running.finally(() => {
        clearTimeout(deadline);
        if (this.runAbort === abort) this.runAbort = null;
        if (this.running === running) this.running = null;
      });
    }
  }
};

// Moleculer's service loader reads the default export.
export default BackupService;
