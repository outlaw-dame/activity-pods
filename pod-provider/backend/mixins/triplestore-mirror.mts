// The triplestore mirror, for the move from Jena Fuseki to Oxigraph (phase 3 of the plan): with a second store
// configured, the primary store keeps serving every request while
// - every Pod is copied to the second store, checked quad for quad, and recorded in the log as a ledger line;
// - every write to a copied Pod is sent to the second store too, in the same order, after the primary has answered;
// - a sample of reads is run on both stores off the request path, and any difference is logged and counted;
// - a Pod whose mirrored write fails, or whose copy does not match, is copied again by a periodic sweep;
// - a dataset the second store itself cannot use any more (left half-made by a restart during its creation) is deleted
//   there and made again, once a new dataset there has been shown to hold the Pod's data. Nothing here ever deletes on the primary store.
//
// It is a mixin for the SemApps `triplestore` service: it wraps the service's `fetch` method, through which SemApps
// sends every query and update to the store, and adds a `triplestore.mirror` service (copy, status, and the hooks for
// Pod creation and deletion). Writes to one Pod run one at a time while it is on, so both stores apply them in the
// same order and a copy never interleaves with a write. That lock lives in this process: run the mirror with the
// triplestore service on one node only (the default deployment).
//
// Off unless settings.mirror.url is set (SEMAPPS_TRIPLESTORE_MIRROR_URL). It never changes what the primary store
// returns: a mirror failure is logged, counted and repaired, never thrown to the caller.

import { randomBytes } from 'node:crypto';
import {
  createStoreClient,
  createKeyedLock,
  parseNQuads,
  fingerprint,
  sameFingerprint,
  queryForm,
  queryShape,
  compareResults,
  ORDER_ONLY,
  hashOf,
  ACCEPT
} from '../utils/triplestore-mirror.mts';
import type { Fingerprint, StoreClient, StoreClientOptions } from '../utils/triplestore-mirror.mts';

/** The mirror's settings (settings.mirror of the triplestore service; config/config.js builds them). */
export interface MirrorSettings {
  url: string;
  user?: string;
  password?: string | null;
  timeoutMs?: number;
  fetchImpl?: StoreClientOptions['fetchImpl'];
  readSample?: number;
  copyOnStart?: boolean;
  copyConcurrency?: number;
  sweepIntervalMs?: number;
  summaryIntervalMs?: number;
  maxConcurrentReadChecks?: number;
}

/** The primary store, as the mirror reads it. */
export type MirrorPrimary = Pick<StoreClient, 'exists' | 'dump' | 'list' | 'query'>;

/** The logger the mirror writes its lines to. */
export interface MirrorLogger {
  info: (message: string) => void;
  warn: (message: string) => void;
  debug: (message: string) => void;
}

type MirrorState = 'synced' | 'pending' | 'recopy';
type SkipReason = 'notSynced' | 'busy' | 'raced' | 'error';

/** What copying one Pod came to. */
export type CopyResult =
  | { dataset: string; result: 'gone' }
  | { dataset: string; quads: number; loaded: boolean; same: boolean; ms: number; result: 'synced' }
  | { dataset: string; result: 'failed'; reason: string };

/** What a copy of every Pod came to. */
interface CopyAllResult {
  listed: number;
  copied: number;
  failed: number;
  gone: number;
  orphansRemoved: number;
}

/** A store error as the copy reads it (MirrorStoreError has a status, undefined when the store did not answer). */
interface CopyError {
  name: string;
  message: string;
  status?: number;
}

export const DEFAULTS = Object.freeze({
  readSample: 0.02,
  copyOnStart: true,
  copyConcurrency: 2,
  sweepIntervalMs: 60000,
  summaryIntervalMs: 300000,
  timeoutMs: 15000,
  maxConcurrentReadChecks: 4
});

const SYNCED: MirrorState = 'synced';
// Known to the primary store but not copied yet: writes to it are not mirrored, the copy carries them over
const PENDING: MirrorState = 'pending';
// A mirrored write failed or a copy did not match: copied again by the sweep
const RECOPY: MirrorState = 'recopy';

// Copies of one Pod that the mirror store must fail with a 500 before its dataset there may be deleted and made again
export const RECREATE_AFTER = 3;

// The mirror store answered, and failed: "No known block type for 0" from Fuseki, for a dataset whose creation a restart
// cut short. No answer at all (no status), a refused request (4xx) and a store or proxy that is not ready (502, 503,
// 504) say nothing about the dataset. A 500 does not prove it broken either (a full disk, data the store cannot load):
// a trial on another dataset has to rule those out before anything is deleted.
const mayBeBroken = (error: unknown) =>
  (error as CopyError).name === 'MirrorStoreError' && (error as CopyError).status === 500;

export const createMirror = ({
  settings,
  primary,
  logger
}: {
  settings: MirrorSettings;
  primary: MirrorPrimary;
  logger: MirrorLogger;
}) => {
  const options = { ...DEFAULTS, ...settings };
  const store = createStoreClient({
    url: options.url,
    user: options.user,
    password: options.password,
    timeoutMs: options.timeoutMs,
    fetchImpl: options.fetchImpl
  });
  const lock = createKeyedLock();
  const states = new Map<string, MirrorState>();
  const versions = new Map<string, number>();
  const retry = new Map<string, { attempts: number; nextAt: number; broken: number }>();
  const counters = {
    writesMirrored: 0,
    writesFailed: 0,
    writesNotMirrored: 0,
    readsCompared: 0,
    readsSame: 0,
    readsDifferent: 0,
    readsOrderOnly: 0,
    // Sampled reads not compared, by reason: the Pod not in sync, written to during the check, too many checks at
    // once, or a store that did not answer
    readsSkipped: { notSynced: 0, busy: 0, raced: 0, error: 0 },
    copies: 0,
    copiesFailed: 0,
    // Datasets deleted and made again on the mirror, because it could not use them
    recreated: 0,
    differences: {} as Record<string, number>
  };
  let readChecks = 0;
  let sweeping: Promise<unknown> | null = null;
  let copying: Promise<CopyAllResult> | null = null;
  let copyingOptions: { force: boolean; due: boolean } | null = null;

  // The mirror must be another store than the primary: mirrored writes applied twice to one store would duplicate
  // blank nodes. A URL check can't see two names for one store, so a probe dataset made on the mirror must not show
  // on the primary. Checked once, before any Pod is put in sync; a store that did not answer is checked again later.
  let distinct: Promise<boolean> | null = null;
  // Makes a temporary dataset on the mirror, runs the check on it, and always removes it
  const activeProbes = new Set<string>();
  const withProbe = async <T,>(check: (probe: string) => Promise<T>): Promise<T> => {
    const probe = `mirror-probe-${randomBytes(6).toString('hex')}`;
    activeProbes.add(probe);
    try {
      // Creation too: one that did not answer in time may still have made the dataset
      try {
        await store.create(probe);
        return await check(probe);
      } finally {
        await store.delete(probe);
      }
    } finally {
      activeProbes.delete(probe);
    }
  };
  const checkDistinct = async () => {
    if (distinct === null) {
      distinct = withProbe(async probe => !(await primary.exists(probe))).then(
        same => same,
        error => {
          distinct = null;
          throw error;
        }
      );
    }
    if (!(await distinct)) {
      throw new Error('the mirror URL leads to the primary store: nothing is mirrored');
    }
  };

  let versionClock = 0;
  const bump = (dataset: string) => versions.set(dataset, ++versionClock);
  const setState = (dataset: string, state: MirrorState) => {
    states.set(dataset, state);
    if (state === SYNCED) retry.delete(dataset);
  };
  const forget = (dataset: string) => {
    states.delete(dataset);
    retry.delete(dataset);
    versions.delete(dataset);
  };
  const markRecopy = (dataset: string, reason: string) => {
    if (states.get(dataset) !== RECOPY) logger.warn(`triplestore mirror recopy ${JSON.stringify({ dataset, reason })}`);
    setState(dataset, RECOPY);
  };

  // --- Writes -------------------------------------------------------------------------------------------------

  // Runs the primary write under the Pod's lock, answers the caller as soon as the primary has, then applies the
  // same update to the mirror before the next write to that Pod
  const write = <T,>(
    dataset: string,
    body: string,
    contentType: string | undefined,
    primaryWrite: () => T | Promise<T>
  ) =>
    new Promise<T>((resolve, reject) => {
      lock
        .run(dataset, async () => {
          let response;
          try {
            response = await primaryWrite();
          } catch (error) {
            reject(error);
            return;
          }
          resolve(response);
          bump(dataset);
          const state = states.get(dataset);
          if (state !== SYNCED) {
            counters.writesNotMirrored += 1;
            // A Pod this process has not seen yet (it existed before the mirror started, or another path created
            // it): the sweep copies it
            if (state === undefined) setState(dataset, PENDING);
            return;
          }
          try {
            await store.update(dataset, body, contentType);
            counters.writesMirrored += 1;
          } catch (error) {
            counters.writesFailed += 1;
            markRecopy(dataset, `mirrored write failed: ${(error as Error).message}`);
          }
        })
        .catch(reject);
    });

  // --- Reads --------------------------------------------------------------------------------------------------

  const checkRead = async (dataset: string, query: string) => {
    const form = queryForm(query);
    const skip = (reason: SkipReason) => {
      counters.readsSkipped[reason] += 1;
    };
    if (!form) return;
    if (states.get(dataset) !== SYNCED) return skip('notSynced');
    if (lock.busy(dataset) || readChecks >= options.maxConcurrentReadChecks) return skip('busy');
    readChecks += 1;
    const version = versions.get(dataset) || 0;
    try {
      const [primaryText, mirrorText] = await Promise.all([
        primary.query(dataset, query, ACCEPT[form]),
        store.query(dataset, query, ACCEPT[form])
      ]);
      // A write to the Pod during the check makes the two answers incomparable
      if (lock.busy(dataset) || (versions.get(dataset) || 0) !== version || states.get(dataset) !== SYNCED) {
        skip('raced');
        return;
      }
      const kind = compareResults(form, queryShape(query), primaryText, mirrorText);
      counters.readsCompared += 1;
      if (!kind) counters.readsSame += 1;
      else if (ORDER_ONLY.has(kind)) counters.readsOrderOnly += 1;
      else {
        counters.readsDifferent += 1;
        counters.differences[kind] = (counters.differences[kind] || 0) + 1;
        // The query itself can hold a Pod's content: only its hash is logged
        logger.warn(`triplestore mirror difference ${JSON.stringify({ kind, form, dataset, query: hashOf(query) })}`);
        // A sampled, non-racing mismatch is not authority to keep this
        // Pod synced. A later full copy verifies the actual dataset.
        markRecopy(dataset, 'sampled read differs');
      }
    } catch (error) {
      skip('error');
      logger.debug(`triplestore mirror read check skipped: ${(error as Error).message}`);
    } finally {
      readChecks -= 1;
    }
  };

  const maybeCheckRead = (dataset: string, query: unknown) => {
    if (options.readSample <= 0 || typeof query !== 'string' || Math.random() >= options.readSample) return;
    setImmediate(() => checkRead(dataset, query));
  };

  // --- Copies -------------------------------------------------------------------------------------------------

  // Loads the Pod's content into its dataset on the mirror, unless it is there already, and reads it back
  const load = async (dataset: string, source: string, expected: Fingerprint) => {
    await store.ensure(dataset);
    // Already the same (a restart of a mirror that was in sync): nothing to load
    const present = fingerprint(parseNQuads(await store.dump(dataset)));
    if (sameFingerprint(expected, present)) return { loaded: false, same: true };
    await store.replace(dataset, source);
    const copied = fingerprint(parseNQuads(await store.dump(dataset)));
    return { loaded: true, same: sameFingerprint(expected, copied) };
  };

  // Whether the Pod's dataset itself is what the mirror fails on: a new dataset there takes the same content and gives
  // it back. If not, the whole store or this content is the problem, and deleting the Pod's dataset would only lose
  // the copy it may still hold. The primary has the Pod's dataset too, so the check that the mirror is another store
  // is also made again, not taken from when the mirror started.
  const onlyDatasetBroken = async (dataset: string, source: string, expected: Fingerprint) => {
    try {
      distinct = null;
      await checkDistinct();
      const { same } = await withProbe(probe => load(probe, source, expected));
      if (!same) throw new Error('a new dataset does not give the same data back');
      return true;
    } catch (error) {
      logger.warn(
        `triplestore mirror dataset kept ${JSON.stringify({ dataset, reason: (error as Error).message })}`
      );
      return false;
    }
  };

  // Copies one Pod with no write to it in between, then reads both back and compares them
  const copy = (dataset: string) =>
    lock.run(dataset, async (): Promise<CopyResult> => {
      const started = Date.now();
      // Copies the mirror failed with a 500 since the last one that worked
      let broken = retry.get(dataset)?.broken || 0;
      try {
        await checkDistinct();
        if (!(await primary.exists(dataset))) {
          // Deleted since it was listed
          await store.delete(dataset);
          forget(dataset);
          return { dataset, result: 'gone' };
        }
        // An explicit recopy must not present itself as synced while a
        // partial replacement or uncertain response is outstanding.
        setState(dataset, RECOPY);
        const source = await primary.dump(dataset);
        const expected = fingerprint(parseNQuads(source));
        let outcome;
        try {
          outcome = await load(dataset, source, expected);
        } catch (error) {
          // Only the mirror's errors get here: the primary's look the same
          if (!mayBeBroken(error)) throw error;
          broken += 1;
          if (broken < RECREATE_AFTER || !(await onlyDatasetBroken(dataset, source, expected))) throw error;
          await store.delete(dataset);
          await store.create(dataset);
          counters.recreated += 1;
          logger.warn(`triplestore mirror dataset recreated ${JSON.stringify({ dataset, failures: broken })}`);
          // If that did not help, as many failures again, further and further apart, come before the next time
          broken = 0;
          outcome = await load(dataset, source, expected);
        }
        broken = 0;
        const { loaded, same } = outcome;
        const line = { dataset, quads: expected.total, loaded, same, ms: Date.now() - started };
        if (same) {
          counters.copies += 1;
          bump(dataset);
          setState(dataset, SYNCED);
          logger.info(`triplestore mirror copy ${JSON.stringify(line)}`);
          return { ...line, result: 'synced' };
        }
        throw new Error(
          expected.cyclic ? 'the Pod has a cycle of blank nodes, which the check cannot compare' : 'copy differs'
        );
      } catch (error) {
        counters.copiesFailed += 1;
        const attempts = (retry.get(dataset)?.attempts || 0) + 1;
        // A store that did not answer (down, restarting, unreachable) is no reason to wait longer for this Pod: the
        // next sweep tries again. A copy the store refused or that did not match backs off: 1, 2, 4... minutes, at
        // most 30.
        const unreachable =
          (error as CopyError).name === 'MirrorStoreError' && (error as CopyError).status === undefined;
        const delayMs = unreachable ? 0 : Math.min(30, 2 ** (attempts - 1)) * 60000;
        retry.set(dataset, { attempts, nextAt: Date.now() + delayMs, broken });
        setState(dataset, RECOPY);
        logger.warn(
          `triplestore mirror copy failed ${JSON.stringify({ dataset, attempts, reason: (error as CopyError).message })}`
        );
        return { dataset, result: 'failed', reason: (error as CopyError).message };
      }
    });

  const runPool = async <T, R>(items: T[], concurrency: number, fn: (item: T) => Promise<R>): Promise<R[]> => {
    const results: R[] = [];
    let next = 0;
    const worker = async () => {
      while (next < items.length) {
        const item = items[next] as T;
        next += 1;
        results.push(await fn(item));
      }
    };
    await Promise.all(Array.from({ length: Math.max(1, Math.min(concurrency, items.length)) }, worker));
    return results;
  };

  // Copies every Pod not in sync (all of them with force), with a few at a time
  // A dataset on the mirror that the primary no longer has: a Pod deleted while the mirror was unreachable. The
  // mirror is listed first, so a Pod created meanwhile is on the primary's list (it reaches the mirror after the
  // primary), and the Pod is checked again under its lock before it goes.
  const removeOrphan = (dataset: string) =>
    lock.run(dataset, async () => {
      if (await primary.exists(dataset)) return false;
      const exists = await store.exists(dataset);
      if (exists) await store.delete(dataset);
      // Clear stale state even if the dataset is already absent on BOTH
      // stores. This can happen when a listing raced a Pod deletion.
      forget(dataset);
      if (exists) logger.info(`triplestore mirror orphan removed ${JSON.stringify({ dataset })}`);
      return exists;
    });

  // Temporary datasets of a check cut short, which can hold a Pod's data, go the same way.
  const runCopyAll = async ({ force = false, due = false }: { force?: boolean; due?: boolean } = {}) => {
    await checkDistinct();
    const onMirror = await store.list();
    const listed = await primary.list();
    const known = new Set(listed);
    const orphans = [...new Set([...onMirror, ...states.keys()])].filter(
      dataset => !known.has(dataset) && !activeProbes.has(dataset)
    );
    const removed = (await runPool(orphans, options.copyConcurrency, removeOrphan)).filter(Boolean).length;
    const now = Date.now();
    const todo = listed.filter(
      dataset =>
        force || (states.get(dataset) !== SYNCED && (!due || !retry.has(dataset) || retry.get(dataset)!.nextAt <= now))
    );
    const results = await runPool(todo, options.copyConcurrency, copy);
    return {
      listed: listed.length,
      copied: results.filter(r => r.result === 'synced').length,
      failed: results.filter(r => r.result === 'failed').length,
      gone: results.filter(r => r.result === 'gone').length,
      orphansRemoved: removed
    };
  };

  // Periodic and manual repair share one copy-all operation. An operator
  // requiring a stronger pass waits for the current bounded-concurrency
  // pass, then reevaluates; equivalent calls coalesce instead of queuing
  // a second scan. A failed current sweep does not suppress manual repair.
  const copyAll = async ({
    force = false,
    due = false
  }: { force?: boolean | undefined; due?: boolean } = {}): Promise<CopyAllResult> => {
    while (copying) {
      const current: Promise<CopyAllResult> = copying;
      const currentOptions = copyingOptions!;
      if ((!force || currentOptions.force) && (due || !currentOptions.due)) return current;
      try {
        await current;
      } catch {
        // Reevaluate the caller's stronger request after failure.
      }
    }
    copyingOptions = { force, due };
    const current = runCopyAll(copyingOptions).finally(() => {
      if (copying === current) {
        copying = null;
        copyingOptions = null;
      }
    });
    copying = current;
    return current;
  };

  const sweep = () => {
    if (!sweeping) {
      sweeping = copyAll({ due: true })
        .catch((error: Error) => logger.warn(`triplestore mirror sweep failed: ${error.message}`))
        .finally(() => {
          sweeping = null;
        });
    }
    return sweeping;
  };

  // --- Pod creation and deletion ------------------------------------------------------------------------------

  // A new Pod starts empty on both stores, so it is in sync from its first write
  const created = (dataset: string) =>
    lock.run(dataset, async () => {
      try {
        await checkDistinct();
        await store.ensure(dataset);
        await store.replace(dataset, '');
        bump(dataset);
        setState(dataset, SYNCED);
      } catch (error) {
        markRecopy(dataset, `creation failed: ${(error as Error).message}`);
      }
    });

  // Pass the primary store's deletion to run it under the Pod's lock too, so that no copy or mirrored write of the
  // Pod is in flight meanwhile (Fuseki refuses to delete a dataset with an open transaction)
  const deleted = <T,>(dataset: string, primaryDelete?: () => Promise<T>) =>
    lock.run(dataset, async () => {
      const result = primaryDelete ? await primaryDelete() : undefined;
      forget(dataset);
      try {
        await store.delete(dataset);
      } catch (error) {
        logger.warn(
          `triplestore mirror delete failed ${JSON.stringify({ dataset, reason: (error as Error).message })}`
        );
      }
      return result;
    });

  const status = () => {
    const byState: Record<string, number> = {};
    for (const state of states.values()) byState[state] = (byState[state] || 0) + 1;
    return {
      pods: states.size,
      byState,
      notSynced: [...states]
        .filter(([, s]) => s !== SYNCED)
        .map(([d, s]) => ({ dataset: d, state: s }))
        .slice(0, 50),
      ...counters,
      differences: { ...counters.differences },
      readsSkipped: { ...counters.readsSkipped },
      busyPods: lock.size()
    };
  };

  // Resolves once every write to the Pod queued so far, mirrored write included, has finished
  // eslint-disable-next-line @typescript-eslint/no-empty-function
  const settle = (dataset: string) => lock.run(dataset, async () => {});

  return { options, write, maybeCheckRead, copy, copyAll, sweep, created, deleted, status, settle, store };
};

/** The mirror createMirror makes. */
export type TriplestoreMirror = ReturnType<typeof createMirror>;

// The dataset and operation a SemApps store URL points at (<base>/<dataset>/<update|query>), or null
export const parseStoreUrl = (base: unknown, url: unknown): { dataset: string; operation: string } | null => {
  const root = String(base).replace(/\/+$/, '');
  if (!String(url).startsWith(`${root}/`)) return null;
  const m = /^([^/?#]+)\/(update|query)$/.exec(String(url).slice(root.length + 1));
  return m ? { dataset: decodeURIComponent(m[1] as string), operation: m[2] as string } : null;
};

const contentTypeOf = (headers: Record<string, string> | undefined) => {
  if (!headers) return undefined;
  const entry = Object.entries(headers).find(([name]) => name.toLowerCase() === 'content-type');
  return entry && entry[1];
};

/** A fetch call as SemApps makes it to the store. */
interface StoreFetchInit {
  body?: unknown;
  headers?: Record<string, string>;
  [key: string]: unknown;
}
type StoreFetchFn = (target: string, init?: StoreFetchInit) => Promise<unknown>;

/** A triplestore.mirror action's context. */
interface MirrorActionContext {
  params: { dataset: string; force?: boolean };
}

/** The parts of the SemApps triplestore service the mixin uses. */
interface TriplestoreMirrorThis {
  settings: { url: string; user: string; password: string; mirror?: MirrorSettings | null };
  logger: MirrorLogger;
  broker: { createService: (schema: Record<string, unknown>) => unknown };
  fetch: StoreFetchFn;
  mirror?: TriplestoreMirror;
  mirrorCopyOnStart?: ReturnType<typeof setTimeout>;
  mirrorSweep?: ReturnType<typeof setInterval>;
  mirrorSummary?: ReturnType<typeof setInterval>;
}

export const TriplestoreMirrorMixin = {
  created(this: TriplestoreMirrorThis) {
    const settings = this.settings.mirror;
    if (!settings || !settings.url) return;

    const { url, user, password } = this.settings;
    const primary = createStoreClient({ url, user, password, timeoutMs: settings.timeoutMs || DEFAULTS.timeoutMs });
    const mirror = createMirror({ settings, primary, logger: this.logger });
    this.mirror = mirror;

    // SemApps sends every query and update through this method (actions/update.ts, insert.ts, dropAll.ts, query.ts)
    const primaryFetch = this.fetch;
    this.fetch = (target: string, init: StoreFetchInit = {}) => {
      const parsed = parseStoreUrl(url, target);
      if (!parsed) return primaryFetch(target, init);
      if (parsed.operation === 'update') {
        return mirror.write(parsed.dataset, init.body as string, contentTypeOf(init.headers), () =>
          primaryFetch(target, init)
        );
      }
      const response = primaryFetch(target, init);
      // eslint-disable-next-line @typescript-eslint/no-empty-function
      response.then(() => mirror.maybeCheckRead(parsed.dataset, init.body)).catch(() => {});
      return response;
    };

    this.broker.createService({
      name: 'triplestore.mirror',
      actions: {
        datasetCreated: {
          params: { dataset: 'string' },
          handler: (ctx: MirrorActionContext) => mirror.created(ctx.params.dataset)
        },
        datasetDeleted: {
          params: { dataset: 'string' },
          handler: (ctx: MirrorActionContext) => mirror.deleted(ctx.params.dataset)
        },
        copy: { params: { dataset: 'string' }, handler: (ctx: MirrorActionContext) => mirror.copy(ctx.params.dataset) },
        copyAll: {
          params: { force: { type: 'boolean', optional: true } },
          timeout: 0,
          handler: (ctx: MirrorActionContext) => mirror.copyAll({ force: ctx.params.force })
        },
        sweep: { timeout: 0, handler: () => mirror.sweep() },
        settle: {
          params: { dataset: 'string' },
          handler: (ctx: MirrorActionContext) => mirror.settle(ctx.params.dataset)
        },
        status: { handler: () => mirror.status() }
      }
    });
  },

  started(this: TriplestoreMirrorThis) {
    if (!this.mirror) return;
    const { options } = this.mirror;
    this.logger.info(
      `triplestore mirror on ${JSON.stringify({ readSample: options.readSample, copyOnStart: options.copyOnStart })}`
    );
    if (options.copyOnStart) {
      // In the background, after the services have started: the primary keeps serving meanwhile
      this.mirrorCopyOnStart = setTimeout(() => this.mirror!.sweep(), 1000);
    }
    this.mirrorSweep = setInterval(() => this.mirror!.sweep(), options.sweepIntervalMs);
    this.mirrorSummary = setInterval(
      () => this.logger.info(`triplestore mirror summary ${JSON.stringify(this.mirror!.status())}`),
      options.summaryIntervalMs
    );
    for (const timer of [this.mirrorSweep, this.mirrorSummary]) timer.unref?.();
  },

  stopped(this: TriplestoreMirrorThis) {
    clearTimeout(this.mirrorCopyOnStart);
    clearInterval(this.mirrorSweep);
    clearInterval(this.mirrorSummary);
  }
};
