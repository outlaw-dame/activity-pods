/**
 * APDM local fan-out call-path profile (measurement only, default OFF).
 *
 * Phase 8 counts nested Moleculer actions per root and Phase 11 attributes each
 * triplestore.query to its immediate caller. Neither says which step of the
 * per-recipient local-delivery loop (inbox lookup, collection add, remote store,
 * attach, ...) a call belongs to. This profiler records the full action path
 * (root > ... > action) for every nested action and, for triplestore calls, the
 * path plus a structural query fingerprint.
 *
 * Invariants, matching the Phase 8/11 instrumentation contract:
 * - never changes a Context, its params, its result or its error;
 * - only records within one activitypub.outbox.post trace, including the
 *   detached local-delivery work it starts and the side-effect jobs it awaits;
 * - bounded maps; overflow is counted, never silently dropped;
 * - artifacts contain action names, operation classes, SHA-256 fingerprints
 *   and IRI/literal-free shape text only (no IRIs, literals or identifiers).
 */

import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { AsyncLocalStorage } from 'async_hooks';
import { performance } from 'perf_hooks';
import { createRequire } from 'node:module';

// apdm-phase11-query-attribution is still CommonJS. require() reads its exports however they are written; a named
// ESM import would depend on Node spotting them in a `module.exports = { ... }` list.
const require = createRequire(import.meta.url);
const { classifyQueryOperation, normalizeQueryShape } = require('./apdm-phase11-query-attribution.js') as {
  classifyQueryOperation: (query: unknown) => string;
  normalizeQueryShape: (query: unknown) => string;
};

export interface FanoutCallPathProfileOptions {
  enabled?: unknown;
  rootAction?: string;
  /** More root actions to trace besides rootAction, e.g. the settings API calls that block or mute. */
  extraRootActions?: string[];
  outputPath?: string;
  maxPaths?: number;
  maxContexts?: number;
  maxPathDepth?: number;
  recipientCount?: unknown;
  caseLabel?: unknown;
  variant?: unknown;
  onInstrumentationError?: unknown;
}
/** The parts of a Moleculer Context the profiler reads. */
interface ProfiledContext {
  id?: unknown;
  requestID?: unknown;
  parentID?: unknown;
  params?: unknown;
}
type ActionHandler = (ctx: ProfiledContext) => unknown;
type ProfiledJob = { data?: { activity?: unknown } | null } | null | undefined;
type JobProcessor = (this: unknown, job: ProfiledJob) => unknown;
interface ActionEntry {
  count: number;
  errorCount: number;
  totalDurationMs: number;
}
interface QueryEntry extends ActionEntry {
  path: string;
  operation: string;
  shapeHash: string;
}
interface Trace {
  requestId: unknown;
  startedAt: string;
  contextPaths: Map<string, string>;
  droppedContexts: number;
  actions: Map<string, ActionEntry>;
  queries: Map<string, QueryEntry>;
  shapes: Map<string, string>;
  totalActions: number;
  totalTriplestoreCalls: number;
  droppedPaths: number;
  pendingDetachedLocalDeliveries: number;
  rootSettled: boolean;
  finalized: boolean;
}
type LocalDeliveryObserver = (phase: unknown, activity: unknown, error?: unknown) => void;
/** globalThis, with the local-delivery observer slot that the Phase 8 instrumentation shares by symbol. */
type ObserverSlots = typeof globalThis & Record<symbol, LocalDeliveryObserver | undefined>;
export interface FanoutCallPathMiddleware {
  name: string;
  serviceCreating(service: unknown, schema: { queues?: Record<string, unknown> } | null | undefined): void;
  localAction(next: ActionHandler, action: { name?: unknown } | null | undefined): ActionHandler;
}
export interface FanoutCallPathProfile {
  middleware: FanoutCallPathMiddleware | null;
  outputPath?: string;
  dispose(): void;
}

const DEFAULT_ROOT_ACTION = 'activitypub.outbox.post';
const TRIPLESTORE_ACTION_PREFIX = 'triplestore.';
const LOCAL_DELIVERY_OBSERVER_SYMBOL_KEY = 'semapps-atproto.apdm-p8.local-delivery-observer';
const DEFAULT_MAX_PATHS = 8192;
const DEFAULT_MAX_CONTEXTS = 262144;
const DEFAULT_MAX_PATH_DEPTH = 24;
const MAX_SHAPE_TEXT_LENGTH = 1200;

function safeActionName(value: unknown): string {
  return typeof value === 'string' && /^[A-Za-z0-9_.-]+$/u.test(value) ? value : 'unknown';
}

export function joinPath(parentPath: string, actionName: string, maxDepth: number): string {
  if (!parentPath) return actionName;
  const segments = parentPath.split('>');
  segments.push(actionName);
  if (segments.length > maxDepth) return ['…', ...segments.slice(segments.length - maxDepth + 1)].join('>');
  return segments.join('>');
}

function queryFromContext(ctx: ProfiledContext | null | undefined): unknown {
  if (!ctx || !ctx.params || typeof ctx.params !== 'object') return undefined;
  const { query, sparql } = ctx.params as { query?: unknown; sparql?: unknown };
  if (typeof query === 'string') return query;
  if (query && typeof query === 'object' && !Array.isArray(query)) return query;
  if (typeof sparql === 'string') return sparql;
  return undefined;
}

/** IRI- and literal-free shape text; '<IRI>' tokens are rewritten so no angle brackets remain. */
export function safeShapeText(query: unknown): string {
  const shape = (normalizeQueryShape(query) as string).replace(/<IRI>/gu, 'IRI');
  return shape.length > MAX_SHAPE_TEXT_LENGTH ? `${shape.slice(0, MAX_SHAPE_TEXT_LENGTH)}…` : shape;
}

function writeJsonLine(outputPath: string, record: unknown): void {
  fs.mkdirSync(path.dirname(outputPath), { recursive: true });
  fs.appendFileSync(outputPath, `${JSON.stringify(record)}\n`, 'utf8');
}

export function createFanoutCallPathProfile(options: FanoutCallPathProfileOptions = {}): FanoutCallPathProfile {
  // eslint-disable-next-line @typescript-eslint/no-empty-function -- disabled: nothing to release
  if (options.enabled !== true) return { middleware: null, dispose() {} };

  const traceStorage = new AsyncLocalStorage<Trace>();
  const pathStorage = new AsyncLocalStorage<string>();
  const rootActions = new Set([options.rootAction || DEFAULT_ROOT_ACTION, ...(options.extraRootActions || [])]);
  const outputPath = path.resolve(options.outputPath || './apdm-fanout-call-path-profile.jsonl');
  const maxPaths = Number.isInteger(options.maxPaths) && options.maxPaths! > 0 ? options.maxPaths! : DEFAULT_MAX_PATHS;
  const maxContexts =
    Number.isInteger(options.maxContexts) && options.maxContexts! > 0 ? options.maxContexts! : DEFAULT_MAX_CONTEXTS;
  const maxPathDepth =
    Number.isInteger(options.maxPathDepth) && options.maxPathDepth! > 1
      ? options.maxPathDepth!
      : DEFAULT_MAX_PATH_DEPTH;
  const recipientCount = Number(options.recipientCount);
  const caseLabel = options.caseLabel || undefined;
  const variant =
    typeof options.variant === 'string' && /^[A-Za-z0-9_.-]{1,64}$/u.test(options.variant)
      ? options.variant
      : undefined;
  const onInstrumentationError =
    // eslint-disable-next-line @typescript-eslint/no-empty-function -- errors are dropped when nobody listens
    typeof options.onInstrumentationError === 'function' ? options.onInstrumentationError : () => {};
  const reportError = (error: unknown) => {
    try {
      onInstrumentationError(error);
    } catch (_ignored) {
      // never propagate
    }
  };

  function newTrace(ctx: ProfiledContext | null | undefined): Trace {
    return {
      requestId: (ctx && (ctx.requestID || ctx.id)) || `apdm-fanout-${Date.now()}`,
      startedAt: new Date().toISOString(),
      contextPaths: new Map(),
      droppedContexts: 0,
      actions: new Map(),
      queries: new Map(),
      shapes: new Map(),
      totalActions: 0,
      totalTriplestoreCalls: 0,
      droppedPaths: 0,
      pendingDetachedLocalDeliveries: 0,
      rootSettled: false,
      finalized: false
    };
  }

  function bump<V>(map: Map<string, V>, key: string, init: () => V, update: (entry: V) => void): boolean {
    let entry = map.get(key);
    if (!entry) {
      if (map.size >= maxPaths) return false;
      entry = init();
      map.set(key, entry);
    }
    update(entry);
    return true;
  }

  function finalize(trace: Trace | undefined): void {
    if (!trace || trace.finalized || !trace.rootSettled || trace.pendingDetachedLocalDeliveries > 0) return;
    trace.finalized = true;
    const actions = [...trace.actions.entries()]
      .map(([actionPath, value]) => ({ path: actionPath, ...value }))
      .sort((a, b) => b.count - a.count || a.path.localeCompare(b.path));
    const queries = [...trace.queries.values()].sort(
      (a, b) => b.count - a.count || b.totalDurationMs - a.totalDurationMs
    );
    const shapes = Object.fromEntries(trace.shapes);
    const record = {
      version: 1,
      phase: 'APDM-FANOUT-CALL-PATH',
      variant,
      requestId: trace.requestId,
      caseLabel,
      recipientCount: Number.isFinite(recipientCount) ? recipientCount : undefined,
      startedAt: trace.startedAt,
      finishedAt: new Date().toISOString(),
      totalActions: trace.totalActions,
      totalTriplestoreCalls: trace.totalTriplestoreCalls,
      droppedPaths: trace.droppedPaths,
      droppedContexts: trace.droppedContexts,
      actions,
      queries,
      shapes
    };
    try {
      writeJsonLine(outputPath, record);
    } catch (error) {
      reportError(error);
    }
  }

  const observerKey = Symbol.for(LOCAL_DELIVERY_OBSERVER_SYMBOL_KEY);
  const previousObserver = (globalThis as ObserverSlots)[observerKey];
  const observer: LocalDeliveryObserver = (phase, activity, error) => {
    if (typeof previousObserver === 'function') {
      try {
        previousObserver(phase, activity, error);
      } catch (observerError) {
        reportError(observerError);
      }
    }
    const trace = traceStorage.getStore();
    if (!trace) return;
    if (phase === 'start') trace.pendingDetachedLocalDeliveries += 1;
    if (phase === 'finish') {
      trace.pendingDetachedLocalDeliveries = Math.max(0, trace.pendingDetachedLocalDeliveries - 1);
      finalize(trace);
    }
  };
  (globalThis as ObserverSlots)[observerKey] = observer;

  // Side-effect processing (activitypub.side-effects.processInbox/processOutbox) runs in a Bull
  // job, so its broker calls start a fresh async context with no parent Context and were invisible
  // to the path profile. The action that enqueues the job registers its trace by activity id; the
  // wrapped job processor re-enters that trace, so job work is attributed under '<action>>job:<queue>'.
  const jobTraces = new Map<string, { trace: Trace; parentPath: string }>();
  const JOB_QUEUE_ACTIONS = new Map([
    ['activitypub.side-effects.processInbox', 'processInbox'],
    ['activitypub.side-effects.processOutbox', 'processOutbox']
  ]);
  const jobTraceKey = (queueName: string, activityId: string) => `${queueName}\u0000${activityId}`;
  const activityIdOf = (value: unknown): string | undefined =>
    value && typeof value === 'object' && typeof (value as { id?: unknown }).id === 'string'
      ? ((value as { id?: unknown }).id as string)
      : undefined;

  function wrapQueueProcessor(queueName: string, processFn: JobProcessor): JobProcessor {
    return async function apdmFanoutProfiledJob(this: unknown, job: ProfiledJob) {
      const activityId = activityIdOf(job && job.data && job.data.activity);
      const registered = activityId ? jobTraces.get(jobTraceKey(queueName, activityId)) : undefined;
      if (!registered || traceStorage.getStore()) return processFn.call(this, job);
      const { trace, parentPath } = registered;
      const jobPath = joinPath(parentPath, `job:${queueName}`, maxPathDepth);
      bump(
        trace.actions,
        jobPath,
        () => ({ count: 0, errorCount: 0, totalDurationMs: 0 }),
        // eslint-disable-next-line @typescript-eslint/no-empty-function -- counted when the job settles
        () => {}
      );
      const started = performance.now();
      let failed = false;
      try {
        return await traceStorage.run(trace, () => pathStorage.run(jobPath, () => processFn.call(this, job)));
      } catch (error) {
        failed = true;
        throw error;
      } finally {
        const entry = trace.actions.get(jobPath);
        if (entry) {
          entry.count += 1;
          entry.totalDurationMs += performance.now() - started;
          if (failed) entry.errorCount += 1;
        }
      }
    };
  }

  const middleware: FanoutCallPathMiddleware = {
    name: 'APDMFanoutCallPathProfile',
    serviceCreating(_service, schema) {
      try {
        if (!schema || !schema.queues || typeof schema.queues !== 'object') return;
        for (const queueName of JOB_QUEUE_ACTIONS.values()) {
          const handler = schema.queues[queueName] as JobProcessor | { process?: unknown } | null | undefined;
          if (typeof handler === 'function') schema.queues[queueName] = wrapQueueProcessor(queueName, handler);
          else if (handler && typeof handler.process === 'function') {
            schema.queues[queueName] = {
              ...handler,
              process: wrapQueueProcessor(queueName, handler.process as JobProcessor)
            };
          }
        }
      } catch (error) {
        reportError(error);
      }
    },
    localAction(next, action) {
      const actionName = safeActionName(action && action.name);
      return async function apdmFanoutProfiledAction(ctx) {
        const currentTrace = traceStorage.getStore();
        const isRoot = rootActions.has(actionName) && !currentTrace;
        const trace = currentTrace || (isRoot ? newTrace(ctx) : undefined);
        if (!trace) return next(ctx);

        let actionPath: string;
        try {
          const parentPath =
            (ctx && ctx.parentID != null && trace.contextPaths.get(String(ctx.parentID))) ||
            pathStorage.getStore() ||
            '';
          actionPath = joinPath(parentPath, actionName, maxPathDepth);
          if (ctx && ctx.id != null) {
            if (trace.contextPaths.size < maxContexts) trace.contextPaths.set(String(ctx.id), actionPath);
            else trace.droppedContexts += 1;
          }
          trace.totalActions += 1;
          if (
            !bump(
              trace.actions,
              actionPath,
              () => ({ count: 0, errorCount: 0, totalDurationMs: 0 }),
              // eslint-disable-next-line @typescript-eslint/no-empty-function -- counted when the action settles
              () => {}
            )
          ) {
            trace.droppedPaths += 1;
          }
        } catch (error) {
          reportError(error);
          actionPath = actionName;
        }

        const started = performance.now();
        let failed = false;
        const invoke = async () => {
          try {
            return await next(ctx);
          } catch (error) {
            failed = true;
            throw error;
          } finally {
            try {
              const durationMs = performance.now() - started;
              const entry = trace.actions.get(actionPath);
              if (entry) {
                entry.count += 1;
                entry.totalDurationMs += durationMs;
                if (failed) entry.errorCount += 1;
              }
              if (actionName.startsWith(TRIPLESTORE_ACTION_PREFIX)) {
                trace.totalTriplestoreCalls += 1;
                const query = queryFromContext(ctx);
                const shapeText = query === undefined ? 'NO_QUERY' : safeShapeText(query);
                const shapeHash = crypto.createHash('sha256').update(shapeText, 'utf8').digest('hex').slice(0, 16);
                const operation: string = query === undefined ? 'none' : classifyQueryOperation(query);
                const key = `${actionPath}\u0000${shapeHash}`;
                const recorded = bump(
                  trace.queries,
                  key,
                  () => ({ path: actionPath, operation, shapeHash, count: 0, errorCount: 0, totalDurationMs: 0 }),
                  value => {
                    value.count += 1;
                    value.totalDurationMs += durationMs;
                    if (failed) value.errorCount += 1;
                  }
                );
                if (!recorded) trace.droppedPaths += 1;
                if (!trace.shapes.has(shapeHash) && trace.shapes.size < maxPaths)
                  trace.shapes.set(shapeHash, shapeText);
              }
            } catch (error) {
              reportError(error);
            }
          }
        };
        const queueName = JOB_QUEUE_ACTIONS.get(actionName);
        const jobActivityId = queueName
          ? activityIdOf(ctx && ctx.params && (ctx.params as { activity?: unknown }).activity)
          : undefined;
        const jobKey = jobActivityId ? jobTraceKey(queueName!, jobActivityId) : undefined;
        if (jobKey && jobTraces.size < maxPaths) jobTraces.set(jobKey, { trace, parentPath: actionPath });
        const runInPath = async () => {
          try {
            return await pathStorage.run(actionPath, invoke);
          } finally {
            if (jobKey && jobTraces.get(jobKey)?.trace === trace) jobTraces.delete(jobKey);
          }
        };
        try {
          return isRoot ? await traceStorage.run(trace, runInPath) : await runInPath();
        } finally {
          if (isRoot) {
            trace.rootSettled = true;
            finalize(trace);
          }
        }
      };
    }
  };

  return {
    middleware,
    outputPath,
    dispose() {
      if ((globalThis as ObserverSlots)[observerKey] === observer) {
        if (previousObserver === undefined) delete (globalThis as ObserverSlots)[observerKey];
        else (globalThis as ObserverSlots)[observerKey] = previousObserver;
      }
      jobTraces.clear();
      pathStorage.disable();
      traceStorage.disable();
    }
  };
}
