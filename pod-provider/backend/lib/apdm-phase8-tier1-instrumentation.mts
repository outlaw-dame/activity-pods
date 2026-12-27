import fs from 'fs';
import http from 'http';
import https from 'https';
import path from 'path';
import { AsyncLocalStorage } from 'async_hooks';
import { performance } from 'perf_hooks';
import type { ClientRequest, IncomingMessage } from 'http';

type Counts = Record<string, number>;
/** An error's details that are safe to record. */
export interface ErrorMetadata {
  source: string;
  name?: string;
  [key: string]: unknown;
}
/** One root action's measurement, while it runs. */
export interface Phase8Trace {
  version: number;
  phase: string;
  requestId: unknown;
  caseLabel: unknown;
  recipientCount: number | undefined;
  startedAt: string;
  startedPerfMs: number;
  cpuStart: NodeJS.CpuUsage;
  heapUsedStart: number;
  heapTotalStart: number;
  rssStart: number;
  actionCount: number;
  actionCounts: Counts;
  categoryCounts: Counts;
  actionDurationsMs: Counts;
  pendingDetachedLocalDeliveries: number;
  rootSettled: boolean;
  rootError: unknown;
  finalized: boolean;
  fuseki: {
    requestCount: number;
    methodCounts: Counts;
    statusCounts: Counts;
    pathCounts: Counts;
    requestKeyCounts: Counts;
    totalDurationMs: number;
  };
  errors: ErrorMetadata[];
}
export interface Phase8Tier1Options {
  enabled?: unknown;
  rootAction?: string;
  outputPath?: string;
  recipientCount?: unknown;
  caseLabel?: unknown;
  onInstrumentationError?: unknown;
  fusekiBase?: string;
  sparqlEndpoint?: string;
}
/** The parts of a Moleculer Context the instrumentation reads. */
interface InstrumentedContext {
  id?: unknown;
  requestID?: unknown;
}
type ActionHandler = (ctx: InstrumentedContext) => unknown;
type RequestFunction = (...args: unknown[]) => ClientRequest;
/** http or https, as the probe patches it. */
type Transport = { request: RequestFunction } & Record<symbol, unknown>;
/** Where the process-global local-delivery observers are kept. */
const globals = globalThis as unknown as Record<symbol, unknown>;

export const DEFAULT_ROOT_ACTION = 'activitypub.outbox.post';
export const DEFAULT_OUTPUT = path.resolve(process.cwd(), 'apdm-phase8-tier1.jsonl');
const PATCH_MARKER = Symbol.for('semapps-atproto.apdm-p8.http-probe');
export const LOCAL_DELIVERY_OBSERVER_SYMBOL_KEY = 'semapps-atproto.apdm-p8.local-delivery-observer';
export const LOCAL_DELIVERY_RESULT_OBSERVER_SYMBOL_KEY = 'semapps-atproto.apdm-p8.local-delivery-result-observer';

export function normalizeUrl(value: unknown): URL | undefined {
  if (!value) return undefined;
  try {
    return new URL(value as string);
  } catch {
    return undefined;
  }
}

export function classifyAction(name: string | null | undefined): string {
  if (!name) return 'unknown';
  if (name.startsWith('webacl.')) return 'webacl';
  if (name.startsWith('ldp.')) return 'ldp';
  if (name.startsWith('triplestore.') || name.startsWith('sparqlEndpoint.')) return 'triplestore';
  if (name.startsWith('activitypub.')) return 'activitypub';
  if (name.startsWith('auth.')) return 'auth';
  return 'other';
}

function increment(map: Counts, key: string, amount = 1) {
  map[key] = (map[key] || 0) + amount;
}

export function safeErrorMetadata(source: string, error: unknown, extra: Record<string, unknown> = {}): ErrorMetadata {
  return {
    source,
    ...extra,
    name:
      error && typeof (error as Error).name === 'string' && /^[A-Za-z0-9_.-]{1,128}$/u.test((error as Error).name)
        ? (error as Error).name
        : 'Error'
  };
}

export function createTrace({
  requestId,
  recipientCount,
  caseLabel
}: {
  requestId: unknown;
  recipientCount?: unknown;
  caseLabel?: unknown;
}): Phase8Trace {
  const memory = process.memoryUsage();
  return {
    version: 1,
    phase: 'APDM-P8-A',
    requestId,
    caseLabel,
    recipientCount: Number.isFinite(recipientCount) ? (recipientCount as number) : undefined,
    startedAt: new Date().toISOString(),
    startedPerfMs: performance.now(),
    cpuStart: process.cpuUsage(),
    heapUsedStart: memory.heapUsed,
    heapTotalStart: memory.heapTotal,
    rssStart: memory.rss,
    actionCount: 0,
    actionCounts: Object.create(null),
    categoryCounts: Object.create(null),
    actionDurationsMs: Object.create(null),
    pendingDetachedLocalDeliveries: 0,
    rootSettled: false,
    rootError: undefined,
    finalized: false,
    fuseki: {
      requestCount: 0,
      methodCounts: Object.create(null),
      statusCounts: Object.create(null),
      pathCounts: Object.create(null),
      requestKeyCounts: Object.create(null),
      totalDurationMs: 0
    },
    errors: []
  };
}

export function finishTrace(trace: Phase8Trace, error: unknown) {
  const memory = process.memoryUsage();
  const cpu = process.cpuUsage(trace.cpuStart);
  const elapsedMs = performance.now() - trace.startedPerfMs;
  if (error) trace.errors.push(safeErrorMetadata('root-action', error));

  return {
    version: trace.version,
    phase: trace.phase,
    requestId: trace.requestId,
    caseLabel: trace.caseLabel,
    recipientCount: trace.recipientCount,
    startedAt: trace.startedAt,
    finishedAt: new Date().toISOString(),
    elapsedMs,
    cpuUserMs: cpu.user / 1000,
    cpuSystemMs: cpu.system / 1000,
    heapUsedStart: trace.heapUsedStart,
    heapUsedEnd: memory.heapUsed,
    heapUsedDelta: memory.heapUsed - trace.heapUsedStart,
    heapTotalStart: trace.heapTotalStart,
    heapTotalEnd: memory.heapTotal,
    rssStart: trace.rssStart,
    rssEnd: memory.rss,
    actionCount: trace.actionCount,
    actionCounts: trace.actionCounts,
    categoryCounts: trace.categoryCounts,
    actionDurationsMs: trace.actionDurationsMs,
    fuseki: trace.fuseki,
    errors: trace.errors
  };
}

export function writeJsonLine(outputPath: string, record: unknown): void {
  fs.mkdirSync(path.dirname(outputPath), { recursive: true });
  fs.appendFileSync(outputPath, `${JSON.stringify(record)}\n`, 'utf8');
}

export function tryWriteJsonLine(
  outputPath: string,
  record: unknown,
  onInstrumentationError: (error: unknown) => void = () => undefined
): boolean {
  try {
    writeJsonLine(outputPath, record);
    return true;
  } catch (error) {
    try {
      onInstrumentationError(error);
    } catch {
      // Measurement reporting is not allowed to affect delivery semantics.
    }
    return false;
  }
}

function getRequestTarget(args: unknown[], protocol: string): URL | undefined {
  if (args.length === 0) return undefined;
  const [firstArg] = args;
  const first = firstArg as Record<string, unknown> | URL | string | null | undefined;
  if (first instanceof URL) return first;
  if (typeof first === 'string') return normalizeUrl(first);
  if (first && typeof first === 'object') {
    if (first.href) return normalizeUrl(first.href);
    let hostname = (first.hostname || first.host) as string;
    if (!hostname) return undefined;
    hostname = String(hostname);
    const portAlreadyIncluded = !first.hostname && first.port && hostname.endsWith(`:${first.port as string}`);
    if (hostname.includes(':') && !hostname.startsWith('[') && !portAlreadyIncluded) hostname = `[${hostname}]`;
    const scheme = (first.protocol as string) || `${protocol}:`;
    const port = first.port && !portAlreadyIncluded ? `:${first.port as string}` : '';
    const requestPath = (first.path as string) || (first.pathname as string) || '/';
    return normalizeUrl(`${scheme}//${hostname as string}${port}${requestPath}`);
  }
  return undefined;
}

export function getRequestMethod(args: unknown[]): string {
  const explicitMethodOptions = args.find(
    value => value && typeof value === 'object' && !(value instanceof URL) && typeof (value as { method?: unknown }).method === 'string' && ((value as { method: string }).method).length > 0
  ) as { method: string } | undefined;
  return String((explicitMethodOptions && explicitMethodOptions.method) || 'GET').toUpperCase();
}

export function matchingFusekiTarget(target: URL | undefined, fusekiTargets: URL[]): URL | undefined {
  if (!target) return undefined;
  return fusekiTargets
    .filter(candidate => {
      if (!candidate || candidate.origin !== target.origin) return false;
      const prefix = candidate.pathname.replace(/\/$/u, '');
      return prefix === '' || target.pathname === prefix || target.pathname.startsWith(`${prefix}/`);
    })
    .sort((left, right) => right.pathname.length - left.pathname.length)[0];
}

export function targetMatchesFuseki(target: URL | undefined, fusekiTargets: URL[]): boolean {
  return matchingFusekiTarget(target, fusekiTargets) !== undefined;
}

export function evidenceFusekiPath(target: URL | undefined, fusekiTargets: URL[]): string | undefined {
  if (!target) return undefined;
  if (/^\/\$\/datasets\/[^/]+\/?$/u.test(target.pathname)) return '/$/datasets/:dataset';
  const candidate = matchingFusekiTarget(target, fusekiTargets);
  if (!candidate) return undefined;
  const configuredPrefix = candidate.pathname.replace(/\/$/u, '');
  if (configuredPrefix !== '') {
    // A configured dataset endpoint (http://fuseki:3030/settings) names a fixed dataset: keep the path.
    if (!candidate.pathname.endsWith('/')) return target.pathname;
    // A Fuseki base behind a path prefix (http://fuseki:3030/triplestore/): strip the prefix, then redact
    // the dataset segment that follows it, as for a base at the root.
    const rest = target.pathname.slice(configuredPrefix.length);
    if (/^\/\$\/datasets\/[^/]+\/?$/u.test(rest)) return `${configuredPrefix}/$/datasets/:dataset`;
    const restSegments = rest.split('/').filter(Boolean);
    if (restSegments.length === 0 || restSegments[0] === '$') return target.pathname;
    return `${configuredPrefix}/:dataset${restSegments.length > 1 ? `/${restSegments.slice(1).join('/')}` : ''}`;
  }
  const segments = target.pathname.split('/').filter(Boolean);
  if (segments.length === 0 || segments[0] === '$') return target.pathname;
  return `/:dataset${segments.length > 1 ? `/${segments.slice(1).join('/')}` : ''}`;
}

export function installFusekiHttpProbe({
  storage,
  fusekiUrls = []
}: {
  storage: AsyncLocalStorage<Phase8Trace>;
  fusekiUrls?: unknown[];
}): () => void {
  const targets = fusekiUrls.map(normalizeUrl).filter(Boolean) as URL[];
  if (targets.length === 0) return () => undefined;

  const restorers: (() => void)[] = [];
  for (const transport of [http, https] as unknown as Transport[]) {
    if (transport[PATCH_MARKER]) {
      for (const restore of restorers.reverse()) restore();
      throw new Error('[APDM-P8] Fuseki HTTP probe is already installed; refusing ambiguous measurement ownership');
    }
    const originalRequest = transport.request;

    // eslint-disable-next-line no-inner-declarations -- Block-scoped functions are supported by the required modern Node runtime.
    function instrumentedRequest(this: unknown, ...args: unknown[]) {
      const trace = storage.getStore();
      const target = getRequestTarget(args, transport === https ? 'https' : 'http');
      if (!trace || !targetMatchesFuseki(target, targets)) return originalRequest.apply(this, args);

      const method = getRequestMethod(args);
      const evidencePath = evidenceFusekiPath(target, targets);
      const started = performance.now();
      let accounted = false;
      trace.fuseki.requestCount += 1;
      increment(trace.fuseki.methodCounts, method);
      increment(trace.fuseki.pathCounts, evidencePath as string);
      increment(trace.fuseki.requestKeyCounts, `${method} ${evidencePath as string}`);

      const accountCompletion = (error?: unknown) => {
        if (accounted) return;
        accounted = true;
        trace.fuseki.totalDurationMs += performance.now() - started;
        if (error) trace.errors.push(safeErrorMetadata('fuseki-http', error));
      };

      const request = originalRequest.apply(this, args);
      request.once('response', (response: IncomingMessage) => {
        increment(trace.fuseki.statusCounts, String(response.statusCode || 'unknown'));
        response.once('end', () => accountCompletion());
        response.once('aborted', () => accountCompletion(new Error('response-aborted')));
        response.once('error', (error: Error) => accountCompletion(error));
      });
      request.once('error', (error: Error) => accountCompletion(error));
      return request;
    }

    transport.request = instrumentedRequest;
    transport[PATCH_MARKER] = { originalRequest };
    restorers.push(() => {
      const state = transport[PATCH_MARKER] as { originalRequest: RequestFunction } | undefined;
      if (state && transport.request === instrumentedRequest) transport.request = state.originalRequest;
      delete transport[PATCH_MARKER];
    });
  }

  return () => {
    for (const restore of restorers.reverse()) restore();
  };
}

export function createPhase8Tier1Instrumentation(options: Phase8Tier1Options = {}) {
  if (options.enabled !== true) return { middleware: null, dispose() { /* nothing to undo */ } };

  const storage = new AsyncLocalStorage<Phase8Trace>();
  const rootAction = options.rootAction || DEFAULT_ROOT_ACTION;
  const outputPath = path.resolve(options.outputPath || DEFAULT_OUTPUT);
  const defaultRecipientCount = Number(options.recipientCount);
  const caseLabel = options.caseLabel || undefined;
  const onInstrumentationError = (
    typeof options.onInstrumentationError === 'function' ? options.onInstrumentationError : () => undefined
  ) as (error: unknown) => void;
  const restoreHttp = installFusekiHttpProbe({
    storage,
    fusekiUrls: [options.fusekiBase, options.sparqlEndpoint].filter(Boolean)
  });

  function reportInstrumentationError(error: unknown) {
    try { onInstrumentationError(error); } catch { /* instrumentation errors never propagate */ }
  }

  function maybeFinalizeTrace(trace: Phase8Trace | undefined) {
    if (!trace || trace.finalized || !trace.rootSettled || trace.pendingDetachedLocalDeliveries > 0) return false;
    trace.finalized = true;
    try {
      tryWriteJsonLine(outputPath, finishTrace(trace, trace.rootError), reportInstrumentationError);
    } catch (error) {
      reportInstrumentationError(error);
    }
    return true;
  }

  const observerKey = Symbol.for(LOCAL_DELIVERY_OBSERVER_SYMBOL_KEY);
  const resultObserverKey = Symbol.for(LOCAL_DELIVERY_RESULT_OBSERVER_SYMBOL_KEY);
  const previousLocalDeliveryObserver = globals[observerKey];
  const previousLocalDeliveryResultObserver = globals[resultObserverKey];

  const localDeliveryObserver = (phase: unknown, activity: unknown, error?: unknown) => {
    if (typeof previousLocalDeliveryObserver === 'function') {
      try { previousLocalDeliveryObserver(phase, activity, error); } catch (observerError) { reportInstrumentationError(observerError); }
    }
    const trace = storage.getStore();
    if (!trace) return;
    if (phase === 'start') {
      trace.pendingDetachedLocalDeliveries += 1;
      return;
    }
    if (phase === 'finish') {
      if (trace.pendingDetachedLocalDeliveries <= 0) {
        trace.errors.push({ source: 'detached-local-delivery-observer-unbalanced' });
        maybeFinalizeTrace(trace);
        return;
      }
      if (error) trace.errors.push(safeErrorMetadata('detached-local-delivery', error));
      trace.pendingDetachedLocalDeliveries -= 1;
      maybeFinalizeTrace(trace);
      return;
    }
    trace.errors.push({ source: 'detached-local-delivery-observer-unknown-phase' });
  };

  const localDeliveryResultObserver = (activity: unknown, result: { success?: unknown; failures?: unknown } | null | undefined) => {
    if (typeof previousLocalDeliveryResultObserver === 'function') {
      try { previousLocalDeliveryResultObserver(activity, result); } catch (observerError) { reportInstrumentationError(observerError); }
    }
    const trace = storage.getStore();
    if (!trace || !result) return;
    const successes = Array.isArray(result.success) ? result.success : [];
    const failures = Array.isArray(result.failures) ? result.failures : [];
    if (failures.length > 0) trace.errors.push({ source: 'detached-local-delivery-partial', failureCount: failures.length });
    if (Number.isInteger(trace.recipientCount) && (trace.recipientCount as number) > 0 && successes.length !== trace.recipientCount) {
      trace.errors.push({
        source: 'detached-local-delivery-count-mismatch',
        expectedRecipientCount: trace.recipientCount,
        successfulRecipientCount: successes.length,
        failureCount: failures.length
      });
    }
  };

  globals[observerKey] = localDeliveryObserver;
  globals[resultObserverKey] = localDeliveryResultObserver;

  const middleware = {
    name: 'APDMPhase8Tier1Instrumentation',
    localAction(next: ActionHandler, action: { name: string } | null | undefined) {
      const actionName = (action && action.name) as string | undefined;
      return async function apdmPhase8InstrumentedAction(ctx: InstrumentedContext) {
        const currentTrace = storage.getStore();
        const isRoot = actionName === rootAction && !currentTrace;
        let trace = currentTrace;
        if (isRoot) {
          try {
            trace = createTrace({
              requestId: (ctx && (ctx.requestID || ctx.id)) || `apdm-p8-${Date.now()}`,
              recipientCount: defaultRecipientCount,
              caseLabel
            });
          } catch (error) {
            reportInstrumentationError(error);
            return next(ctx);
          }
        }
        if (!trace) return next(ctx);

        const started = performance.now();
        trace.actionCount += 1;
        increment(trace.actionCounts, actionName || 'unknown');
        increment(trace.categoryCounts, classifyAction(actionName));
        const invoke = async () => {
          try {
            return await next(ctx);
          } catch (error) {
            (trace as Phase8Trace).errors.push(safeErrorMetadata('moleculer-action', error, { action: actionName || 'unknown' }));
            throw error;
          } finally {
            increment((trace as Phase8Trace).actionDurationsMs, actionName || 'unknown', performance.now() - started);
          }
        };
        if (!isRoot) return invoke();
        try {
          return await storage.run(trace, invoke);
        } catch (error) {
          trace.rootError = error;
          throw error;
        } finally {
          trace.rootSettled = true;
          maybeFinalizeTrace(trace);
        }
      };
    }
  };

  return {
    middleware,
    outputPath,
    dispose() {
      restoreHttp();
      if (globals[observerKey] === localDeliveryObserver) {
        if (previousLocalDeliveryObserver === undefined) delete globals[observerKey];
        else globals[observerKey] = previousLocalDeliveryObserver;
      }
      if (globals[resultObserverKey] === localDeliveryResultObserver) {
        if (previousLocalDeliveryResultObserver === undefined) delete globals[resultObserverKey];
        else globals[resultObserverKey] = previousLocalDeliveryResultObserver;
      }
      storage.disable();
    }
  };
}
