import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { AsyncLocalStorage } from 'async_hooks';
import { performance } from 'perf_hooks';

type JsonRecord = Record<string, unknown>;
/** The parts of a Moleculer Context the attribution reads. */
export interface AttributionContext {
  id?: unknown;
  requestID?: unknown;
  parentID?: unknown;
  caller?: unknown;
  params?: { query?: unknown; sparql?: unknown } | null;
}
type ActionHandler = (ctx: AttributionContext) => unknown;
export interface ObjectShapeState {
  termSlots: Map<string, string>;
  nextByPrefix: Map<string, number>;
}
interface QueryAggregate {
  caller: string;
  operation: string;
  shapeHash: string;
  count: number;
  errorCount: number;
  totalDurationMs: number;
  maxDurationMs: number;
}
interface Trace {
  version: number;
  phase: string;
  requestId: unknown;
  caseLabel: unknown;
  recipientCount: number | undefined;
  startedAt: string;
  contextActions: Map<string, string>;
  lineageOverflowed: boolean;
  droppedLineageContexts: number;
  aggregates: Map<string, QueryAggregate>;
  totalQueryCalls: number;
  attributedQueryCalls: number;
  unattributedQueryCalls: number;
  overflowed: boolean;
  droppedCalls: number;
  pendingDetachedLocalDeliveries: number;
  rootSettled: boolean;
  finalized: boolean;
}
export interface Phase11QueryAttributionOptions {
  enabled?: unknown;
  rootAction?: string;
  queryAction?: string;
  outputPath?: string;
  maxKeys?: unknown;
  maxContexts?: unknown;
  recipientCount?: unknown;
  caseLabel?: unknown;
  onInstrumentationError?: unknown;
}
type LocalDeliveryObserver = (phase: unknown, activity: unknown, error?: unknown) => void;
/** Where the process-global local-delivery observer is kept. */
const globals = globalThis as unknown as Record<symbol, unknown>;

export const DEFAULT_ROOT_ACTION = 'activitypub.outbox.post';
export const DEFAULT_QUERY_ACTION = 'triplestore.query';
export const DEFAULT_OUTPUT = path.resolve(process.cwd(), 'apdm-phase11-query-attribution.jsonl');
export const DEFAULT_MAX_KEYS = 4096;
export const DEFAULT_MAX_CONTEXTS = 65536;
const LOCAL_DELIVERY_OBSERVER_SYMBOL_KEY = 'semapps-atproto.apdm-p8.local-delivery-observer';
const SAFE_QUERY_OPERATIONS = new Set<string>(['select','ask','construct','describe','insert','delete','load','clear','create','drop','copy','move','add','with']);
const SAFE_AST_TYPE_VALUES = new Set<string>(['query','update','bgp','graph','group','filter','bind','service','optional','union','minus','values','path','operation','expression']);
const SAFE_TERM_TYPES = new Set<unknown>(['NamedNode','BlankNode','Literal','Variable','DefaultGraph','Quad']);
const SAFE_AST_OPERATORS = new Set<string>(['=','!=','<','>','<=','>=','+','-','*','/','&&','||','!','in','notin','exists','notexists','bound','regex','sameTerm','isIRI','isURI','isBlank','isLiteral','isNumeric','lang','datatype','str']);
const SAFE_AST_KEYS = new Set<string>(['type','queryType','where','patterns','triples','subject','predicate','object','name','termType','value','datatype','language','variables','template','expression','operator','args','values','group','having','order','limit','offset','distinct','reduced','silent','from','prefixes','updates','insert','delete','using','graph','source','destination']);
const TERM_SLOT_PREFIX: Readonly<Record<string, string>> = Object.freeze({ NamedNode:'IRI', BlankNode:'BNODE', Literal:'LITERAL', Variable:'VAR', DefaultGraph:'DEFAULT_GRAPH', Quad:'QUAD' });

function normalizeWhitespace(value: string) { return value.replace(/\s+/gu, ' ').trim(); }

export function iriRefEnd(query: string, startIndex: number): number | undefined {
  for (let index = startIndex + 1; index < query.length; index += 1) {
    const char = query[index] as string;
    if (char === '>') return index + 1;
    if (/\s/u.test(char) || char === '<' || char === '"' || char === '{' || char === '}' || char === '|' || char === '^' || char === '`') return undefined;
    if (char === '\\') {
      const marker = query[index + 1];
      const digits = marker === 'u' ? 4 : marker === 'U' ? 8 : 0;
      if (!digits) return undefined;
      const escaped = query.slice(index + 2, index + 2 + digits);
      if (escaped.length !== digits || !/^[0-9A-Fa-f]+$/u.test(escaped)) return undefined;
      index += digits + 1;
    }
  }
  return undefined;
}

function normalizeStringQueryShape(query: string) {
  let output = '';
  let index = 0;
  while (index < query.length) {
    const char = query[index];
    if (char === '#') {
      while (index < query.length && query[index] !== '\n' && query[index] !== '\r') index += 1;
      output += ' ';
      continue;
    }
    if (char === '<') {
      const end = iriRefEnd(query, index);
      if (end !== undefined) { index = end; output += '<IRI>'; continue; }
      // Not a well-formed IRIREF (or the < operator). Anything that looks like the start of an IRI is
      // redacted up to the next '>' or whitespace so no IRI text ever reaches a shape.
      if (/[A-Za-z0-9_:/.%-]/u.test(query[index + 1] || '')) {
        let stop = index + 1;
        while (stop < query.length && query[stop] !== '>' && !/\s/u.test(query[stop] as string)) stop += 1;
        index = stop < query.length && query[stop] === '>' ? stop + 1 : stop;
        output += '<IRI?>';
        continue;
      }
    }
    if (char === '"' || char === "'") {
      const quote = char;
      const triple = query.slice(index, index + 3) === quote.repeat(3);
      index += triple ? 3 : 1;
      while (index < query.length) {
        if (query[index] === '\\') { index += 2; continue; }
        if (triple) {
          if (query.slice(index, index + 3) === quote.repeat(3)) { index += 3; break; }
        } else if (query[index] === quote) { index += 1; break; }
        index += 1;
      }
      output += 'LITERAL';
      continue;
    }
    output += char;
    index += 1;
  }
  return normalizeWhitespace(output)
    .replace(/_:[A-Za-z][A-Za-z0-9._-]*/gu, '_:BNODE')
    .replace(/(^|[^?\w.-])[-+]?(?:\d+\.\d*|\.\d+|\d+)(?:[eE][-+]?\d+)?(?=$|[^\w.-])/gu, '$1NUMBER')
    .replace(/\b(?:true|false)\b/giu, 'BOOLEAN');
}

export function createObjectShapeState(): ObjectShapeState { return { termSlots: new Map(), nextByPrefix: new Map() }; }

export function opaqueTermSlot(termType: string, rawValue: unknown, state: ObjectShapeState): string {
  const prefix = TERM_SLOT_PREFIX[termType] || 'TERM';
  const key = `${termType}\u0000${typeof rawValue}\u0000${String(rawValue)}`;
  const existing = state.termSlots.get(key);
  if (existing) return existing;
  const next = (state.nextByPrefix.get(prefix) || 0) + 1;
  state.nextByPrefix.set(prefix, next);
  const token = `${prefix}${next}`;
  state.termSlots.set(key, token);
  return token;
}

export function normalizeQueryObjectShape(value: unknown, key: string | undefined = undefined, depth = 0, state: ObjectShapeState | undefined = undefined): string {
  const currentState = state || createObjectShapeState();
  if (depth > 32) return 'DEPTH_LIMIT';
  if (value === null) return 'NULL';
  if (Array.isArray(value)) return `[${value.map(item => normalizeQueryObjectShape(item, undefined, depth + 1, currentState)).join(',')}]`;

  const valueType = typeof value;
  if (valueType === 'string') {
    const text = value as string;
    if (key === 'queryType') {
      const operation = text.toLowerCase();
      return SAFE_QUERY_OPERATIONS.has(operation) ? operation.toUpperCase() : 'OPERATION';
    }
    if (key === 'type') {
      const type = text.toLowerCase();
      return SAFE_AST_TYPE_VALUES.has(type) ? type : 'TYPE';
    }
    if (key === 'termType') return SAFE_TERM_TYPES.has(text) ? text : 'TERM';
    if (key === 'operator') return SAFE_AST_OPERATORS.has(text) ? text : 'OPERATOR';
    return 'STRING';
  }
  if (valueType === 'number' || valueType === 'bigint') return 'NUMBER';
  if (valueType === 'boolean') return 'BOOLEAN';
  if (valueType === 'undefined') return 'UNDEFINED';
  if (valueType !== 'object') return 'SCALAR';

  const record = value as JsonRecord;
  const termType = typeof record.termType === 'string' && SAFE_TERM_TYPES.has(record.termType) ? record.termType : undefined;
  const ordered = Object.entries(record)
    .map(([rawKey, child], index) => ({ rawKey, child, safeKey: SAFE_AST_KEYS.has(rawKey) ? rawKey : 'FIELD', index }))
    .sort((a, b) => a.safeKey.localeCompare(b.safeKey) || (a.safeKey === 'FIELD' ? a.index - b.index : a.rawKey.localeCompare(b.rawKey)));

  const entries = ordered.map(({ rawKey, child, safeKey }) => {
    if (safeKey === 'value' && termType && (typeof child === 'string' || typeof child === 'number' || typeof child === 'boolean')) {
      return [safeKey, opaqueTermSlot(termType, child, currentState)];
    }
    const childState = safeKey === 'FIELD' ? createObjectShapeState() : currentState;
    return [safeKey, normalizeQueryObjectShape(child, safeKey === 'FIELD' ? undefined : rawKey, depth + 1, childState)];
  });
  return `{${entries.map(([entryKey, entryValue]) => `${entryKey}:${entryValue}`).join(',')}}`;
}

export function normalizeQueryShape(query: unknown): string {
  if (typeof query === 'string') return normalizeStringQueryShape(query);
  if (query && typeof query === 'object' && !Array.isArray(query)) return `OBJECT:${normalizeQueryObjectShape(query)}`;
  return `UNSUPPORTED:${query === null ? 'null' : typeof query}`;
}
export function fingerprintQueryShape(query: unknown): string { return crypto.createHash('sha256').update(normalizeQueryShape(query), 'utf8').digest('hex'); }
export function classifyQueryOperation(query: unknown): string {
  if (query && typeof query === 'object' && !Array.isArray(query)) {
    const queryType = typeof (query as JsonRecord).queryType === 'string' ? ((query as JsonRecord).queryType as string).toLowerCase() : undefined;
    return queryType && SAFE_QUERY_OPERATIONS.has(queryType) ? queryType : 'unknown';
  }
  if (typeof query !== 'string') return 'unknown';
  const match = normalizeStringQueryShape(query).match(/\b(SELECT|ASK|CONSTRUCT|DESCRIBE|INSERT|DELETE|LOAD|CLEAR|CREATE|DROP|COPY|MOVE|ADD|WITH)\b/iu);
  return match ? (match[1] as string).toLowerCase() : 'unknown';
}
export function queryFromContext(ctx: AttributionContext | null | undefined): unknown {
  if (!ctx || !ctx.params || typeof ctx.params !== 'object') return undefined;
  if (typeof ctx.params.query === 'string') return ctx.params.query;
  if (ctx.params.query && typeof ctx.params.query === 'object' && !Array.isArray(ctx.params.query)) return ctx.params.query;
  if (typeof ctx.params.sparql === 'string') return ctx.params.sparql;
  return undefined;
}
function safeActionName(value: unknown): string | undefined {
  return typeof value === 'string' && /^[A-Za-z0-9_.-]+$/u.test(value) ? value : undefined;
}
export function safeCallerName(ctx: AttributionContext | null | undefined, contextActions: Map<string, string>, inheritedActionName: unknown): string {
  if (ctx && ctx.parentID != null) {
    const parent = contextActions.get(String(ctx.parentID));
    if (parent) return parent;
  }
  const caller = safeActionName(ctx && ctx.caller);
  if (caller) return caller;
  const inheritedCaller = safeActionName(inheritedActionName);
  if (inheritedCaller) return inheritedCaller;
  return 'unknown';
}
function writeJsonLine(outputPath: string, record: unknown) {
  fs.mkdirSync(path.dirname(outputPath), { recursive: true });
  fs.appendFileSync(outputPath, `${JSON.stringify(record)}\n`, 'utf8');
}

export function createPhase11QueryAttribution(options: Phase11QueryAttributionOptions = {}) {
  if (options.enabled !== true) return { middleware: null, dispose() { /* nothing to undo */ } };
  const storage = new AsyncLocalStorage<Trace>();
  // SemApps adapter-level broker.call() can omit Moleculer parent/caller metadata.
  // Track only the active action name so attribution can fall back without changing the Context or delivery path.
  const actionStorage = new AsyncLocalStorage<string | undefined>();
  const rootAction = options.rootAction || DEFAULT_ROOT_ACTION;
  const queryAction = options.queryAction || DEFAULT_QUERY_ACTION;
  const outputPath = path.resolve(options.outputPath || DEFAULT_OUTPUT);
  const maxKeys = Number.isInteger(options.maxKeys) && (options.maxKeys as number) > 0 ? (options.maxKeys as number) : DEFAULT_MAX_KEYS;
  const maxContexts = Number.isInteger(options.maxContexts) && (options.maxContexts as number) > 0 ? (options.maxContexts as number) : DEFAULT_MAX_CONTEXTS;
  const defaultRecipientCount = Number(options.recipientCount);
  const caseLabel = options.caseLabel || undefined;
  const onInstrumentationError = (typeof options.onInstrumentationError === 'function' ? options.onInstrumentationError : () => undefined) as (error: unknown) => void;
  function reportInstrumentationError(error: unknown) { try { onInstrumentationError(error); } catch { /* instrumentation errors never propagate */ } }
  function newTrace(ctx: AttributionContext | null | undefined): Trace {
    return { version:1, phase:'APDM-P11-A', requestId:(ctx && (ctx.requestID || ctx.id)) || `apdm-p11-${Date.now()}`, caseLabel,
      recipientCount:Number.isFinite(defaultRecipientCount) ? defaultRecipientCount : undefined, startedAt:new Date().toISOString(),
      contextActions:new Map<string, string>(), lineageOverflowed:false, droppedLineageContexts:0, aggregates:new Map<string, QueryAggregate>(), totalQueryCalls:0,
      attributedQueryCalls:0, unattributedQueryCalls:0, overflowed:false, droppedCalls:0, pendingDetachedLocalDeliveries:0,
      rootSettled:false, finalized:false };
  }
  function rememberContext(trace: Trace, contextId: string | undefined, actionName: string | undefined) {
    if (!contextId || trace.contextActions.has(contextId)) return;
    if (trace.contextActions.size >= maxContexts) { trace.lineageOverflowed = true; trace.droppedLineageContexts += 1; return; }
    trace.contextActions.set(contextId, actionName || 'unknown');
  }
  function recordQuery(trace: Trace, ctx: AttributionContext, query: unknown, durationMs: number, failed: boolean, inheritedActionName: string | undefined) {
    trace.totalQueryCalls += 1;
    const caller = safeCallerName(ctx, trace.contextActions, inheritedActionName);
    if (caller === 'unknown') trace.unattributedQueryCalls += 1; else trace.attributedQueryCalls += 1;
    const shapeHash = fingerprintQueryShape(query);
    const operation = classifyQueryOperation(query);
    const aggregateKey = `${caller}\u0000${operation}\u0000${shapeHash}`;
    let aggregate = trace.aggregates.get(aggregateKey);
    if (!aggregate) {
      if (trace.aggregates.size >= maxKeys) { trace.overflowed = true; trace.droppedCalls += 1; return; }
      aggregate = { caller, operation, shapeHash, count:0, errorCount:0, totalDurationMs:0, maxDurationMs:0 };
      trace.aggregates.set(aggregateKey, aggregate);
    }
    aggregate.count += 1;
    if (failed) aggregate.errorCount += 1;
    aggregate.totalDurationMs += durationMs;
    aggregate.maxDurationMs = Math.max(aggregate.maxDurationMs, durationMs);
  }
  function finalize(trace: Trace | undefined) {
    if (!trace || trace.finalized || !trace.rootSettled || trace.pendingDetachedLocalDeliveries > 0) return false;
    trace.finalized = true;
    const queries = [...trace.aggregates.values()].sort((a,b) => b.count-a.count || b.totalDurationMs-a.totalDurationMs || `${a.caller}:${a.shapeHash}`.localeCompare(`${b.caller}:${b.shapeHash}`));
    const record = { version:trace.version, phase:trace.phase, requestId:trace.requestId, caseLabel:trace.caseLabel,
      recipientCount:trace.recipientCount, startedAt:trace.startedAt, finishedAt:new Date().toISOString(), totalQueryCalls:trace.totalQueryCalls,
      attributedQueryCalls:trace.attributedQueryCalls, unattributedQueryCalls:trace.unattributedQueryCalls, distinctAttributionKeys:queries.length,
      overflowed:trace.overflowed, droppedCalls:trace.droppedCalls, lineageContextCount:trace.contextActions.size,
      lineageOverflowed:trace.lineageOverflowed, droppedLineageContexts:trace.droppedLineageContexts, queries };
    try { writeJsonLine(outputPath, record); } catch (error) { reportInstrumentationError(error); }
    return true;
  }

  const observerKey = Symbol.for(LOCAL_DELIVERY_OBSERVER_SYMBOL_KEY);
  const previousLocalDeliveryObserver = globals[observerKey];
  const localDeliveryObserver: LocalDeliveryObserver = (phase, activity, error) => {
    if (typeof previousLocalDeliveryObserver === 'function') {
      try { previousLocalDeliveryObserver(phase, activity, error); } catch (observerError) { reportInstrumentationError(observerError); }
    }
    const trace = storage.getStore();
    if (!trace) return;
    if (phase === 'start') { trace.pendingDetachedLocalDeliveries += 1; return; }
    if (phase === 'finish') { trace.pendingDetachedLocalDeliveries = Math.max(0, trace.pendingDetachedLocalDeliveries - 1); finalize(trace); }
  };
  globals[observerKey] = localDeliveryObserver;

  const middleware = {
    name:'APDMPhase11QueryAttribution',
    localAction(next: ActionHandler, action: { name: string } | null | undefined) {
      const actionName = (action && action.name) as string | undefined;
      return async function apdmPhase11AttributedAction(ctx: AttributionContext) {
        const currentTrace = storage.getStore();
        const inheritedActionName = actionStorage.getStore();
        const isRoot = actionName === rootAction && !currentTrace;
        const trace = currentTrace || (isRoot ? newTrace(ctx) : undefined);
        if (!trace) return next(ctx);
        rememberContext(trace, ctx && ctx.id != null ? String(ctx.id) : undefined, actionName);
        const invoke = async () => {
          if (actionName !== queryAction) return next(ctx);
          const query = queryFromContext(ctx);
          const started = performance.now();
          let failed = false;
          try { return await next(ctx); }
          catch (error) { failed = true; throw error; }
          finally { try { recordQuery(trace, ctx, query, performance.now()-started, failed, inheritedActionName); } catch (error) { reportInstrumentationError(error); } }
        };
        const invokeWithinAction = () => actionStorage.run(actionName, invoke);
        try { return isRoot ? await storage.run(trace, invokeWithinAction) : await invokeWithinAction(); }
        finally { if (isRoot) { trace.rootSettled = true; finalize(trace); } }
      };
    }
  };

  return { middleware, outputPath, dispose() {
    if (globals[observerKey] === localDeliveryObserver) {
      if (previousLocalDeliveryObserver === undefined) delete globals[observerKey]; else globals[observerKey] = previousLocalDeliveryObserver;
    }
    actionStorage.disable();
    storage.disable();
  } };
}
