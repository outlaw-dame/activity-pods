import fs from 'node:fs';
import path from 'node:path';

const DEFAULT_MAX_ACTIONS = 200;

export interface AdspActionLocalityOptions {
  enabled?: unknown;
  maxActions?: unknown;
  outputPath?: unknown;
}
interface CounterState {
  localExecutions: number;
  remoteCalls: number;
  localByAction: Map<string, number>;
  remoteByAction: Map<string, number>;
  maxActions: number;
}
/** The parts of a Moleculer broker the middleware reads and extends. */
interface LocalityBroker {
  nodeID?: string;
  namespace?: string;
  adspActionLocality?: unknown;
}
type ActionHandler = (ctx: unknown) => unknown;

function createCounterState(maxActions: number): CounterState {
  return {
    localExecutions: 0,
    remoteCalls: 0,
    localByAction: new Map(),
    remoteByAction: new Map(),
    maxActions
  };
}

function incrementBounded(map: Map<string, number>, key: string, maxActions: number) {
  if (map.has(key)) {
    map.set(key, map.get(key)! + 1);
    return;
  }
  if (map.size < maxActions) map.set(key, 1);
}

function mapToObject(map: Map<string, number>) {
  return Object.fromEntries([...map.entries()].sort(([a], [b]) => a.localeCompare(b)));
}

export function AdspActionLocalityMiddleware(options: AdspActionLocalityOptions = {}) {
  if (options.enabled !== true) return null;

  const maxActions = Number.isInteger(options.maxActions) && (options.maxActions as number) > 0
    ? (options.maxActions as number)
    : DEFAULT_MAX_ACTIONS;
  const outputPath = typeof options.outputPath === 'string' && options.outputPath.trim().length > 0
    ? options.outputPath.trim()
    : undefined;
  const state = createCounterState(maxActions);
  let brokerRef: LocalityBroker | undefined;

  function snapshot() {
    return {
      nodeID: brokerRef?.nodeID || null,
      namespace: brokerRef?.namespace || null,
      localExecutions: state.localExecutions,
      remoteCalls: state.remoteCalls,
      localByAction: mapToObject(state.localByAction),
      remoteByAction: mapToObject(state.remoteByAction)
    };
  }

  function flush() {
    if (!outputPath) return;
    fs.mkdirSync(path.dirname(outputPath), { recursive: true });
    const tempPath = `${outputPath}.tmp-${process.pid}`;
    fs.writeFileSync(tempPath, `${JSON.stringify(snapshot(), null, 2)}\n`, 'utf8');
    fs.renameSync(tempPath, outputPath);
  }

  return {
    name: 'AdspActionLocality',

    created(broker: LocalityBroker) {
      brokerRef = broker;
      broker.adspActionLocality = {
        snapshot,
        flush,
        reset() {
          state.localExecutions = 0;
          state.remoteCalls = 0;
          state.localByAction.clear();
          state.remoteByAction.clear();
        }
      };
    },

    stopped() {
      flush();
    },

    localAction(next: ActionHandler, action: { name: string }) {
      return function adspLocalityLocalAction(ctx: unknown) {
        state.localExecutions += 1;
        incrementBounded(state.localByAction, action.name, state.maxActions);
        return next(ctx);
      };
    },

    remoteAction(next: ActionHandler, action: { name: string }) {
      return function adspLocalityRemoteAction(ctx: unknown) {
        state.remoteCalls += 1;
        incrementBounded(state.remoteByAction, action.name, state.maxActions);
        return next(ctx);
      };
    }
  };
}
