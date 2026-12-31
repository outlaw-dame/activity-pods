'use strict';

const { randomUUID } = require('node:crypto');
const { RdfJSONSerializer } = require('../RdfJSONSerializer.mts');

const MODE_SINGLE = 'single';
const MODE_DISTRIBUTED = 'distributed';
const GROUP_POD_CELL = 'pod-cell';
const GROUP_P1_PROBE = 'p1-probe';
// A dedicated ATProto repository shard process (services/core/atproto-repo.service.mts): it owns one shard's volume
// (ATPROTO_REPO_SHARD_ID) and is reached by pod-cell replicas over the transporter.
const GROUP_ATPROTO_REPO = 'atproto-repo';

// Moleculer 0.14.36 defaults to a 10s heartbeat and 30s timeout, and checks
// remote nodes only once per timeout. Because expiry is tested with `>` rather
// than `>=`, those defaults can retain a dead endpoint for almost 60 seconds.
// ADSP's frozen recovery ceiling is 30 seconds, so supported distributed cells
// use a policy with substantial detection margin. Single-process mode preserves
// upstream defaults because it does not require horizontal failure detection.
const DEFAULT_DISTRIBUTED_HEARTBEAT_INTERVAL = 5;
const DEFAULT_DISTRIBUTED_HEARTBEAT_TIMEOUT = 10;
const MAX_DISTRIBUTED_HEARTBEAT_TIMEOUT = 12;

const VALID_IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const VALID_REDIS_PROTOCOLS = new Set(['redis:', 'rediss:']);

function optionalString(value) {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function validateIdentifier(value, label) {
  if (!VALID_IDENTIFIER.test(value)) {
    throw new Error(`${label} must be 1-128 characters and contain only letters, numbers, dot, underscore or hyphen`);
  }
  return value;
}

function validateRedisTransporterUrl(value) {
  const explicit = optionalString(value);
  if (!explicit) return undefined;

  let parsed;
  try {
    parsed = new URL(explicit);
  } catch {
    throw new Error('SEMAPPS_REDIS_TRANSPORTER_URL must be a valid redis:// or rediss:// URL');
  }

  if (!VALID_REDIS_PROTOCOLS.has(parsed.protocol) || !parsed.hostname) {
    throw new Error('SEMAPPS_REDIS_TRANSPORTER_URL must be a valid redis:// or rediss:// URL');
  }

  return explicit;
}

function parseMode(value) {
  const mode = optionalString(value) || MODE_SINGLE;
  if (mode !== MODE_SINGLE && mode !== MODE_DISTRIBUTED) {
    throw new Error(`Unsupported Moleculer fabric mode: ${mode}`);
  }
  return mode;
}

function parseServiceGroup(value) {
  const group = optionalString(value) || GROUP_POD_CELL;
  if (group !== GROUP_POD_CELL && group !== GROUP_P1_PROBE && group !== GROUP_ATPROTO_REPO) {
    throw new Error(`Unsupported Moleculer service group: ${group}`);
  }
  return group;
}

function resolveNodeId(mode, value, legacyValue, transporter) {
  const explicit = optionalString(value);
  const legacy = optionalString(legacyValue);
  // The upstream runner accepts NODEID after loading moleculer.config.js.
  // Honor an explicit legacy identity in single mode, but never silently
  // override a conflicting validated SEMAPPS_* identity.
  if (explicit && legacy && explicit !== legacy) {
    throw new Error('Conflicting SEMAPPS_MOLECULER_NODE_ID and legacy NODEID');
  }
  if (mode === MODE_SINGLE) {
    if (explicit || legacy) return validateIdentifier(explicit || legacy, 'Moleculer node ID');
    // A single service cell may still join Redis for operator RPC. A rolling
    // replacement can overlap the old process, and Moleculer fatally rejects
    // INFO packets with the same node ID and a different instance ID.
    // Keep the non-transported default; generated IDs are only process
    // identities, never a durable worker, account, queue or shard identity.
    return transporter ? `pod-provider-${randomUUID()}` : 'pod-provider';
  }
  if (!explicit) {
    throw new Error('Distributed Moleculer mode requires SEMAPPS_MOLECULER_NODE_ID');
  }
  const nodeId = validateIdentifier(explicit, 'Moleculer node ID');
  if (nodeId === 'pod-provider') {
    throw new Error('Distributed Moleculer mode requires a unique node ID, not the single-node default');
  }
  return nodeId;
}

function resolveNamespace(mode, value) {
  const explicit = optionalString(value);
  if (mode === MODE_SINGLE) {
    return explicit ? validateIdentifier(explicit, 'Moleculer namespace') : undefined;
  }
  if (!explicit) {
    throw new Error('Distributed Moleculer mode requires SEMAPPS_MOLECULER_NAMESPACE');
  }
  return validateIdentifier(explicit, 'Moleculer namespace');
}

function parsePositiveIntegerSeconds(value, label, fallback) {
  const explicit = optionalString(value);
  if (!explicit) return fallback;
  const parsed = Number(explicit);
  if (!Number.isInteger(parsed) || parsed <= 0) {
    throw new Error(`${label} must be a positive integer number of seconds`);
  }
  return parsed;
}

function resolveHeartbeatPolicy(mode, env) {
  if (mode !== MODE_DISTRIBUTED) {
    return { heartbeatInterval: undefined, heartbeatTimeout: undefined };
  }

  const heartbeatInterval = parsePositiveIntegerSeconds(
    env.SEMAPPS_MOLECULER_HEARTBEAT_INTERVAL,
    'SEMAPPS_MOLECULER_HEARTBEAT_INTERVAL',
    DEFAULT_DISTRIBUTED_HEARTBEAT_INTERVAL
  );
  const heartbeatTimeout = parsePositiveIntegerSeconds(
    env.SEMAPPS_MOLECULER_HEARTBEAT_TIMEOUT,
    'SEMAPPS_MOLECULER_HEARTBEAT_TIMEOUT',
    DEFAULT_DISTRIBUTED_HEARTBEAT_TIMEOUT
  );

  if (heartbeatTimeout <= heartbeatInterval) {
    throw new Error('Distributed Moleculer heartbeat timeout must be greater than heartbeat interval');
  }
  if (heartbeatInterval * 2 > heartbeatTimeout) {
    throw new Error('Distributed Moleculer heartbeat interval must be at most half of heartbeat timeout');
  }
  if (heartbeatTimeout > MAX_DISTRIBUTED_HEARTBEAT_TIMEOUT) {
    throw new Error(
      `Distributed Moleculer heartbeat timeout must be <= ${MAX_DISTRIBUTED_HEARTBEAT_TIMEOUT}s to preserve the frozen 30s recovery ceiling`
    );
  }

  return { heartbeatInterval, heartbeatTimeout };
}

function resolveServicePatterns(group) {
  if (group === GROUP_POD_CELL) {
    // A complete service cell, excluding helpers under services/utils.
    // Moleculer CLI interprets each entry as a glob. Loading utilities as
    // service schemas breaks startup because they have no service name.
    // Keep root service files and every non-utils subdirectory recursively.
    // Services are JavaScript (.js) or TypeScript ES modules (.mts, see
    // docs/typescript.md); Moleculer's glob 7 expands the braces.
    return ['services/*.{js,mts}', 'services/!(utils)/**/*.{js,mts}'];
  }
  if (group === GROUP_ATPROTO_REPO) return ['services/core/atproto-repo.service.mts'];
  return ['p1-fixtures/services/*.service.js'];
}

/**
 * Moleculer 0.14.36 installs the same close callback for SIGINT, SIGTERM,
 * beforeExit and exit, but does not serialize broker.stop(). PM2's tree
 * signal and launcher forwarding can therefore call the service/cacher
 * stop hooks twice. Coalesce only this broker instance's lifecycle, leaving
 * upstream signals, action/event admission, retries and shutdown work intact.
 */
function coalesceMoleculerBrokerLifecycle(broker) {
  const originalStart = broker.start.bind(broker);
  const originalStop = broker.stop.bind(broker);
  let stopTask = null;
  let stopSettled = false;

  broker.stop = (...args) => {
    // Completed stop remains authoritative for this lifecycle as well:
    // a late beforeExit/exit or explicit stop must not drain services again.
    if (stopTask) return stopTask;
    const task = originalStop(...args);
    stopTask = task;
    const markSettled = () => {
      if (stopTask === task) stopSettled = true;
    };
    task.then(markSettled, markSettled);
    return task;
  };

  broker.start = (...args) => {
    // An explicit new start is the only event that can reopen shutdown.
    // Do not race it against an unfinished old lifecycle. Preserve upstream's
    // actual start result or error; this is not a new restart guarantee.
    if (stopTask && !stopSettled) return stopTask.then(() => broker.start(...args));
    if (stopTask) {
      stopTask = null;
      stopSettled = false;
    }
    return originalStart(...args);
  };
}

function createMoleculerFabricConfig(env = process.env) {
  const mode = parseMode(env.SEMAPPS_MOLECULER_MODE);
  const serviceGroup = parseServiceGroup(env.SEMAPPS_MOLECULER_SERVICE_GROUP);
  const transporterUrl = validateRedisTransporterUrl(env.SEMAPPS_REDIS_TRANSPORTER_URL);
  const nodeID = resolveNodeId(mode, env.SEMAPPS_MOLECULER_NODE_ID, env.NODEID, transporterUrl);
  const namespace = resolveNamespace(mode, env.SEMAPPS_MOLECULER_NAMESPACE);
  const heartbeat = resolveHeartbeatPolicy(mode, env);

  if (mode === MODE_DISTRIBUTED && !transporterUrl) {
    throw new Error('Distributed Moleculer mode requires SEMAPPS_REDIS_TRANSPORTER_URL in ADSP Phase 1');
  }

  return {
    mode,
    serviceGroup,
    nodeID,
    namespace,
    transporter: transporterUrl,
    heartbeatInterval: heartbeat.heartbeatInterval,
    heartbeatTimeout: heartbeat.heartbeatTimeout,
    // Pin Moleculer's local-first routing contract explicitly. Tightly coupled
    // services that exist inside the same Pod/SemApps cell must never take a
    // remote hop merely because another cell advertises the same action.
    registry: {
      preferLocal: true
    },
    // Keep RDF/JSON-LD serialization semantics identical regardless of whether
    // this broker currently has a transporter. Phase 1 must not couple semantic
    // behavior to the selected transporter technology.
    serializer: new RdfJSONSerializer(),
    servicePatterns: resolveServicePatterns(serviceGroup)
  };
}

module.exports = {
  DEFAULT_DISTRIBUTED_HEARTBEAT_INTERVAL,
  DEFAULT_DISTRIBUTED_HEARTBEAT_TIMEOUT,
  MAX_DISTRIBUTED_HEARTBEAT_TIMEOUT,
  MODE_SINGLE,
  MODE_DISTRIBUTED,
  GROUP_POD_CELL,
  GROUP_P1_PROBE,
  GROUP_ATPROTO_REPO,
  createMoleculerFabricConfig,
  coalesceMoleculerBrokerLifecycle,
  resolveHeartbeatPolicy,
  resolveServicePatterns,
  validateRedisTransporterUrl
};
