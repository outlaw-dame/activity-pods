/** The parts of the local SemApps ontologies service the middleware reads. */
export interface OntologiesService {
  settings?: { ontologies?: unknown } | null;
  ontologies?: Record<string, unknown> | null;
  actions?: { register?: RegisterAction } | null;
}
/** The parts of a Moleculer broker the middleware reads. */
export interface LocalBroker {
  started?: unknown;
  stopping?: unknown;
  getLocalService(name: string): OntologiesService | null | undefined;
}
export interface AdspLocalOntologyRegistrationOptions {
  enabled?: unknown;
  timeoutMs?: number;
  pollMs?: number;
  readinessActions?: unknown;
}
type CallHandler = (actionName: string, params?: unknown, opts?: Record<string, unknown>) => unknown;
type ActionHandler = (ctx: unknown) => unknown;
type RegisterAction = (params: unknown, opts: Record<string, unknown>) => unknown;

export const DEFAULT_TIMEOUT_MS = 30000;
export const DEFAULT_POLL_MS = 25;
export const DEFAULT_READINESS_ACTIONS = Object.freeze(['activitypub.outbox.post']);

export function baselinePrefixes(service: OntologiesService | null | undefined): string[] {
  const configured = service?.settings?.ontologies;
  if (!Array.isArray(configured)) return [];
  return configured
    .map(ontology => ontology && ontology.prefix)
    .filter(prefix => typeof prefix === 'string' && prefix.length > 0);
}

export function isLocalOntologyBaselineReady(service: OntologiesService | null | undefined): boolean {
  if (!service?.actions || typeof service.actions.register !== 'function') return false;
  if (!service.ontologies || typeof service.ontologies !== 'object') return false;
  return baselinePrefixes(service).every(prefix => Boolean(service.ontologies![prefix]));
}

function delay(ms: number) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

export async function waitForBrokerStarted(
  broker: { started?: unknown; stopping?: unknown } | null | undefined,
  timeoutMs: number,
  pollMs: number
) {
  const deadline = Date.now() + timeoutMs;
  while (broker?.started !== true) {
    if (broker?.stopping === true) {
      throw new Error('[ADSP-P2] Local Pod-cell broker began stopping before semantic readiness');
    }
    if (Date.now() >= deadline) {
      throw new Error('[ADSP-P2] Local Pod-cell broker did not become ready before distributed action deadline');
    }
    await delay(pollMs);
  }
}

export function AdspLocalOntologyRegistrationMiddleware({
  enabled = false,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  pollMs = DEFAULT_POLL_MS,
  readinessActions = DEFAULT_READINESS_ACTIONS
}: AdspLocalOntologyRegistrationOptions = {}) {
  if (!enabled) return null;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) throw new Error('ADSP ontology registration timeout must be positive');
  if (!Number.isFinite(pollMs) || pollMs <= 0) throw new Error('ADSP ontology registration poll interval must be positive');
  if (!Array.isArray(readinessActions) || readinessActions.some(name => typeof name !== 'string' || name.length === 0)) {
    throw new Error('ADSP readiness actions must be an array of non-empty action names');
  }
  const guardedActions = new Set<unknown>(readinessActions);

  // Moleculer broker-method wrapper hooks do not bind `this` to the broker.
  // Capture the authoritative local broker through the documented middleware
  // lifecycle hook instead, then close over it from broker.call/localAction.
  let broker: LocalBroker | undefined;

  function requireBroker() {
    if (!broker) {
      throw new Error('[ADSP-P2] Local ontology registration middleware broker is not initialized');
    }
    return broker;
  }

  return {
    created(localBroker: LocalBroker | null | undefined) {
      if (!localBroker || typeof localBroker.getLocalService !== 'function') {
        throw new Error('[ADSP-P2] Local ontology registration middleware requires a Moleculer broker');
      }
      broker = localBroker;
    },

    call(next: CallHandler) {
      return async (actionName: string, params?: unknown, opts?: Record<string, unknown>) => {
        if (actionName !== 'ontologies.register') return next(actionName, params, opts);
        const localBroker = requireBroker();

        const deadline = Date.now() + timeoutMs;
        let local: OntologiesService | null | undefined;
        do {
          local = localBroker.getLocalService('ontologies');
          if (isLocalOntologyBaselineReady(local)) break;
          if (Date.now() >= deadline) {
            throw new Error(
              '[ADSP-P2] Local ontologies baseline did not become ready before distributed registration deadline'
            );
          }
          await delay(pollMs);
        } while (true);

        const localOpts = opts ? { ...opts } : {};
        // A caller may have supplied an explicit endpoint for ordinary broker
        // routing. This middleware's contract is stronger: ontology mutation is
        // broker-local in a replicated Pod cell, so never carry a remote nodeID
        // into the direct local action invocation.
        delete localOpts.nodeID;
        return local!.actions!.register!(params, localOpts);
      };
    },

    localAction(next: ActionHandler, action: { name?: unknown } | null | undefined) {
      if (!guardedActions.has(action?.name)) return next;
      return async (ctx: unknown) => {
        const localBroker = requireBroker();
        // Moleculer connects the transporter before all local service started()
        // hooks complete. A restarted Pod cell can therefore be discoverable by
        // siblings while its broker-local semantic state is still being built.
        // Hold only externally dispatchable root work until Moleculer's own
        // lifecycle confirms every local service finished starting. This keeps
        // ontology bootstrap calls unblocked and avoids a startup deadlock.
        await waitForBrokerStarted(localBroker, timeoutMs, pollMs);
        return next(ctx);
      };
    }
  };
}
