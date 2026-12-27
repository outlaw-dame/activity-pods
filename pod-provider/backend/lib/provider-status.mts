/**
 * What the provider's Overview says about the servers: whether the parts a Pod needs answer, and whether each network
 * is running.
 *
 * Each part is asked now, side by side, for at most a few seconds, and one that doesn't answer never hides the others.
 * The federation server's own readiness answer covers both networks: its workers for ActivityPub, its repository
 * service for ATProto. Only states and one count leave here, never an address or an error text.
 */

export type NetworkState = 'running' | 'stopped' | 'off';
export interface ProviderStatus {
  /** The database with every account and post. */
  storage: boolean;
  /** Redis: sign-ins and recent activity. */
  cache: boolean;
  federation: {
    state: 'ready' | 'starting' | 'down';
    activitypub: NetworkState;
    atproto: NetworkState;
    /** ActivityPub deliveries being worked on; null when unknown. */
    deliveriesInProgress: number | null;
  };
}

/** The parts of the sidecar's GET /ready the status reads. */
interface ReadyAnswer {
  status?: unknown;
  atprotoRepo?: { ready?: unknown } | null;
  queues?: { outbound?: { pending?: unknown } | null } | null;
  workers?: { inbound?: unknown; outbound?: unknown } | null;
}
export interface StatusProbes {
  /** Each resolves when its part works, and throws when it doesn't. */
  storage: () => Promise<unknown>;
  cache: () => Promise<unknown>;
  /** The federation server's readiness answer, whatever its HTTP status; throws when there is none. */
  federation: (signal: AbortSignal) => Promise<unknown>;
}

export function readFederation(answer: unknown): ProviderStatus['federation'] {
  const ready = (answer && typeof answer === 'object' ? answer : {}) as ReadyAnswer;
  if (ready.status !== 'ready') {
    return {
      state: ready.status === 'starting' ? 'starting' : 'down',
      activitypub: 'stopped',
      atproto: 'stopped',
      deliveriesInProgress: null
    };
  }
  let atproto: NetworkState = 'off';
  if (ready.atprotoRepo) atproto = ready.atprotoRepo.ready === true ? 'running' : 'stopped';
  const pending = ready.queues?.outbound?.pending;
  return {
    state: 'ready',
    activitypub: ready.workers?.inbound === true && ready.workers.outbound === true ? 'running' : 'off',
    atproto,
    deliveriesInProgress: typeof pending === 'number' && Number.isFinite(pending) ? pending : null
  };
}

export async function readProviderStatus(probes: StatusProbes, timeoutMs = 5000): Promise<ProviderStatus> {
  const within = async <T,>(probe: (signal: AbortSignal) => Promise<T>): Promise<T> => {
    const controller = new AbortController();
    let timer: NodeJS.Timeout | undefined;
    try {
      return await Promise.race([
        probe(controller.signal),
        new Promise<never>((_resolve, reject) => {
          timer = setTimeout(() => reject(new Error('timeout')), timeoutMs);
        })
      ]);
    } finally {
      clearTimeout(timer);
      controller.abort();
    }
  };
  const works = (probe: () => Promise<unknown>) =>
    within(probe).then(
      () => true,
      () => false
    );
  const [storage, cache, federation] = await Promise.all([
    works(probes.storage),
    works(probes.cache),
    within(probes.federation).then(readFederation, () => readFederation(null))
  ]);
  return { storage, cache, federation };
}
