/** The parts of a Moleculer service and broker this reads. */
interface LocalService {
  name: string;
  fullName?: string;
}
interface StartingBroker {
  nodeID?: string;
  services?: LocalService[];
  registry?: { services: { has: (fullName: string, nodeID?: string) => boolean } };
}

/**
 * Wait, while the broker starts, until every other service of this process has started.
 *
 * Moleculer adds a service to the registry once its `started` handler is done, so this reads the registry. It can't be
 * awaited through `dependencies`: the list would have to name every service, and stay complete.
 *
 * It gives up after `timeoutMs` rather than stop the Pod from starting, for instance when another service waits for
 * the caller, and answers the full names of the services that had not started by then.
 */
export async function waitForOtherServices(
  broker: unknown,
  ownName: string,
  { timeoutMs = 10_000, intervalMs = 50 }: { timeoutMs?: number; intervalMs?: number } = {}
): Promise<string[]> {
  const starting = broker as StartingBroker;
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    // Read anew each time: a service can create others as it starts.
    const { nodeID, services, registry } = starting;
    const waiting = (registry && services ? services : [])
      .map(service => service.fullName || service.name)
      .filter(name => name !== ownName && !registry?.services.has(name, nodeID));
    if (waiting.length === 0 || Date.now() >= deadline) return waiting;
    await new Promise(resolve => setTimeout(resolve, intervalMs));
  }
}
