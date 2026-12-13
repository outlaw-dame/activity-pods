/**
 * Wait for a controlled container with a short poll before handing over to SemApps' own wait.
 *
 * SemApps' `<service>.waitForContainerCreation` polls `ldp.container.exist` once a second, so a
 * caller that starts just before the container exists loses up to a second, and a new account's
 * signup waits this way twice (its key container and its collection container). This polls
 * `ldp.container.exist` at 50, 100, 200 and then every 250 ms, and once the container exists calls
 * the service's own `waitForContainerCreation`, which then returns at once or finishes its check
 * that the container is attached to its parent. The result is the same as before; only the
 * polling interval is shorter. If the container still doesn't exist after `maxWaitMs`, or anything
 * fails here, SemApps' own wait takes over exactly as before.
 */
const POLL_INTERVALS_MS = [50, 100, 200, 250];

interface Ctx {
  call(action: string, params: Record<string, unknown>, opts?: Record<string, unknown>): Promise<unknown>;
}

const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

export async function waitForControlledContainer(
  ctx: Ctx,
  service: string,
  webId: string,
  { maxWaitMs = 30_000 }: { maxWaitMs?: number } = {}
): Promise<void> {
  let containerUri: string | undefined;
  try {
    containerUri = (await ctx.call(`${service}.getContainerUri`, { webId })) as string | undefined;
    if (containerUri) {
      const deadline = Date.now() + maxWaitMs;
      for (let attempt = 0; ; attempt += 1) {
        if (await ctx.call('ldp.container.exist', { containerUri })) break;
        if (Date.now() >= deadline) break;
        await sleep(POLL_INTERVALS_MS[Math.min(attempt, POLL_INTERVALS_MS.length - 1)] as number);
      }
    }
  } catch {
    containerUri = undefined;
  }
  await ctx.call(`${service}.waitForContainerCreation`, containerUri ? { containerUri } : { webId });
}
