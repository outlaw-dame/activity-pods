/**
 * How fast one old server is asked for pictures and videos.
 *
 * Bluesky's server software answers 3000 requests per address in five minutes and refuses the rest (@atproto/pds,
 * rate-limits). All moves from a server count together there, and so do the sign-ins of people who start one. So we
 * stay below that ourselves, and when a server does refuse, everyone here waits until the time it names.
 */
const WINDOW_MS = 5 * 60 * 1000;
/** Leaves a tenth for signing in, codes and the repositories. */
const IN_A_WINDOW = 2700;
/** When a refusal names no time, and the longest time that is believed. */
const DEFAULT_HOLD_MS = 30_000;
const MAX_HOLD_MS = 10 * 60 * 1000;
/** Look up this often from a wait, so that it can be broken off. */
const LOOK_MS = 1000;
/** Servers whose window is over are forgotten once there are this many. */
const MAX_SERVERS = 1000;

interface Pace {
  windowEnds: number;
  asked: number;
  heldUntil: number;
}

export class OldServerPace {
  private readonly servers = new Map<string, Pace>();
  private readonly now: () => number;
  private readonly wait: (ms: number) => Promise<void>;
  private readonly inAWindow: number;

  constructor({
    now = () => Date.now(),
    wait = ms =>
      new Promise<void>(resolve => {
        setTimeout(resolve, ms);
      }),
    inAWindow = IN_A_WINDOW
  }: { now?: () => number; wait?: (ms: number) => Promise<void>; inAWindow?: number } = {}) {
    this.now = now;
    this.wait = wait;
    this.inAWindow = inAWindow;
  }

  /** Wait until the server may be asked once more. `check` throws to break off. */
  async turn(server: string, check: () => void = () => undefined): Promise<void> {
    for (;;) {
      check();
      const now = this.now();
      const pace = this.of(server, now);
      if (now >= pace.windowEnds) {
        pace.windowEnds = now + WINDOW_MS;
        pace.asked = 0;
      }
      const until = Math.max(pace.heldUntil, pace.asked < this.inAWindow ? 0 : pace.windowEnds);
      if (until <= now) {
        pace.asked += 1;
        return;
      }
      await this.wait(Math.min(LOOK_MS, until - now));
    }
  }

  /** The server refused (429): nobody asks it again before the time it gives. */
  hold(server: string, headers: { get(name: string): string | null }): void {
    const now = this.now();
    // Seconds from now, or (Bluesky's) the second at which the count starts again.
    const seconds = Number(headers.get('retry-after') ?? NaN);
    const reset = Number(headers.get('ratelimit-reset') ?? NaN) * 1000 - now;
    const ms = [seconds * 1000, reset].find(value => Number.isFinite(value) && value > 0) ?? DEFAULT_HOLD_MS;
    const pace = this.of(server, now);
    pace.heldUntil = Math.max(pace.heldUntil, now + Math.min(ms, MAX_HOLD_MS));
  }

  private of(server: string, now: number): Pace {
    let pace = this.servers.get(server);
    if (!pace) {
      if (this.servers.size >= MAX_SERVERS) {
        for (const [name, old] of this.servers) {
          if (old.windowEnds <= now && old.heldUntil <= now) this.servers.delete(name);
        }
      }
      pace = { windowEnds: 0, asked: 0, heldUntil: 0 };
      this.servers.set(server, pace);
    }
    return pace;
  }
}
