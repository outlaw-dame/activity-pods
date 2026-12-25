/** How the author's profile was read for search consent. */
export interface ConsentActorLookup {
  actor: Record<string, unknown> | null;
  /** The profile could not be read just now: the author's choice is unknown, not refused. */
  unavailable: boolean;
}

type ActorCall = (action: string, params: Record<string, unknown>, options: Record<string, unknown>) => unknown;

// For a caller that a post waits on: a struggling actor service delays it by about 3.5 seconds at most, and never stops it.
const ATTEMPT_TIMEOUT_MS = 1000;
/** For a caller that runs after the post is committed. A busy server can take over a second to read a profile. */
export const BACKGROUND_ATTEMPT_TIMEOUT_MS = 10_000;
const RETRY_DELAYS_MS = [100, 400];
const GONE = new Set<unknown>([404, 410]);

/** Reads the author's own profile, trying again after a passing failure. Never throws. */
export async function readSearchConsentActor(
  call: ActorCall,
  actorUri: string,
  onUnavailable?: (error: unknown) => void,
  attemptTimeoutMs = ATTEMPT_TIMEOUT_MS
): Promise<ConsentActorLookup> {
  for (let attempt = 0; ; attempt += 1) {
    try {
      const row = await call('activitypub.actor.get', { actorUri, webId: 'system' }, { timeout: attemptTimeoutMs, retries: 0 });
      // SemApps catches a failed or timed-out read of a local profile and answers false instead of throwing.
      if (row === false) throw new Error('The author profile could not be read');
      const actor = row && typeof row === 'object' && !Array.isArray(row) ? (row as Record<string, unknown>) : null;
      // Consent must come from the exact actor, not from a missing or unrelated record.
      const ids = actor ? [actor.id, actor['@id']].filter(id => id !== undefined) : [];
      return { actor: ids.length > 0 && ids.every(id => id === actorUri) ? actor : null, unavailable: false };
    } catch (error) {
      if (GONE.has((error as { code?: unknown } | null)?.code)) return { actor: null, unavailable: false };
      const delay = RETRY_DELAYS_MS[attempt];
      if (delay === undefined) {
        onUnavailable?.(error);
        return { actor: null, unavailable: true };
      }
      await new Promise(resolve => setTimeout(resolve, delay));
    }
  }
}
