/**
 * When each Pod was last used, for the provider's Pods page.
 *
 * "Used" is the owner, or an app acting for them, signing in or making a request, over ActivityPub/Solid or
 * ATProto (middlewares/pod-access.mts calls this). One Redis hash holds one time per WebID, so it costs the
 * triplestore nothing, and a Pod is written at most once every five minutes per process. It is a convenience: when
 * Redis is down or was emptied the page shows no date, and nothing else depends on it.
 */
import { providerInvitationRedis } from './provider-invitations.mts';

export const POD_ACTIVITY_KEY = 'apods:pod-last-active';
const WRITE_EVERY_MS = 5 * 60 * 1000;
const MAX_TRACKED = 10_000;
const READ_BATCH = 500;

export interface ActivityRedis {
  hset: (key: string, field: string, value: string) => Promise<unknown>;
  hmget: (key: string, ...fields: string[]) => Promise<(string | null)[]>;
}
type Connect = () => Promise<ActivityRedis>;

const sharedRedis: Connect = async () => (await providerInvitationRedis()) as unknown as ActivityRedis;

/** Returns a function that notes a Pod as used now. It never throws and is not waited for. */
export function createActivityRecorder({ redis = sharedRedis, now = () => Date.now() }: { redis?: Connect; now?: () => number } = {}) {
  const written = new Map<string, number>();
  return (webId: string): void => {
    const at = now();
    const last = written.get(webId);
    if (last !== undefined && at - last < WRITE_EVERY_MS) return;
    // Set before the write, so a burst writes once and a Redis that is down is retried only every five minutes.
    written.delete(webId);
    if (written.size >= MAX_TRACKED) written.delete(written.keys().next().value as string);
    written.set(webId, at);
    void redis()
      .then(client => client.hset(POD_ACTIVITY_KEY, webId, new Date(at).toISOString()))
      .catch(() => undefined);
  };
}

/** When each of these Pods was last used, as ISO dates; a Pod with no record is left out. Errors are thrown. */
export async function readLastActivity(webIds: string[], redis: Connect = sharedRedis): Promise<Map<string, string>> {
  const found = new Map<string, string>();
  if (webIds.length === 0) return found;
  const client = await redis();
  for (let start = 0; start < webIds.length; start += READ_BATCH) {
    const batch = webIds.slice(start, start + READ_BATCH);
    const values = await client.hmget(POD_ACTIVITY_KEY, ...batch);
    batch.forEach((webId, index) => {
      const value = values[index];
      if (value && Number.isFinite(Date.parse(value))) found.set(webId, value);
    });
  }
  return found;
}
