/**
 * What the provider's Pods page shows about each Pod besides its account: open incidents, last use, and whether it is
 * disabled; and the checks before one is disabled or enabled.
 */

/** The parts of a moderation case the count reads. */
interface IncidentRef {
  webId?: string;
  canonicalAccountId?: string;
  activityPubActorUri?: string;
  did?: string;
}
export interface IncidentCase {
  status?: string;
  subject?: { kind?: string; actor?: IncidentRef | null; owner?: IncidentRef | null } | null;
}

/** Whom a report is about: the reported account, or the author of the reported post. */
function reportedAccount(entry: IncidentCase): IncidentRef | null | undefined {
  return entry.subject?.kind === 'account' ? entry.subject.actor : entry.subject?.owner;
}

/** A WebID may be written with a fragment (/alice#me) in a report and without one on the account. */
const withoutFragment = (uri: string) => uri.split('#')[0] as string;

/**
 * Open cases per Pod. A report made over ATProto may name its account by DID only; each such DID is looked up once,
 * and one that is not a Pod here counts for nobody.
 */
export async function countOpenIncidents(
  cases: IncidentCase[],
  webIds: string[],
  webIdOfDid: (did: string) => Promise<string | null | undefined>
): Promise<Map<string, number>> {
  const pods = new Map(webIds.map(webId => [withoutFragment(webId), webId]));
  const counts = new Map<string, number>();
  const podOfDid = new Map<string, Promise<string | undefined>>();
  const lookUp = (did: string) => {
    let pod = podOfDid.get(did);
    if (!pod) {
      pod = webIdOfDid(did).then(webId => (webId ? pods.get(withoutFragment(webId)) : undefined), () => undefined);
      podOfDid.set(did, pod);
    }
    return pod;
  };

  for (const entry of cases) {
    if (!entry || entry.status !== 'open') continue;
    const account = reportedAccount(entry);
    if (!account) continue;
    const named = [account.webId, account.canonicalAccountId, account.activityPubActorUri]
      .filter((uri): uri is string => typeof uri === 'string' && uri.length > 0);
    let pod = named.map(uri => pods.get(withoutFragment(uri))).find(Boolean);
    if (!pod && named.length === 0 && account.did) pod = await lookUp(account.did);
    if (pod) counts.set(pod, (counts.get(pod) ?? 0) + 1);
  }
  return counts;
}

/** Why this Pod can't be disabled from the page, or null when it can. */
export function cannotDisable(
  account: { webId?: string; group?: unknown },
  { self, isProvider }: { self: string; isProvider: (webId: string) => boolean }
): 'group' | 'provider' | null {
  // A group has no sign-in of its own: its owner's Pod is the one to disable.
  if (account.group) return 'group';
  if (!account.webId || account.webId === self || isProvider(account.webId)) return 'provider';
  return null;
}
