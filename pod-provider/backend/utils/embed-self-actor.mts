import { presentActivityStreamsActor } from './activitypub-main-key.mts';

type JsonRecord = Record<string, unknown>;
type ActorReader = (action: string, params: JsonRecord) => Promise<unknown>;

const idOf = (value: unknown): string | null => {
  if (typeof value === 'string' && value) return value;
  if (value && typeof value === 'object') {
    const id = (value as JsonRecord).id ?? (value as JsonRecord)['@id'];
    if (typeof id === 'string' && id) return id;
  }
  return null;
};

/**
 * For an actor's Update of itself whose object is only the actor's URI, returns the activity with the
 * public actor document embedded, as Mastodon sends a profile change. Other servers then need no refetch,
 * and the ATProto bridge, which maps Update(Person) to the Bluesky profile, can read the new name, avatar
 * and banner. Only the copy handed on is changed; the stored activity keeps the URI. Any other activity,
 * or an actor that can't be read, comes back unchanged.
 */
export async function embedSelfActor<T extends JsonRecord>(
  activity: T,
  actorUri: string | null,
  read: ActorReader | undefined
): Promise<T> {
  const type = activity?.type ?? activity?.['@type'];
  if (type !== 'Update' || !actorUri || typeof activity.object !== 'string' || activity.object !== actorUri) {
    return activity;
  }
  if (typeof read !== 'function') return activity;
  let actor: unknown;
  try {
    actor = await read('activitypub.actor.get', { actorUri, webId: 'anon' });
  } catch {
    return activity;
  }
  if (!actor || typeof actor !== 'object' || Array.isArray(actor) || idOf(actor) !== actorUri) return activity;
  // The actor keeps its own @context inside the object, so its extra terms still resolve. SemApps types
  // a Pod's actor ["Person", "foaf:Person"]; it is presented with its one ActivityStreams type, as an
  // activity+json read of the actor is, because receivers (the ATProto bridge, Akkoma) match on one type.
  return { ...activity, object: presentActivityStreamsActor(actor) };
}
