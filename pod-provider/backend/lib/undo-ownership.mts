/**
 * Who may change what, for an activity received in a Pod inbox.
 *
 * SemApps' inbox handlers take the parties of an activity from the activity or object it carries, not from
 * its sender. activitypub.follow's undoFollow removes `object.actor` from the followers of `object.object`;
 * its undoAcceptFollow and acceptFollow remove or add `object.object.object` / `object.object` in the
 * following of `object.object.actor` / `object.actor`. activitypub.share's unshareObject removes the Announce
 * it is given, activitypub.reply files or unfiles the object id it is given, and the synchronizer stores,
 * overwrites or deletes the cached copy of whatever object id a Create, Update or Delete names. The sender
 * (`actor`, which inbox.post binds to the verified HTTP signature) is only used as a fallback. So any actor
 * could undo someone else's Follow, accept a Follow on someone else's behalf, or rewrite or delete someone
 * else's objects in a Pod.
 *
 * An incoming activity is honoured only when what it changes belongs to its sender:
 *  - Undo: the undone activity's actor is the sender (an embedded object, or one the matcher resolved from
 *    its id, e.g. a stored copy). With no actor, its id must be on the sender's server. An undone activity
 *    given by an id that could not be resolved must be on the sender's server.
 *  - Accept / Reject of a Follow, and Undo of such an Accept / Reject: the Follow must be one the recipient
 *    sent to the sender. It must have an id on the recipient's server that resolves to a Follow stored there,
 *    whose actor is the recipient and which was addressed to the sender (its object, or in its to / cc, as for
 *    a Follow of an object or collection the sender owns). Where the activity embeds the Follow, its actor
 *    and object must be the stored ones. The Accept's or Reject's own actor, when given, must be the sender.
 *  - Create / Update / Delete: every object id (embedded or given by id) is on the sender's server, as
 *    Mastodon requires. An embedded object without an id names nothing that already exists. The transient
 *    `<pod>/_bridge/...#note` ids of the Creates this Pod's canonical bridge delivers are allowed.
 *
 * On by default. Off switch: POD_UNDO_OWNERSHIP_CHECK=false (read on every call).
 */
type JsonRecord = Record<string, unknown>;

export interface RefusalOptions {
  recipientUri?: unknown;
  getStoredActivity?: (id: string) => unknown;
  /** The id of the actor document `uri` dereferences to (an actor can be reached by more than one URI). */
  resolveActorId?: (uri: string) => unknown;
}

export const ENV = 'POD_UNDO_OWNERSHIP_CHECK';
const AS_NAMESPACE = 'https://www.w3.org/ns/activitystreams#';
const ADDRESS_FIELDS = ['to', 'cc'];
const OBJECT_ORIGIN_TYPES = ['Create', 'Update', 'Delete'];

export function isEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return env[ENV] !== 'false';
}

function isObject(value: unknown): value is JsonRecord {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

export function idOf(value: unknown): string | null {
  if (typeof value === 'string' && value.length > 0) return value;
  if (isObject(value)) {
    if (typeof value.id === 'string' && value.id.length > 0) return value.id;
    if (typeof value['@id'] === 'string' && value['@id'].length > 0) return value['@id'];
  }
  return null;
}

function listOf(value: unknown): unknown[] {
  if (value === undefined || value === null) return [];
  return Array.isArray(value) ? value : [value];
}

function typesOf(value: unknown): string[] {
  if (!isObject(value)) return [];
  return listOf(value.type || value['@type'])
    .filter((type): type is string => typeof type === 'string')
    .map(type => (type.startsWith(AS_NAMESPACE) ? type.slice(AS_NAMESPACE.length) : type.replace(/^as:/u, '')));
}

function hasType(value: unknown, type: string): boolean {
  return typesOf(value).includes(type);
}

function parseHttpUri(value: unknown): URL | null {
  if (typeof value !== 'string' || value.length === 0) return null;
  try {
    const url = new URL(value);
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
    if (url.username || url.password) return null;
    return url;
  } catch {
    return null;
  }
}

/** Same URI, as given or once WHATWG-normalised (lower-case host, default port dropped...). */
export function sameUri(a: unknown, b: unknown): boolean {
  if (!a || !b) return false;
  if (a === b) return true;
  const ua = parseHttpUri(a);
  const ub = parseHttpUri(b);
  return Boolean(ua && ub) && ua!.href === ub!.href;
}

export function sameOrigin(a: unknown, b: unknown): boolean {
  const ua = parseHttpUri(a);
  const ub = parseHttpUri(b);
  return Boolean(ua && ub) && ua!.origin === ub!.origin;
}

/** True when `value` (a URI, an object with an id, or a list of them) names `uri` and nothing else. */
function namesOnly(value: unknown, uri: unknown): boolean {
  const list = listOf(value);
  return list.length > 0 && list.every(item => sameUri(idOf(item), uri));
}

/** True when `value` names `uri` among others. */
function names(value: unknown, uri: unknown): boolean {
  return listOf(value).some(item => sameUri(idOf(item), uri));
}

/** True when both values name the same URIs. */
function sameIds(a: unknown, b: unknown): boolean {
  const ia = listOf(a).map(idOf);
  const ib = listOf(b).map(idOf);
  return (
    ia.length === ib.length &&
    ia.every(id => id && ib.some(other => sameUri(id, other))) &&
    ib.every(id => id && ia.some(other => sameUri(id, other)))
  );
}

function isPresent(value: unknown): boolean {
  return listOf(value).length > 0;
}

function isAnswer(value: unknown): value is JsonRecord {
  return hasType(value, 'Accept') || hasType(value, 'Reject');
}

function isFollowAnswer(value: unknown): value is JsonRecord & { object: JsonRecord } {
  return isAnswer(value) && isObject(value.object) && hasType(value.object, 'Follow');
}

/**
 * Why `follow`, answered by `senderUri`, is not a Follow the recipient sent to the sender, or null when it is.
 * The Follow is checked against the copy stored on the recipient's Pod, never against what the sender says.
 */
/**
 * True when `value` names one actor URI, on the sender's origin, whose document is the sender's. Mastodon 4.5
 * gives an account a numeric id (`/ap/users/<n>`) while `/users/<name>` still serves the same document, so a
 * Follow addressed by one is answered by the other.
 */
async function resolvesToSender(value: unknown, senderUri: string, resolveActorId: RefusalOptions['resolveActorId']) {
  if (typeof resolveActorId !== 'function') return false;
  const list = listOf(value);
  if (list.length !== 1) return false;
  const uri = idOf(list[0]);
  if (!uri || !sameOrigin(uri, senderUri)) return false;
  try {
    return sameUri(await resolveActorId(uri), senderUri);
  } catch {
    return false;
  }
}

async function answeredFollowRefusalReason(
  follow: unknown,
  senderUri: string,
  { recipientUri, getStoredActivity, resolveActorId }: RefusalOptions
): Promise<string | null> {
  const followId = idOf(follow);
  if (!followId) return 'answered Follow has no id, so it cannot be matched with a Follow sent from this Pod';
  if (!recipientUri || !sameOrigin(followId, recipientUri)) return 'answered Follow was not sent from this Pod';
  if (typeof getStoredActivity !== 'function') return 'answered Follow cannot be looked up';

  let stored: unknown;
  try {
    stored = await getStoredActivity(followId);
  } catch (error) {
    return `answered Follow could not be read on this Pod (${error && (error as { message?: unknown }).message})`;
  }
  if (!isObject(stored) || !hasType(stored, 'Follow')) return 'answered Follow is not a Follow stored on this Pod';
  if (!namesOnly(stored.actor, recipientUri)) return 'answered Follow was not sent by the recipient';
  const addressedDirectly =
    namesOnly(stored.object, senderUri) || ADDRESS_FIELDS.some(field => names(stored[field], senderUri));
  const objectIsSender = !addressedDirectly && (await resolvesToSender(stored.object, senderUri, resolveActorId));
  if (!addressedDirectly && !objectIsSender) return 'answered Follow was not addressed to the sender';

  if (isObject(follow)) {
    if (isPresent(follow.actor) && !sameIds(follow.actor, stored.actor)) {
      return 'answered Follow names another actor than the stored Follow';
    }
    if (
      isPresent(follow.object) &&
      !sameIds(follow.object, stored.object) &&
      !(objectIsSender && namesOnly(follow.object, senderUri))
    ) {
      return 'answered Follow names another object than the stored Follow';
    }
  }
  return null;
}

/**
 * True for the transient note ids this Pod's own canonical bridge gives the Creates it delivers to local
 * inboxes on behalf of a bridged actor (internal-bridge-canonical-notification-api: `<base>/_bridge/...#note`).
 * Such a Create comes from that internal, authenticated API with a non-local actor. A remote sender can name such
 * an id too, but it then reaches only this bridge's transient notes, never another server's objects.
 */
function isPodBridgeObjectId(objectId: unknown, recipientUri: unknown): boolean {
  if (!sameOrigin(objectId, recipientUri)) return false;
  const url = parseHttpUri(objectId);
  return url!.pathname.startsWith('/_bridge/') && url!.hash.length > 1;
}

/** Why the sender may not take back this one activity, or null when it may. */
async function undoneRefusalReason(
  undone: unknown,
  senderUri: string,
  options: RefusalOptions
): Promise<string | null> {
  if (typeof undone === 'string') {
    // Given by id and not resolved: only the sender's own server can have issued it.
    return sameOrigin(undone, senderUri) ? null : 'undone activity given by an id that is not on the sender server';
  }
  if (!isObject(undone)) return 'undone activity is neither an object nor an id';

  if (isFollowAnswer(undone)) {
    // The account that was followed takes back its answer.
    if (isPresent(undone.actor) && !namesOnly(undone.actor, senderUri)) return 'undone Accept is by another actor';
    return answeredFollowRefusalReason(undone.object, senderUri, options);
  }

  if (isPresent(undone.actor)) {
    return namesOnly(undone.actor, senderUri) ? null : 'undone activity is by another actor';
  }
  const undoneId = idOf(undone);
  if (undoneId && sameOrigin(undoneId, senderUri)) return null;
  return 'undone activity has no actor and its id is not on the sender server';
}

/**
 * Why an incoming activity must be ignored, or null when it may be honoured.
 * `activity` is the activity as the inbox handler sees it: its objects may have been resolved from their ids.
 * Options: `recipientUri`, the local actor whose inbox received it, and `getStoredActivity(id)`, which reads an
 * activity stored on the recipient's Pod (it may throw when there is none).
 */
export async function refusalReason(activity: unknown, options: RefusalOptions = {}): Promise<string | null> {
  if (!isObject(activity)) return null;
  const types = typesOf(activity);
  const checksUndo = types.includes('Undo');
  const checksAnswer = isFollowAnswer(activity);
  const checksObjects = OBJECT_ORIGIN_TYPES.some(type => types.includes(type));
  if (!checksUndo && !checksAnswer && !checksObjects) return null;

  const senderUri = idOf(activity.actor);
  if (!senderUri) return 'activity has no actor';
  const objects = listOf(activity.object);

  if (checksUndo) {
    if (objects.length === 0) return 'Undo has no object';
    for (const undone of objects) {
      const reason = await undoneRefusalReason(undone, senderUri, options);
      if (reason) return reason;
    }
  }

  if (checksAnswer) {
    const reason = await answeredFollowRefusalReason(activity.object, senderUri, options);
    if (reason) return reason;
  }

  if (checksObjects) {
    for (const object of objects) {
      const objectId = idOf(object);
      if (typeof object === 'string' || objectId) {
        const bridged = types.includes('Create') && isPodBridgeObjectId(objectId, options.recipientUri);
        if (!bridged && !sameOrigin(objectId, senderUri)) return 'object is not on the sender server';
      } else if (!isObject(object)) {
        return 'object is neither an object nor an id';
      }
    }
  }
  return null;
}
