/**
 * Adds a post from the past to an account's outbox without telling anyone.
 *
 * A person who moves here brings years of posts. They belong on the profile, on the day each was written, but nobody
 * should find them in a timeline or a notification today. With `meta.quietPost` the outbox stores the post, gives it
 * its address, its readers and its place among the replies as for any other, and leaves out everything that would
 * announce it: no delivery, no notifications, no quote requests, no event for the services that act on new posts.
 */
const POSTED = 'activitypub.outbox.posted';
/** The one listener that files a reply under its conversation rather than announce it. */
const CONVERSATION_SERVICE = 'activitypub.conversation-context';

type JsonRecord = Record<string, unknown>;
type Call = (action: string, params?: JsonRecord, options?: unknown) => Promise<unknown>;
type Emit = (event: string, payload?: unknown, options?: JsonRecord) => unknown;

const isRecord = (value: unknown): value is JsonRecord =>
  value !== null && typeof value === 'object' && !Array.isArray(value);
const idOf = (value: unknown): string | null => {
  const id = isRecord(value) ? value.id : value;
  return typeof id === 'string' && id ? id : null;
};

export const isQuietPost = (ctx: object): boolean =>
  (ctx as { meta?: { quietPost?: unknown } }).meta?.quietPost === true;

/** What the outbox does with a new activity besides storing and announcing it: who may read it, what it replies to. */
async function fileQuietly(call: Call, activity: JsonRecord): Promise<void> {
  const activityUri = idOf(activity);
  const objectUri = idOf(activity.object);
  const actorUri = idOf(activity.actor);
  if (!activityUri || !objectUri || !actorUri) throw new Error('A quiet post needs an id, an object and an actor');

  const rights = (await call('apdm.audience-rights.apply', { activity })) as { handled?: boolean } | null;
  if (!rights?.handled) {
    if ((await call('activitypub.activity.isPublic', { activity })) !== true) {
      throw new Error('Only a public post can be added quietly');
    }
    for (const resourceUri of [activityUri, objectUri]) {
      await call(
        'webacl.resource.addRights',
        { resourceUri, additionalRights: { anon: { read: true } }, webId: 'system' },
        { meta: { skipObjectsWatcher: true } }
      );
    }
  }

  const parent = isRecord(activity.object) ? idOf(activity.object.inReplyTo) : null;
  if (parent?.startsWith(`${actorUri}/`)) {
    await call('activitypub.reply.addReply', { objectUri: parent, replyUri: objectUri });
  }
}

/** The outbox handler's context, with the announcing left out. */
export function quietOutboxContext<C extends object>(ctx: C): C {
  const { params } = ctx as { params?: JsonRecord };
  const object = params?.object;
  if (params?.type !== 'Create' || !isRecord(object) || typeof object.published !== 'string') {
    throw Object.assign(new Error('Only a new post with its date can be added quietly'), { code: 400 });
  }
  const { published } = object;
  const native = ctx as unknown as { call: Call; emit: Emit };
  const call = native.call.bind(ctx) as Call;
  const quiet = Object.create(ctx) as { call: Call; emit: Emit };
  quiet.call = async (action, callParams, options) => {
    if (action === 'activitypub.side-effects.processOutbox') {
      return fileQuietly(call, (callParams?.activity ?? {}) as JsonRecord);
    }
    // The outbox is ordered by the activities' dates, and the handler dates every one today.
    if (action === 'activitypub.activity.post' && isRecord(callParams?.resource)) {
      return call(action, { ...callParams, resource: { ...callParams.resource, published } }, options);
    }
    return call(action, callParams, options);
  };
  quiet.emit = (event, payload, options) =>
    event === POSTED
      ? native.emit.call(ctx, event, payload, { ...options, groups: [CONVERSATION_SERVICE] })
      : native.emit.call(ctx, event, payload, options);
  return quiet as unknown as C;
}

/** The outbox service, as the handler sees it, with nobody to deliver to. */
export function quietOutboxService<S extends object>(service: S): S {
  return Object.assign(Object.create(service) as S, {
    createJob: () => undefined,
    localPost: async () => ({ success: [], failures: [] })
  });
}
