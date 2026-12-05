type JsonRecord = Record<string, unknown>;

/** The parts of a Moleculer Context the middleware reads. */
interface Fep4adbContext {
  params: unknown;
  meta?: { webId?: unknown };
  call: (action: string, params: JsonRecord) => Promise<unknown>;
  service: { logger: { warn(message: string): void; debug(message: string): void } };
}
type ActionHandler = (ctx: Fep4adbContext) => unknown;
interface WebfingerLink {
  type?: unknown;
  rel?: unknown;
  href?: unknown;
}

const isObject = (value: unknown): value is JsonRecord =>
  Boolean(value) && typeof value === 'object' && !Array.isArray(value);

const extractActivityFromParams = (params: unknown) => {
  if (!isObject(params)) return { collectionUri: null, activity: null };
  const { collectionUri, ...activity } = params;
  return { collectionUri: collectionUri || null, activity: isObject(activity) ? activity : null };
};

const getDomainFromUri = (value: unknown) => {
  if (typeof value !== 'string') return null;
  if (!value.startsWith('http://') && !value.startsWith('https://')) return null;
  try {
    return new URL(value).hostname;
  } catch {
    return null;
  }
};

const mergeUniqueStrings = (...lists: unknown[][]) => {
  const merged = lists.flat().filter(v => typeof v === 'string');
  return [...new Set(merged)];
};

export const Fep4adbMiddleware = () => ({
  name: 'Fep4adbMiddleware',

  localAction(next: ActionHandler, action: { name: string }) {
    const isInboxPost = action.name === 'activitypub.inbox.post';
    const isOutboxPost = action.name === 'activitypub.outbox.post';
    const isWebfingerGet = action.name === 'webfinger.get';

    if (!isInboxPost && !isOutboxPost && !isWebfingerGet) {
      return next;
    }

    return async (ctx: Fep4adbContext) => {
      if ((isInboxPost || isOutboxPost) && isObject(ctx.params)) {
        const { collectionUri, activity } = extractActivityFromParams(ctx.params);

        if (activity) {
          const contextDomain =
            getDomainFromUri(collectionUri) ||
            getDomainFromUri(activity.id) ||
            getDomainFromUri(activity.actor) ||
            null;

          if (isInboxPost) {
            try {
              const processed = (await ctx.call('fep-4adb-processor.processObject', {
                object: activity,
                contextDomain
              })) as JsonRecord;
              ctx.params = collectionUri ? { collectionUri, ...processed } : processed;
            } catch (e) {
              ctx.service.logger.warn(`FEP-4adb inbound processing skipped: ${(e as Error).message}`);
            }
          }

          if (isOutboxPost) {
            const actorId =
              (typeof activity.actor === 'string' && activity.actor) ||
              (typeof ctx.meta?.webId === 'string' && ctx.meta.webId !== 'system' && ctx.meta.webId) ||
              null;

            if (actorId) {
              try {
                const prepared = (await ctx.call('fep-4adb-outbound.prepareOutboundActivity', {
                  activity,
                  actorId
                })) as JsonRecord;
                ctx.params = collectionUri ? { collectionUri, ...prepared } : prepared;
              } catch (e) {
                ctx.service.logger.warn(`FEP-4adb outbound preparation skipped: ${(e as Error).message}`);
              }
            }
          }
        }
      }

      const result = await next(ctx);

      if (isWebfingerGet && isObject(result)) {
        const links: (WebfingerLink | null | undefined)[] = Array.isArray(result.links) ? result.links : [];
        const actorHref =
          links.find(link => link && link.type === 'application/activity+json' && typeof link.href === 'string')
            ?.href ||
          links.find(link => link && link.rel === 'self' && typeof link.href === 'string')?.href ||
          null;

        if (actorHref) {
          try {
            const aliases = (await ctx.call('fep-4adb-dereferencer.listAliases', { actorId: actorHref })) as unknown[];
            if (aliases.length > 0) {
              result.aliases = mergeUniqueStrings((result.aliases as unknown[]) || [], aliases);
            }
          } catch (e) {
            ctx.service.logger.debug(`FEP-4adb webfinger alias enrichment skipped: ${(e as Error).message}`);
          }
        }
      }

      return result;
    };
  }
});
