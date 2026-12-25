/**
 * Create a new Pod's containers level by level, in parallel, instead of one at a time.
 *
 * On `auth.registered`, SemApps' ldp.registry walks every registered container
 * (about 35) and awaits `ldp.container.createAndAttach` for each in turn. On staging
 * that took about 25 of the 33 seconds of a signup, and signup does not answer until
 * the Pod's registries exist.
 *
 * This replaces only that event handler. Containers are grouped by depth below the
 * Pod's storage root: every parent is created in an earlier group than its children,
 * including a parent that is not itself registered (created without permissions,
 * as createAndAttach does), so no two calls in one group ever race to create the same
 * parent. Each group runs with bounded concurrency. As before, a container that
 * fails is logged and the others carry on.
 *
 * A container registered with `createOnFirstUse: true` is not created here: the service that owns it makes it the
 * first time it is needed (the starter packs' containers: most accounts never make or join a pack, and each
 * container is a few writes per sign-up). Its ancestors are created only if another container needs them.
 *
 * Off switch: POD_PARALLEL_CONTAINER_BOOTSTRAP=false restores the original handler (which creates every container,
 * the ones made on first use included; harmless, only slower).
 */
import urlJoin from 'url-join';

const DEFAULT_CONCURRENCY = 6;

interface ContainerOptions {
  path: string;
  [key: string]: unknown;
}
interface RegisteredContext {
  params: { webId: string; accountData: { username: string } };
  call(action: string, params: Record<string, unknown>): Promise<unknown>;
}
interface RegistryService {
  settings: { podProvider?: boolean };
  logger: { info(...args: unknown[]): void; warn(...args: unknown[]): void };
  actions: { list(params: Record<string, unknown>, opts: Record<string, unknown>): Promise<Record<string, ContainerOptions>> };
}
type EventHandler = (ctx: RegisteredContext) => unknown;

/** The path below the storage root, without leading or trailing slashes ('' for the root). */
export function relativePath(path: string): string {
  return String(path).replace(/^\/+|\/+$/g, '');
}

/**
 * Every container to create, registered or an unregistered ancestor, grouped by depth
 * (the root first). Registered options win over the implicit ones.
 */
export function containerLevels(registered: ContainerOptions[]): ContainerOptions[][] {
  const byPath = new Map<string, ContainerOptions>();
  for (const options of registered) {
    if (options.createOnFirstUse === true) continue;
    const rel = relativePath(options.path);
    const parts = rel ? rel.split('/') : [];
    for (let i = 1; i < parts.length; i++) {
      const ancestor = parts.slice(0, i).join('/');
      if (!byPath.has(ancestor)) byPath.set(ancestor, { path: '/' + ancestor, permissions: {} });
    }
    byPath.set(rel, options);
  }
  const levels: ContainerOptions[][] = [];
  for (const [rel, options] of byPath) {
    const depth = rel ? rel.split('/').length : 0;
    (levels[depth] ||= []).push(options);
  }
  return levels.filter(Boolean);
}

/** Run `fn` over `items`, at most `limit` at a time. */
export async function eachLimited<T>(items: T[], limit: number, fn: (item: T) => Promise<void>): Promise<void> {
  let next = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const index = next++;
      await fn(items[index] as T);
    }
  });
  await Promise.all(workers);
}

export function PodContainerBootstrapMiddleware({
  enabled = process.env.POD_PARALLEL_CONTAINER_BOOTSTRAP !== 'false',
  concurrency = Math.max(1, Number(process.env.POD_CONTAINER_BOOTSTRAP_CONCURRENCY) || DEFAULT_CONCURRENCY)
}: { enabled?: boolean; concurrency?: number } = {}) {
  return {
    name: 'PodContainerBootstrap',
    localEvent(next: EventHandler, event: { name: string; service?: RegistryService & { name?: string } }) {
      if (!enabled || event.name !== 'auth.registered' || event.service?.name !== 'ldp.registry') return next;
      const service = event.service;
      return async function bootstrapPodContainers(ctx: RegisteredContext) {
        if (!service.settings.podProvider) return;
        const { webId, accountData } = ctx.params;
        const started = Date.now();
        const storageUrl = await ctx.call('solid-storage.getUrl', { webId }) as string;
        const registered = await service.actions.list({ dataset: accountData.username }, { parentCtx: ctx });
        const levels = containerLevels(Object.values(registered));
        let created = 0;
        for (const level of levels) {
          await eachLimited(level, concurrency, async options => {
            try {
              await ctx.call('ldp.container.createAndAttach', {
                containerUri: urlJoin(storageUrl, options.path),
                options,
                webId
              });
              created += 1;
            } catch (error) {
              service.logger.warn('[pod-bootstrap] container failed', options.path, (error as Error)?.message);
            }
          });
        }
        service.logger.info(`[pod-bootstrap] ${created} containers in ${levels.length} levels for ${accountData.username} in ${Date.now() - started} ms`);
      };
    }
  };
}
