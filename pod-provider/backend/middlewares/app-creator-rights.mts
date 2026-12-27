/**
 * Gives an app read and write on a file or collection it adds to a Pod, through the app's group for that Pod
 * (utils/app-creator-rights.mts), and nothing more.
 *
 * Wraps ldp.container.post, which every way of adding to a container goes through (an HTTP POST, a file upload, and
 * the files and activitypub.collection services' own post actions). It acts only when the caller is not the Pod owner,
 * 'system' or 'anon', and only for the files container and the collections container of that Pod: the two containers
 * an app may add to on its own (services/sai/access-authorizations.mts grants it acl:Append there).
 *
 *  - Files: the files service gives a new upload no rights for its uploader (only public read, when
 *    POD_UPLOADS_PUBLIC_BY_DEFAULT=true), so the app's group gets read and write on it.
 *  - Collections: SemApps gives the creator of a new collection read, write and control as itself. Those rights would
 *    outlive the app's removal and include control (changing who else may see or change the collection), so they are
 *    replaced by read and write for the app's group. Public read stays as SemApps sets it.
 *
 * A failure here fails the request: the resource was made, but the app is told it failed instead of being left with
 * the SemApps creator rights.
 */
import {
  appCreatorGroupUri,
  appCreatorRights,
  isAgentUri,
  isPodOwner,
  podOwnerOfUri
} from '../utils/app-creator-rights.mts';

interface CreatorContext {
  params?: { containerUri?: unknown; webId?: unknown } | null;
  meta?: { webId?: unknown } | null;
  call: <T = unknown>(action: string, params: Record<string, unknown>, opts?: Record<string, unknown>) => Promise<T>;
}
type Handler = (ctx: CreatorContext) => unknown;

export function AppCreatorRightsMiddleware({ baseUrl }: { baseUrl: string }) {
  return {
    name: 'AppCreatorRightsMiddleware',
    localAction(next: Handler, action: { name: string }) {
      if (action.name !== 'ldp.container.post') return next;
      return async (ctx: CreatorContext) => {
        const resourceUri = await next(ctx);

        const webId = ctx.params?.webId || ctx.meta?.webId;
        const containerUri = ctx.params?.containerUri;
        if (!isAgentUri(webId) || typeof containerUri !== 'string' || typeof resourceUri !== 'string') {
          return resourceUri;
        }
        const podOwner = podOwnerOfUri(baseUrl, containerUri);
        if (!podOwner || isPodOwner(webId, podOwner)) return resourceUri;

        const [collectionsUri, filesUri] = await Promise.all([
          ctx.call<string>('activitypub.collection.getContainerUri', { webId: podOwner }),
          ctx.call<string>('files.getContainerUri', { webId: podOwner })
        ]);
        if (containerUri !== collectionsUri && containerUri !== filesUri) return resourceUri;

        const groupUri = appCreatorGroupUri(podOwner, webId);
        await ctx.call(
          'webacl.resource.addRights',
          { resourceUri, additionalRights: appCreatorRights(groupUri), webId: 'system' },
          { meta: { skipObjectsWatcher: true } }
        );
        if (containerUri === collectionsUri) {
          await ctx.call(
            'webacl.resource.removeRights',
            { resourceUri, rights: { user: { uri: webId, read: true, write: true, control: true } }, webId: 'system' },
            { meta: { skipObjectsWatcher: true } }
          );
        }
        return resourceUri;
      };
    }
  };
}

export default AppCreatorRightsMiddleware;
