import urlJoin from 'url-join';

/** Shared native Solid root creation, independent of global provider config.
 * Dataset creation/admission remains the caller's authority. */
interface RootContext {
  meta: { dataset?: string };
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}
interface RootSettings {
  baseUrl: string;
  pathName: string;
}
export async function createStorageRoot(ctx: RootContext, username: string, settings: RootSettings): Promise<string> {
  ctx.meta.dataset = username;
  const storageRootUri = urlJoin(settings.baseUrl, username, settings.pathName);
  await ctx.call('ldp.container.create', { containerUri: storageRootUri, webId: 'system' });
  return storageRootUri;
}
