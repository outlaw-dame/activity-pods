/**
 * A file on the account's own Pod that a request names, for work the server does with its own access.
 *
 * The server can read every Pod, so a request may name only a file of the account it acts for, and an app only one it
 * may read itself: an upload of the owner's or of another app is closed to it, though it is on the same Pod.
 */
import moleculer from 'moleculer';

const { MoleculerError } = moleculer.Errors;

/** A file on the account's own Pod, or a 400/403. Compared as a parsed address, so `..` can't leave the Pod. */
export function validateOwnFile(value: unknown, account: string): string {
  let url: URL;
  try {
    url = new URL(typeof value === 'string' && value.length <= 2048 ? value : '');
  } catch {
    throw new MoleculerError('url must be the address of a file on the Pod', 400, 'InvalidRequest');
  }
  const own = new URL(account);
  const pod = `${own.pathname.replace(/\/$/u, '')}/`;
  if (
    url.origin !== own.origin ||
    !url.pathname.startsWith(pod) ||
    /%2e|%2f|%5c/iu.test(url.pathname) ||
    url.username ||
    url.password
  ) {
    throw new MoleculerError('Only a file on the account’s own Pod can be used', 403, 'Forbidden');
  }
  return `${url.origin}${url.pathname}`;
}

interface OwnFileContext {
  meta: { webId?: string };
  call: <T = unknown>(action: string, params: Record<string, unknown>) => Promise<T>;
}

/** The address of a file of `account` that the caller may read, or an error to answer with. */
export async function readableOwnFile(ctx: OwnFileContext, value: unknown, account: string): Promise<string> {
  const url = validateOwnFile(value, account);
  const caller = String(ctx.meta.webId || '').trim();
  if (caller !== account) {
    const rights = await ctx.call<{ read?: unknown } | null>('webacl.resource.hasRights', {
      resourceUri: url,
      rights: { read: true },
      webId: caller
    });
    if (rights?.read !== true) throw new MoleculerError('The application may not read this file', 403, 'Forbidden');
  }
  return url;
}
