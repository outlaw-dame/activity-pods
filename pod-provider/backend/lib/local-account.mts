/**
 * Whether an address is one of this provider's accounts.
 *
 * SemApps' activitypub.actor service has no isLocal action, so this is the Pod's own check: the address is under
 * this provider's base URL, and (for isLocalAccount) an account here has it as its WebID.
 */

import { createRequire } from 'node:module';

let baseUrlCache: string | null = null;
/** This provider's base URL, read once from config/config.js (still CommonJS), else SEMAPPS_HOME_URL. */
export function providerBaseUrl(): string {
  if (baseUrlCache === null) {
    let base = '';
    try {
      base = String((createRequire(import.meta.url)('../config/config.js') as { BASE_URL?: string }).BASE_URL || '');
    } catch {
      base = '';
    }
    baseUrlCache = base || process.env.SEMAPPS_HOME_URL || '';
  }
  return baseUrlCache;
}

interface CallContext {
  call: <T = unknown>(action: string, params: Record<string, unknown>) => Promise<T>;
}

/** The address is under this provider's base URL (any resource here, account or not). */
export function isOnThisProvider(uri: unknown, baseUrl: string): boolean {
  const base = String(baseUrl || '').replace(/\/+$/, '');
  return typeof uri === 'string' && base.length > 0 && uri.startsWith(`${base}/`);
}

/** The address is the WebID of an account on this provider. A failed lookup counts as no. */
export async function isLocalAccount(ctx: CallContext, uri: unknown, baseUrl: string): Promise<boolean> {
  if (!isOnThisProvider(uri, baseUrl)) return false;
  try {
    const account = await ctx.call<{ webId?: unknown } | null>('auth.account.findByWebId', { webId: uri });
    return !!account;
  } catch {
    return false;
  }
}
