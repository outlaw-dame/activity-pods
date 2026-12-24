/**
 * The local account a request acts for: the caller itself, or the user behind an app's token.
 *
 * An app signs in to the Pod with Solid-OIDC, so its requests carry the app's URI as `webId` and the user it acts
 * for as `impersonatedUser`. The account is always that user, never one the app names. An app may act only when the
 * user registered it and it holds `apods:PostOutbox`, because what it does here (a follow, a post, a like) is as
 * public as an outbox post. The account must belong to this provider.
 */
import moleculer from 'moleculer';

const { MoleculerError } = moleculer.Errors;

export interface ActingAccountContext {
  meta: { webId?: string; impersonatedUser?: string };
  call: <T = unknown>(action: string, params: Record<string, unknown>) => Promise<T>;
}

export async function resolveActingAccount(ctx: ActingAccountContext, baseUrl: string): Promise<string> {
  const caller = String(ctx.meta.webId || '').trim();
  if (!caller || caller === 'anon' || caller === 'system') {
    throw new MoleculerError('Authentication required', 401, 'AuthRequired');
  }
  const impersonated = typeof ctx.meta.impersonatedUser === 'string' ? ctx.meta.impersonatedUser.trim() : '';
  const account = impersonated || caller;
  const base = String(baseUrl || '').replace(/\/$/u, '');
  if (!base || !account.startsWith(`${base}/`)) {
    throw new MoleculerError('Only accounts of this provider can act here', 403, 'Forbidden');
  }
  if (impersonated && caller !== impersonated) {
    const registered = await ctx.call<boolean>('app-registrations.isRegistered', { appUri: caller, podOwner: account });
    if (!registered) throw new MoleculerError('Only registered applications may act for an account', 403, 'Forbidden');
    const rights = await ctx.call<string[]>('access-authorizations.getSpecialRights', { appUri: caller, podOwner: account });
    if (!Array.isArray(rights) || !rights.includes('apods:PostOutbox')) {
      throw new MoleculerError('The application has no permission to publish (apods:PostOutbox)', 403, 'Forbidden');
    }
  }
  return account;
}
