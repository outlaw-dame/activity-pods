/**
 * For code that acts on an account whose sign-in is another account's (services/login-identities.service.mts).
 */
interface Caller {
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}
interface AccountWithMail {
  email?: unknown;
  username?: unknown;
}

/** The account itself and every Pod its sign-in opens: what a new password or a reset has to cover. Errors are thrown. */
export async function podsOfSignIn(ctx: Caller, webId: string): Promise<string[]> {
  const others = await ctx.call('login-identities.ofLogin', { webId });
  return [webId, ...(Array.isArray(others) ? others.filter((one): one is string => typeof one === 'string') : [])];
}

/** The WebID of the account whose sign-in opens this Pod, or null when it has its own. Errors are thrown. */
export async function loginOf(ctx: Caller, webId: string): Promise<string | null> {
  const login = await ctx.call('login-identities.loginOf', { webId });
  return typeof login === 'string' && login ? login : null;
}

/**
 * Where mail for an account goes: its own address, or that of the sign-in it opens with. `about` is then the name of the
 * Pod the mail is about, since several share the mailbox; the others are never named.
 */
export async function mailboxOf(
  ctx: Caller,
  webId: string,
  account: AccountWithMail | null | undefined
): Promise<{ to: string | undefined; about: string | null }> {
  if (typeof account?.email === 'string' && account.email) return { to: account.email, about: null };
  const login = await loginOf(ctx, webId).catch(() => null);
  const main = login
    ? ((await ctx.call('auth.account.findByWebId', { webId: login })) as AccountWithMail | null)
    : null;
  return typeof main?.email === 'string' && main.email
    ? { to: main.email, about: typeof account?.username === 'string' ? account.username : null }
    : { to: undefined, about: null };
}
