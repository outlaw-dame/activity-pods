/**
 * Usernames are case-insensitive: "Testr1" and "testr1" name the same account.
 *
 * SemApps stores usernames (and email addresses) in lowercase and refuses an
 * upper-case username at signup, while the availability check already compares
 * in lowercase. So the username given to signup, login and the account lookups is
 * trimmed and lowercased before those actions run, whoever calls them (the web
 * form, the OAuth login page, another service). A username that is an email
 * address is lowercased the same way, as SemApps stores emails.
 */

/** The actions that take a person-typed username in params.username. */
const USERNAME_ACTIONS = new Set([
  'auth.signup',
  'auth.login',
  'auth.account.verify',
  'auth.account.usernameExists',
  'auth.account.findByUsername'
]);

interface UsernameContext {
  params?: { username?: unknown } | null;
}
type ActionHandler = (ctx: UsernameContext) => unknown;

export function normalizeUsername(username: unknown): unknown {
  return typeof username === 'string' ? username.trim().toLowerCase() : username;
}

export function UsernameCaseMiddleware() {
  return {
    name: 'UsernameCase',
    localAction(next: ActionHandler, action: { name: string }) {
      if (!USERNAME_ACTIONS.has(action.name)) return next;
      return function lowercaseUsername(ctx: UsernameContext) {
        if (ctx.params && typeof ctx.params.username === 'string') {
          ctx.params = { ...ctx.params, username: normalizeUsername(ctx.params.username) };
        }
        return next(ctx);
      };
    }
  };
}
