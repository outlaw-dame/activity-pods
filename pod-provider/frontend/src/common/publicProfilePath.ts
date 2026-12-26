/**
 * The @user@host handle of an actor, built from data we already hold. Used by the Public profile
 * page's Show button, which sits outside the form (no record context), so it passes the realm
 * context's actor instead; returns undefined rather than a link to /network/undefined.
 */
export const getPublicProfilePath = (actorUri: string | undefined, preferredUsername: string | undefined) => {
  if (!actorUri || !preferredUsername) return undefined;
  let host;
  try {
    host = new URL(actorUri).host;
  } catch {
    return undefined;
  }
  return `/network/@${preferredUsername}@${host}?public=true`;
};
