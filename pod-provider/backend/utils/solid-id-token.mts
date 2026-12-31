/**
 * The Pod's signing key (jwk) signs more than the Solid-OIDC ID tokens apps use as bearers: the ATProto OAuth
 * access tokens (oauth-token.service, typ at+jwt) and the entryway owner-session proofs. jwk.verifyToken accepts
 * them all, so the Solid sign-in checks the shape of the token before taking it as an app's:
 *  - it names the person (webid) and the app (azp), as every ID token the Pod's provider issues does;
 *  - it carries no `scope` / `scp` (an ID token never does; only the ATProto access tokens do), no `client_id`
 *    (ATProto) and no `purpose` (owner-session proof).
 * The last rule also keeps a token's scope claim from ever reaching the permission checks that read it
 * (user-settings tokenGrantedPermissions): a Solid app's permissions come from the owner's grants.
 */
export const isSolidIdTokenPayload = (payload: unknown): boolean => {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return false;
  const claims = payload as Record<string, unknown>;
  const named = (value: unknown) => typeof value === 'string' && value.trim() !== '';
  if (!named(claims.webid) || !named(claims.azp)) return false;
  return !['scope', 'scp', 'client_id', 'purpose'].some(claim => claim in claims);
};
