/**
 * Which Solid-OIDC requests must carry a DPoP proof.
 *
 * - "bound" (the default): a token bound to an app's key (cnf.jkt, set when the app signed in with a DPoP proof)
 *   works only with a valid proof from that key, so a copied token is useless without the key. A token with no
 *   binding keeps working as a bearer token: apps made with SemApps' sign-in library (@semapps/auth-provider) send no
 *   proofs and get unbound tokens.
 * - "all": every app token needs a proof (APODS_SOLID_OIDC_DPOP_ENFORCE_ENABLED=true). Apps that send no proofs are
 *   locked out, and the provider stops issuing unbound tokens (scripts/patch-oidc-provider-solid-token.js).
 * - "off": no proof is required (APODS_SOLID_OIDC_DPOP_BOUND_ENFORCE=false), an escape hatch only.
 */
export type SolidDpopMode = 'all' | 'bound' | 'off';

export function solidDpopMode(env: NodeJS.ProcessEnv = process.env): SolidDpopMode {
  if (env.APODS_SOLID_OIDC_DPOP_ENFORCE_ENABLED === 'true') return 'all';
  if (env.APODS_SOLID_OIDC_DPOP_BOUND_ENFORCE === 'false') return 'off';
  return 'bound';
}

/** Whether a token carries a key binding: cnf.jkt, a JWK thumbprint (43 base64url characters). */
export function isKeyBound(payload: unknown): boolean {
  const cnf = (payload as { cnf?: { jkt?: unknown } } | null | undefined)?.cnf;
  return typeof cnf?.jkt === 'string' && /^[A-Za-z0-9_-]{43}$/u.test(cnf.jkt);
}

/**
 * Whether a request with this token must carry a valid DPoP proof. A binding that is present but malformed counts as
 * bound, so it can't be used to skip the check: the verifier then refuses it.
 */
export function solidDpopRequired(payload: unknown, env: NodeJS.ProcessEnv = process.env): boolean {
  const mode = solidDpopMode(env);
  if (mode === 'all') return true;
  if (mode === 'off') return false;
  const cnf = (payload as { cnf?: unknown } | null | undefined)?.cnf;
  return cnf !== undefined && cnf !== null;
}
