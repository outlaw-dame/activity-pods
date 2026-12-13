/**
 * The signed-in owner behind a settings request (passkeys, app passwords).
 *
 * - verifyOwnerSession reads the bearer token and checks it with auth.jwt.verifyServerSignedToken, which checks
 *   the signature and, through middlewares/session-lifetime.mts, the expiry, the password fingerprint and the
 *   passkey the session was started with. Never auth.jwt.decodeToken: it does not check the signature.
 * - requireRecentSignIn: a session token is minted only when someone signs in, so its iat is when they last
 *   did. Security changes (adding a passkey or an app password) need a recent one.
 */
import moleculer from 'moleculer';

const { MoleculerError } = moleculer.Errors;

export interface OwnerSession {
  webId: string;
  iat?: number;
  cid?: string;
}

interface OwnerSessionContext {
  meta?: { $headers?: Record<string, unknown> } | null;
  call: <T = unknown>(action: string, params: Record<string, unknown>) => Promise<T>;
}

export function readBearerToken(ctx: OwnerSessionContext): string | null {
  const headers = ctx.meta?.$headers || {};
  const authHeader = headers.authorization || headers.Authorization;
  if (!authHeader || typeof authHeader !== 'string') return null;
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  return match?.[1]?.trim() || null;
}

export async function verifyOwnerSession(ctx: OwnerSessionContext): Promise<OwnerSession> {
  const token = readBearerToken(ctx);
  if (!token) throw new MoleculerError('Authentication required', 401, 'AUTH_REQUIRED');

  let payload: unknown;
  try {
    payload = await ctx.call('auth.jwt.verifyServerSignedToken', { token });
  } catch (_error) {
    throw new MoleculerError('Authentication required', 401, 'AUTH_REQUIRED');
  }
  const webId = (payload as { webId?: unknown } | null)?.webId;
  if (!payload || typeof payload !== 'object' || typeof webId !== 'string' || !webId.trim()) {
    throw new MoleculerError('Authentication required', 401, 'AUTH_REQUIRED');
  }
  return payload as OwnerSession;
}

export function requireRecentSignIn(
  session: { iat?: unknown },
  nowMs: number,
  maxAgeSec: number,
  type: string,
  message: string
): void {
  const issued = Number(session.iat);
  const nowSec = Math.floor(nowMs / 1000);
  if (!Number.isSafeInteger(issued) || issued > nowSec + 60 || nowSec - issued > maxAgeSec) {
    throw new MoleculerError(message, 401, type, { maxAgeSec });
  }
}
