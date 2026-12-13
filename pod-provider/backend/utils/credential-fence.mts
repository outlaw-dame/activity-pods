/**
 * The credential fence of an emailed password reset.
 *
 * A reset is how an owner takes an account back, so it removes every passkey and app password before it sets
 * the new password. Someone holding a still-valid session could add one while the reset runs, after the list
 * of credentials to remove was read, and it would outlive the reset. So the reset first raises a fence: the
 * time it began, kept per WebID in the provider's settings dataset. A passkey or app password added by a
 * session that was signed in at or before that time is refused (and removed again if it was already stored),
 * however late its write lands. The owner signs in again with the new password, which starts a session after
 * the fence, and adds credentials as usual. The fence is never cleared; the next reset moves it forward.
 */
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import moleculer from 'moleculer';
import { retryWithBackoff } from './backoff.mts';

const { MoleculerError } = moleculer.Errors;
const require = createRequire(import.meta.url);
const CONFIG = require('../config/config.js') as Record<string, string | undefined>;

const APODS = 'http://activitypods.org/ns/core#';
const literal = (value: unknown) => JSON.stringify(String(value));

export type TriplestoreCall = (action: string, params: Record<string, unknown>) => Promise<unknown>;

function fenceUri(webId: string): string {
  const digest = crypto.createHash('sha256').update(webId).digest('hex');
  return `${String(CONFIG.BASE_URL || 'urn:activitypods').replace(/\/$/, '')}/_credential-fence/${digest}`;
}

function isRetryable(error: unknown): boolean {
  const code = Number((error as { code?: unknown })?.code);
  return (error as Error)?.name === 'TimeoutError' || code === 408 || code === 429 || code >= 500 ||
    /timeout|temporar|unavailable|econn|socket/i.test(String((error as Error)?.message || ''));
}

function settings(call: TriplestoreCall, action: 'triplestore.query' | 'triplestore.update', query: string) {
  return retryWithBackoff(() => call(action, { query, dataset: 'settings', webId: 'system' }), {
    maxRetries: 3,
    baseDelayMs: 60,
    maxDelayMs: 1200,
    retryIf: isRetryable
  });
}

/** Raise (or move forward) the fence for an account. Errors are thrown, so the reset stops. */
export async function raiseCredentialFence(call: TriplestoreCall, webId: string, nowMs: number): Promise<void> {
  const uri = fenceUri(webId);
  await settings(call, 'triplestore.update', `
    PREFIX apods: <${APODS}>
    DELETE { <${uri}> ?p ?o . }
    INSERT {
      <${uri}> a apods:CredentialFence ;
        apods:webId ${literal(webId)} ;
        apods:fencedAt ${literal(new Date(nowMs).toISOString())} .
    }
    WHERE { OPTIONAL { <${uri}> ?p ?o . } }
  `);
}

/** When the account's latest reset began, in ms, or 0 when it never had one. Errors are thrown. */
export async function credentialFenceAt(call: TriplestoreCall, webId: string): Promise<number> {
  const rows = (await settings(call, 'triplestore.query', `
    PREFIX apods: <${APODS}>
    SELECT ?fencedAt
    WHERE { <${fenceUri(webId)}> apods:webId ${literal(webId)} ; apods:fencedAt ?fencedAt . }
  `)) as Record<string, unknown>[] | null;
  let latest = 0;
  for (const row of rows || []) {
    const cell = row?.fencedAt;
    const text = typeof cell === 'string' ? cell : (cell as { value?: unknown } | undefined)?.value;
    const ms = Date.parse(String(text ?? ''));
    if (Number.isFinite(ms) && ms > latest) latest = ms;
  }
  return latest;
}

/** Whether a session signed in at iatSeconds started at or before the fence (or its time is unknown). */
export function predatesFence(iatSeconds: unknown, fenceAtMs: number): boolean {
  if (!(fenceAtMs > 0)) return false;
  const iat = Number(iatSeconds);
  return !Number.isFinite(iat) || iat * 1000 <= fenceAtMs;
}

export function credentialsResetError(): Error {
  return new MoleculerError('Your password was reset; sign in again with the new password', 401,
    'CREDENTIALS_RESET_SIGN_IN_AGAIN');
}
