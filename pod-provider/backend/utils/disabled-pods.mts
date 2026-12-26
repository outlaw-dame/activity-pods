/**
 * The Pods a provider has disabled.
 *
 * Disabling a Pod stops its owner signing in and stops apps acting for them (middlewares/pod-access.mts), and
 * deletes nothing: its profile and posts stay up, it keeps receiving, and enabling it lifts all of it.
 *
 * One record per disabled Pod in the provider's settings dataset, beside app passwords and credential fences, and
 * not on the account record: the generic auth.account.update is closed in production
 * (middlewares/account-enrollment.mts).
 */
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { retryWithBackoff } from './backoff.mts';

const require = createRequire(import.meta.url);
const CONFIG = require('../config/config.js') as Record<string, string | undefined>;

const APODS = 'http://activitypods.org/ns/core#';
const literal = (value: unknown) => JSON.stringify(String(value));

export type TriplestoreCall = (action: string, params: Record<string, unknown>) => Promise<unknown>;

export interface DisabledPod { webId: string; disabledAt: string }

function recordUri(webId: string): string {
  const digest = crypto.createHash('sha256').update(webId).digest('hex');
  return `${String(CONFIG.BASE_URL || 'urn:activitypods').replace(/\/$/, '')}/_disabled-pods/${digest}`;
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

function text(cell: unknown): string | undefined {
  const value = typeof cell === 'string' ? cell : (cell as { value?: unknown } | null | undefined)?.value;
  return typeof value === 'string' ? value : undefined;
}

/** Every disabled Pod. Errors are thrown, never read as "none". */
export async function listDisabledPods(call: TriplestoreCall): Promise<DisabledPod[]> {
  const rows = (await settings(call, 'triplestore.query', `
    PREFIX apods: <${APODS}>
    SELECT ?webId ?disabledAt
    WHERE { ?record a apods:DisabledPod ; apods:webId ?webId ; apods:disabledAt ?disabledAt . }
  `)) as Record<string, unknown>[] | null;
  return (rows || []).flatMap(row => {
    const webId = text(row?.webId);
    return webId ? [{ webId, disabledAt: text(row.disabledAt) ?? '' }] : [];
  });
}

/** Records that a Pod is disabled. Doing it again only moves the date. */
export async function markPodDisabled(call: TriplestoreCall, webId: string, disabledBy: string, nowMs: number): Promise<void> {
  const uri = recordUri(webId);
  await settings(call, 'triplestore.update', `
    PREFIX apods: <${APODS}>
    DELETE { <${uri}> ?p ?o . }
    INSERT {
      <${uri}> a apods:DisabledPod ;
        apods:webId ${literal(webId)} ;
        apods:disabledBy ${literal(disabledBy)} ;
        apods:disabledAt ${literal(new Date(nowMs).toISOString())} .
    }
    WHERE { OPTIONAL { <${uri}> ?p ?o . } }
  `);
}

/** Lifts it. Does nothing for a Pod that is not disabled. */
export async function clearPodDisabled(call: TriplestoreCall, webId: string): Promise<void> {
  const uri = recordUri(webId);
  await settings(call, 'triplestore.update', `DELETE { <${uri}> ?p ?o . } WHERE { <${uri}> ?p ?o . }`);
}
