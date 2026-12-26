/**
 * Sends one Web Push message (RFC 8030) to a device's push service, and builds what the message says.
 *
 * The endpoint comes from the app that subscribed, so it is fetched like any user-supplied URL: https only,
 * every address the host resolves to must be public (checked again when the socket connects), no redirects,
 * one deadline for the whole request.
 */
import crypto from 'node:crypto';
import fetch from 'node-fetch';
import { assertSafeTarget, guardedAgent, requestDeadline } from './oauth-http.mts';
import { cachedVapidAuthorization, encryptPushPayload, fromB64url, MAX_PLAINTEXT } from './web-push.mts';
import type { VapidKeys } from './web-push.mts';
import type { CreatedNotification } from './notifications-store.mts';
import type { NotificationKind } from './notifications-classifier.mts';

export const PUSH_TIMEOUT_MS = 10_000;
/** How long a push service keeps a message for a device that is off (Mastodon keeps 48 h). */
export const PUSH_TTL_SECONDS = 48 * 3600;
export const MAX_ENDPOINT_LENGTH = 2048;

export type PushOutcome = 'sent' | 'gone' | 'failed';
/** Why a push wasn't sent, for the log: the push service's status and its reason, or the error before it. */
export interface PushFailure {
  outcome: Exclude<PushOutcome, 'sent'>;
  host: string;
  status?: number;
  reason?: string;
  error?: string;
}

/** Checks an endpoint an app gives: https, no credentials, a public host. Throws with a reason otherwise. */
export async function assertPushEndpoint(endpoint: unknown): Promise<string> {
  if (typeof endpoint !== 'string' || endpoint.length === 0 || endpoint.length > MAX_ENDPOINT_LENGTH) {
    throw new Error('endpoint must be an https URL');
  }
  await assertSafeTarget(endpoint, false);
  return endpoint;
}

/**
 * Posts one encrypted message. 201 (or any 2xx) is sent; 404 and 410 mean the browser unsubscribed; anything
 * else, a redirect, a refused address or a timeout is a failure the caller counts.
 */
export async function sendPush(
  message: {
    endpoint: string;
    p256dh: string;
    auth: string;
    payload: Buffer;
    urgency: 'very-low' | 'low' | 'normal' | 'high';
    topic?: string;
  },
  keys: VapidKeys,
  subject: string,
  fetchImpl: typeof fetch = fetch,
  report?: (failure: PushFailure) => void
): Promise<PushOutcome> {
  const deadline = requestDeadline(PUSH_TIMEOUT_MS);
  let response: Awaited<ReturnType<typeof fetch>> | null = null;
  try {
    await assertSafeTarget(message.endpoint, false);
    const body = encryptPushPayload(message.payload, fromB64url(message.p256dh), fromB64url(message.auth));
    const headers: Record<string, string> = {
      Authorization: cachedVapidAuthorization(message.endpoint, keys, subject),
      'Content-Encoding': 'aes128gcm',
      'Content-Type': 'application/octet-stream',
      'Content-Length': String(body.length),
      TTL: String(PUSH_TTL_SECONDS),
      Urgency: message.urgency
    };
    if (message.topic) headers.Topic = message.topic;
    response = await fetchImpl(message.endpoint, {
      method: 'POST',
      headers,
      body,
      redirect: 'manual',
      agent: guardedAgent,
      signal: deadline.signal as never
    });
    if (response.status >= 200 && response.status < 300) return 'sent';
    const outcome = response.status === 404 || response.status === 410 ? 'gone' : 'failed';
    if (report)
      report({ outcome, host: hostOf(message.endpoint), status: response.status, reason: await reasonOf(response) });
    return outcome;
  } catch (error) {
    if (report)
      report({
        outcome: 'failed',
        host: hostOf(message.endpoint),
        error: errorOf(error)
      });
    return 'failed';
  } finally {
    deadline.release(response as never);
  }
}

/** The push service's host only: the endpoint's path is the device's address and stays out of logs. */
function hostOf(endpoint: string): string {
  try {
    return new URL(endpoint).host;
  } catch {
    return 'invalid';
  }
}

/** At most this much of a refused push's answer is read: enough for a JSON reason, never a large body. */
const REASON_MAX_BYTES = 2048;

/**
 * The reason a push service gives (Apple and Mozilla answer JSON with `reason`), at most 120 characters. The
 * body is read as a stream and dropped after REASON_MAX_BYTES, because the endpoint, and so its answer, comes
 * from whoever subscribed.
 */
async function reasonOf(response: { body?: unknown }): Promise<string | undefined> {
  const body = response.body as (AsyncIterable<Buffer | string> & { destroy?: () => void }) | null | undefined;
  if (!body || typeof (body as AsyncIterable<unknown>)[Symbol.asyncIterator] !== 'function') return undefined;
  const chunks: Buffer[] = [];
  let size = 0;
  try {
    for await (const chunk of body) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk));
      chunks.push(buf);
      size += buf.length;
      if (size >= REASON_MAX_BYTES) break;
    }
  } catch {
    // a broken answer has no reason to read
  } finally {
    if (size >= REASON_MAX_BYTES && typeof body.destroy === 'function') body.destroy();
  }
  const text = Buffer.concat(chunks).subarray(0, REASON_MAX_BYTES).toString('utf8');
  try {
    const parsed = JSON.parse(text) as { reason?: unknown; error?: unknown; message?: unknown };
    const value = parsed.reason ?? parsed.error ?? parsed.message;
    if (typeof value === 'string') return value.slice(0, 120);
  } catch {
    // not JSON
  }
  return text.replace(/\s+/g, ' ').trim().slice(0, 120) || undefined;
}

/**
 * What failed before an answer, without the message: node-fetch puts the request URL, and so the device's path,
 * in its messages. Only the error's code and type (ECONNRESET, request-timeout, ...) or its class name are kept.
 */
function errorOf(error: unknown): string {
  const e = (error ?? {}) as { code?: unknown; type?: unknown; name?: unknown };
  const parts = [e.code, e.type].filter(
    (part): part is string => typeof part === 'string' && /^[\w.-]{1,40}$/.test(part)
  );
  if (parts.length) return parts.join(' ');
  return typeof e.name === 'string' && /^[\w.-]{1,40}$/.test(e.name) ? e.name : 'Error';
}

const ACTIONS: Record<NotificationKind, string> = {
  favourite: 'liked your post',
  reaction: 'reacted to your post',
  reblog: 'reposted your post',
  follow: 'followed you',
  follow_accepted: 'accepted your follow request',
  mention: 'mentioned you',
  reply: 'replied to you',
  quote: 'quoted your post',
  direct: 'sent you a message',
  status: 'posted'
};

/** Mastodon's notification_type names, so Mastodon apps read the payload too. */
const MASTODON_TYPES: Record<NotificationKind, string> = {
  favourite: 'favourite',
  reaction: 'reaction',
  reblog: 'reblog',
  follow: 'follow',
  follow_accepted: 'follow_request_accepted',
  mention: 'mention',
  reply: 'mention',
  quote: 'quote',
  direct: 'mention',
  status: 'status'
};

const TEXT_KINDS = new Set<NotificationKind>(['mention', 'reply', 'quote', 'status']);

function nameOf(row: CreatedNotification): string {
  const handle = (row.actorHandle || '').trim();
  if (handle) return handle.startsWith('@') ? handle : `@${handle}`;
  if (row.actorUri) {
    try {
      const url = new URL(row.actorUri);
      const last = url.pathname.split('/').filter(Boolean).pop();
      if (last) return `@${last.replace(/^@/, '')}@${url.host}`;
    } catch {
      // not a URL
    }
  }
  return 'Someone';
}

function clip(text: string, max: number): string {
  const t = text.replace(/\s+/g, ' ').trim();
  return t.length > max ? `${t.slice(0, max - 1)}…` : t;
}

/**
 * What a device shows. A direct message never carries its text, and neither does a post a warn filter
 * matched. The payload is encrypted for the device alone; the push service sees none of it.
 */
export function pushPayload(row: CreatedNotification, opts: { hideText: boolean; unread: number | null }): Buffer {
  const title = `${nameOf(row)} ${ACTIONS[row.kind] ?? 'sent you a notification'}`;
  let body = '';
  if (row.kind === 'reaction' && row.emoji) body = row.emoji;
  else if (TEXT_KINDS.has(row.kind) && !opts.hideText && row.excerpt) body = clip(row.excerpt, 280);
  const message = {
    notification_id: row.id,
    notification_type: MASTODON_TYPES[row.kind] ?? row.kind,
    kind: row.kind,
    protocol: row.protocol,
    title: clip(title, 140),
    body,
    icon: null,
    preferred_locale: 'en',
    group_key: row.groupKey.slice(0, 200),
    status_uri: row.statusUri && row.statusUri.length <= 1024 ? row.statusUri : null,
    unread_count: opts.unread
  };
  let payload = Buffer.from(JSON.stringify(message));
  if (payload.length > MAX_PLAINTEXT) payload = Buffer.from(JSON.stringify({ ...message, body: '', status_uri: null }));
  return payload;
}

/** Replies, mentions, quotes and messages wake a phone; likes and follows wait for a good moment. */
export function urgencyOf(kind: NotificationKind): 'normal' | 'low' {
  return TEXT_KINDS.has(kind) || kind === 'direct' ? 'normal' : 'low';
}

/**
 * Likes, reactions, reposts and follows of one group replace each other while undelivered (RFC 8030 Topic:
 * at most 32 base64url characters), so a phone that was off wakes to one, not fifty.
 */
export function topicOf(row: CreatedNotification): string | undefined {
  if (!['favourite', 'reaction', 'reblog', 'follow'].includes(row.kind)) return undefined;
  return crypto.createHash('sha256').update(`${row.account} ${row.groupKey}`).digest('base64url').slice(0, 32);
}

export interface PushFilter {
  action: string;
  terms: string[];
}

/**
 * Whether a keyword filter in the notifications context covers this text: 'hide' (no push at all), 'warn'
 * (a push without the text) or null. Looser than Memory's matcher on purpose (any term, any case, inside a
 * word too, a hashtag's # ignored), so a push never shows what Activity would hide or cover.
 */
/** A filter that hides what it matches: `hide`, or `filter`, the older name for it. */
export function filterHides(filter: PushFilter): boolean {
  return filter.action === 'hide' || filter.action === 'filter';
}

export function pushFilterMatch(text: string | null, filters: PushFilter[]): 'hide' | 'warn' | null {
  if (!text || filters.length === 0) return null;
  const haystack = text.toLowerCase();
  let match: 'warn' | null = null;
  for (const filter of filters) {
    const hit = filter.terms.some(term => {
      const needle = term.toLowerCase().replace(/^#/, '');
      return needle.length > 0 && haystack.includes(needle);
    });
    if (!hit) continue;
    if (filterHides(filter)) return 'hide';
    match = 'warn';
  }
  return match;
}
