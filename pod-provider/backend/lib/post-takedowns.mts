/**
 * Provider moderators' takedowns of single posts and whole spaces, with a strike the author sees and can appeal.
 *
 * As in Mastodon (app/models/admin/moderation_action.rb): a moderator acts on a report, which they can open
 * themselves; any post can be taken down, public, followers-only, direct or in a space; its author is told, and can
 * appeal once within 20 days; a deleted post can't be restored, so upholding an appeal lifts the strike but brings
 * nothing back. A space governed by one of our accounts is hidden instead, and shown again when the strike is lifted.
 *
 *   - A post by one of our users on ActivityPub is deleted from its author's outbox, as the author would delete it:
 *     the Delete reaches every recipient, and the ATProto copy follows through the bridge.
 *   - An ATProto record (ours, or in a space) and a post from another server go to the sidecar's
 *     /internal/admin/moderation/post-takedowns, which deletes ours through its own write path, and keeps others out.
 *   - A post from another fediverse server is also taken out of the shared store here: no Pod stores, fetches or
 *     shows it again.
 *
 * Encrypted Chat (MLS messages, key packages, the history vault) is never a target: the host can't read it.
 *
 * Moderation works both ways for apps: an app the provider moderator approved with write:moderation can take these
 * actions for them, as the moderator's own session can.
 */
import moleculer from 'moleculer';
import { getDatasetFromUri } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import { ulid } from 'ulid';
import { defaultState, removeByModerator } from '../middlewares/shared-remote-store.mts';
import { isKeyPackage, isMlsMessage } from './mls-activitypub.mts';

const { MoleculerError } = moleculer.Errors;

type Json = Record<string, unknown>;

export const APPEAL_WINDOW_MS = 20 * 24 * 60 * 60 * 1000;
const STRIKES_KEY = 'moderation-strikes';
const MAX_STRIKES = 10000;
const AS = 'https://www.w3.org/ns/activitystreams#';
const POST_TYPES = new Set(
  ['Note', 'Article', 'Page', 'Question', 'Image', 'Video', 'Audio', 'Event'].flatMap(t => [t, `as:${t}`, `${AS}${t}`])
);
const CHAT_CONTAINERS = ['/mls-messages/', '/mls-key-packages/', '/chat-vault/'];
const AT_URI = /^at:\/\/did:[a-z]+:[a-zA-Z0-9._:%-]+\/[a-zA-Z][a-zA-Z0-9.-]+\/[a-zA-Z0-9._:~-]+$/;
const SPACE_RECORD_URI =
  /^at:space\/did:[a-z]+:[a-zA-Z0-9._:%-]+\/[a-zA-Z][a-zA-Z0-9.-]+\/[a-zA-Z0-9._:~-]+\/did:[a-z]+:[a-zA-Z0-9._:%-]+\/[a-zA-Z][a-zA-Z0-9.-]+\/[a-zA-Z0-9._:~-]+$/;
const SPACE_URI = /^at:space\/did:[a-z]+:[a-zA-Z0-9._:%-]+\/[a-zA-Z][a-zA-Z0-9.-]+\/[a-zA-Z0-9._:~-]+$/;
const REASON_TYPES = new Set([
  'spam',
  'harassment',
  'abuse',
  'impersonation',
  'copyright',
  'illegal',
  'safety',
  'other'
]);

export type PostTarget = { apObjectId: string } | { atUri: string };

export interface Strike {
  id: string;
  kind: 'post' | 'space';
  target: PostTarget | { space: string };
  caseId: string | null;
  reasonType: string;
  reason: string | null;
  /** The account here whose post was taken down, or who governs the space; null for a post from another server. */
  authorWebId: string | null;
  appliedBy: string;
  /** The app that acted for the moderator, if one did. */
  clientId: string | null;
  createdAt: string;
  /** What the post said, kept for the appeal, since the post itself is gone. */
  snapshot: { type?: string; text?: string; published?: string } | null;
  status: 'active' | 'lifted';
  liftedAt?: string;
  /** A part of the takedown that failed and should be tried again (the moderator sees it in the list). */
  incomplete?: string;
  appeal?: {
    text: string;
    at: string;
    decision?: 'upheld' | 'rejected';
    decidedAt?: string;
    decidedBy?: string;
    note?: string | null;
  };
}

/** The parts of the user-settings service these actions use. */
export interface TakedownService {
  settings: { mrfAdminBaseUrl: string; mrfAdminToken: string; mrfTimeoutMs: number; baseUrl?: string };
  logger: { warn: (...args: unknown[]) => void; info: (...args: unknown[]) => void };
  _moderationStrikes?: Strike[];
  requireWebId(ctx: Ctx): string;
  requireProvider(webId: string): void;
  requireDelegatedModerationAccess(
    ctx: Ctx,
    permission: string | string[]
  ): Promise<{ ownerWebId: string; clientId: string | null }>;
  createLocalModerationReport(ctx: Ctx, webId: string, input: Json): Promise<{ case: { id: string } }>;
  findStoredModerationCaseById(id: unknown): { id: string; subject?: Json; status?: string } | null | undefined;
  patchStoredModerationCase(id: unknown, patch: Json): Promise<unknown>;
  emitPrivateModerationNotification(ctx: Ctx, principal: unknown, payload: Json): Promise<boolean>;
  recordAuditEvent(webId: string, type: string, details: Json): void;
  loadProviderData<T>(key: string): Promise<T[]>;
  saveProviderData(key: string, data: unknown): Promise<unknown>;
}

export interface Ctx {
  params: Json & { data?: Json };
  meta: Json & { webId?: string; $query?: Json };
  call<T = unknown>(action: string, params?: Json, opts?: Json): Promise<T>;
}

const bad = (message: string, code = 'VALIDATION_ERROR') => new MoleculerError(message, 400, code);
const str = (value: unknown, max: number): string | null => {
  if (typeof value !== 'string') return null;
  // Control characters become spaces.
  const trimmed = Array.from(value, ch => (ch.charCodeAt(0) < 32 || ch.charCodeAt(0) === 127 ? ' ' : ch))
    .join('')
    .trim();
  return trimmed ? trimmed.slice(0, max) : null;
};
const idOf = (value: unknown): string | null =>
  typeof value === 'string'
    ? value
    : value && typeof value === 'object' && typeof (value as Json).id === 'string'
      ? ((value as Json).id as string)
      : null;
const listOf = (value: unknown): unknown[] =>
  value === undefined || value === null ? [] : Array.isArray(value) ? value : [value];
const typesOf = (value: Json): string[] =>
  listOf(value.type ?? value['@type']).filter((t): t is string => typeof t === 'string');

const inputOf = (ctx: Ctx): Json => {
  const data = ctx.params?.data ?? ctx.params ?? {};
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw bad('Body must be an object');
  return data as Json;
};

/** The provider moderator acting, in their own session or through an app they approved for moderation. */
export async function moderatorOf(svc: TakedownService, ctx: Ctx, write: boolean) {
  const delegated = await svc.requireDelegatedModerationAccess(
    ctx,
    write ? 'write:moderation' : ['read:moderation', 'write:moderation']
  );
  svc.requireProvider(delegated.ownerWebId);
  return { webId: delegated.ownerWebId, clientId: delegated.clientId ?? null };
}

export function parsePostTarget(value: unknown): PostTarget {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw bad('target is required');
  const { apObjectId, atUri } = value as Json;
  if ((apObjectId === undefined) === (atUri === undefined))
    throw bad('target needs exactly one of apObjectId or atUri');
  if (typeof atUri === 'string') {
    if (atUri.length > 2048 || !(AT_URI.test(atUri) || SPACE_RECORD_URI.test(atUri)))
      throw bad('target.atUri is not a record URI');
    return { atUri };
  }
  if (typeof apObjectId !== 'string' || apObjectId.length > 2048) throw bad('target.apObjectId must be a URL');
  let url: URL;
  try {
    url = new URL(apObjectId);
  } catch {
    throw bad('target.apObjectId must be a URL');
  }
  if ((url.protocol !== 'https:' && url.protocol !== 'http:') || url.username || url.password) {
    throw bad('target.apObjectId must be a plain http(s) URL');
  }
  return { apObjectId: url.toString() };
}

export function subjectOfTarget(target: PostTarget): Json {
  return 'atUri' in target
    ? { kind: 'object', object: { atUri: target.atUri }, authoritativeProtocol: 'at' }
    : { kind: 'object', object: { activityPubObjectId: target.apObjectId }, authoritativeProtocol: 'ap' };
}

const caseNames = (subject: Json | undefined, target: PostTarget): boolean => {
  const object = subject && typeof subject.object === 'object' ? (subject.object as Json) : null;
  if (!object) return false;
  return 'atUri' in target
    ? object.atUri === target.atUri || object.canonicalObjectId === target.atUri
    : object.activityPubObjectId === target.apObjectId || object.canonicalObjectId === target.apObjectId;
};

/** The report the takedown acts on: the one named, which must be about this post, or one the moderator opens now. */
async function reportFor(svc: TakedownService, ctx: Ctx, moderator: string, input: Json, target: PostTarget) {
  const caseId = str(input.sourceCaseId, 64);
  if (caseId) {
    const found = svc.findStoredModerationCaseById(caseId);
    if (!found) throw new MoleculerError('Report not found', 404, 'NOT_FOUND');
    if (!caseNames(found.subject, target)) throw bad('That report is about something else', 'CASE_MISMATCH');
    return found.id;
  }
  const reasonType = REASON_TYPES.has(String(input.reasonType)) ? String(input.reasonType) : 'other';
  const created = await svc.createLocalModerationReport(ctx, moderator, {
    subject: subjectOfTarget(target),
    reasonType,
    ...(str(input.reason, 2000) ? { reason: str(input.reason, 2000) } : {}),
    clientContext: { surface: 'provider-moderation' }
  });
  return created.case.id;
}

async function sidecar(
  svc: TakedownService,
  moderator: string,
  method: string,
  path: string,
  body?: Json
): Promise<Json> {
  if (!svc.settings.mrfAdminToken) throw new MoleculerError('Moderation is not configured', 503, 'MRF_NOT_CONFIGURED');
  const response = await fetch(`${svc.settings.mrfAdminBaseUrl}${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${svc.settings.mrfAdminToken}`,
      'Content-Type': 'application/json',
      'X-Provider-Actor': moderator,
      'X-Provider-Permissions': method === 'GET' ? 'provider:read' : 'provider:write'
    },
    ...(body ? { body: JSON.stringify(body) } : {}),
    signal: AbortSignal.timeout(svc.settings.mrfTimeoutMs || 10000)
  });
  const text = await response.text();
  let parsed: Json = {};
  try {
    parsed = text ? (JSON.parse(text) as Json) : {};
  } catch {
    parsed = {};
  }
  if (!response.ok) {
    const error = parsed.error && typeof parsed.error === 'object' ? (parsed.error as Json) : parsed;
    const message =
      typeof error.message === 'string' ? error.message : `Moderation request failed (${response.status})`;
    throw new MoleculerError(
      message,
      response.status >= 500 ? 502 : response.status,
      String(error.code || 'MRF_ERROR')
    );
  }
  return parsed;
}

const baseOf = (svc: TakedownService) =>
  // SEMAPPS_HOME_URL is config.js's BASE_URL, the Pods' own origin.
  String(svc.settings.baseUrl || process.env.SEMAPPS_HOME_URL || '').replace(/\/+$/, '');

/** The owner of a post on this server: the first path segment's account. Null for a post from elsewhere. */
export function localOwnerOf(baseUrl: string, uri: string): string | null {
  if (!baseUrl) return null;
  let base: URL;
  let url: URL;
  try {
    base = new URL(baseUrl);
    url = new URL(uri);
  } catch {
    return null;
  }
  if (url.origin !== base.origin) return null;
  const prefix = base.pathname.replace(/\/+$/, '');
  const rest = url.pathname.startsWith(`${prefix}/`) ? url.pathname.slice(prefix.length + 1) : null;
  const user = rest?.split('/')[0];
  return user ? `${base.origin}${prefix}/${user}` : null;
}

const plainText = (html: unknown): string | undefined => {
  const value = listOf(html).find((v): v is string => typeof v === 'string');
  if (!value) return undefined;
  return value
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/p>/gi, '\n')
    .replace(/<[^>]*>/g, '')
    .replace(/&nbsp;/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .trim()
    .slice(0, 2000);
};

/** Deletes one of our users' posts from their outbox, as they would: every recipient gets the Delete. */
async function deleteLocalPost(ctx: Ctx, owner: string, uri: string) {
  if (CHAT_CONTAINERS.some(segment => uri.includes(segment))) {
    throw bad("Encrypted Chat messages can't be taken down: this server can't read them", 'CHAT_NOT_MODERATABLE');
  }
  const dataset = getDatasetFromUri(owner);
  const object = await ctx
    .call<Json | null>(
      'ldp.resource.get',
      { resourceUri: uri, accept: MIME_TYPES.JSON, webId: 'system' },
      { meta: { webId: 'system', impersonatedUser: undefined, dataset } }
    )
    .catch(() => null);
  if (!object || idOf(object) !== uri) throw new MoleculerError('Post not found', 404, 'NOT_FOUND');
  if (isMlsMessage(object) || isKeyPackage(object)) {
    throw bad("Encrypted Chat messages can't be taken down: this server can't read them", 'CHAT_NOT_MODERATABLE');
  }
  if (!typesOf(object).some(type => POST_TYPES.has(type)))
    throw bad('Only a post can be taken down this way', 'NOT_A_POST');
  const author = idOf(object.attributedTo) ?? idOf(object.actor);
  if (author !== owner) throw bad("That post's author is not the account it is stored under", 'AUTHOR_MISMATCH');
  const actor = await ctx.call<Json>('activitypub.actor.get', { actorUri: owner, webId: 'system' });
  const outbox = typeof actor?.outbox === 'string' ? actor.outbox : null;
  if (!outbox) throw new MoleculerError("The author's outbox is unavailable", 503, 'OUTBOX_UNAVAILABLE');
  const audience = (term: string) =>
    listOf(object[term])
      .map(idOf)
      .filter((v): v is string => Boolean(v));
  // The post's own recipients, each where the post had them: a hidden one (bto, bcc) stays hidden.
  const recipients: Json = {};
  for (const term of ['to', 'cc', 'bto', 'bcc', 'audience']) {
    const values = [...new Set(audience(term))];
    if (values.length) recipients[term] = values;
  }
  await ctx.call(
    'activitypub.outbox.post',
    {
      collectionUri: outbox,
      type: 'Delete',
      actor: owner,
      object: uri,
      ...recipients
    },
    { meta: { webId: owner, impersonatedUser: undefined, dataset } }
  );
  return {
    type: typesOf(object)[0]?.replace(/^.*[#:]/, ''),
    text: plainText(object.content) ?? plainText(object.summary) ?? plainText(object.name),
    published: typeof object.published === 'string' ? object.published : undefined
  };
}

async function strikes(svc: TakedownService): Promise<Strike[]> {
  if (!svc._moderationStrikes) svc._moderationStrikes = await svc.loadProviderData<Strike>(STRIKES_KEY);
  return svc._moderationStrikes;
}

async function saveStrikes(svc: TakedownService, list: Strike[]) {
  svc._moderationStrikes = list.slice(-MAX_STRIKES);
  await svc.saveProviderData(STRIKES_KEY, svc._moderationStrikes);
}

async function updateStrike(svc: TakedownService, id: string, patch: (strike: Strike) => Strike) {
  const list = await strikes(svc);
  const index = list.findIndex(strike => strike.id === id);
  const current = list[index];
  if (!current) return null;
  const next = patch(current);
  await saveStrikes(svc, [...list.slice(0, index), next, ...list.slice(index + 1)]);
  return next;
}

/** What the author or space owner sees: never the moderator's identity or the reporter. */
export function ownerView(strike: Strike, now = Date.now()) {
  const appealOpen =
    strike.status === 'active' && !strike.appeal && now - Date.parse(strike.createdAt) <= APPEAL_WINDOW_MS;
  return {
    id: strike.id,
    kind: strike.kind,
    target: strike.target,
    reasonType: strike.reasonType,
    reason: strike.reason,
    createdAt: strike.createdAt,
    snapshot: strike.snapshot,
    status: strike.status,
    ...(strike.liftedAt ? { liftedAt: strike.liftedAt } : {}),
    ...(strike.appeal
      ? {
          appeal: {
            at: strike.appeal.at,
            ...(strike.appeal.decision ? { decision: strike.appeal.decision, decidedAt: strike.appeal.decidedAt } : {}),
            ...(strike.appeal.note ? { note: strike.appeal.note } : {})
          }
        }
      : {}),
    appealOpen,
    ...(appealOpen ? { appealUntil: new Date(Date.parse(strike.createdAt) + APPEAL_WINDOW_MS).toISOString() } : {})
  };
}

async function notifyOwner(svc: TakedownService, ctx: Ctx, strike: Strike, kind: string, title: string, body: string) {
  if (!strike.authorWebId) return;
  await svc.emitPrivateModerationNotification(ctx, strike.authorWebId, {
    kind,
    title,
    body,
    strikeId: strike.id,
    link: '/settings/moderation/strikes',
    ...(strike.reason ? { reason: strike.reason } : {})
  });
  try {
    await ctx.call('mail-notifications.notify', {
      template: { title, content: `${body}${strike.reason ? `\n\nReason: ${strike.reason}` : ''}` },
      recipientUri: strike.authorWebId,
      activity: {
        actor: strike.authorWebId,
        type: 'apods:ModerationStrike',
        id: `urn:activitypods:moderation-strike:${strike.id}`
      },
      reason: 'moderation'
    });
  } catch (error) {
    svc.logger.warn('[Takedowns] Could not email the moderation notice', {
      strikeId: strike.id,
      error: (error as Error)?.message
    });
  }
}

async function resolveCase(svc: TakedownService, caseId: string | null, moderator: string, now: string) {
  if (!caseId) return;
  await svc.patchStoredModerationCase(caseId, {
    status: 'resolved',
    updatedAt: now,
    resolvedAt: now,
    resolvedBy: moderator
  });
}

export async function takeDownPost(svc: TakedownService, ctx: Ctx) {
  const moderator = await moderatorOf(svc, ctx, true);
  const input = inputOf(ctx);
  const target = parsePostTarget(input.target);
  const reason = str(input.reason, 500);
  const reasonType = REASON_TYPES.has(String(input.reasonType)) ? String(input.reasonType) : 'other';
  const caseId = await reportFor(svc, ctx, moderator.webId, input, target);
  const id = ulid().toLowerCase();
  let authorWebId: string | null = null;
  let snapshot: Strike['snapshot'] = null;
  let incomplete: string | null = null;

  const owner = 'apObjectId' in target ? localOwnerOf(baseOf(svc), target.apObjectId) : null;
  if ('apObjectId' in target && owner) {
    snapshot = await deleteLocalPost(ctx, owner, target.apObjectId);
    authorWebId = owner;
  } else {
    if ('apObjectId' in target) {
      if (CHAT_CONTAINERS.some(segment => target.apObjectId.includes(segment))) {
        throw bad("Encrypted Chat messages can't be taken down: this server can't read them", 'CHAT_NOT_MODERATABLE');
      }
      // Here first: once no Pod will store it, the sidecar keeps it from arriving again.
      await removeByModerator(ctx as never, defaultState, target.apObjectId, `post-takedown:${id}`);
    }
    let upstream: Json = {};
    try {
      upstream = await sidecar(svc, moderator.webId, 'POST', '/internal/admin/moderation/post-takedowns', {
        target,
        caseId,
        ...(reason ? { reason } : {})
      });
    } catch (error) {
      // A post from another fediverse server is already gone from every Pod here; the sidecar's part (dropping it on
      // arrival, search) is noted on the strike to be tried again. An ATProto record has no other part, so it fails.
      if (!('apObjectId' in target)) throw error;
      incomplete = `sidecar: ${(error as Error).message}`.slice(0, 300);
      svc.logger.warn('[Takedowns] The sidecar did not take the post down', {
        target,
        error: (error as Error).message
      });
    }
    const takedown = upstream.takedown && typeof upstream.takedown === 'object' ? (upstream.takedown as Json) : {};
    authorWebId = typeof takedown.authorWebId === 'string' ? takedown.authorWebId : null;
  }

  const now = new Date().toISOString();
  const strike: Strike = {
    id,
    kind: 'post',
    target,
    caseId,
    reasonType,
    reason,
    authorWebId,
    appliedBy: moderator.webId,
    clientId: moderator.clientId,
    createdAt: now,
    snapshot,
    status: 'active',
    ...(incomplete ? { incomplete } : {})
  };
  await saveStrikes(svc, [...(await strikes(svc)), strike]);
  await resolveCase(svc, caseId, moderator.webId, now);
  await notifyOwner(
    svc,
    ctx,
    strike,
    'moderation.post.removed',
    'A post of yours was removed',
    "This server's moderators removed one of your posts. You can appeal within 20 days, but a removed post can't be restored."
  );
  svc.recordAuditEvent(moderator.webId, 'moderation_post_takedown', {
    strikeId: id,
    target: target as unknown as Json,
    caseId,
    clientId: moderator.clientId
  });
  return { strike };
}

export async function setSpaceTakedown(svc: TakedownService, ctx: Ctx) {
  const moderator = await moderatorOf(svc, ctx, true);
  const input = inputOf(ctx);
  const space =
    typeof input.space === 'string' && input.space.length <= 1024 && SPACE_URI.test(input.space) ? input.space : null;
  if (!space) throw bad('space must be an at:space/ URI');
  if (typeof input.hidden !== 'boolean') throw bad('hidden must be true or false');
  const hidden = input.hidden;
  const reason = str(input.reason, 500);
  const reasonType = REASON_TYPES.has(String(input.reasonType)) ? String(input.reasonType) : 'other';
  const caseId = str(input.sourceCaseId, 64);
  if (caseId && !svc.findStoredModerationCaseById(caseId))
    throw new MoleculerError('Report not found', 404, 'NOT_FOUND');
  const upstream = await sidecar(svc, moderator.webId, 'POST', '/internal/admin/moderation/space-takedowns', {
    space,
    hidden,
    ...(caseId ? { caseId } : {}),
    ...(reason ? { reason } : {})
  });
  const takedown = upstream.takedown && typeof upstream.takedown === 'object' ? (upstream.takedown as Json) : {};
  const ownerWebId = typeof takedown.authorWebId === 'string' ? takedown.authorWebId : null;
  const now = new Date().toISOString();
  const active = (await strikes(svc)).filter(
    s => s.kind === 'space' && s.status === 'active' && (s.target as { space?: string }).space === space
  );

  if (hidden) {
    if (active.length > 0) return { strike: active[active.length - 1], changed: upstream.changed === true };
    const strike: Strike = {
      id: ulid().toLowerCase(),
      kind: 'space',
      target: { space },
      caseId,
      reasonType,
      reason,
      authorWebId: ownerWebId,
      appliedBy: moderator.webId,
      clientId: moderator.clientId,
      createdAt: now,
      snapshot: null,
      status: 'active'
    };
    await saveStrikes(svc, [...(await strikes(svc)), strike]);
    await resolveCase(svc, caseId, moderator.webId, now);
    await notifyOwner(
      svc,
      ctx,
      strike,
      'moderation.space.hidden',
      'A space of yours was hidden',
      "This server's moderators hid a space you run. Its members can't read it until it is shown again. You can appeal within 20 days."
    );
    svc.recordAuditEvent(moderator.webId, 'moderation_space_hide', {
      strikeId: strike.id,
      space,
      caseId,
      clientId: moderator.clientId
    });
    return { strike, changed: upstream.changed === true };
  }

  const lifted: Strike[] = [];
  for (const strike of active) {
    const next = await updateStrike(svc, strike.id, s => ({ ...s, status: 'lifted', liftedAt: now }));
    if (next) lifted.push(next);
  }
  if (lifted[0]) {
    await notifyOwner(
      svc,
      ctx,
      lifted[0],
      'moderation.space.shown',
      'A space of yours is visible again',
      "This server's moderators showed your space again."
    );
  }
  svc.recordAuditEvent(moderator.webId, 'moderation_space_show', { space, clientId: moderator.clientId });
  return { strike: lifted[0] ?? null, changed: upstream.changed === true };
}

export async function listStrikes(svc: TakedownService, ctx: Ctx) {
  await moderatorOf(svc, ctx, false);
  const query = (ctx.meta.$query || {}) as Json;
  const limit = Math.max(1, Math.min(200, Number.parseInt(String(query.limit ?? 50), 10) || 50));
  const status = query.status === 'appealed' ? 'appealed' : query.status === 'active' ? 'active' : null;
  const kind = query.kind === 'space' || query.kind === 'post' ? query.kind : null;
  const list = [...(await strikes(svc))]
    .reverse()
    .filter(s => !kind || s.kind === kind)
    .filter(s =>
      status === 'appealed'
        ? Boolean(s.appeal && !s.appeal.decision)
        : status === 'active'
          ? s.status === 'active'
          : true
    );
  return { strikes: list.slice(0, limit) };
}

export async function decideAppeal(svc: TakedownService, ctx: Ctx) {
  const moderator = await moderatorOf(svc, ctx, true);
  const input = inputOf(ctx);
  const id = str(ctx.params.id, 64);
  if (!id) throw bad('id is required');
  if (typeof input.uphold !== 'boolean') throw bad('uphold must be true or false');
  const note = str(input.note, 1000);
  const existing = (await strikes(svc)).find(s => s.id === id);
  if (!existing) throw new MoleculerError('Strike not found', 404, 'NOT_FOUND');
  if (!existing.appeal) throw bad('This strike has no appeal', 'NO_APPEAL');
  if (existing.appeal.decision) throw new MoleculerError('This appeal was already decided', 409, 'ALREADY_DECIDED');
  const now = new Date().toISOString();

  if (input.uphold && existing.kind === 'space' && existing.status === 'active') {
    await sidecar(svc, moderator.webId, 'POST', '/internal/admin/moderation/space-takedowns', {
      space: (existing.target as { space: string }).space,
      hidden: false,
      reason: `appeal upheld: ${id}`
    });
  }
  const decided = await updateStrike(svc, id, s => ({
    ...s,
    ...(input.uphold ? { status: 'lifted' as const, liftedAt: now } : {}),
    appeal: {
      ...s.appeal!,
      decision: input.uphold ? 'upheld' : 'rejected',
      decidedAt: now,
      decidedBy: moderator.webId,
      note
    }
  }));
  if (!decided) throw new MoleculerError('Strike not found', 404, 'NOT_FOUND');
  await notifyOwner(
    svc,
    ctx,
    decided,
    input.uphold ? 'moderation.appeal.upheld' : 'moderation.appeal.rejected',
    input.uphold ? 'Your appeal was upheld' : 'Your appeal was rejected',
    input.uphold
      ? decided.kind === 'space'
        ? 'The moderators lifted the strike, and your space is visible again.'
        : "The moderators lifted the strike. A removed post can't be restored, but it no longer counts against you."
      : 'The moderators kept their decision.'
  );
  svc.recordAuditEvent(moderator.webId, 'moderation_appeal_decided', {
    strikeId: id,
    upheld: input.uphold,
    clientId: moderator.clientId
  });
  return { strike: decided };
}

/** The signed-in account's own strikes. An app needs read:moderation on the owner's Pod. */
export async function listOwnStrikes(svc: TakedownService, ctx: Ctx) {
  const delegated = await svc.requireDelegatedModerationAccess(ctx, ['read:moderation', 'write:moderation']);
  const now = Date.now();
  const mine = (await strikes(svc)).filter(s => s.authorWebId === delegated.ownerWebId).reverse();
  return { strikes: mine.map(s => ownerView(s, now)) };
}

/** The author appeals once, within 20 days, in their own words. */
export async function appealStrike(svc: TakedownService, ctx: Ctx) {
  const delegated = await svc.requireDelegatedModerationAccess(ctx, 'write:moderation');
  const input = inputOf(ctx);
  const id = str(ctx.params.id, 64);
  const text = str(input.text, 2000);
  if (!id) throw bad('id is required');
  if (!text) throw bad('text is required');
  const existing = (await strikes(svc)).find(s => s.id === id && s.authorWebId === delegated.ownerWebId);
  if (!existing) throw new MoleculerError('Strike not found', 404, 'NOT_FOUND');
  if (existing.appeal) throw new MoleculerError('You already appealed this', 409, 'ALREADY_APPEALED');
  if (existing.status !== 'active') throw bad('This strike was already lifted', 'NOT_ACTIVE');
  if (Date.now() - Date.parse(existing.createdAt) > APPEAL_WINDOW_MS)
    throw bad('The 20 days to appeal have passed', 'APPEAL_CLOSED');
  const updated = await updateStrike(svc, id, s => ({ ...s, appeal: { text, at: new Date().toISOString() } }));
  svc.recordAuditEvent(delegated.ownerWebId, 'moderation_appeal_filed', { strikeId: id, clientId: delegated.clientId });
  return { strike: updated ? ownerView(updated) : null };
}
