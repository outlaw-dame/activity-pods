/**
 * Reports people make from an app (Paper): a post, a comment, a feed, a list, a starter pack or an account, on any
 * network.
 *
 * Every report is a moderation case for this provider's moderators. One about an account elsewhere is also passed on,
 * unless the reporter says not to: to the admins of the account's fediverse server (an ActivityPub Flag from the
 * provider's own actor, so the reporter is not named), or to the ATProto moderation service the reporter uses, Bluesky's
 * by default (as the reporter, the way every Bluesky app reports).
 *
 * The app says what is reported, never where that belongs: that is worked out here, so that an app can't have a report
 * about someone here sent to another server, or one about a stranger sent to a server they are not on.
 */
import crypto from 'crypto';
import moleculer from 'moleculer';
import { enforceUserRateLimit } from '../utils/user-rate-limit.mts';
import { reportsWaitingMail } from '../utils/mail-texts.mts';

const { MoleculerError } = moleculer.Errors;

type Json = Record<string, unknown>;

const OZONE = 'tools.ozone.report.defs#reason';
const LEGACY = 'com.atproto.moderation.defs#reason';

/**
 * What a report can be about: the case's coarse reason (shared with ActivityPub and the sidecar), Bluesky's reason, the
 * older ATProto reason for a labeler that takes only those, and the words another server's admins read.
 */
export const REPORT_CATEGORIES = {
  spam: { reasonType: 'spam', at: `${OZONE}MisleadingSpam`, legacy: `${LEGACY}Spam`, words: 'Spam' },
  scam: { reasonType: 'spam', at: `${OZONE}MisleadingScam`, legacy: `${LEGACY}Misleading`, words: 'Scam or fraud' },
  impersonation: {
    reasonType: 'impersonation',
    at: `${OZONE}MisleadingImpersonation`,
    legacy: `${LEGACY}Misleading`,
    words: 'Impersonation'
  },
  harassment: {
    reasonType: 'harassment',
    at: `${OZONE}HarassmentTargeted`,
    legacy: `${LEGACY}Rude`,
    words: 'Harassment'
  },
  hate: { reasonType: 'harassment', at: `${OZONE}HarassmentHateSpeech`, legacy: `${LEGACY}Rude`, words: 'Hate' },
  'private-info': {
    reasonType: 'harassment',
    at: `${OZONE}HarassmentDoxxing`,
    legacy: `${LEGACY}Violation`,
    words: 'Private information shared'
  },
  violence: {
    reasonType: 'safety',
    at: `${OZONE}ViolenceOther`,
    legacy: `${LEGACY}Violation`,
    words: 'Violence or threats'
  },
  sexual: { reasonType: 'abuse', at: `${OZONE}SexualOther`, legacy: `${LEGACY}Sexual`, words: 'Sexual content' },
  'intimate-images': {
    reasonType: 'abuse',
    at: `${OZONE}SexualNCII`,
    legacy: `${LEGACY}Violation`,
    words: 'Intimate images shared without consent'
  },
  'child-safety': {
    reasonType: 'illegal',
    at: `${OZONE}ChildSafetyOther`,
    legacy: `${LEGACY}Violation`,
    words: 'Child safety'
  },
  'self-harm': {
    reasonType: 'safety',
    at: `${OZONE}SelfHarmOther`,
    legacy: `${LEGACY}Violation`,
    words: 'Self-harm or suicide'
  },
  illegal: {
    reasonType: 'illegal',
    at: `${OZONE}RuleOther`,
    legacy: `${LEGACY}Violation`,
    words: 'Illegal goods or activity'
  },
  copyright: { reasonType: 'copyright', at: `${OZONE}RuleOther`, legacy: `${LEGACY}Violation`, words: 'Copyright' },
  other: { reasonType: 'other', at: `${OZONE}Other`, legacy: `${LEGACY}Other`, words: 'Other' }
} as const;

export type ReportCategory = keyof typeof REPORT_CATEGORIES;

export const isReportCategory = (value: unknown): value is ReportCategory =>
  typeof value === 'string' && Object.hasOwn(REPORT_CATEGORIES, value);

/** The category of a case: its own, or for one made before categories the nearest to its reason. */
export function categoryOfCase({ category, reasonType }: { category?: unknown; reasonType?: unknown }): ReportCategory {
  if (isReportCategory(category)) return category;
  if (reasonType === 'abuse') return 'harassment';
  if (reasonType === 'safety') return 'violence';
  return isReportCategory(reasonType) ? reasonType : 'other';
}

const FETCH_TIMEOUT_MS = 5000;
const APPVIEW = 'https://public.api.bsky.app/xrpc';
const BRIDGE = 'https://bsky.brid.gy';

async function readAppView(path: string): Promise<Json | null> {
  try {
    const response = await fetch(`${APPVIEW}/${path}`, {
      headers: { accept: 'application/json' },
      redirect: 'error',
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS)
    });
    return response.ok ? ((await response.json()) as Json) : null;
  } catch {
    return null;
  }
}

/** The CID a record has now, which a report on it names; null when it can't be read (deleted, or no answer). */
export async function readRecordCid(did: string, collection: string, rkey: string): Promise<string | null> {
  const record = await readAppView(
    `com.atproto.repo.getRecord?${new URLSearchParams({ repo: did, collection, rkey }).toString()}`
  );
  return typeof record?.cid === 'string' && /^[a-z2-7]{20,200}$/.test(record.cid) ? record.cid : null;
}

const REASONS_TTL_MS = 6 * 60 * 60 * 1000;
const takenReasons = new Map<string, { reasons: string[] | null; until: number }>();

/** The reasons a labeler says it takes; null when it names none (then it takes every one) or can't be asked. */
async function reasonsTakenBy(labelerDid: string): Promise<string[] | null> {
  const known = takenReasons.get(labelerDid);
  if (known && known.until > Date.now()) return known.reasons;
  const answer = await readAppView(
    `app.bsky.labeler.getServices?${new URLSearchParams({ dids: labelerDid, detailed: 'true' }).toString()}`
  );
  if (!answer) return known?.reasons ?? null;
  const view = Array.isArray(answer.views) ? (answer.views[0] as Json | undefined) : undefined;
  const reasons = Array.isArray(view?.reasonTypes)
    ? view.reasonTypes.filter((reason): reason is string => typeof reason === 'string')
    : null;
  if (takenReasons.size >= 500) takenReasons.clear();
  takenReasons.set(labelerDid, { reasons, until: Date.now() + REASONS_TTL_MS });
  return reasons;
}

/** The ATProto reason to send this labeler: the exact one, else the older one or "other", whichever it takes. */
export async function atprotoReasonFor(category: ReportCategory, labelerDid: string): Promise<string> {
  const { at, legacy } = REPORT_CATEGORIES[category];
  const taken = await reasonsTakenBy(labelerDid);
  if (!taken?.length) return at;
  return [at, legacy, `${OZONE}Other`, `${LEGACY}Other`].find(reason => taken.includes(reason)) ?? at;
}

// ---------------------------------------------------------------------------------------------------------------------
// Where a report belongs
// ---------------------------------------------------------------------------------------------------------------------

const DID_RE = /^did:(?:plc:[a-z2-7]{24}|web:[a-zA-Z0-9.-]+(?::[a-zA-Z0-9._~%-]+)*)$/;
const AT_RECORD_RE = /^at:\/\/(did:[a-z]+:[a-zA-Z0-9._:%-]+)\/([a-zA-Z][a-zA-Z0-9.-]+)\/([a-zA-Z0-9._:~-]{1,512})$/;

/** What a reported record can be, next to a post. The Bluesky record types that are always one of these. */
const COLLECTION_TYPES: Record<string, string> = {
  'app.bsky.feed.generator': 'feed',
  'app.bsky.graph.list': 'list',
  'app.bsky.graph.starterpack': 'pack'
};
const OBJECT_TYPES = ['feed', 'list', 'pack'];

/** What a reported record is called in what another service's moderators read. */
export const recordWord = (type?: string | null) => (type === 'pack' ? 'starter pack' : type || 'post');

export const objectTypeOf = (value: unknown): string | null =>
  typeof value === 'string' && OBJECT_TYPES.includes(value) ? value : null;

const invalid = (message: string) => new MoleculerError(message, 400, 'VALIDATION_ERROR');

function httpUrlOf(value: unknown): URL | null {
  if (typeof value !== 'string' || !value || value.length > 2048) return null;
  try {
    const url = new URL(value);
    return ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password ? url : null;
  } catch {
    return null;
  }
}

const ownOrigin = () => httpUrlOf(process.env.SEMAPPS_HOME_URL)?.origin ?? null;
const isHere = (url: URL | null) => url !== null && url.origin === ownOrigin();

interface Binding {
  canonicalAccountId?: string | null;
  webId?: string | null;
  activityPubActorUri?: string | null;
  atprotoDid?: string | null;
  atprotoHandle?: string | null;
  atprotoSource?: string | null;
  atprotoManaged?: boolean | null;
}

/** The account here that a DID belongs to; null for one hosted elsewhere, also when its owner has a Pod here. */
async function accountHereByDid(ctx: Ctx, did: string): Promise<Binding | null> {
  const binding = (await ctx.call('identitybindings.getByDid', { atprotoDid: did })) as Binding | null;
  const elsewhere = binding?.atprotoManaged === false || binding?.atprotoSource === 'external';
  return binding && !elsewhere ? binding : null;
}

/** The host name of a fediverse server, from its name or any address on it; null for anything else. */
export function serverHostOf(value: unknown): string | null {
  const text = typeof value === 'string' ? value.trim() : '';
  const host = httpUrlOf(/^https?:\/\//i.test(text) ? text : `https://${text}`)?.hostname.toLowerCase() ?? '';
  // A name with a dot that doesn't end in a number, so no IP address and nothing on a local network by its short name.
  return /^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$/.test(host) && host.length <= 253
    ? host
    : null;
}

const actorHere = (binding: Binding, did: string) => ({
  ...(binding.canonicalAccountId ? { canonicalAccountId: binding.canonicalAccountId } : {}),
  webId: binding.webId || binding.canonicalAccountId,
  ...(binding.activityPubActorUri ? { activityPubActorUri: binding.activityPubActorUri } : {}),
  did,
  ...(binding.atprotoHandle ? { handle: binding.atprotoHandle } : {})
});

/**
 * The subject of a case, from the address of what is reported: `{ kind: 'post', uri, cid?, account? }`, the same with
 * the kind `feed`, `list` or `pack` (a starter pack, or a Mastodon collection), or `{ kind: 'account', uri }`, where an address is an at:// record, a DID or a fediverse URL. `{ kind: 'server', uri }`
 * is the whole fediverse server that an address is on. Its own admins are who such a report is about, so it stays here.
 */
export async function resolveReportSubject(ctx: Ctx, value: unknown): Promise<Json> {
  const input = (value && typeof value === 'object' ? value : {}) as Json;
  if (input.kind === 'server') {
    const host = serverHostOf(input.uri);
    if (!host) throw invalid('subject.uri must be a server, or an address on it');
    if (host === httpUrlOf(process.env.SEMAPPS_HOME_URL)?.hostname) {
      throw new MoleculerError('This server can’t be reported to its own moderators', 400, 'OWN_SERVER');
    }
    return { kind: 'server', host, authoritativeProtocol: 'local' };
  }
  const type = objectTypeOf(input.kind);
  if (input.kind !== 'post' && input.kind !== 'account' && !type) {
    throw invalid('subject.kind must be post, feed, list, pack, account or server');
  }

  if (input.kind === 'account') {
    if (typeof input.uri === 'string' && DID_RE.test(input.uri)) {
      const here = await accountHereByDid(ctx, input.uri);
      return {
        kind: 'account',
        actor: here ? actorHere(here, input.uri) : { did: input.uri },
        authoritativeProtocol: here ? 'local' : 'at'
      };
    }
    const url = httpUrlOf(input.uri);
    if (!url) throw invalid('subject.uri must be a DID or the URL of an account');
    const here = isHere(url);
    return {
      kind: 'account',
      actor: { ...(here ? { webId: url.href } : {}), activityPubActorUri: url.href },
      authoritativeProtocol: here ? 'local' : 'ap'
    };
  }

  const record = typeof input.uri === 'string' && input.uri.length <= 2048 ? AT_RECORD_RE.exec(input.uri) : null;
  if (record && DID_RE.test(record[1]!)) {
    // The repository a record is in is its owner's, whatever the app says.
    const did = record[1]!;
    const here = await accountHereByDid(ctx, did);
    // What it is, is in its address too, which counts for more than the app's word.
    const recordType = COLLECTION_TYPES[record[2]!];
    const cid = typeof input.cid === 'string' && /^[a-z2-7]{20,200}$/.test(input.cid) ? input.cid : null;
    return {
      kind: 'object',
      object: {
        canonicalObjectId: input.uri,
        atUri: input.uri,
        ...(cid ? { cid } : {}),
        ...(recordType ? { type: recordType } : {})
      },
      owner: here ? actorHere(here, did) : { did },
      authoritativeProtocol: here ? 'local' : 'at'
    };
  }
  const url = httpUrlOf(input.uri);
  if (!url) throw invalid('subject.uri must be an at:// record or the URL of a post');
  // An author on another server than the post is not taken from the app: the post itself is asked who wrote it.
  const author = httpUrlOf(input.account);
  const here = isHere(url);
  // A post here is kept under its author's own address, which settles whose it is.
  const owner =
    author && author.origin === url.origin && (!here || url.href.startsWith(`${author.origin}${author.pathname}/`))
      ? author.href
      : null;
  return {
    kind: 'object',
    object: {
      canonicalObjectId: url.href,
      activityPubObjectId: url.href,
      canonicalUrl: url.href,
      ...(type ? { type } : {})
    },
    ...(owner ? { owner: { ...(here ? { webId: owner } : {}), activityPubActorUri: owner } } : {}),
    authoritativeProtocol: here ? 'local' : 'ap'
  };
}

// ---------------------------------------------------------------------------------------------------------------------
// What an app sees of a report
// ---------------------------------------------------------------------------------------------------------------------

interface Actor {
  webId?: string | null;
  did?: string | null;
  handle?: string | null;
  activityPubActorUri?: string | null;
}

interface Forwarding {
  status?: string;
  skippedReason?: unknown;
  lastStatusCode?: unknown;
  lastAttemptAt?: unknown;
  serviceDid?: unknown;
}

export interface ReportCase {
  id: string;
  source: string;
  reasonType: string;
  category?: string | null;
  reason?: string | null;
  status: string;
  createdAt?: string | null;
  receivedAt: string;
  updatedAt?: string | null;
  resolvedAt?: string | null;
  moderatorsToldAt?: string | null;
  requestedForwarding?: { remote: boolean } | null;
  reporter?: Actor | null;
  subject: {
    kind: string;
    /** Of a report about a whole server. */
    host?: string;
    actor?: Actor | null;
    object?: {
      canonicalObjectId?: string;
      atUri?: string | null;
      activityPubObjectId?: string | null;
      /** A feed, a list or a starter pack; none for a post. */
      type?: string;
    };
    owner?: Actor | null;
    authoritativeProtocol?: unknown;
  };
  canonicalEvent?: { status?: string; lastError?: unknown; lastAttemptAt?: unknown };
  forwarding?: { activityPub?: Forwarding | null; atproto?: Forwarding | null } | null;
}

const RETRY_FIRST_MS = 10 * 60 * 1000;
const RETRY_FOR_MS = 3 * 24 * 60 * 60 * 1000;
/** Longer than every delivery attempt of the sidecar together: no news by then means it was lost, as in a restart. */
const STUCK_AFTER_MS = 12 * 60 * 60 * 1000;

type Passing = 'sending' | 'sent' | 'failed' | 'not-sent';

const forwardingOf = (entry: ReportCase): Forwarding | null | undefined =>
  entry.subject.authoritativeProtocol === 'ap' ? entry.forwarding?.activityPub : entry.forwarding?.atproto;

function passingOf(entry: ReportCase, now: number): { state: Passing; why?: string } {
  const forwarding = forwardingOf(entry);
  if (forwarding?.status === 'delivered') return { state: 'sent' };
  if (forwarding?.status === 'failed') return { state: 'failed' };
  if (forwarding?.status === 'skipped') {
    if (forwarding.skippedReason === 'reporter_atproto_identity_missing') {
      return { state: 'not-sent', why: 'no-bluesky-account' };
    }
    if (forwarding.skippedReason === 'no_server_inbox') return { state: 'not-sent', why: 'no-admin-inbox' };
    return { state: 'not-sent' };
  }
  if (!forwarding && entry.canonicalEvent?.lastError === 'not_configured') return { state: 'not-sent' };
  // Not tried any more by now, or lost: it doesn't stay "on its way" for good.
  return { state: now - Date.parse(entry.receivedAt) < RETRY_FOR_MS ? 'sending' : 'failed' };
}

/** A report as its reporter's app sees it: no inbox addresses, error texts or moderators' names. */
export function reportView(entry: ReportCase, now = Date.now()): Json {
  const { subject } = entry;
  const account = subject.kind === 'account' ? subject.actor : subject.owner;
  const uri = account?.activityPubActorUri || account?.webId || account?.did || null;
  const to: Json[] = [{ kind: 'moderators' }];
  if (entry.requestedForwarding?.remote && subject.authoritativeProtocol === 'ap') {
    const host = httpUrlOf(subject.object?.activityPubObjectId || uri)?.hostname ?? null;
    to.push({ kind: 'server', host, ...passingOf(entry, now) });
  } else if (entry.requestedForwarding?.remote && subject.authoritativeProtocol === 'at') {
    to.push({ kind: 'bluesky', ...passingOf(entry, now) });
  }
  return {
    id: entry.id,
    category: categoryOfCase(entry),
    comment: entry.reason || null,
    status: entry.status,
    createdAt: entry.createdAt || entry.receivedAt,
    closedAt: entry.status === 'open' ? null : entry.resolvedAt || entry.updatedAt || null,
    subject: {
      kind: subject.kind === 'object' ? subject.object?.type || 'post' : subject.kind,
      uri: subject.kind === 'account' ? uri : subject.object?.canonicalObjectId || null,
      ...(subject.kind === 'server' ? { host: subject.host } : {}),
      account: { uri, did: account?.did || null, handle: account?.handle || null }
    },
    to
  };
}

// ---------------------------------------------------------------------------------------------------------------------
// The app's actions
// ---------------------------------------------------------------------------------------------------------------------

export interface Ctx {
  params: Json & { data?: Json };
  meta: Json & { webId?: string; $query?: Json };
  call(action: string, params?: Json, options?: Json): Promise<unknown>;
}

/** The parts of the user-settings service these actions use. */
export interface ReportsService {
  settings: { mrfAdminBaseUrl: string; mrfAdminToken: string; mrfTimeoutMs: number };
  logger: { warn: (...args: unknown[]) => void; info: (...args: unknown[]) => void };
  providerActors: Set<string>;
  _moderationCases: ReportCase[];
  requireDelegatedModerationAccess(
    ctx: Ctx,
    permission: string | string[]
  ): Promise<{ ownerWebId: string; clientId: string | null }>;
  createLocalModerationReport(
    ctx: Ctx,
    webId: string,
    input: Json
  ): Promise<{ case: ReportCase; duplicate: boolean; canonicalPublished: boolean }>;
  caseBelongsToReporter(entry: ReportCase, webId: string): boolean;
  buildCanonicalActorRefForWebId(ctx: Ctx, webId: string, canonicalAccountId: string): Promise<Actor>;
  resolveCanonicalAccountId(ctx: Ctx, webId: string): Promise<string>;
  publishCanonicalModerationReport(
    entry: ReportCase
  ): Promise<{ ok: boolean; canonicalIntentId?: string; error?: string }>;
  patchStoredModerationCase(id: unknown, patch: Json): Promise<ReportCase | null>;
  enqueueModerationCaseOperation<R>(id: unknown, work: () => Promise<R>): Promise<R>;
  recordAuditEvent(webId: string, type: string, details: Json): void;
}

const READ = ['read:moderation', 'write:moderation'];

export async function createReport(service: ReportsService, ctx: Ctx) {
  const { ownerWebId, clientId } = await service.requireDelegatedModerationAccess(ctx, 'write:moderation');
  const input = (ctx.params.data && typeof ctx.params.data === 'object' ? ctx.params.data : ctx.params) as Json;
  if (!isReportCategory(input.category))
    throw invalid(`category must be one of ${Object.keys(REPORT_CATEGORIES).join(', ')}`);
  if (input.comment !== undefined && input.comment !== null && typeof input.comment !== 'string') {
    throw invalid('comment must be a text');
  }
  if (typeof input.comment === 'string' && input.comment.length > 2000) {
    throw invalid('comment is limited to 2000 characters');
  }
  await enforceUserRateLimit(ctx, 'report_create', ownerWebId, service.logger);

  const subject = await resolveReportSubject(ctx, input.subject);
  const about = (subject.kind === 'account' ? subject.actor : subject.owner) as Actor | undefined;
  const me = await service.buildCanonicalActorRefForWebId(
    ctx,
    ownerWebId,
    await service.resolveCanonicalAccountId(ctx, ownerWebId)
  );
  const mine = [ownerWebId, me.activityPubActorUri, me.did].filter(Boolean);
  if ([about?.webId, about?.activityPubActorUri, about?.did].some(id => id && mine.includes(id))) {
    throw new MoleculerError('You can’t report yourself', 400, 'OWN_ACCOUNT');
  }

  const { case: entry, duplicate } = await service.createLocalModerationReport(ctx, ownerWebId, {
    subject,
    category: input.category,
    reasonType: REPORT_CATEGORIES[input.category].reasonType,
    reason: typeof input.comment === 'string' ? input.comment : undefined,
    requestedForwarding: { remote: subject.authoritativeProtocol !== 'local' && input.forward !== false },
    clientContext: input.clientContext
  });
  if (!duplicate) {
    // The case says who reported; the log, which every moderator reads, only that someone did.
    service.recordAuditEvent('reporter', 'moderation_report_create', {
      caseId: entry.id,
      source: entry.source,
      subjectKind: entry.subject.kind,
      authoritativeProtocol: entry.subject.authoritativeProtocol || null,
      ...(clientId ? { clientId } : {})
    });
  }
  return { data: reportView(entry), duplicate };
}

export async function listReports(service: ReportsService, ctx: Ctx) {
  const { ownerWebId } = await service.requireDelegatedModerationAccess(ctx, READ);
  const query = { ...ctx.params, ...ctx.meta.$query };
  const limit = Math.min(Math.max(1, Math.trunc(Number(query.limit)) || 50), 100);
  const own = service._moderationCases
    .filter(entry => entry.source === 'local-user-report' && service.caseBelongsToReporter(entry, ownerWebId))
    .sort((left, right) => Date.parse(right.receivedAt) - Date.parse(left.receivedAt));
  const after = typeof query.cursor === 'string' ? own.findIndex(entry => entry.id === query.cursor) : -1;
  const page = own.slice(after + 1, after + 1 + limit);
  return {
    data: page.map(entry => reportView(entry)),
    cursor: after + 1 + limit < own.length ? page[page.length - 1]!.id : null
  };
}

export async function getReport(service: ReportsService, ctx: Ctx) {
  const { ownerWebId } = await service.requireDelegatedModerationAccess(ctx, READ);
  const entry = service._moderationCases.find(item => item.id === ctx.params.id);
  if (!entry || entry.source !== 'local-user-report' || !service.caseBelongsToReporter(entry, ownerWebId)) {
    throw new MoleculerError('Report not found', 404, 'NOT_FOUND');
  }
  return { data: reportView(entry) };
}

/** The account a report is about; for a post whose author isn't known, the server it is on. */
function accountKey({ subject }: Pick<ReportCase, 'subject'>): string {
  const about = subject.kind === 'account' ? subject.actor : subject.owner;
  const uri = about?.did || about?.activityPubActorUri || about?.webId;
  return uri || httpUrlOf(subject.object?.canonicalObjectId)?.host || '';
}

const DAY_MS = 24 * 60 * 60 * 1000;
export const MAX_FORWARDS_PER_ACCOUNT = 10;
export const MAX_FORWARDS_PER_DAY = 50;

/**
 * Whether this reporter has had enough reports passed on today, about this account or in all. More still reach the
 * moderators here, but one person can't use this provider's name to flood another server's admins, who would then stop
 * listening to all of its people.
 */
export function forwardsUsedUp(
  cases: ReportCase[],
  reporterWebId: string,
  subject: ReportCase['subject'],
  now = Date.now()
): boolean {
  const today = cases.filter(
    entry =>
      entry.source === 'local-user-report' &&
      entry.requestedForwarding?.remote &&
      entry.reporter?.webId === reporterWebId &&
      now - Date.parse(entry.receivedAt) < DAY_MS
  );
  const account = accountKey({ subject });
  return (
    today.length >= MAX_FORWARDS_PER_DAY ||
    today.filter(entry => accountKey(entry) === account).length >= MAX_FORWARDS_PER_ACCOUNT
  );
}

/** A moderator with every account that is theirs: a Bluesky account hosted elsewhere is as much theirs as their Pod. */
export interface Moderator {
  webId: string;
  did: string | null;
}

/** Throws when the linked account can't be looked up: without it, a case about the moderator could pass as another's. */
export async function moderatorWithAccounts(ctx: Ctx, webId: string): Promise<Moderator> {
  const binding = (await ctx.call('identitybindings.getByCanonicalAccountId', {
    canonicalAccountId: webId
  })) as Binding | null;
  return { webId, did: binding?.atprotoDid || null };
}

/** Whether a case is about one of these accounts, or about a post kept under their address. */
export function isCaseAbout({ subject }: Pick<ReportCase, 'subject'>, { webId, did }: Moderator): boolean {
  const about = subject.kind === 'account' ? subject.actor : subject.owner;
  const object = subject.kind === 'account' ? null : subject.object;
  const plain = (uri: unknown) => String(uri ?? '').split('#')[0]!;
  const account = plain(webId);
  const addresses = [about?.webId, about?.activityPubActorUri];
  const posts = [object?.canonicalObjectId, object?.activityPubObjectId, object?.atUri];
  return (
    addresses.some(uri => uri && plain(uri) === account) ||
    posts.some(uri => uri?.startsWith(`${account}/`)) ||
    (did !== null &&
      (about?.did === did ||
        // The copy of a Bluesky account that the bridge shows the fediverse.
        addresses.some(uri => uri && plain(uri) === `${BRIDGE}/ap/${did}`) ||
        posts.some(uri => uri?.startsWith(`at://${did}/`) || uri?.startsWith(`${BRIDGE}/convert/ap/at://${did}/`))))
  );
}

/** A moderator doesn't decide a case about themself, in whichever way it would be closed. */
export async function refuseOwnCase(ctx: Ctx, entry: unknown, moderatorWebId: string): Promise<void> {
  if (entry && isCaseAbout(entry as ReportCase, await moderatorWithAccounts(ctx, moderatorWebId))) {
    throw new MoleculerError('This case is about you. Another moderator has to decide it.', 403, 'MODERATION_OWN_CASE');
  }
}

/** A case as this moderator may see it: one that is about themself doesn't say who reported them. */
export function caseForModerator<C extends Pick<ReportCase, 'subject' | 'reporter' | 'source'>>(
  entry: C,
  moderator: Moderator
): C {
  return entry.source === 'local-user-report' && isCaseAbout(entry, moderator) ? { ...entry, reporter: null } : entry;
}

/** Ends the dedupe of a closed case: the same report made again after it is a new one. */
export const dedupeKeyAfter = (dedupeKey: string, closedCaseId: string) =>
  crypto.createHash('sha256').update(`${dedupeKey}:after:${closedCaseId}`, 'utf8').digest('hex');

// ---------------------------------------------------------------------------------------------------------------------
// What a moderator does with a case
// ---------------------------------------------------------------------------------------------------------------------

type Service = ReportsService & {
  requireWebId(ctx: Ctx): string;
  requireProvider(webId: string): void;
  mrfProxy(ctx: Ctx, request: { method: string; path: string; permission: string; body?: Json }): Promise<unknown>;
  emitModerationCaseUpdateNotifications(ctx: Ctx, before: ReportCase, after: ReportCase): Promise<unknown>;
};

async function setCaseStatus(service: Service, ctx: Ctx, id: string, status: string, webId: string) {
  return service.enqueueModerationCaseOperation(id, async () => {
    const before = service._moderationCases.find(entry => entry.id === id);
    if (!before) throw new MoleculerError('Moderation case not found', 404, 'NOT_FOUND');
    if (before.status === status) return before;
    const now = new Date().toISOString();
    const after = await service.patchStoredModerationCase(id, {
      status,
      updatedAt: now,
      resolvedAt: status === 'open' ? undefined : now,
      resolvedBy: status === 'open' ? undefined : webId
    });
    if (after) await service.emitModerationCaseUpdateNotifications(ctx, before, after);
    return after ?? before;
  });
}

function caseToDecide(service: Service, ctx: Ctx) {
  const webId = service.requireWebId(ctx);
  service.requireProvider(webId);
  const entry = service._moderationCases.find(({ id }) => id === ctx.params.id);
  if (!entry) throw new MoleculerError('Moderation case not found', 404, 'NOT_FOUND');
  const input = (ctx.params.data && typeof ctx.params.data === 'object' ? ctx.params.data : ctx.params) as Json;
  return { webId, entry, input };
}

/** Dismisses a case, or opens it again. The Pod keeps the cases, so nothing else has to be asked. */
export async function updateCaseStatus(service: ReportsService, ctx: Ctx) {
  const svc = service as Service;
  const { webId, entry, input } = caseToDecide(svc, ctx);
  if (input.status !== 'open' && input.status !== 'dismissed') {
    throw invalid('status must be open or dismissed');
  }
  await refuseOwnCase(ctx, entry, webId);
  const updated = await setCaseStatus(svc, ctx, entry.id, input.status, webId);
  svc.recordAuditEvent(webId, 'moderation_case_status_update', { caseId: entry.id, status: input.status });
  return { case: updated };
}

const SUBJECT_POLICY = '/internal/admin/mrf/modules/activitypub-subject-policy';
const MAX_POLICY_RULES = 1000;

/**
 * Blocks the server a case is about for everyone here, which settles every open report about it, or takes that block
 * away and opens the case again. A block that a list or another rule makes is not touched.
 */
export async function blockReportedServer(service: ReportsService, ctx: Ctx) {
  const svc = service as Service;
  const { webId, entry, input } = caseToDecide(svc, ctx);
  const host = entry.subject.kind === 'server' ? entry.subject.host : null;
  if (!host) throw invalid('This case is not about a server');
  if (typeof input.blocked !== 'boolean') throw invalid('blocked must be true or false');
  const { blocked } = input;

  const answer = (await svc.mrfProxy(ctx, { method: 'GET', path: SUBJECT_POLICY, permission: 'provider:read' })) as {
    data?: { config?: { revision?: number; mode?: string; config?: { rules?: Json[] } } };
  } | null;
  const policy = answer?.data?.config;
  // Without the rules there are now, writing would drop them.
  if (!Array.isArray(policy?.config?.rules)) {
    throw new MoleculerError('The server rules could not be read. Try again.', 502, 'SERVER_RULES_UNAVAILABLE');
  }
  if (blocked && policy.mode === 'dry-run') {
    throw new MoleculerError(
      'Server rules are in trial mode, so a block would do nothing. Set them to enforce first.',
      409,
      'SERVER_RULES_NOT_ENFORCED'
    );
  }
  const id = `reported-server:${host}`;
  const others = policy.config.rules.filter(rule => rule.id !== id);
  if (blocked && others.length >= MAX_POLICY_RULES) {
    throw new MoleculerError('There are too many server rules already', 409, 'SERVER_RULES_FULL');
  }
  const rule = {
    id,
    action: 'reject',
    domain: host,
    reason: `Reported server (case ${entry.id})`,
    createdAt: new Date().toISOString(),
    createdBy: webId
  };
  await svc.mrfProxy(ctx, {
    method: 'PATCH',
    path: SUBJECT_POLICY,
    permission: 'provider:write',
    body: {
      ...(blocked ? { enabled: true, mode: 'enforce' } : {}),
      config: { rules: blocked ? [...others, rule] : others },
      expectedRevision: Number.isInteger(policy.revision) ? policy.revision : 0
    }
  });
  svc.recordAuditEvent(webId, blocked ? 'moderation_server_block' : 'moderation_server_unblock', {
    caseId: entry.id,
    host
  });

  const settled = blocked
    ? svc._moderationCases.filter(
        ({ subject, status }) => subject.kind === 'server' && subject.host === host && status === 'open'
      )
    : [entry];
  for (const { id: caseId } of settled) {
    await setCaseStatus(svc, ctx, caseId, blocked ? 'resolved' : 'open', webId);
  }
  return { case: svc._moderationCases.find(({ id: caseId }) => caseId === entry.id) ?? entry, settled: settled.length };
}

// ---------------------------------------------------------------------------------------------------------------------
// How many cases are kept
// ---------------------------------------------------------------------------------------------------------------------

export const MAX_OPEN_CASES = 10_000;

/**
 * The newest cases first: every open one, and the newest `maxClosed` that are closed. Past MAX_OPEN_CASES the oldest
 * reports from other servers go before any made here, so that a flood from elsewhere can't push out our people's own.
 */
export function keptCases<C extends { status?: string; source?: string }>(newestFirst: C[], maxClosed: number): C[] {
  const open = newestFirst.filter(entry => entry.status === 'open');
  let dropped = new Set<C>();
  if (open.length > MAX_OPEN_CASES) {
    const fromHere = open.filter(entry => entry.source !== 'activitypub-flag');
    const fromElsewhere = open.filter(entry => entry.source === 'activitypub-flag');
    dropped = new Set([...fromHere, ...fromElsewhere].slice(MAX_OPEN_CASES));
  }
  let closed = 0;
  return newestFirst.filter(entry => (entry.status === 'open' ? !dropped.has(entry) : (closed += 1) <= maxClosed));
}

// ---------------------------------------------------------------------------------------------------------------------
// Every few minutes: tell the moderators, and try again what could not be passed on
// ---------------------------------------------------------------------------------------------------------------------

const RETRIES_PER_SWEEP = 20;
/** Skipped for a reason that passes by itself. */
const PASSING_REASONS = new Set(['reporter_session_unavailable', 'moderation_service_resolution_failed']);

/** Whether another try is due: after ten minutes, then each time the report is half as old again, for three days. */
export function retryDue(entry: ReportCase, now: number): 'publish' | 'forward' | null {
  if (entry.source !== 'local-user-report' || !entry.requestedForwarding?.remote || entry.status !== 'open')
    return null;
  if (entry.subject.authoritativeProtocol !== 'ap' && entry.subject.authoritativeProtocol !== 'at') return null;
  const age = now - Date.parse(entry.receivedAt);
  if (!(age < RETRY_FOR_MS)) return null;
  const waited = (last: unknown) => now - (Date.parse(String(last ?? '')) || 0) >= Math.max(RETRY_FIRST_MS, age / 3);

  const forwarding = forwardingOf(entry);
  if (!forwarding) {
    const { status, lastError, lastAttemptAt } = entry.canonicalEvent ?? {};
    if (lastError === 'not_configured' || !waited(lastAttemptAt ?? entry.receivedAt)) return null;
    // Handed over but never heard of again; or, when still pending, the Pod stopped before it could hand it over.
    const lost =
      status !== 'published' || now - Date.parse(String(lastAttemptAt ?? entry.receivedAt)) >= STUCK_AFTER_MS;
    return lost ? 'publish' : null;
  }
  const code = Number(forwarding.lastStatusCode) || 0;
  // A server that answered "no" is not asked again; one that did not answer, or was busy, is.
  const mayPass = code === 0 || code >= 500 || [408, 425, 429].includes(code);
  const again =
    (forwarding.status === 'failed' && mayPass) ||
    (['pending', 'queued'].includes(String(forwarding.status)) &&
      now - (Date.parse(String(forwarding.lastAttemptAt ?? '')) || 0) >= STUCK_AFTER_MS) ||
    (forwarding.status === 'skipped' && PASSING_REASONS.has(String(forwarding.skippedReason)));
  return again && waited(forwarding.lastAttemptAt) ? 'forward' : null;
}

export async function retryReports(service: ReportsService, now = Date.now()): Promise<number> {
  const due = service._moderationCases
    .map(entry => ({ id: entry.id, what: retryDue(entry, now) }))
    .filter(({ what }) => what)
    .slice(0, RETRIES_PER_SWEEP);
  for (const { id, what } of due) {
    await service.enqueueModerationCaseOperation(id, async () => {
      const entry = service._moderationCases.find(item => item.id === id);
      if (!entry || retryDue(entry, now) !== what) return;
      const at = new Date().toISOString();
      if (what === 'publish') {
        const result = await service.publishCanonicalModerationReport(entry);
        await service.patchStoredModerationCase(id, {
          canonicalEvent: result.ok
            ? {
                status: 'published',
                canonicalIntentId: result.canonicalIntentId,
                lastAttemptAt: at,
                publishedAt: at,
                lastError: undefined
              }
            : { status: 'failed', lastAttemptAt: at, lastError: result.error }
        });
        return;
      }
      if (!service.settings.mrfAdminBaseUrl || !service.settings.mrfAdminToken) return;
      try {
        const response = await fetch(
          `${service.settings.mrfAdminBaseUrl}/internal/admin/moderation/cases/${encodeURIComponent(id)}/forwarding/retry`,
          {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${service.settings.mrfAdminToken}`,
              'Content-Type': 'application/json',
              'X-Request-Id': `report-retry:${id}:${now}`,
              'X-Provider-Permissions': 'provider:write'
            },
            body: '{}',
            // The sidecar asks the other server while this waits.
            signal: AbortSignal.timeout(Math.max(60_000, service.settings.mrfTimeoutMs))
          }
        );
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
      } catch (error) {
        service.logger.warn('[ModerationReport] Could not ask for a report to be passed on again', {
          caseId: id,
          error: (error as Error).message
        });
      }
    });
  }
  return due.length;
}

/** The moderators to mail: MODERATION_ALERT_ACCOUNTS (WebIDs, comma-separated), else the provider's own actors. */
function moderatorWebIds(service: ReportsService): string[] {
  const named = (process.env.MODERATION_ALERT_ACCOUNTS || '')
    .split(',')
    .map(value => value.trim())
    .filter(Boolean);
  const origin = ownOrigin();
  const all = named.length ? named : [...service.providerActors];
  return [
    ...new Set(
      all.flatMap(value => {
        if (httpUrlOf(value)) return [value];
        return origin && /^[a-z0-9._-]+$/i.test(value) && !value.includes('.') ? [`${origin}/${value}`] : [];
      })
    )
  ];
}

/**
 * One mail to each moderator about the reports made here since the last one, so that a report is looked at in time.
 * A report counts as told once one moderator's mail went out; if none could, it is tried again next time.
 */
export async function tellModerators(service: ReportsService, ctx: Pick<Ctx, 'call'>): Promise<number> {
  const waiting = service._moderationCases.filter(
    entry => entry.source === 'local-user-report' && entry.status === 'open' && !entry.moderatorsToldAt
  );
  if (waiting.length === 0) return 0;
  const urgent = waiting.some(entry => ['child-safety', 'self-harm', 'violence'].includes(categoryOfCase(entry)));
  let told = 0;
  const moderators = moderatorWebIds(service);
  if (moderators.length === 0) {
    service.logger.warn('[ModerationReport] Reports are waiting and there is no moderator to mail', {
      waiting: waiting.length
    });
  }
  for (const webId of moderators) {
    try {
      await ctx.call('mail-notifications.notify', {
        template: reportsWaitingMail(waiting.length, urgent),
        recipientUri: webId,
        activity: { actor: webId, type: 'apods:ModerationReports', id: `urn:activitypods:reports:${waiting[0]!.id}` }
      });
      told += 1;
    } catch (error) {
      service.logger.warn('[ModerationReport] Could not mail a moderator about new reports', {
        moderator: webId,
        error: (error as Error).message
      });
    }
  }
  if (told === 0) return 0;
  const at = new Date().toISOString();
  for (const { id } of waiting) await service.patchStoredModerationCase(id, { moderatorsToldAt: at });
  return waiting.length;
}
