// Shared helpers for ATProto block enforcement at the Pod (see services/atproto-block-enforcement.service.mts).
//
// ATProto blocks are app.bsky.graph.block records in the blocker's own repo. The fedify-sidecar keeps the
// ATProto side (records in our users' repos, blocks of our users seen on the network) and answers "does the
// owner block this DID, or does this DID block the owner"; the Pod applies the answer to ATProto interactions
// that reach a Pod (mutual, as on Bluesky) and keeps the Settings "blocks" list in step with the owner's repo.
//
// On by default. POD_BLOCK_ENFORCEMENT=false (the same switch as ActivityPub block enforcement) turns off the
// inbound drop, the records written for Settings entries and the linking of identities; the Settings list
// still follows the repo.
import { canonicalDid, errorMessage, isEnabled } from './block-enforcement.mts';
import type { Caller, Split } from './block-enforcement.mts';

/** A Settings "blocks" or "mutes" entry, as far as these helpers read it. */
export interface SubjectEntry {
  subjectProtocol?: unknown;
  subjectDid?: unknown;
  subjectCanonicalId?: unknown;
}

export const SERVICE = 'atproto.block-enforcement';
export const INVALIDATE_EVENT = 'atproto.block-enforcement.invalidate';
const ATPROTO_SUBJECT_PROTOCOLS: ReadonlySet<string> = new Set(['atproto', 'at']);
const AP_SUBJECT_PROTOCOLS: ReadonlySet<string> = new Set(['ap', 'activitypub']);
const DID_RE = /^did:[a-z]+:[a-zA-Z0-9._:%-]*[a-zA-Z0-9._-]$/u;
// A Settings "blocks" entry whose subject is a Bluesky moderation list (a block list subscription,
// app.bsky.graph.listblock) rather than one account. Its own protocol value, so no code that reads ATProto
// account entries ever takes a list URI for the DID of its owner.
export const ATPROTO_LIST_PROTOCOL = 'atproto-list';
const LIST_URI_RE =
  /^at:\/\/(did:[a-z]+:[a-zA-Z0-9._:%-]*[a-zA-Z0-9._-])\/app\.bsky\.graph\.list\/([A-Za-z0-9._:~-]{1,512})$/u;

export function protocolFamily(subjectProtocol: unknown): 'atproto' | 'ap' | null {
  const protocol = String(subjectProtocol || '')
    .trim()
    .toLowerCase();
  if (ATPROTO_SUBJECT_PROTOCOLS.has(protocol)) return 'atproto';
  if (AP_SUBJECT_PROTOCOLS.has(protocol)) return 'ap';
  return null;
}

export function isAtprotoProtocol(subjectProtocol: unknown): boolean {
  return protocolFamily(subjectProtocol) === 'atproto';
}

export function isAtprotoListProtocol(subjectProtocol: unknown): boolean {
  return (
    String(subjectProtocol || '')
      .trim()
      .toLowerCase() === ATPROTO_LIST_PROTOCOL
  );
}

export function isDid(value: unknown): value is string {
  return typeof value === 'string' && value.length <= 2048 && DID_RE.test(value);
}

/**
 * A DID in the form DIDs are compared and stored in (canonicalDid: did:plc in lower case, a did:web host in lower
 * case and its path as it is), or null when value is not one.
 */
export function didOf(value: unknown): string | null {
  const did = canonicalDid(value);
  return isDid(did) ? did : null;
}

/** An at:// list URI with a DID authority (as the sidecar returns it), its DID canonical, or null. */
export function listUriOf(value: unknown): string | null {
  const match = LIST_URI_RE.exec(typeof value === 'string' ? value.trim() : '');
  const did = match && didOf(match[1]);
  return did ? `at://${did}/app.bsky.graph.list/${match![2]}` : null;
}

/**
 * A DID or handle as typed in Settings, without an at:// scheme or a leading @, in the form it is compared in: a
 * DID canonical (didOf), a handle in lower case (ATProto handles are case-insensitive).
 */
export function normalizeAtSubject(value: unknown): string {
  let subject = String(value || '').trim();
  if (subject.toLowerCase().startsWith('at://')) subject = subject.slice(5).split('/')[0] || '';
  if (subject.startsWith('@')) subject = subject.slice(1);
  return didOf(subject) || subject.toLowerCase();
}

/** The DID of an ATProto actor reference ({ did }) as sent by the sidecar, or null. */
export function didOfActorRef(actorRef: unknown): string | null {
  return actorRef && typeof actorRef === 'object' ? didOf((actorRef as { did?: unknown }).did) : null;
}

/** The DID a Settings entry names: subjectDid when known, else the subject itself when it is a DID. */
export function entryDid(entry: SubjectEntry | null | undefined): string | null {
  if (!entry || !isAtprotoProtocol(entry.subjectProtocol)) return null;
  return didOf(entry.subjectDid) || didOf(normalizeAtSubject(entry.subjectCanonicalId));
}

/**
 * Split local recipients into those that get an ATProto interaction from `did` and those in a block
 * relationship with it (either direction). Never throws: when the check cannot run, every recipient gets it
 * (fail open, nothing is lost) and a warning is logged.
 */
export async function splitAtprotoRecipients(
  caller: Caller,
  logger: { warn(message: string, data?: unknown): void } | null | undefined,
  { did, recipients }: { did: unknown; recipients: unknown }
): Promise<Split> {
  const list: string[] = Array.isArray(recipients) ? recipients.filter(Boolean) : [];
  if (!isEnabled() || list.length === 0 || !isDid(did)) return { allowed: list, blocked: [] };
  try {
    const result = (await caller.call(
      `${SERVICE}.filterRecipients`,
      { did, recipients: list },
      { meta: { webId: 'system', dataset: undefined } }
    )) as { blocked?: unknown } | null | undefined;
    const blocked = new Set<unknown>(Array.isArray(result?.blocked) ? result.blocked : []);
    return { allowed: list.filter(uri => !blocked.has(uri)), blocked: list.filter(uri => blocked.has(uri)) };
  } catch (error) {
    if (logger) {
      logger.warn('[atproto-block-enforcement] block check failed, delivering normally', {
        did,
        error: errorMessage(error)
      });
    }
    return { allowed: list, blocked: [] };
  }
}
