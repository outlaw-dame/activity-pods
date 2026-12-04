'use strict';

// Shared helpers for ATProto block enforcement at the Pod (see services/atproto-block-enforcement.service.js).
//
// ATProto blocks are app.bsky.graph.block records in the blocker's own repo. The fedify-sidecar keeps the
// ATProto side (records in our users' repos, blocks of our users seen on the network) and answers "does the
// owner block this DID, or does this DID block the owner"; the Pod applies the answer to ATProto interactions
// that reach a Pod (mutual, as on Bluesky) and keeps the Settings "blocks" list in step with the owner's repo.
//
// On by default. POD_BLOCK_ENFORCEMENT=false (the same switch as ActivityPub block enforcement) turns off the
// inbound drop, the records written for Settings entries and the linking of identities; the Settings list
// still follows the repo.
const { errorMessage, isEnabled } = require('./block-enforcement');

const SERVICE = 'atproto.block-enforcement';
const INVALIDATE_EVENT = 'atproto.block-enforcement.invalidate';
const ATPROTO_SUBJECT_PROTOCOLS = new Set(['atproto', 'at']);
const AP_SUBJECT_PROTOCOLS = new Set(['ap', 'activitypub']);
const DID_RE = /^did:[a-z]+:[a-zA-Z0-9._:%-]*[a-zA-Z0-9._-]$/u;
// A Settings "blocks" entry whose subject is a Bluesky moderation list (a block list subscription,
// app.bsky.graph.listblock) rather than one account. Its own protocol value, so no code that reads ATProto
// account entries ever takes a list URI for the DID of its owner.
const ATPROTO_LIST_PROTOCOL = 'atproto-list';
const LIST_URI_RE =
  /^at:\/\/(did:[a-z]+:[a-zA-Z0-9._:%-]*[a-zA-Z0-9._-])\/app\.bsky\.graph\.list\/([A-Za-z0-9._:~-]{1,512})$/u;

function protocolFamily(subjectProtocol) {
  const protocol = String(subjectProtocol || '')
    .trim()
    .toLowerCase();
  if (ATPROTO_SUBJECT_PROTOCOLS.has(protocol)) return 'atproto';
  if (AP_SUBJECT_PROTOCOLS.has(protocol)) return 'ap';
  return null;
}

function isAtprotoProtocol(subjectProtocol) {
  return protocolFamily(subjectProtocol) === 'atproto';
}

function isAtprotoListProtocol(subjectProtocol) {
  return (
    String(subjectProtocol || '')
      .trim()
      .toLowerCase() === ATPROTO_LIST_PROTOCOL
  );
}

/** An at:// list URI with a DID authority (as the sidecar returns it), or null. */
function listUriOf(value) {
  const uri = typeof value === 'string' ? value.trim() : '';
  return LIST_URI_RE.test(uri) ? uri : null;
}

function isDid(value) {
  return typeof value === 'string' && value.length <= 2048 && DID_RE.test(value);
}

/** A DID or handle as typed in Settings, without an at:// scheme or a leading @. */
function normalizeAtSubject(value) {
  let subject = String(value || '').trim();
  if (subject.toLowerCase().startsWith('at://')) subject = subject.slice(5).split('/')[0] || '';
  if (subject.startsWith('@')) subject = subject.slice(1);
  return isDid(subject) ? subject : subject.toLowerCase();
}

/** The DID of an ATProto actor reference ({ did }) as sent by the sidecar, or null. */
function didOfActorRef(actorRef) {
  const did = actorRef && typeof actorRef === 'object' && typeof actorRef.did === 'string' ? actorRef.did.trim() : '';
  return isDid(did) ? did : null;
}

/** The DID a Settings entry names: subjectDid when known, else the subject itself when it is a DID. */
function entryDid(entry) {
  if (!entry || !isAtprotoProtocol(entry.subjectProtocol)) return null;
  if (isDid(entry.subjectDid)) return entry.subjectDid;
  const subject = normalizeAtSubject(entry.subjectCanonicalId);
  return isDid(subject) ? subject : null;
}

/**
 * Split local recipients into those that get an ATProto interaction from `did` and those in a block
 * relationship with it (either direction). Never throws: when the check cannot run, every recipient gets it
 * (fail open, nothing is lost) and a warning is logged.
 */
async function splitAtprotoRecipients(caller, logger, { did, recipients }) {
  const list = Array.isArray(recipients) ? recipients.filter(Boolean) : [];
  if (!isEnabled() || list.length === 0 || !isDid(did)) return { allowed: list, blocked: [] };
  try {
    const result = await caller.call(
      `${SERVICE}.filterRecipients`,
      { did, recipients: list },
      { meta: { webId: 'system', dataset: undefined } }
    );
    const blocked = new Set(Array.isArray(result?.blocked) ? result.blocked : []);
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

module.exports = {
  ATPROTO_LIST_PROTOCOL,
  SERVICE,
  INVALIDATE_EVENT,
  didOfActorRef,
  entryDid,
  isAtprotoListProtocol,
  isAtprotoProtocol,
  isDid,
  listUriOf,
  normalizeAtSubject,
  protocolFamily,
  splitAtprotoRecipients
};
