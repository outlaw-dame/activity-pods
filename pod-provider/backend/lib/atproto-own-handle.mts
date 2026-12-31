/**
 * Handles on a domain of the person's own.
 *
 * A handle is a name that anyone can write down, so it counts only once the domain itself names the account's DID:
 * with a DNS TXT record at `_atproto.<handle>`, or with a file at `https://<handle>/.well-known/atproto-did`
 * (https://atproto.com/specs/handle). The DID stays the same when an account moves here, so a domain that worked
 * before the move goes on working without a change.
 */
import dns from 'node:dns';
import fetch from 'node-fetch';
import type { RequestInit } from 'node-fetch';
import { guardedAgent } from '../utils/oauth-http.mts';

const TIMEOUT_MS = 10_000;
const HANDLE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
/** DNS names have 253 characters at most, and `_atproto.` has to fit in front. */
const MAX_LENGTH = 244;
const DID = /^did:(?:plc:[a-z2-7]{24}|web:[a-zA-Z0-9.%-]{1,253})$/;
/** Names that no public DNS serves. */
const RESERVED_TLDS = new Set(['test', 'localhost', 'local', 'invalid', 'example', 'internal', 'alt', 'arpa', 'onion']);
/** DNS says so when there is no such record; anything else means that it could not be asked. */
const NO_RECORD = new Set(['ENODATA', 'ENOTFOUND']);

export type HandleProblem =
  /** Not a domain name that can be a handle. */
  | 'invalid'
  /** The domain names no account. */
  | 'not-found'
  /** The domain names another account. */
  | 'another-account'
  /** The DNS has more than one record, for different accounts. */
  | 'several-records'
  /** The domain could not be asked right now. */
  | 'unreachable';

export interface HandleLookup {
  did: string | null;
  problem: Extract<HandleProblem, 'not-found' | 'several-records' | 'unreachable'> | null;
}

/** As people type it: "@Alice.com " is alice.com. */
export const tidyOwnHandle = (value: unknown): string =>
  typeof value === 'string'
    ? value
        .trim()
        .toLowerCase()
        .replace(/^@/, '')
        .replace(/^https?:\/\//, '')
        .replace(/[/.]+$/, '')
    : '';

export const isPublicHandle = (handle: string): boolean =>
  handle.length <= MAX_LENGTH && HANDLE.test(handle) && !RESERVED_TLDS.has(handle.slice(handle.lastIndexOf('.') + 1));

/** The DID a handle names today. DNS goes first, as the specification prefers it. */
export async function lookUpHandle(handle: string): Promise<HandleLookup> {
  let unreachable = false;
  const records = await dns.promises.resolveTxt(`_atproto.${handle}`).catch((error: { code?: string }) => {
    if (!NO_RECORD.has(error?.code ?? '')) unreachable = true;
    return [] as string[][];
  });
  const named = new Set(
    records
      .map(parts => parts.join('').trim())
      .filter(value => value.startsWith('did='))
      .map(value => value.slice(4).trim())
      .filter(value => DID.test(value))
  );
  if (named.size > 1) return { did: null, problem: 'several-records' };
  const [fromDns] = named;
  if (fromDns) return { did: fromDns, problem: null };

  try {
    const response = await fetch(`https://${handle}/.well-known/atproto-did`, {
      size: 2048,
      redirect: 'error',
      agent: guardedAgent,
      signal: AbortSignal.timeout(TIMEOUT_MS) as RequestInit['signal']
    });
    const text = (await response.text()).trim();
    if (response.ok && DID.test(text)) return { did: text, problem: null };
  } catch {
    // No web site there, or not one that answers: for a domain that uses DNS this is the ordinary case.
  }
  return { did: null, problem: unreachable ? 'unreachable' : 'not-found' };
}

/** Null when the domain names this DID; otherwise why the handle can't be used. */
export async function ownHandleProblem(handle: string, did: string): Promise<HandleProblem | null> {
  if (!isPublicHandle(handle)) return 'invalid';
  const found = await lookUpHandle(handle);
  if (found.did === null) return found.problem;
  return found.did === did ? null : 'another-account';
}
