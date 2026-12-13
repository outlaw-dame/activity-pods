/**
 * Linked Data Signatures (RsaSignature2017) for activities a Pod publishes through relays.
 *
 * A relay passes an activity on to servers that never received it from us. With only an HTTP signature (the
 * relay's), those servers cannot tell the activity is ours and fetch it again from its origin. Mastodon, Pleroma,
 * Misskey and Fedify verify an embedded RsaSignature2017 instead, the form Mastodon signs relayed posts with:
 *
 *   options  = { "@context": identity/v1, creator, created }
 *   toSign   = hex(sha256(URDNA2015(options))) + hex(sha256(URDNA2015(document without "signature")))
 *   signature = { type: "RsaSignature2017", creator, created, signatureValue: base64(RSA-SHA256(toSign)) }
 *
 * Contexts are never fetched from wherever an activity points: the loader serves bundled copies of
 * activitystreams, security/v1 and identity/v1, and asks `fallback` only for contexts on an allowlist (the
 * provider's own context list). Anything else makes signing fail, and the caller sends the activity unsigned.
 */

import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
// jsonld is CommonJS; @semapps/jsonld depends on the same copy.
const jsonld = require('jsonld');

export const IDENTITY_V1 = 'https://w3id.org/identity/v1';
export const SECURITY_V1 = 'https://w3id.org/security/v1';
export const ACTIVITYSTREAMS = 'https://www.w3.org/ns/activitystreams';

/** Activities larger than this are not signed (canonicalisation cost grows with the graph). */
export const MAX_SIGNABLE_BYTES = 256 * 1024;

const CONFIG_DIR = path.resolve(import.meta.dirname, '../config');

function readContext(file: string): unknown {
  return JSON.parse(fs.readFileSync(path.join(CONFIG_DIR, file), 'utf8'));
}

let bundled: Map<string, unknown> | null = null;
function bundledContexts(): Map<string, unknown> {
  if (!bundled) {
    bundled = new Map<string, unknown>([
      [ACTIVITYSTREAMS, readContext('context-as.json')],
      [SECURITY_V1, readContext('context-security-v1.json')],
      [IDENTITY_V1, readContext('context-identity-v1.json')]
    ]);
  }
  return bundled;
}

/** Same URL with or without a trailing ".jsonld"/"#", as contexts are commonly written. */
function contextKey(url: string): string {
  return url.replace(/#$/u, '').replace(/\.jsonld$/u, '');
}

export type LdSignatureErrorCode = 'UNSUPPORTED_CONTEXT' | 'TOO_LARGE' | 'INVALID_DOCUMENT' | 'CANONICALIZATION_FAILED';

export class LdSignatureError extends Error {
  readonly code: LdSignatureErrorCode;

  constructor(code: LdSignatureErrorCode, message: string) {
    super(message);
    this.code = code;
    this.name = 'LdSignatureError';
  }
}

export interface ContextLoaderOptions {
  /** Context URLs (besides the bundled ones) that may be loaded through `fallback`. */
  allowed?: Iterable<string>;
  /** Loads an allowed context, e.g. SemApps' cached document loader. */
  fallback?: (url: string) => Promise<unknown>;
}

export type DocumentLoader = (url: string) => Promise<{ contextUrl: null; documentUrl: string; document: unknown }>;

export function createContextLoader(options: ContextLoaderOptions = {}): DocumentLoader {
  const allowed = new Set([...(options.allowed ?? [])].map(contextKey));
  const contexts = bundledContexts();
  return async (url: string) => {
    const known = contexts.get(url) ?? contexts.get(contextKey(url));
    if (known) return { contextUrl: null, documentUrl: url, document: known };
    if (options.fallback && allowed.has(contextKey(url))) {
      const document = await options.fallback(url);
      if (document && typeof document === 'object') return { contextUrl: null, documentUrl: url, document };
    }
    throw new LdSignatureError('UNSUPPORTED_CONTEXT', `context ${url} is not one the signer may load`);
  };
}

async function canonicalHash(input: Record<string, unknown>, documentLoader: DocumentLoader): Promise<string> {
  let nquads: string;
  try {
    // safe: false matches Mastodon and Fedify, which drop undefined terms rather than refuse the document.
    nquads = await jsonld.canonize(input, {
      algorithm: 'URDNA2015',
      format: 'application/n-quads',
      documentLoader,
      safe: false
    });
  } catch (error) {
    if (error instanceof LdSignatureError) throw error;
    const cause = (error as { details?: { cause?: unknown } })?.details?.cause;
    if (cause instanceof LdSignatureError) throw cause;
    throw new LdSignatureError(
      'CANONICALIZATION_FAILED',
      `JSON-LD canonicalisation failed: ${error instanceof Error ? error.message : String(error)}`
    );
  }
  return crypto.createHash('sha256').update(nquads, 'utf8').digest('hex');
}

function withoutSignature(document: Record<string, unknown>): Record<string, unknown> {
  const rest = { ...document };
  delete rest.signature;
  return rest;
}

function assertSignable(document: unknown): asserts document is Record<string, unknown> {
  if (!document || typeof document !== 'object' || Array.isArray(document)) {
    throw new LdSignatureError('INVALID_DOCUMENT', 'the document is not a JSON object');
  }
  if (!('@context' in document)) {
    throw new LdSignatureError('INVALID_DOCUMENT', 'the document has no @context');
  }
  if (Buffer.byteLength(JSON.stringify(document), 'utf8') > MAX_SIGNABLE_BYTES) {
    throw new LdSignatureError('TOO_LARGE', `the document is over ${MAX_SIGNABLE_BYTES} bytes`);
  }
}

/** Mastodon writes `created` as an ISO 8601 time without fractional seconds. */
function createdNow(now: Date): string {
  return now.toISOString().replace(/\.\d{3}Z$/u, 'Z');
}

async function toBeSigned(
  document: Record<string, unknown>,
  creator: string,
  created: string,
  documentLoader: DocumentLoader
): Promise<string> {
  const optionsHash = await canonicalHash({ '@context': IDENTITY_V1, creator, created }, documentLoader);
  const documentHash = await canonicalHash(withoutSignature(document), documentLoader);
  return optionsHash + documentHash;
}

export interface CreateSignatureOptions {
  keyId: string;
  privateKeyPem: string;
  documentLoader: DocumentLoader;
  now?: Date;
}

/** Returns a copy of `document` carrying an RsaSignature2017 made with `privateKeyPem`. */
export async function signRsaSignature2017(
  document: unknown,
  options: CreateSignatureOptions
): Promise<Record<string, unknown>> {
  assertSignable(document);
  const created = createdNow(options.now ?? new Date());
  const data = await toBeSigned(document, options.keyId, created, options.documentLoader);
  const signatureValue = crypto.sign('sha256', Buffer.from(data, 'utf8'), options.privateKeyPem).toString('base64');
  return {
    ...withoutSignature(document),
    signature: { type: 'RsaSignature2017', creator: options.keyId, created, signatureValue }
  };
}

/** True when `document`'s RsaSignature2017 verifies with `publicKeyPem`. Used by tests and diagnostics. */
export async function verifyRsaSignature2017(
  document: unknown,
  publicKeyPem: string,
  documentLoader: DocumentLoader
): Promise<boolean> {
  if (!document || typeof document !== 'object' || Array.isArray(document)) return false;
  const signature = (document as Record<string, unknown>).signature as Record<string, unknown> | undefined;
  if (!signature || signature.type !== 'RsaSignature2017') return false;
  const { creator, created, signatureValue } = signature;
  if (typeof creator !== 'string' || typeof created !== 'string' || typeof signatureValue !== 'string') return false;
  const data = await toBeSigned(document as Record<string, unknown>, creator, created, documentLoader);
  return crypto.verify('sha256', Buffer.from(data, 'utf8'), publicKeyPem, Buffer.from(signatureValue, 'base64'));
}

const PUBLIC_IRIS = new Set([
  'https://www.w3.org/ns/activitystreams#Public',
  'as:Public',
  'Public'
]);
const LD_SIGNABLE_TYPES = new Set(['Create', 'Update', 'Delete', 'Announce']);

function listOf(value: unknown): unknown[] {
  if (value === undefined || value === null) return [];
  return Array.isArray(value) ? value : [value];
}

function iriOf(value: unknown): string | null {
  if (typeof value === 'string') return value;
  if (value && typeof value === 'object') {
    const id = (value as Record<string, unknown>).id ?? (value as Record<string, unknown>)['@id'];
    return typeof id === 'string' ? id : null;
  }
  return null;
}

/**
 * Why `activity` may not be LD-signed for a relay, or null when it may. Only public Create, Update, Delete and
 * Announce activities are: a relay passes on nothing else, and a signature must never vouch for a private one.
 */
export function ldSignableRefusalReason(activity: unknown): string | null {
  if (!activity || typeof activity !== 'object' || Array.isArray(activity)) return 'the activity is not a JSON object';
  const record = activity as Record<string, unknown>;
  const types = listOf(record.type ?? record['@type']).filter((t): t is string => typeof t === 'string');
  if (!types.some(type => LD_SIGNABLE_TYPES.has(type.replace(/^as:/u, '').replace(ACTIVITYSTREAMS + '#', '')))) {
    return 'only Create, Update, Delete and Announce activities are signed';
  }
  if ('signature' in record) return 'the activity already carries a signature';
  const audience = [...listOf(record.to), ...listOf(record.cc)].map(iriOf);
  if (!audience.some(iri => iri !== null && PUBLIC_IRIS.has(iri))) return 'only public activities are signed';
  return null;
}

/** On by default; APDM_RELAY_LD_SIGNATURES=false turns it off. */
export function isLdSigningEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return String(env.APDM_RELAY_LD_SIGNATURES ?? 'true').trim().toLowerCase() !== 'false';
}
