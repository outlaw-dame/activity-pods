/**
 * App passwords: separate passwords, one per app, for ATProto apps that sign in with a password
 * (com.atproto.server.createSession) rather than OAuth. A session started with one gets the restricted
 * ATProto scope (no account management, no direct messages), and removing one signs out its sessions.
 *
 * - Format as on Bluesky: four groups of four lowercase base32 letters (xxxx-xxxx-xxxx-xxxx, 80 random bits).
 *   Shown once; only its SHA-256 is kept. A slow hash adds nothing for 80 random bits, and a fast one lets the
 *   sign-in check compare every stored app password in constant time.
 * - Kept in the provider's settings dataset beside passkeys (services/app-passwords-api.service.mts), one
 *   resource per app password, removed with the account and on an emailed password reset. Not on the account
 *   record: in production the generic auth.account.update is closed (middlewares/account-enrollment.mts).
 */
import crypto from 'node:crypto';
import moleculer from 'moleculer';

const { MoleculerError } = moleculer.Errors;

export const APP_PASSWORD_PATTERN = /^[a-z2-7]{4}-[a-z2-7]{4}-[a-z2-7]{4}-[a-z2-7]{4}$/;
export const MAX_APP_PASSWORDS = 25;
export const APP_PASSWORD_NAME_MAX = 64;
const BASE32 = 'abcdefghijklmnopqrstuvwxyz234567';
const ID_PATTERN = /^[0-9a-f]{32}$/;
const DIGEST_PATTERN = /^[0-9a-f]{64}$/;

export interface AppPasswordRecord {
  id: string;
  name: string;
  digest: string;
  createdAt: string;
}

export function generateAppPassword(): string {
  const bytes = crypto.randomBytes(16);
  let out = '';
  for (let i = 0; i < 16; i++) {
    // 256 is a multiple of 32, so taking the low 5 bits keeps every letter equally likely.
    out += BASE32[bytes[i]! & 31];
    if (i % 4 === 3 && i < 15) out += '-';
  }
  return out;
}

export function digestAppPassword(password: string): string {
  return crypto.createHash('sha256').update(password, 'utf8').digest('hex');
}

/** The ATProto session credential label for an app password, as the sidecar keeps it. */
export function appPasswordCredential(id: string): string {
  return `app:${id}`;
}

/** A stored record, or null when anything about it is malformed (dropped rather than trusted). */
export function toAppPasswordRecord(entry: Partial<Record<keyof AppPasswordRecord, unknown>> | null | undefined): AppPasswordRecord | null {
  if (!entry) return null;
  const { id, name, digest, createdAt } = entry;
  if (
    typeof id !== 'string' || !ID_PATTERN.test(id) ||
    typeof name !== 'string' || name.length === 0 || name.length > APP_PASSWORD_NAME_MAX ||
    typeof digest !== 'string' || !DIGEST_PATTERN.test(digest) ||
    typeof createdAt !== 'string'
  ) {
    return null;
  }
  return { id, name, digest, createdAt };
}

export function isAppPasswordId(value: unknown): value is string {
  return typeof value === 'string' && ID_PATTERN.test(value);
}

/** The app password this one matches, checked against every stored one so timing says nothing. */
export function matchAppPassword(records: AppPasswordRecord[], password: string): AppPasswordRecord | null {
  if (!APP_PASSWORD_PATTERN.test(password)) return null;
  const presented = Buffer.from(digestAppPassword(password), 'hex');
  let found: AppPasswordRecord | null = null;
  for (const record of records) {
    if (crypto.timingSafeEqual(presented, Buffer.from(record.digest, 'hex')) && !found) found = record;
  }
  return found;
}

export function normalizeAppPasswordName(value: unknown): string {
  const name = typeof value === 'string' ? value.normalize('NFC').replace(/\s+/g, ' ').trim() : '';
  if (!name || name.length > APP_PASSWORD_NAME_MAX || /\p{Cc}/u.test(name)) {
    throw new MoleculerError(`Give the app password a name of 1 to ${APP_PASSWORD_NAME_MAX} characters`, 400,
      'APP_PASSWORD_INVALID_NAME');
  }
  return name;
}

export function newAppPasswordRecord(name: string, nowMs: number): { record: AppPasswordRecord; password: string } {
  const password = generateAppPassword();
  return {
    password,
    record: {
      id: crypto.randomBytes(16).toString('hex'),
      name,
      digest: digestAppPassword(password),
      createdAt: new Date(nowMs).toISOString()
    }
  };
}
