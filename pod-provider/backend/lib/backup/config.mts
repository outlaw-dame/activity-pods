/**
 * The backup's configuration, read from the environment. The backup is off until a target exists: every required
 * variable must be set, and each value must be well formed. When it is off, `reason` says why in one line.
 *
 * Only age public keys (recipients) are accepted. A private key (AGE-SECRET-KEY-...) is refused outright: the server
 * never holds the key that decrypts its backups.
 */
import path from 'node:path';
import { parseCron } from './schedule.mts';
import type { CronSchedule } from './schedule.mts';

export interface S3TargetConfig {
  endpoint: string;
  region: string;
  bucket: string;
  accessKeyId: string;
  secretAccessKey: string;
  forcePathStyle: boolean;
  /**
   * When the SDK adds integrity checksums: `when_supported` (the SDK's default) or `when_required`, for gateways
   * that refuse the newer checksum headers.
   */
  checksums: 'when_supported' | 'when_required';
  /**
   * Send `If-None-Match: *` so the service refuses to overwrite an existing key (BACKUP_S3_CONDITIONAL_PUT=true). Off by
   * default: Storj's gateway does not support conditional writes.
   */
  conditionalPut: boolean;
}

export interface BackupConfig {
  s3: S3TargetConfig;
  /** Key prefix of every object, without a trailing slash. */
  prefix: string;
  /** age recipients (public keys), all X25519 (`age1...`) or all post-quantum hybrid (`age1pq1...`). */
  recipients: string[];
  /** Days each object is locked in COMPLIANCE mode, per run class; null sends no lock. */
  objectLockDays: { daily: number | null; weekly: number | null };
  /** Days after which each object asks the service to delete it, per run class; null asks nothing. */
  objectExpiryDays: { daily: number | null; weekly: number | null };
  schedule: CronSchedule;
  /** Day of the week (0 = Sunday) whose scheduled run uploads everything. */
  fullWeekday: number;
  concurrency: number;
  /** Extra attempts per item after the first. */
  retries: number;
  retryDelayMs: number;
  /** A run still going after this long is aborted and reported failed (BACKUP_RUN_TIMEOUT_MINUTES, default 6 h). */
  runTimeoutMs: number;
  triplestore: { url: string; user: string; password: string };
  /** ATProto repository directory of the shard this process owns, or null when it owns none. */
  atprotoRepoDir: string | null;
  jwtDir: string | null;
  uploadsDir: string | null;
  stateFile: string;
  tempRoot: string;
}

export type BackupConfigResult = { enabled: true; config: BackupConfig } | { enabled: false; reason: string };

/** What the backend already knows and passes in, so this module reads no other configuration. */
export interface BackupConfigDefaults {
  triplestore: { url?: string | null; user?: string | null; password?: string | null };
  atprotoRepoDir?: string | null;
  jwtDir?: string | null;
  uploadsDir?: string | null;
  tempRoot: string;
}

export const REQUIRED_ENV = [
  'BACKUP_S3_ENDPOINT',
  'BACKUP_S3_REGION',
  'BACKUP_S3_BUCKET',
  'BACKUP_S3_ACCESS_KEY_ID',
  'BACKUP_S3_SECRET_ACCESS_KEY',
  'BACKUP_AGE_RECIPIENTS'
] as const;

export const DEFAULT_CRON = '30 3 * * *';
export const DEFAULT_RUN_TIMEOUT_MINUTES = 360;
/**
 * A daily manifest points to a weekly copy at most this many days older than itself (one missed weekly run is
 * tolerated), so weekly objects must be kept and locked at least this much longer than daily ones.
 */
export const REUSE_MAX_AGE_DAYS = 14;

/**
 * Settings that BACKUP_S3_PROVIDER fills in when they are left empty. Storj's S3 gateway takes any region name and
 * path-style addresses (https://storj.dev/dcs/api/s3/s3-compatibility).
 */
export const PROVIDER_PRESETS: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  storj: {
    BACKUP_S3_ENDPOINT: 'https://gateway.storjshare.io',
    BACKUP_S3_REGION: 'us1',
    BACKUP_S3_FORCE_PATH_STYLE: 'true',
    // Storj has no bucket lifecycle rules: each object carries its own expiry instead.
    BACKUP_OBJECT_EXPIRE_DAYS: '30',
    BACKUP_OBJECT_EXPIRE_WEEKLY_DAYS: '84',
    // Storj's gateway may refuse the checksum headers newer AWS SDKs send by default.
    BACKUP_S3_CHECKSUMS: 'when_required',
    // Storj's gateway does not support conditional writes (If-None-Match).
    BACKUP_S3_CONDITIONAL_PUT: 'false'
  }
};

/** The environment with BACKUP_S3_PROVIDER's preset filled in where a setting is empty; throws on an unknown name. */
function withProviderPreset(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const provider = (env.BACKUP_S3_PROVIDER ?? '').trim().toLowerCase();
  if (!provider) return env;
  const preset = PROVIDER_PRESETS[provider];
  if (!preset)
    throw new Error(`BACKUP_S3_PROVIDER "${provider}" is not one of: ${Object.keys(PROVIDER_PRESETS).join(', ')}`);
  const merged: NodeJS.ProcessEnv = { ...env };
  for (const [name, fallback] of Object.entries(preset)) {
    if (!(merged[name] ?? '').trim()) merged[name] = fallback;
  }
  return merged;
}

const X25519_RECIPIENT = /^age1[02-9ac-hj-np-z]{58}$/;
const PQ_RECIPIENT = /^age1pq1[02-9ac-hj-np-z]{100,}$/;

const value = (env: NodeJS.ProcessEnv, name: string): string => (env[name] ?? '').trim();

function positiveInteger(text: string, name: string, fallback: number, min = 1): number {
  if (!text) return fallback;
  const parsed = Number(text);
  if (!Number.isInteger(parsed) || parsed < min) throw new Error(`${name} must be an integer of at least ${min}`);
  return parsed;
}

/** The recipients in BACKUP_AGE_RECIPIENTS; throws on a private key, a malformed key or a mix of key types. */
export function parseRecipients(text: string): string[] {
  const recipients = text
    .split(/[\s,]+/)
    .map(r => r.trim())
    .filter(Boolean);
  if (recipients.some(r => r.toUpperCase().startsWith('AGE-SECRET-KEY'))) {
    throw new Error(
      'BACKUP_AGE_RECIPIENTS holds an age private key; give only public keys (age1...) and keep the private key off the server'
    );
  }
  if (recipients.length === 0) throw new Error('BACKUP_AGE_RECIPIENTS names no recipient');
  recipients.forEach((r, i) => {
    // The value is not echoed: a malformed entry may be a secret pasted in the wrong place.
    if (!X25519_RECIPIENT.test(r) && !PQ_RECIPIENT.test(r)) {
      throw new Error(`BACKUP_AGE_RECIPIENTS: entry ${i + 1} of ${recipients.length} is not an age public key`);
    }
  });
  const pq = recipients.filter(r => r.startsWith('age1pq1')).length;
  if (pq !== 0 && pq !== recipients.length) {
    throw new Error(
      'BACKUP_AGE_RECIPIENTS mixes post-quantum (age1pq1...) and X25519 (age1...) keys, which age refuses'
    );
  }
  return recipients;
}

/** A default key prefix: `pod-provider/<environment>`, from Railway's environment name or NODE_ENV. */
export function defaultPrefix(env: NodeJS.ProcessEnv): string {
  const name = value(env, 'RAILWAY_ENVIRONMENT_NAME') || value(env, 'NODE_ENV') || 'default';
  return `pod-provider/${name.toLowerCase().replace(/[^a-z0-9._-]+/g, '-')}`;
}

function cleanPrefix(text: string): string {
  const prefix = text.replace(/^\/+|\/+$/g, '');
  if (!prefix || prefix.split('/').some(part => !part || part === '.' || part === '..')) {
    throw new Error('BACKUP_S3_PREFIX must be a non-empty path without empty, "." or ".." segments');
  }
  return prefix;
}

/** true or false (default false); anything else throws. */
function flag(text: string, name: string): boolean {
  const lower = text.toLowerCase();
  if (!lower || lower === 'false') return false;
  if (lower === 'true') return true;
  throw new Error(`${name} must be true or false`);
}

/**
 * Daily and weekly retention: each object's expiry must not come before its lock ends, and since a daily manifest can
 * point to a weekly copy up to REUSE_MAX_AGE_DAYS older than itself, weekly objects must be kept and locked at least
 * that much longer than daily ones. A weekly value is never taken from the daily one: an unset weekly value with a
 * set daily one is refused.
 */
function checkRetention(
  lock: { daily: number | null; weekly: number | null },
  expiry: { daily: number | null; weekly: number | null }
): void {
  for (const [values, daily, weekly] of [
    [lock, 'BACKUP_OBJECT_LOCK_DAYS', 'BACKUP_OBJECT_LOCK_WEEKLY_DAYS'],
    [expiry, 'BACKUP_OBJECT_EXPIRE_DAYS', 'BACKUP_OBJECT_EXPIRE_WEEKLY_DAYS']
  ] as const) {
    if (values.daily === null) continue;
    if (values.weekly === null) {
      throw new Error(
        `${daily} is set but ${weekly} is not: set it to at least ${values.daily + REUSE_MAX_AGE_DAYS} ` +
          `(${daily} + ${REUSE_MAX_AGE_DAYS}, since daily runs point to weekly copies up to ${REUSE_MAX_AGE_DAYS} days old)`
      );
    }
    if (values.weekly < values.daily + REUSE_MAX_AGE_DAYS) {
      throw new Error(
        `${weekly} (${values.weekly}) must be at least ${daily} + ${REUSE_MAX_AGE_DAYS} ` +
          `(${values.daily + REUSE_MAX_AGE_DAYS}), since daily runs point to weekly copies up to ${REUSE_MAX_AGE_DAYS} days old`
      );
    }
  }
  for (const runClass of ['daily', 'weekly'] as const) {
    const expires = expiry[runClass];
    const locked = lock[runClass];
    if (expires !== null && locked !== null && expires < locked) {
      throw new Error(
        runClass === 'daily'
          ? 'BACKUP_OBJECT_EXPIRE_DAYS must not be shorter than BACKUP_OBJECT_LOCK_DAYS'
          : 'BACKUP_OBJECT_EXPIRE_WEEKLY_DAYS must not be shorter than BACKUP_OBJECT_LOCK_WEEKLY_DAYS'
      );
    }
  }
}

function readEndpoint(text: string): string {
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    throw new Error('BACKUP_S3_ENDPOINT is not a URL');
  }
  const local = url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '::1';
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) {
    throw new Error('BACKUP_S3_ENDPOINT must be https (http only for localhost)');
  }
  return url.toString().replace(/\/$/, '');
}

/** Read the configuration; never throws: a missing or malformed value turns the backup off with a reason. */
export function readBackupConfig(rawEnv: NodeJS.ProcessEnv, defaults: BackupConfigDefaults): BackupConfigResult {
  let env: NodeJS.ProcessEnv;
  try {
    env = withProviderPreset(rawEnv);
  } catch (error) {
    return { enabled: false, reason: (error as Error).message };
  }
  const missing = REQUIRED_ENV.filter(name => !value(env, name));
  if (missing.length > 0) {
    return { enabled: false, reason: `no backup target is configured (missing ${missing.join(', ')})` };
  }
  const url = defaults.triplestore.url?.trim();
  const password = defaults.triplestore.password ?? '';
  if (!url) return { enabled: false, reason: 'no triplestore URL is configured (SEMAPPS_TRIPLESTORE_URL)' };
  try {
    const days = (name: string) => positiveInteger(value(env, name), name, 0) || null;
    const objectLockDays = { daily: days('BACKUP_OBJECT_LOCK_DAYS'), weekly: days('BACKUP_OBJECT_LOCK_WEEKLY_DAYS') };
    const objectExpiryDays = {
      daily: days('BACKUP_OBJECT_EXPIRE_DAYS'),
      weekly: days('BACKUP_OBJECT_EXPIRE_WEEKLY_DAYS')
    };
    checkRetention(objectLockDays, objectExpiryDays);
    const checksums = (value(env, 'BACKUP_S3_CHECKSUMS') || 'when_supported').toLowerCase();
    if (checksums !== 'when_supported' && checksums !== 'when_required') {
      throw new Error('BACKUP_S3_CHECKSUMS must be when_supported or when_required');
    }
    const config: BackupConfig = {
      s3: {
        endpoint: readEndpoint(value(env, 'BACKUP_S3_ENDPOINT')),
        region: value(env, 'BACKUP_S3_REGION'),
        bucket: value(env, 'BACKUP_S3_BUCKET'),
        accessKeyId: value(env, 'BACKUP_S3_ACCESS_KEY_ID'),
        secretAccessKey: value(env, 'BACKUP_S3_SECRET_ACCESS_KEY'),
        forcePathStyle: value(env, 'BACKUP_S3_FORCE_PATH_STYLE').toLowerCase() === 'true',
        checksums,
        conditionalPut: flag(value(env, 'BACKUP_S3_CONDITIONAL_PUT'), 'BACKUP_S3_CONDITIONAL_PUT')
      },
      prefix: cleanPrefix(value(env, 'BACKUP_S3_PREFIX') || defaultPrefix(env)),
      recipients: parseRecipients(value(env, 'BACKUP_AGE_RECIPIENTS')),
      objectLockDays,
      objectExpiryDays,
      schedule: parseCron(value(env, 'BACKUP_CRON') || DEFAULT_CRON),
      fullWeekday: positiveInteger(value(env, 'BACKUP_FULL_WEEKDAY'), 'BACKUP_FULL_WEEKDAY', 0, 0) % 7,
      concurrency: positiveInteger(value(env, 'BACKUP_CONCURRENCY'), 'BACKUP_CONCURRENCY', 1),
      retries: positiveInteger(value(env, 'BACKUP_RETRIES'), 'BACKUP_RETRIES', 2, 0),
      retryDelayMs: positiveInteger(value(env, 'BACKUP_RETRY_DELAY_MS'), 'BACKUP_RETRY_DELAY_MS', 5000, 0),
      runTimeoutMs:
        positiveInteger(
          value(env, 'BACKUP_RUN_TIMEOUT_MINUTES'),
          'BACKUP_RUN_TIMEOUT_MINUTES',
          DEFAULT_RUN_TIMEOUT_MINUTES
        ) *
        60 *
        1000,
      triplestore: { url, user: defaults.triplestore.user?.trim() || 'admin', password },
      atprotoRepoDir: defaults.atprotoRepoDir ? path.resolve(defaults.atprotoRepoDir) : null,
      jwtDir: defaults.jwtDir ? path.resolve(defaults.jwtDir) : null,
      uploadsDir: defaults.uploadsDir ? path.resolve(defaults.uploadsDir) : null,
      stateFile: path.resolve(
        value(env, 'BACKUP_STATE_FILE') ||
          path.join(value(env, 'PROVIDER_DATA_DIR') || './data/provider', 'backup-state.json')
      ),
      tempRoot: path.resolve(value(env, 'BACKUP_TEMP_DIR') || defaults.tempRoot)
    };
    return { enabled: true, config };
  } catch (error) {
    return { enabled: false, reason: (error as Error).message };
  }
}
