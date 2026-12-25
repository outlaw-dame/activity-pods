/**
 * Restores a backup made by services/backup.service.mts. Run by an operator, never by the server:
 *
 *   node scripts/backup-restore.mts (--manifest <manifest.json.age> | --manifest-key <its key>) \
 *     --identity <age identity file> (--objects-dir <local copy of the bucket> | --s3 [--allow-overwritten]) \
 *     [--oxigraph-url <url> --oxigraph-password-file <file> [--oxigraph-user admin]] \
 *     [--files-dir <dir>] [--only oxigraph|atproto|jwt|uploads]... [--dataset <name>]... [--did <did>]... \
 *     [--replace] [--list]
 *
 * - The manifest and every object are decrypted with the identity (the private key of one of BACKUP_AGE_RECIPIENTS),
 *   read from the file named on the command line, never from the environment or the backend's configuration.
 * - Objects are read from a local copy of the bucket (`--objects-dir`, keys as paths under it, e.g. after
 *   `rclone copy`), or straight from the bucket with `--s3` and the BACKUP_S3_* variables of a read+list key (never
 *   the server's write-only key). `--manifest-key` reads the manifest from there too.
 * - Overwrites: Object Lock keeps each version, not each key, and age does not say who encrypted an object, so a
 *   server that holds the write key could put a forged object at an existing key. With `--s3`, the manifest and each
 *   object are read only once ListObjectVersions shows a single version of that exact key (and that version is the
 *   one read); a key with more versions or a delete marker is refused, or with `--allow-overwritten` its oldest
 *   version is read, with a warning. A bucket without versioning, and a local copy (`--objects-dir`), cannot show
 *   overwrites: a warning says so.
 * - Each object's SHA-256 is checked before it is decrypted, and the content's SHA-256 after.
 * - Oxigraph datasets: the dataset is created (an existing non-empty one is refused unless --replace), the N-Quads
 *   are loaded with `POST /<dataset>/data`, then the restored dataset is dumped again (`?backup=1`, so the server must
 *   carry patch 0005) and compared with the backup: the same number of quads and the same fingerprint
 *   (utils/triplestore-mirror.mts, which compares blank nodes by structure). A dataset with cycles of blank nodes
 *   cannot be fingerprinted and is reported as not comparable.
 * - ATProto repositories, pod.json, shard.sqlite, sequencer.sqlite, the login keys and the uploads are written under
 *   `--files-dir` (`atproto/`, `jwt/`, `uploads/`), owner-only; each SQLite file must pass `PRAGMA integrity_check`.
 *   Moving them into place (with the backend stopped) is the operator's step.
 *
 * The comparison holds a dataset's quads in memory, one dataset at a time.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Readable, Writable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { parseArgs } from 'node:util';
import BetterSqlite3 from 'better-sqlite3';
import { parseManifest } from '../lib/backup/manifest.mts';
import type { Manifest, ManifestEntry } from '../lib/backup/manifest.mts';
import type { ObjectReader, ObjectVersion } from '../lib/backup/object-store.mts';
import { DigestStream, openSealed } from '../lib/backup/seal.mts';
import { DumpVerifier } from '../lib/backup/dump-verifier.mts';
import { createOxigraphSource } from '../lib/backup/oxigraph-source.mts';
import { createStoreClient, fingerprint, parseNQuads, sameFingerprint } from '../utils/triplestore-mirror.mts';

export interface RestoreOptions {
  manifest: Manifest;
  identities: string[];
  reader: ObjectReader;
  oxigraph?: { url: string; user: string; password: string } | null;
  filesDir?: string | null;
  only?: string[];
  datasets?: string[];
  dids?: string[];
  replace?: boolean;
  log?: (line: string) => void;
}

export interface RestoreReport {
  restored: { id: string; quads?: number; path?: string }[];
  failed: { id: string; error: string }[];
}

/** Read age identities (AGE-SECRET-KEY-...) from a file; comments and blank lines are ignored. */
export function readIdentityFile(file: string): string[] {
  const identities = fs
    .readFileSync(file, 'utf8')
    .split(/\r?\n/)
    .map(line => line.trim())
    .filter(line => line && !line.startsWith('#'));
  if (identities.length === 0 || identities.some(id => !id.startsWith('AGE-SECRET-KEY-'))) {
    throw new Error(`${file} holds no age identity (AGE-SECRET-KEY-...)`);
  }
  return identities;
}

/** A local copy of the bucket: each key is a path under `dir`. */
export function directoryReader(dir: string): ObjectReader {
  const root = path.resolve(dir);
  return {
    async get(key) {
      const file = path.resolve(root, key);
      if (!file.startsWith(`${root}${path.sep}`)) throw new Error(`object key escapes the directory: ${key}`);
      return fs.createReadStream(file);
    }
  };
}

/** The oldest of a key's versions: by LastModified, then by list position (S3 lists each key's versions newest first). */
export function oldestVersion(versions: readonly ObjectVersion[]): ObjectVersion {
  const ordered = versions
    .map((version, index) => ({ version, index }))
    .sort((a, b) => {
      const at = a.version.lastModified?.getTime() ?? 0;
      const bt = b.version.lastModified?.getTime() ?? 0;
      return at !== bt ? at - bt : b.index - a.index;
    });
  return ordered[0]!.version;
}

const versionIdOf = (version: ObjectVersion) => version.versionId ?? undefined;

/**
 * A reader that checks each key's versions before reading it (see the head of this file). `warn` gets each warning;
 * the one about a bucket that cannot show versions is given once.
 */
export function versionCheckedReader(
  reader: ObjectReader,
  options: { allowOverwritten?: boolean; warn: (line: string) => void }
): ObjectReader {
  let warnedUnchecked = false;
  const unchecked = (why: string) => {
    if (warnedUnchecked) return;
    warnedUnchecked = true;
    options.warn(`warning: ${why}, so this restore cannot tell whether an object was overwritten after the backup`);
  };
  return {
    async get(key) {
      const listed = reader.listVersions ? await reader.listVersions(key) : null;
      if (!listed) {
        unchecked('the bucket answers no version list');
        return reader.get(key);
      }
      const { versions, deleteMarkers } = listed;
      if (versions.length === 0) {
        throw new Error(`${key}: no stored version${deleteMarkers ? ` (${deleteMarkers} delete marker(s))` : ''}`);
      }
      if (versions.every(v => !v.versionId || v.versionId === 'null')) {
        unchecked('the bucket is not versioned');
        return reader.get(key);
      }
      if (versions.length === 1 && deleteMarkers === 0) return reader.get(key, versionIdOf(versions[0]!));
      const changes = `${versions.length} version(s)${deleteMarkers ? ` and ${deleteMarkers} delete marker(s)` : ''}`;
      if (!options.allowOverwritten) {
        throw new Error(
          `${key} has ${changes}: it was replaced or deleted after the backup wrote it. Refusing; ` +
            '--allow-overwritten reads its oldest version instead'
        );
      }
      const oldest = oldestVersion(versions);
      options.warn(`warning: ${key} has ${changes}; reading its oldest version (${oldest.versionId})`);
      return reader.get(key, versionIdOf(oldest));
    }
  };
}

async function decryptManifest(source: Readable, identities: string[]): Promise<Manifest> {
  const chunks: Buffer[] = [];
  for await (const chunk of openSealed(source, identities)) chunks.push(chunk as Buffer);
  return parseManifest(Buffer.concat(chunks).toString('utf8'));
}

async function openTo(identities: string[], sealedFile: string, plainDest: string, entry: ManifestEntry) {
  const plainDigest = new DigestStream();
  await pipeline(
    openSealed(fs.createReadStream(sealedFile), identities),
    plainDigest,
    fs.createWriteStream(plainDest, { mode: 0o600 })
  );
  if (plainDigest.digest?.sha256 !== entry.plainSha256 || plainDigest.digest.bytes !== entry.plainBytes) {
    throw new Error('the decrypted content does not match the manifest (SHA-256 or size)');
  }
}

async function fetchSealed(reader: ObjectReader, entry: ManifestEntry, dest: string) {
  const digest = new DigestStream();
  await pipeline(await reader.get(entry.key), digest, fs.createWriteStream(dest, { mode: 0o600 }));
  if (digest.digest?.sha256 !== entry.sha256 || digest.digest.bytes !== entry.bytes) {
    throw new Error('the stored object does not match the manifest (SHA-256 or size)');
  }
}

function safeJoin(root: string, relative: string): string {
  const target = path.resolve(root, relative);
  if (!target.startsWith(`${path.resolve(root)}${path.sep}`)) throw new Error(`path escapes the target: ${relative}`);
  return target;
}

async function dumpVerified(source: ReturnType<typeof createOxigraphSource>, dataset: string) {
  const verifier = new DumpVerifier();
  const chunks: Buffer[] = [];
  const collect = new Writable({
    write(chunk: Buffer, _encoding, callback) {
      chunks.push(chunk);
      callback();
    }
  });
  await pipeline(await source.openDump(dataset), verifier, collect);
  return { quads: verifier.result?.quads ?? 0, text: Buffer.concat(chunks).toString('utf8') };
}

async function restoreDataset(
  entry: ManifestEntry,
  plainFile: string,
  oxigraph: { url: string; user: string; password: string },
  replace: boolean
): Promise<number> {
  const dataset = entry.name;
  const client = createStoreClient({ url: oxigraph.url, user: oxigraph.user, password: oxigraph.password });
  const root = oxigraph.url.replace(/\/+$/, '');
  const authorization = `Basic ${Buffer.from(`${oxigraph.user}:${oxigraph.password}`).toString('base64')}`;
  const source = createOxigraphSource(oxigraph);
  if (await client.exists(dataset)) {
    const existing = await dumpVerified(source, dataset);
    if (existing.quads > 0 && !replace) {
      throw new Error(`dataset ${dataset} exists and holds ${existing.quads} quads; pass --replace to overwrite it`);
    }
    if (existing.quads > 0) await client.update(dataset, 'DROP SILENT ALL');
  } else {
    await client.create(dataset);
  }
  const response = await fetch(`${root}/${encodeURIComponent(dataset)}/data`, {
    method: 'POST',
    headers: { Authorization: authorization, 'Content-Type': 'application/n-quads' },
    // A stream body: the dump is not read into memory to be sent.
    body: Readable.toWeb(fs.createReadStream(plainFile)) as unknown as ReadableStream<Uint8Array>,
    duplex: 'half'
  } as RequestInit);
  if (!response.ok)
    throw new Error(`POST /${dataset}/data: ${response.status} ${(await response.text()).slice(0, 200)}`);

  const restored = await dumpVerified(source, dataset);
  if (restored.quads !== entry.quads) {
    throw new Error(`restored ${restored.quads} quads, the backup holds ${entry.quads}`);
  }
  const backupText = await fs.promises.readFile(plainFile, 'utf8');
  const before = fingerprint(parseNQuads(backupText));
  const after = fingerprint(parseNQuads(restored.text));
  if (before.cyclic || after.cyclic) {
    throw new Error('restored with the same quad count, but blank-node cycles make the fingerprint not comparable');
  }
  if (!sameFingerprint(before, after)) throw new Error('the restored dataset differs from the backup (fingerprint)');
  return restored.quads;
}

function selected(entry: ManifestEntry, options: RestoreOptions): boolean {
  if (options.only?.length && !options.only.includes(entry.group)) return false;
  // Naming datasets or DIDs restores those Pods' parts only, not the files the Pods share.
  if (!options.datasets?.length && !options.dids?.length) return true;
  if (entry.kind === 'oxigraph') return Boolean(options.datasets?.includes(entry.name));
  if (entry.group === 'atproto') return Boolean(entry.did && options.dids?.includes(entry.did));
  return false;
}

export async function restore(options: RestoreOptions): Promise<RestoreReport> {
  const log = options.log ?? (() => undefined);
  const report: RestoreReport = { restored: [], failed: [] };
  const work = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'activitypods-restore-'));
  try {
    for (const entry of options.manifest.entries.filter(e => selected(e, options))) {
      const sealedFile = path.join(work, 'object.age');
      const plainFile = path.join(work, 'object.plain');
      try {
        await fetchSealed(options.reader, entry, sealedFile);
        await openTo(options.identities, sealedFile, plainFile, entry);
        if (entry.kind === 'oxigraph') {
          if (!options.oxigraph) throw new Error('no --oxigraph-url given');
          const quads = await restoreDataset(entry, plainFile, options.oxigraph, Boolean(options.replace));
          report.restored.push({ id: entry.id, quads });
          log(`ok   ${entry.id}: ${quads} quads, fingerprint matches`);
        } else {
          if (!options.filesDir) throw new Error('no --files-dir given');
          const target = safeJoin(path.join(options.filesDir, entry.group), entry.name);
          await fs.promises.mkdir(path.dirname(target), { recursive: true, mode: 0o700 });
          await fs.promises.copyFile(plainFile, target, fs.constants.COPYFILE_EXCL);
          await fs.promises.chmod(target, 0o600);
          if (entry.kind === 'sqlite') {
            const db = new BetterSqlite3(target, { readonly: true, fileMustExist: true });
            try {
              const check = db.pragma('integrity_check', { simple: true });
              if (check !== 'ok') throw new Error(`integrity_check: ${String(check)}`);
            } finally {
              db.close();
            }
          }
          report.restored.push({ id: entry.id, path: target });
          log(`ok   ${entry.id} -> ${target}`);
        }
      } catch (error) {
        report.failed.push({ id: entry.id, error: (error as Error).message });
        log(`FAIL ${entry.id}: ${(error as Error).message}`);
      } finally {
        await fs.promises.rm(sealedFile, { force: true });
        await fs.promises.rm(plainFile, { force: true });
      }
    }
  } finally {
    await fs.promises.rm(work, { recursive: true, force: true });
  }
  return report;
}

export async function loadManifest(file: string, identities: string[]): Promise<Manifest> {
  return decryptManifest(fs.createReadStream(file), identities);
}

/** The manifest at `key`, read through `reader` (a versionCheckedReader for --s3). */
export async function loadManifestFrom(
  reader: ObjectReader,
  key: string,
  identities: string[],
  warn: (line: string) => void = () => undefined
): Promise<Manifest> {
  const manifest = await decryptManifest(await reader.get(key), identities);
  const expected = `${manifest.prefix}/${manifest.runClass}/runs/${manifest.runId}/manifest.json.age`;
  if (expected !== key) warn(`warning: the manifest at ${key} describes run ${manifest.runId}, stored as ${expected}`);
  return manifest;
}

async function createS3Reader(): Promise<ObjectReader> {
  const { createS3ObjectReader } = await import('../lib/backup/s3-object-store.mts');
  const { PROVIDER_PRESETS } = await import('../lib/backup/config.mts');
  const preset = PROVIDER_PRESETS[(process.env.BACKUP_S3_PROVIDER || '').trim().toLowerCase()] || {};
  const env: NodeJS.ProcessEnv = {
    ...preset,
    ...Object.fromEntries(Object.entries(process.env).filter(([, v]) => v))
  };
  return createS3ObjectReader({
    endpoint: env.BACKUP_S3_ENDPOINT || '',
    region: env.BACKUP_S3_REGION || '',
    bucket: env.BACKUP_S3_BUCKET || '',
    accessKeyId: env.BACKUP_S3_ACCESS_KEY_ID || '',
    secretAccessKey: env.BACKUP_S3_SECRET_ACCESS_KEY || '',
    forcePathStyle: (env.BACKUP_S3_FORCE_PATH_STYLE || '').toLowerCase() === 'true',
    checksums: (env.BACKUP_S3_CHECKSUMS || '').toLowerCase() === 'when_required' ? 'when_required' : 'when_supported',
    conditionalPut: false
  });
}

async function main(argv: string[]): Promise<number> {
  const { values } = parseArgs({
    args: argv,
    options: {
      manifest: { type: 'string' },
      'manifest-key': { type: 'string' },
      identity: { type: 'string' },
      'objects-dir': { type: 'string' },
      s3: { type: 'boolean' },
      'allow-overwritten': { type: 'boolean' },
      'oxigraph-url': { type: 'string' },
      'oxigraph-user': { type: 'string', default: 'admin' },
      'oxigraph-password-file': { type: 'string' },
      'files-dir': { type: 'string' },
      only: { type: 'string', multiple: true },
      dataset: { type: 'string', multiple: true },
      did: { type: 'string', multiple: true },
      replace: { type: 'boolean' },
      list: { type: 'boolean' },
      help: { type: 'boolean' }
    }
  });
  const manifestGiven = Boolean(values.manifest) !== Boolean(values['manifest-key']);
  if (values.help || !manifestGiven || !values.identity) {
    console.log(
      'Usage: node scripts/backup-restore.mts (--manifest FILE | --manifest-key KEY) --identity FILE ' +
        '(--objects-dir DIR | --s3 [--allow-overwritten]) [--oxigraph-url URL --oxigraph-password-file FILE] ' +
        '[--files-dir DIR] [--only GROUP] [--dataset NAME] [--did DID] [--replace] [--list]'
    );
    return values.help ? 0 : 2;
  }
  if (values['objects-dir'] && values.s3) {
    console.error('Give --objects-dir or --s3, not both');
    return 2;
  }
  if (values['allow-overwritten'] && !values.s3) {
    console.error('--allow-overwritten applies to --s3 only');
    return 2;
  }
  const warn = (line: string) => console.warn(line);
  let reader: ObjectReader | null = null;
  if (values['objects-dir']) {
    reader = directoryReader(values['objects-dir']);
    warn(
      'warning: a local copy cannot show whether an object was overwritten in the bucket after the backup wrote it; ' +
        'restore with --s3 (and a read+list key) to have each key checked for other versions'
    );
  } else if (values.s3) {
    reader = versionCheckedReader(await createS3Reader(), {
      allowOverwritten: Boolean(values['allow-overwritten']),
      warn
    });
  }
  const identityStat = fs.statSync(values.identity);
  if (identityStat.mode & 0o077) console.warn(`warning: ${values.identity} is readable by other users`);
  const identities = readIdentityFile(values.identity);
  let manifest: Manifest;
  if (values['manifest-key']) {
    if (!reader) {
      console.error('--manifest-key needs --s3 or --objects-dir');
      return 2;
    }
    manifest = await loadManifestFrom(reader, values['manifest-key'], identities, warn);
  } else {
    if (values.s3) {
      warn(
        'warning: the manifest was read from a local file, so its versions in the bucket were not checked; ' +
          'give --manifest-key to read and check it there'
      );
    }
    manifest = await loadManifest(values.manifest!, identities);
  }
  console.log(
    `run ${manifest.runId} (${manifest.runClass}), ${manifest.entries.length} objects, ` +
      `${manifest.failures.length} failed at backup time${manifest.failures.length ? ' (a partial run)' : ''}`
  );
  if (values.list) {
    for (const entry of manifest.entries) {
      console.log(
        `${entry.id}\t${entry.quads ?? ''}\t${entry.plainBytes}${entry.reusedFrom ? `\t(from ${entry.reusedFrom})` : ''}`
      );
    }
    return 0;
  }
  if (!reader) {
    console.error('Give --objects-dir or --s3');
    return 2;
  }
  const oxigraph = values['oxigraph-url']
    ? {
        url: values['oxigraph-url'],
        user: values['oxigraph-user'] ?? 'admin',
        password: values['oxigraph-password-file']
          ? fs.readFileSync(values['oxigraph-password-file'], 'utf8').trim()
          : ''
      }
    : null;
  const report = await restore({
    manifest,
    identities,
    reader,
    oxigraph,
    filesDir: values['files-dir'] ?? null,
    only: values.only,
    datasets: values.dataset,
    dids: values.did,
    replace: Boolean(values.replace),
    log: line => console.log(line)
  });
  console.log(`${report.restored.length} restored, ${report.failed.length} failed`);
  return report.failed.length === 0 ? 0 : 1;
}

if (import.meta.filename === path.resolve(process.argv[1] ?? '')) {
  main(process.argv.slice(2)).then(
    code => {
      process.exitCode = code;
    },
    error => {
      console.error((error as Error).message);
      process.exitCode = 1;
    }
  );
}
