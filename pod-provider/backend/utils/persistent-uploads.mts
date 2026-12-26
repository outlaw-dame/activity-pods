/**
 * Keeps uploaded files (avatars, banners, post media) on persistent storage.
 *
 * SemApps writes every uploaded file under `./uploads` relative to the working
 * directory (ldp.resource.upload) and stores that relative path as the file's
 * `semapps:localPath`. In the container image that is /app/backend/uploads,
 * which is part of the image's writable layer: every redeploy erased the bytes
 * while the triplestore kept describing the files, so pods served 404 for
 * avatars and post media that had been uploaded before the last deploy.
 *
 * POD_UPLOADS_DIR names a directory on persistent storage (the image sets it to
 * /data/uploads, the volume Railway mounts). At startup `./uploads` becomes a
 * symlink to it, so the stored relative paths, exports and pod deletion
 * (services/management.mts) keep working unchanged. Files already sitting in a
 * real `./uploads` directory are copied across first, never overwriting a
 * file the persistent directory already holds.
 *
 * Off switch: POD_UPLOADS_DIR unset or empty (the old in-place directory).
 */

import fs from 'node:fs';
import path from 'node:path';

export interface PersistentUploadsOptions {
  cwd?: string;
  target?: string | undefined;
  logger?: { info: (message: string) => void; warn?: (message: string) => void };
}
export interface PersistentUploadsResult {
  status: 'disabled' | 'linked' | 'already-linked';
  target?: string;
  copied?: boolean;
}

const LINK_NAME = 'uploads';

export function ensurePersistentUploads({
  cwd = process.cwd(),
  target = process.env.POD_UPLOADS_DIR,
  logger = console
}: PersistentUploadsOptions = {}): PersistentUploadsResult {
  if (typeof target !== 'string' || target.trim() === '') return { status: 'disabled' };
  const resolvedTarget = path.resolve(cwd, target.trim());
  const linkPath = path.join(cwd, LINK_NAME);

  if (resolvedTarget === linkPath) {
    throw new Error(`POD_UPLOADS_DIR must not be ${linkPath} itself`);
  }

  fs.mkdirSync(resolvedTarget, { recursive: true });

  let existing: fs.Stats | null = null;
  try {
    existing = fs.lstatSync(linkPath);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
  }

  if (existing?.isSymbolicLink()) {
    const current = path.resolve(cwd, fs.readlinkSync(linkPath));
    if (current === resolvedTarget) return { status: 'already-linked', target: resolvedTarget };
    fs.unlinkSync(linkPath);
  } else if (existing?.isDirectory()) {
    // Earlier uploads in the image layer: keep them, without replacing a file
    // the persistent directory already has.
    fs.cpSync(linkPath, resolvedTarget, { recursive: true, force: false, errorOnExist: false });
    fs.rmSync(linkPath, { recursive: true, force: true });
    fs.symlinkSync(resolvedTarget, linkPath, 'dir');
    logger.info(`[uploads] Moved existing uploads to ${resolvedTarget}`);
    return { status: 'linked', target: resolvedTarget, copied: true };
  } else if (existing) {
    throw new Error(`${linkPath} exists and is neither a directory nor a symlink`);
  }

  fs.symlinkSync(resolvedTarget, linkPath, 'dir');
  logger.info(`[uploads] Uploaded files are kept in ${resolvedTarget}`);
  return { status: 'linked', target: resolvedTarget, copied: false };
}
