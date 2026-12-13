import fs from 'fs';
import path from 'path';

/**
 * Where the login signing keys live: the accounts' JWT key (jwtRS256) and the OIDC provider's JWK (jwkES256).
 *
 * The services generate a key pair the first time they start without one. Kept in the image's own folder, the
 * keys vanished on every deploy, so every session and token issued before it stopped verifying and everyone was
 * signed out. The order:
 *   1. SEMAPPS_JWT_DIR, when set (any persistent path);
 *   2. `<RAILWAY_VOLUME_MOUNT_PATH>/jwt`, when the service has a Railway volume (Railway sets that variable);
 *   3. the backend's own `jwt` folder, as before (local runs, Docker setups that mount it).
 * The folder is created up front, owner-only, so the two services that write into it never race to create it.
 */
export function resolveJwtKeyDir(env: NodeJS.ProcessEnv, fallbackDir: string): string {
  const explicit = env.SEMAPPS_JWT_DIR?.trim();
  const volume = env.RAILWAY_VOLUME_MOUNT_PATH?.trim();
  const dir = explicit ? path.resolve(explicit) : volume ? path.join(path.resolve(volume), 'jwt') : fallbackDir;
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}
