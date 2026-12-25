/**
 * Where a Pod's ATProto repository lives on disk, and the errors the repository service answers with.
 *
 * Each Pod's repository is one SQLite file at `<root>/<vshard>/<did>/repo.sqlite`, where `vshard` is the first byte of
 * sha256(did) as two hex characters (the reference PDS's layout). The DID becomes a directory name, so only DIDs that
 * cannot name another path are accepted: did:plc with exactly 24 base32 characters, and did:web of a lower-case DNS
 * hostname with an optional encoded port. Anything else (upper case, `..`, `/`, `%2F`, NUL, other methods) is refused
 * before any path is built, and every built path is checked to stay inside the root.
 */
import crypto from 'node:crypto';
import path from 'node:path';
import moleculer from 'moleculer';

const { MoleculerError } = moleculer.Errors;

/** did:plc: 24 lower-case base32 characters (sha256 of the genesis operation, truncated). */
const PLC_DID_RE = /^did:plc:[a-z2-7]{24}$/;
/** did:web: a lower-case hostname of at least two labels, optionally `%3A` and a port. No path segments. */
const WEB_DID_RE =
  /^did:web:(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?(?:%3A[0-9]{1,5})?$/;
const MAX_DID_LENGTH = 2048;

/** Number of virtual shards (one per first byte of sha256(did)). */
export const VSHARD_COUNT = 256;

/** An error the repository service answers with; `type` is the XRPC error name where one exists. */
export function repoError(message: string, code: number, type: string, data?: unknown): Error {
  return new MoleculerError(message, code, type, data);
}

/** The DID, if it is one the repository service can store; throws 400 InvalidDid otherwise. */
export function assertRepoDid(did: unknown): string {
  if (typeof did !== 'string' || did.length > MAX_DID_LENGTH || !(PLC_DID_RE.test(did) || WEB_DID_RE.test(did))) {
    throw repoError('Unsupported or malformed DID', 400, 'InvalidDid');
  }
  return did;
}

/** The DID's virtual shard: the first byte of sha256(did) as two lower-case hex characters. */
export function vshardOf(did: string): string {
  return crypto.createHash('sha256').update(did, 'utf8').digest('hex').slice(0, 2);
}

/** The directory of a DID's repository under `root`, refused unless it is exactly `<root>/<vshard>/<did>`. */
export function repoDirFor(root: string, did: string): string {
  assertRepoDid(did);
  const base = path.resolve(root);
  const dir = path.resolve(base, vshardOf(did), did);
  if (path.dirname(path.dirname(dir)) !== base || path.basename(dir) !== did) {
    throw repoError('Repository path escapes the repository directory', 400, 'InvalidDid');
  }
  return dir;
}

/** The repository file of a DID. */
export function repoFileFor(root: string, did: string): string {
  return path.join(repoDirFor(root, did), 'repo.sqlite');
}
