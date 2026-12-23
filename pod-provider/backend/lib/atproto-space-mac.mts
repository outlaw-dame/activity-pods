/**
 * The MAC that authenticates a space read (com.atproto.space getRecord, getLatestCommit, listRepoOps, getRepo) to the
 * reader, as the reference PDS answers it (@atproto/space mac.ts and kem.ts): the reader asks for one in its
 * `Accept-Signature` header with a fresh key share; this host derives the shared secret from the account's KEM key
 * (#atproto_kem) and answers an `Atproto-Space-Commit` or `Atproto-Space-Record` header with an HMAC over it. A leaked
 * response proves nothing to anyone else, unlike a signature.
 *
 * Only the signing service calls this: the KEM key's private half never leaves it, and neither does the secret.
 */
import crypto from 'crypto';
import { P256Keypair } from '@atproto/crypto';
import { parseCid } from '@atproto/lex-data';
import {
  COMMIT_MAC_PROFILE,
  RECORD_MAC_PROFILE,
  createCommitMacHeaders,
  createRecordMacHeaders,
  decapsulate,
  parseMacRequest
} from '@atproto/space';

export type SpaceMacProfile = typeof COMMIT_MAC_PROFILE | typeof RECORD_MAC_PROFILE;

export const SPACE_MAC_PROFILES: readonly SpaceMacProfile[] = [COMMIT_MAC_PROFILE, RECORD_MAC_PROFILE];

/** The commit a MAC covers, as the repository answers it (data base64-encoded). */
export interface SpaceMacCommit {
  ver: number;
  repo: string;
  space: string;
  rev: string;
  data: string;
}

/** Refused MAC requests (a malformed Accept-Signature, a bad key share), as the XRPC error InvalidSpaceMac. */
export class SpaceMacRequestError extends Error {
  readonly type = 'InvalidSpaceMac';
}

/** The P-256 keypair of a KEM key kept as PKCS#8 PEM. */
export async function kemKeypairFromPem(privateKeyPem: string): Promise<P256Keypair> {
  const key = crypto.createPrivateKey(privateKeyPem);
  if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') {
    throw new Error('KEM key is not a P-256 key');
  }
  const d = (key.export({ format: 'jwk' }) as { d?: string }).d;
  if (!d) throw new Error('KEM key has no private scalar');
  return P256Keypair.import(Buffer.from(d, 'base64url'));
}

/**
 * The MAC response headers for a commit or a record, or null when the request asks for no MAC of this profile.
 * Throws SpaceMacRequestError for a request this host cannot answer.
 */
export async function spaceMacHeaders(input: {
  privateKeyPem: string;
  acceptSignature: string | string[] | undefined;
  profile: SpaceMacProfile;
  commit?: SpaceMacCommit;
  record?: { uri: string; cid: string };
}): Promise<Record<string, string> | null> {
  let request: ReturnType<typeof parseMacRequest>;
  try {
    request = parseMacRequest(input.acceptSignature, input.profile);
  } catch (error) {
    throw new SpaceMacRequestError((error as Error).message || 'Malformed MAC request');
  }
  if (!request) return null;
  const keypair = await kemKeypairFromPem(input.privateKeyPem);
  let sharedSecret: Uint8Array;
  try {
    sharedSecret = decapsulate(keypair, request.keyShare);
  } catch (error) {
    throw new SpaceMacRequestError((error as Error).message || 'Invalid key share');
  }
  const params = { ...request, sharedSecret };
  if (input.profile === COMMIT_MAC_PROFILE) {
    const commit = input.commit;
    if (!commit) throw new Error('A commit MAC needs the commit');
    return createCommitMacHeaders(
      {
        ver: commit.ver,
        repo: commit.repo as never,
        space: commit.space as never,
        rev: commit.rev as never,
        data: new Uint8Array(Buffer.from(commit.data, 'base64'))
      },
      params
    ).headers;
  }
  const record = input.record;
  if (!record) throw new Error('A record MAC needs the record');
  return createRecordMacHeaders(record.uri as never, parseCid(record.cid), params).headers;
}
