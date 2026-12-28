/**
 * The ATProto side of a story: its blob and its records in the author's own repo, through the federation sidecar.
 *
 * The Pod mints a short-lived session for the account with the token the two servers share, as the route for apps'
 * records does (services/app-atproto-records-api.service.mts), and writes through the sidecar's own XRPC. The sidecar
 * screens a story's words before it is written, and a blob becomes public only once a record holds it and stops being
 * public when none does.
 */
import moleculer from 'moleculer';
import { isBlob, type AtBlob } from '../lib/stories.mts';

const { MoleculerError } = moleculer.Errors;

const TIMEOUT_MS = 20_000;
/** A video may have to be converted first; the sidecar gives the pipeline 150 seconds. */
const VIDEO_TIMEOUT_MS = 170_000;

type Json = Record<string, unknown>;
interface Answer {
  status: number;
  body: Json;
}
export interface RepoSession {
  did: string;
  accessJwt: string;
}

const unavailable = () => new MoleculerError('Stories can’t be posted right now', 503, 'StoriesUnavailable');

export class StoryRepo {
  upstream: string;
  token: string;

  constructor(upstream: string, token: string) {
    this.upstream = upstream;
    this.token = token;
  }

  private async send(
    path: string,
    bearer: string,
    init: { body: string | Uint8Array<ArrayBuffer>; type: string; timeoutMs?: number }
  ): Promise<Answer> {
    let response: Response;
    try {
      response = await fetch(new URL(path, this.upstream), {
        method: 'POST',
        headers: { accept: 'application/json', 'content-type': init.type, authorization: `Bearer ${bearer}` },
        body: init.body,
        redirect: 'error',
        signal: AbortSignal.timeout(init.timeoutMs ?? TIMEOUT_MS)
      });
    } catch {
      throw unavailable();
    }
    const body = (await response.json().catch(() => null)) as Json | null;
    return { status: response.status, body: body && typeof body === 'object' ? body : {} };
  }

  private json(path: string, bearer: string, body: Json, timeoutMs?: number): Promise<Answer> {
    return this.send(path, bearer, { body: JSON.stringify(body), type: 'application/json', timeoutMs });
  }

  /**
   * A session for the account, or null when it has no ATProto identity here (any more). An account that may not write
   * at the moment (deactivated, taken down) is an error, so that taking its story down is tried again.
   */
  async session(account: string): Promise<RepoSession | null> {
    if (!this.token) throw unavailable();
    const { status, body } = await this.json('/api/internal/atproto/session', this.token, {
      canonicalAccountId: account
    });
    // 'Not Found' is a sidecar without this route, not an account without an identity.
    if (status === 404 && body.error !== 'Not Found') return null;
    if (status !== 200 || typeof body.accessJwt !== 'string' || typeof body.did !== 'string') throw unavailable();
    return { did: body.did, accessJwt: body.accessJwt };
  }

  async uploadPicture(session: RepoSession, bytes: Uint8Array<ArrayBuffer>): Promise<AtBlob> {
    return this.blobOf(
      await this.send('/xrpc/com.atproto.repo.uploadBlob', session.accessJwt, { body: bytes, type: 'image/jpeg' })
    );
  }

  /** The video at this address on the Pod, made into an MP4 that every app plays. */
  async prepareVideo(account: string, url: string): Promise<AtBlob> {
    return this.blobOf(
      await this.json('/api/internal/atproto/media', this.token, { canonicalAccountId: account, url }, VIDEO_TIMEOUT_MS)
    );
  }

  private blobOf({ status, body }: Answer): AtBlob {
    if (status === 200 && isBlob(body.blob)) return body.blob;
    if (status === 400 || status === 413 || status === 415 || status === 422) {
      const reason = typeof body.message === 'string' ? body.message : 'The file can’t be used in a story';
      throw new MoleculerError(reason, 422, 'StoryRefused');
    }
    throw unavailable();
  }

  /** Writes a record; again under the same key, it stays one record. */
  async put(session: RepoSession, collection: string, rkey: string, record: Json): Promise<void> {
    const { status, body } = await this.json('/xrpc/com.atproto.repo.putRecord', session.accessJwt, {
      repo: session.did,
      collection,
      rkey,
      record
    });
    if (status === 200) return;
    if (status === 400) {
      const reason = typeof body.message === 'string' ? body.message : 'The story can’t be posted';
      throw new MoleculerError(reason, 422, 'StoryRefused');
    }
    throw unavailable();
  }

  /** Deletes a record; one that is already gone, by itself or with its repo, is done. */
  async remove(session: RepoSession, collection: string, rkey: string): Promise<void> {
    const { status, body } = await this.json('/xrpc/com.atproto.repo.deleteRecord', session.accessJwt, {
      repo: session.did,
      collection,
      rkey
    });
    if (status !== 200 && body.error !== 'RecordNotFound' && body.error !== 'RepoNotFound') throw unavailable();
  }
}
