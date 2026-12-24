/**
 * Moving an account's permissioned spaces in from its previous PDS (spaces step 4c), as part of an account
 * migration (atproto-migration.service.mts). With the account's session on each side, it lists the spaces the account
 * belongs to on the old PDS (com.atproto.space.listSpaces), and then, with the methods the reference PDS uses to move a
 * space with its authority:
 *  1. for each space the account governs, its settings, members and writer set: com.atproto.space.exportSpaceMeta on
 *     the old PDS, then importSpaceMeta here (before its repo, which publishes the policy and member records from it);
 *  2. for every space, the account's own repo in it: com.atproto.space.getRepo on the old PDS, then importRepo here;
 *  3. the blobs that repo's records reference: com.atproto.space.listBlobs and getBlob on the old PDS, then
 *     com.atproto.repo.uploadBlob here, after the import, as the reference PDS takes them (they stay private here).
 * An old PDS that does not implement spaces has none to move. Imports replace state, so a retry after a failure is
 * safe, and the migration does not go on to point the identity here until every space has moved.
 */
import fetch from 'node-fetch';
import type { RequestInit, Response } from 'node-fetch';
import moleculer from 'moleculer';

/** At most this many spaces are moved (listSpaces pages of 100). */
export const MAX_TRANSFER_SPACES = 10_000;
/** Largest archives taken from the old PDS, as this host's repository accepts them. */
export const MAX_SPACE_META_BYTES = 16 * 1024 * 1024;
export const MAX_SPACE_REPO_BYTES = 32 * 1024 * 1024;
/** Largest blob copied, as this host's blob store takes them; at most this many blobs per space. */
export const MAX_SPACE_BLOB_BYTES = 100 * 1024 * 1024;
export const MAX_SPACE_BLOBS = 10_000;
const CID_RE = /^b[a-z2-7]{20,200}$/;
const STAR = 'application/vnd.dasl.star';
const SPACE_RE = /^at:space\/(did:[a-z]+:[a-zA-Z0-9._:%-]+)\/[a-zA-Z0-9.-]+\/[A-Za-z0-9._:~-]+$/;
const ERROR_CODE = 'ATPROTO_MIGRATION_SPACE_TRANSFER_FAILED';

interface SpaceTransferParams {
  oldPdsUrl: string;
  newPdsUrl: string;
  did: string;
  sourceAccessToken: string;
  targetAccessToken: string;
}
interface SpaceTransferContext {
  params: SpaceTransferParams;
}
/** What a space transfer left behind, as the migration record keeps it. */
export interface SpaceTransferSummary {
  supported: boolean;
  spaceCount: number;
  governedCount: number;
  repoCount: number;
  blobCount?: number;
}
interface FetchResult {
  status: number;
  json: Record<string, unknown>;
  bytes: Buffer | null;
  contentType?: string;
}
interface SpaceTransferServiceThis {
  settings: {
    timeoutMs: number;
    maxAttempts: number;
    baseDelayMs: number;
    backoffFactor: number;
    maxDelayMs: number;
    allowHttpLocalhost: boolean;
  };
  request: (
    url: string,
    options: RequestInit,
    opts: { binary?: boolean; maxBytes?: number; allowStatus?: number[] }
  ) => Promise<FetchResult>;
  listSpaces: (oldPdsUrl: string, token: string) => Promise<{ supported: boolean; spaces: string[] }>;
  copySpaceBlobs: (
    oldPdsUrl: string,
    newPdsUrl: string,
    space: string,
    did: string,
    source: Record<string, string>,
    target: Record<string, string>
  ) => Promise<number>;
  normalizePdsUrl: (rawUrl: unknown) => string;
}

const { MoleculerError } = moleculer.Errors;

function sleep(ms: number) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function isTransientStatus(status: number) {
  return status === 408 || status === 425 || status === 429 || status >= 500;
}

function isTransientNetworkError(error: unknown) {
  const code = String((error as { code?: unknown } | null | undefined)?.code || '').toUpperCase();
  return (
    code === 'ECONNRESET' ||
    code === 'ECONNREFUSED' ||
    code === 'EAI_AGAIN' ||
    code === 'ENOTFOUND' ||
    code === 'ETIMEDOUT' ||
    code === 'ABORT_ERR'
  );
}

function fullJitterDelayMs(baseMs: number, factor: number, attempt: number, capMs: number) {
  const exp = Math.min(capMs, Math.floor(baseMs * Math.pow(factor, attempt - 1)));
  return Math.floor(Math.random() * Math.max(1, exp));
}

function sanitizeErrorMessage(message: unknown) {
  return String(message || 'Space transfer failed')
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/g, 'Bearer [redacted]')
    .replace(/[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}/g, '[redacted-jwt]');
}

async function readCapped(response: Response, maxBytes: number): Promise<Buffer> {
  const declared = Number(response.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > maxBytes) {
    throw new MoleculerError(`Space archive larger than ${maxBytes} bytes`, 413, ERROR_CODE);
  }
  const parts: Buffer[] = [];
  let size = 0;
  for await (const chunk of response.body as AsyncIterable<Buffer>) {
    size += chunk.length;
    if (size > maxBytes) throw new MoleculerError(`Space archive larger than ${maxBytes} bytes`, 413, ERROR_CODE);
    parts.push(chunk);
  }
  return Buffer.concat(parts);
}

/** The XRPC error name of a refusal ("MethodNotImplemented" and the like), if the body names one. */
function errorName(json: Record<string, unknown>): string {
  return typeof json.error === 'string' ? json.error : '';
}

export const AtprotoSpaceTransferService = {
  name: 'atproto-space-transfer',

  settings: {
    timeoutMs: Math.max(1_000, Math.min(Number(process.env.ATPROTO_MIGRATION_TIMEOUT_MS) || 30_000, 120_000)),
    maxAttempts: 5,
    baseDelayMs: 250,
    backoffFactor: 2,
    maxDelayMs: 5_000,
    allowHttpLocalhost:
      process.env.ATPROTO_MIGRATION_ALLOW_HTTP_LOCALHOST === 'true' || process.env.NODE_ENV !== 'production'
  },

  actions: {
    transferSpaces: {
      params: {
        oldPdsUrl: { type: 'string', min: 1 },
        newPdsUrl: { type: 'string', min: 1 },
        did: { type: 'string', min: 8 },
        sourceAccessToken: { type: 'string', min: 20 },
        targetAccessToken: { type: 'string', min: 20 }
      },
      async handler(this: SpaceTransferServiceThis, ctx: SpaceTransferContext): Promise<SpaceTransferSummary> {
        const { did, sourceAccessToken, targetAccessToken } = ctx.params;
        const oldPdsUrl = this.normalizePdsUrl(ctx.params.oldPdsUrl);
        const newPdsUrl = this.normalizePdsUrl(ctx.params.newPdsUrl);
        const listed = await this.listSpaces(oldPdsUrl, sourceAccessToken);
        if (!listed.supported) return { supported: false, spaceCount: 0, governedCount: 0, repoCount: 0 };

        const source = { authorization: `Bearer ${sourceAccessToken}` };
        const target = { authorization: `Bearer ${targetAccessToken}` };
        const governed = listed.spaces.filter(space => SPACE_RE.exec(space)?.[1] === did);
        for (const space of governed) {
          const exported = await this.request(
            `${oldPdsUrl}/xrpc/com.atproto.space.exportSpaceMeta?${new URLSearchParams({ space })}`,
            { method: 'GET', headers: { ...source, accept: STAR } },
            { binary: true, maxBytes: MAX_SPACE_META_BYTES }
          );
          await this.request(
            `${newPdsUrl}/xrpc/com.atproto.space.importSpaceMeta`,
            { method: 'POST', headers: { ...target, 'content-type': STAR }, body: exported.bytes as Buffer },
            {}
          );
        }

        let repoCount = 0;
        let blobCount = 0;
        for (const space of listed.spaces) {
          // A space the account governs without a repo of its own in it (nothing published yet) has none to move.
          const repo = await this.request(
            `${oldPdsUrl}/xrpc/com.atproto.space.getRepo?${new URLSearchParams({ space, repo: did })}`,
            { method: 'GET', headers: { ...source, accept: STAR } },
            { binary: true, maxBytes: MAX_SPACE_REPO_BYTES, allowStatus: [400, 404] }
          );
          if (repo.status !== 200) {
            if (errorName(repo.json) === 'RepoNotFound') continue;
            throw new MoleculerError(
              sanitizeErrorMessage(`Space repo export failed with status ${repo.status} (${errorName(repo.json)})`),
              502,
              ERROR_CODE
            );
          }
          await this.request(
            `${newPdsUrl}/xrpc/com.atproto.space.importRepo`,
            { method: 'POST', headers: { ...target, 'content-type': STAR }, body: repo.bytes as Buffer },
            {}
          );
          repoCount += 1;
          blobCount += await this.copySpaceBlobs(oldPdsUrl, newPdsUrl, space, did, source, target);
        }
        return {
          supported: true,
          spaceCount: listed.spaces.length,
          governedCount: governed.length,
          repoCount,
          blobCount
        };
      }
    }
  },

  methods: {
    /**
     * The blobs the account's repo in a space references, copied from the old PDS. A host that answers no listBlobs
     * (a space host without blobs) has none to copy.
     */
    async copySpaceBlobs(
      this: SpaceTransferServiceThis,
      oldPdsUrl: string,
      newPdsUrl: string,
      space: string,
      did: string,
      source: Record<string, string>,
      target: Record<string, string>
    ): Promise<number> {
      let copied = 0;
      let cursor: string | undefined;
      for (;;) {
        const query = new URLSearchParams({ space, repo: did, limit: '500', ...(cursor ? { cursor } : {}) });
        const page = await this.request(
          `${oldPdsUrl}/xrpc/com.atproto.space.listBlobs?${query}`,
          { method: 'GET', headers: { ...source, accept: 'application/json' } },
          { allowStatus: [400, 404, 501] }
        );
        if (page.status !== 200) {
          const name = errorName(page.json);
          if (copied === 0 && (page.status === 404 || page.status === 501 || name === 'MethodNotImplemented')) return 0;
          throw new MoleculerError(
            sanitizeErrorMessage(`Listing space blobs failed with status ${page.status} (${name})`),
            502,
            ERROR_CODE
          );
        }
        const cids = Array.isArray(page.json.cids) ? page.json.cids : [];
        for (const cid of cids) {
          if (typeof cid !== 'string' || !CID_RE.test(cid)) {
            throw new MoleculerError('The old PDS listed a malformed blob', 502, ERROR_CODE);
          }
          if (copied >= MAX_SPACE_BLOBS) {
            throw new MoleculerError(`A space repo may move at most ${MAX_SPACE_BLOBS} blobs`, 413, ERROR_CODE);
          }
          const blob = await this.request(
            `${oldPdsUrl}/xrpc/com.atproto.space.getBlob?${new URLSearchParams({ space, repo: did, cid })}`,
            { method: 'GET', headers: { ...source } },
            { binary: true, maxBytes: MAX_SPACE_BLOB_BYTES }
          );
          const contentType = (blob.contentType || 'application/octet-stream').split(';', 1)[0]!.trim();
          await this.request(
            `${newPdsUrl}/xrpc/com.atproto.repo.uploadBlob`,
            {
              method: 'POST',
              headers: { ...target, 'content-type': contentType || 'application/octet-stream' },
              body: blob.bytes as Buffer
            },
            {}
          );
          copied += 1;
        }
        const next = typeof page.json.cursor === 'string' && page.json.cursor ? page.json.cursor : undefined;
        if (!next || cids.length === 0 || next === cursor) return copied;
        cursor = next;
      }
    },

    /** Every space the account belongs to on the old PDS; supported is false where it does not implement spaces. */
    async listSpaces(this: SpaceTransferServiceThis, oldPdsUrl: string, token: string) {
      const spaces: string[] = [];
      let cursor: string | undefined;
      for (;;) {
        const query = new URLSearchParams({ limit: '100', ...(cursor ? { cursor } : {}) });
        const page = await this.request(
          `${oldPdsUrl}/xrpc/com.atproto.space.listSpaces?${query}`,
          { method: 'GET', headers: { authorization: `Bearer ${token}`, accept: 'application/json' } },
          { allowStatus: [400, 404, 501] }
        );
        if (page.status !== 200) {
          const name = errorName(page.json);
          if (spaces.length === 0 && (page.status === 404 || page.status === 501 || name === 'MethodNotImplemented')) {
            return { supported: false, spaces: [] };
          }
          throw new MoleculerError(
            sanitizeErrorMessage(`Listing spaces failed with status ${page.status} (${name})`),
            502,
            ERROR_CODE
          );
        }
        const listed = Array.isArray(page.json.spaces) ? page.json.spaces : [];
        for (const entry of listed) {
          const space = (entry as { space?: unknown } | null)?.space;
          if (typeof space !== 'string' || !SPACE_RE.test(space)) {
            throw new MoleculerError('The old PDS listed a malformed space', 502, ERROR_CODE);
          }
          if (!spaces.includes(space)) spaces.push(space);
          if (spaces.length > MAX_TRANSFER_SPACES) {
            throw new MoleculerError(`An account may move at most ${MAX_TRANSFER_SPACES} spaces`, 413, ERROR_CODE);
          }
        }
        const next = typeof page.json.cursor === 'string' && page.json.cursor ? page.json.cursor : undefined;
        if (!next || listed.length === 0 || next === cursor) return { supported: true, spaces };
        cursor = next;
      }
    },

    /**
     * One request, retried on a transient failure. A status in allowStatus is answered rather than thrown; any other
     * refusal throws. With binary, a 200 body is read whole, up to maxBytes.
     */
    async request(
      this: SpaceTransferServiceThis,
      url: string,
      options: RequestInit,
      opts: { binary?: boolean; maxBytes?: number; allowStatus?: number[] }
    ): Promise<FetchResult> {
      let lastError: unknown = null;
      for (let attempt = 1; attempt <= this.settings.maxAttempts; attempt += 1) {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), this.settings.timeoutMs);
        try {
          const response = await fetch(url, { ...options, signal: controller.signal as never, redirect: 'error' });
          if (response.ok && opts.binary) {
            return {
              status: response.status,
              json: {},
              bytes: await readCapped(response, opts.maxBytes ?? MAX_SPACE_REPO_BYTES),
              contentType: response.headers.get('content-type') ?? undefined
            };
          }
          const text = await response.text();
          let json: Record<string, unknown> = {};
          try {
            const parsed = text ? JSON.parse(text) : {};
            json = parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
          } catch {
            json = {};
          }
          if (response.ok || opts.allowStatus?.includes(response.status)) {
            return { status: response.status, json, bytes: null };
          }
          if (isTransientStatus(response.status) && attempt < this.settings.maxAttempts) {
            await sleep(
              fullJitterDelayMs(
                this.settings.baseDelayMs,
                this.settings.backoffFactor,
                attempt,
                this.settings.maxDelayMs
              )
            );
            continue;
          }
          throw new MoleculerError(
            sanitizeErrorMessage(`ATProto space request failed with status ${response.status} (${errorName(json)})`),
            response.status === 401 || response.status === 403 ? 401 : 502,
            ERROR_CODE
          );
        } catch (error) {
          lastError = error;
          if (attempt < this.settings.maxAttempts && isTransientNetworkError(error)) {
            await sleep(
              fullJitterDelayMs(
                this.settings.baseDelayMs,
                this.settings.backoffFactor,
                attempt,
                this.settings.maxDelayMs
              )
            );
            continue;
          }
          if (error instanceof MoleculerError) throw error;
          throw new MoleculerError(
            sanitizeErrorMessage((error as Error | null | undefined)?.message || 'ATProto space request failed'),
            502,
            ERROR_CODE
          );
        } finally {
          clearTimeout(timer);
        }
      }
      throw new MoleculerError(
        sanitizeErrorMessage(
          (lastError as Error | null | undefined)?.message || 'ATProto space request failed after retries'
        ),
        502,
        ERROR_CODE
      );
    },

    normalizePdsUrl(this: SpaceTransferServiceThis, rawUrl: unknown) {
      let parsed: URL;
      try {
        parsed = new URL(String(rawUrl || '').trim());
      } catch {
        throw new MoleculerError('Invalid PDS URL', 400, ERROR_CODE);
      }
      if (parsed.username || parsed.password || parsed.search || parsed.hash) {
        throw new MoleculerError('Invalid PDS URL', 400, ERROR_CODE);
      }
      const isLocalhost =
        parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1' || parsed.hostname === '[::1]';
      const allowedScheme =
        parsed.protocol === 'https:' ||
        (this.settings.allowHttpLocalhost && isLocalhost && parsed.protocol === 'http:');
      if (!allowedScheme) throw new MoleculerError('PDS URL must use HTTPS', 400, ERROR_CODE);
      return parsed.origin;
    }
  }
};

// Moleculer's service loader reads the default export.
export default AtprotoSpaceTransferService;
