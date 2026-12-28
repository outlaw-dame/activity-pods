/**
 * Whose media the CDN served, for the Pods in the provider's Bandwidth card. Cloudflare says which files were served
 * (cdn-traffic.mts); a file's name starts with its SHA-256, and two servers know whose it is:
 *
 * - The media service: the addresses its bytes came in from, a Pod's own upload among them, or that it is a copy of
 *   media from another server, which belongs to no Pod.
 * - The federation server: the accounts that hold it as an upload through ATProto (the Bluesky app).
 *
 * Both are asked by SHA-256, up to 1,000 at a time, and only when Cloudflare is.
 */
import { keepingForMinutes, readCdnFiles, readCdnSettings, readCdnTraffic } from './cdn-traffic.mts';
import type { CdnFile, CdnTraffic } from './cdn-traffic.mts';
import { podNameOf } from './pod-storage.mts';
import { readRemoteMediaSettings } from './remote-media-links.mts';

const FILES_PER_CALL = 1_000;
const TIMEOUT_MS = 5_000;
const SHA256 = /^[0-9a-f]{64}$/;

export interface OwnedCdnFile extends CdnFile {
  /** The names of the Pods whose file it is, deleted Pods included; none for a file nobody here is known to own. */
  pods: string[];
  /** A copy of media from another server. */
  remote: boolean;
}
export interface CdnUsage extends CdnTraffic {
  /** null when it couldn't be told whose they are; `problem` says why. */
  files: OwnedCdnFile[] | null;
  problem?: string;
}
type PostFetch = (
  url: string,
  init: { method: string; headers: Record<string, string>; body: string; signal: AbortSignal }
) => Promise<{ ok: boolean; status: number; json: () => Promise<unknown> }>;

export interface OwnerServers {
  /** The origin of this server's Pods. */
  origin: string;
  media: { baseUrl: string; token: string };
  federation: { baseUrl: string; token: string };
}

/** Any refusal is an error: with one server silent, its files would read as nobody's. */
export async function findOwners(
  files: CdnFile[],
  { origin, media, federation }: OwnerServers,
  fetchImpl: PostFetch = fetch
): Promise<OwnedCdnFile[]> {
  const ids = files.map(file => file.sha256).filter((id): id is string => id !== null && SHA256.test(id));
  const pods = new Map<string, Set<string>>(ids.map(id => [id, new Set()]));
  const remote = new Set<string>();
  const add = (id: string, url: unknown) => {
    const name = typeof url === 'string' ? podNameOf(url) : null;
    if (name) pods.get(id)?.add(name);
  };
  const ask = async (url: string, token: string, body: unknown): Promise<unknown> => {
    const response = await fetchImpl(url, {
      method: 'POST',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(TIMEOUT_MS)
    });
    if (!response.ok) throw new Error(`${new URL(url).pathname} answered ${response.status}`);
    return response.json();
  };

  const calls: Promise<void>[] = [];
  for (let start = 0; start < ids.length; start += FILES_PER_CALL) {
    const sha256 = ids.slice(start, start + FILES_PER_CALL);
    calls.push(
      ask(`${media.baseUrl}/internal/media/owners`, media.token, { sha256, origin }).then(answer => {
        const { owners } = answer as { owners: Record<string, { sources: string[]; remote: boolean }> };
        for (const [id, owner] of Object.entries(owners)) {
          for (const url of owner.sources) add(id, url);
          if (owner.remote) remote.add(id);
        }
      }),
      ask(`${federation.baseUrl}/internal/admin/blob-holders`, federation.token, { sha256 }).then(answer => {
        const { holders } = answer as { holders: Record<string, string[]> };
        for (const [id, webIds] of Object.entries(holders)) for (const webId of webIds) add(id, webId);
      })
    );
  }
  await Promise.all(calls);
  return files.map(file => ({
    ...file,
    pods: [...(pods.get(file.sha256 ?? '') ?? [])],
    remote: file.sha256 !== null && remote.has(file.sha256)
  }));
}

/** What the CDN served and whose it was; null when Cloudflare isn't set up. */
export function createCdnUsage(settings: Omit<OwnerServers, 'media'>): () => Promise<CdnUsage | null> {
  return keepingForMinutes(async () => {
    const cloudflare = readCdnSettings();
    if (!cloudflare.token || cloudflare.hosts.length === 0) return null;
    const { pipelineOrigin, token } = readRemoteMediaSettings();
    const owned = async () => {
      if (!pipelineOrigin || !token || !settings.federation.baseUrl || !settings.federation.token) {
        throw new Error('the media service or the federation server is not set up');
      }
      return findOwners(await readCdnFiles(cloudflare), { ...settings, media: { baseUrl: pipelineOrigin, token } });
    };
    const [traffic, files] = await Promise.all([
      readCdnTraffic(cloudflare),
      owned().catch((error: unknown) => (error as Error)?.message || String(error))
    ]);
    if (!traffic) return null;
    return typeof files === 'string' ? { ...traffic, files: null, problem: files } : { ...traffic, files };
  });
}
