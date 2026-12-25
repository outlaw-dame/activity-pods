/**
 * Reading the Pods' datasets out of our Oxigraph server for a backup: the dataset list (`GET /$/datasets`) and each
 * dataset's whole content as N-Quads from one snapshot (`GET /<dataset>/data?backup=1`, patch 0005), streamed. The
 * dump is checked by DumpVerifier as it passes; this module only opens it.
 */
import { Readable, Transform } from 'node:stream';
import type { TransformCallback } from 'node:stream';
import type { ReadableStream as NodeWebReadableStream } from 'node:stream/web';

export interface TriplestoreTarget {
  url: string;
  user: string;
  password: string;
}

type FetchLike = (url: string, init: RequestInit) => Promise<Response>;

export interface OxigraphSourceOptions {
  /** Give up on a dump that sends nothing for this long (default two minutes). */
  idleTimeoutMs?: number;
  fetchImpl?: FetchLike;
}

/** The dataset was deleted between the listing and its dump (an account deleted during the run). */
export class DatasetGoneError extends Error {
  constructor(dataset: string) {
    super(`dataset ${dataset} no longer exists`);
    this.name = 'DatasetGoneError';
  }
}

// The same rule as the store client (utils/triplestore-mirror.mts): a name that cannot become another path.
export function assertDatasetName(dataset: string): void {
  if (!dataset || dataset === '.' || dataset === '..' || /[/\\?#%\s]/.test(dataset)) {
    throw new Error(`Invalid dataset name ${JSON.stringify(dataset)}`);
  }
}

export function createOxigraphSource(target: TriplestoreTarget, options: OxigraphSourceOptions = {}) {
  const root = target.url.replace(/\/+$/, '');
  const authorization = `Basic ${Buffer.from(`${target.user}:${target.password}`).toString('base64')}`;
  const fetchImpl: FetchLike = options.fetchImpl ?? ((url, init) => fetch(url, init));
  const idleTimeoutMs = options.idleTimeoutMs ?? 120_000;

  return {
    async listDatasets(signal?: AbortSignal): Promise<string[]> {
      const timeout = AbortSignal.timeout(30_000);
      const response = await fetchImpl(`${root}/$/datasets`, {
        headers: { Authorization: authorization, Accept: 'application/json' },
        signal: signal ? AbortSignal.any([signal, timeout]) : timeout
      });
      if (!response.ok) throw new Error(`GET /$/datasets: ${response.status}`);
      const body = (await response.json()) as { datasets?: { 'ds.name'?: unknown }[] };
      if (!Array.isArray(body.datasets)) throw new Error('GET /$/datasets: unexpected answer');
      const names = body.datasets.map(d => String(d['ds.name'] ?? '').replace(/^\//, ''));
      names.forEach(assertDatasetName);
      return names.sort();
    },

    /**
     * The dataset's backup dump as a stream; it errors if the server goes quiet for idleTimeoutMs, or when `signal`
     * aborts. A 404 throws DatasetGoneError: the caller decides whether the dataset was really deleted.
     */
    async openDump(dataset: string, signal?: AbortSignal): Promise<Readable> {
      assertDatasetName(dataset);
      const controller = new AbortController();
      let timer = setTimeout(() => controller.abort(new Error('the dump stalled')), idleTimeoutMs);
      const onAbort = () => controller.abort(signal?.reason ?? new Error('aborted'));
      if (signal?.aborted) onAbort();
      else signal?.addEventListener('abort', onAbort, { once: true });
      const release = () => {
        clearTimeout(timer);
        signal?.removeEventListener('abort', onAbort);
      };
      const response = await fetchImpl(`${root}/${encodeURIComponent(dataset)}/data?backup=1`, {
        headers: { Authorization: authorization, Accept: 'application/n-quads' },
        signal: controller.signal
      }).catch(error => {
        release();
        throw error;
      });
      if (!response.ok || !response.body) {
        release();
        if (response.status === 404) throw new DatasetGoneError(dataset);
        const text = await response.text().catch(() => '');
        throw new Error(`GET /${dataset}/data?backup=1: ${response.status} ${text.slice(0, 200)}`);
      }
      const watchdog = new Transform({
        transform(chunk: Buffer, _encoding: BufferEncoding, callback: TransformCallback) {
          clearTimeout(timer);
          timer = setTimeout(() => controller.abort(new Error('the dump stalled')), idleTimeoutMs);
          callback(null, chunk);
        },
        flush(callback: TransformCallback) {
          clearTimeout(timer);
          callback();
        }
      });
      watchdog.on('close', release);
      const body = Readable.fromWeb(response.body as unknown as NodeWebReadableStream);
      // pipe() does not pass errors on; a failed or aborted body must fail the dump.
      body.on('error', error => watchdog.destroy(error));
      watchdog.on('close', () => body.destroy());
      return body.pipe(watchdog);
    }
  };
}

export type OxigraphSource = ReturnType<typeof createOxigraphSource>;
