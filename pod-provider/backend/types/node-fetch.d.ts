// node-fetch 2 ships without type declarations, and @types/node-fetch is not a
// backend dependency. The parts the backend's TypeScript uses are declared here.
// Nothing checks these against the package, so update them when the package changes.
declare module 'node-fetch' {
  import type { Agent as HttpAgent } from 'node:http';
  import type { Agent as HttpsAgent } from 'node:https';
  import type { Readable } from 'node:stream';

  interface Headers {
    get(name: string): string | null;
  }

  interface Response {
    readonly ok: boolean;
    readonly status: number;
    readonly statusText: string;
    readonly headers: Headers;
    readonly body: Readable;
    json(): Promise<unknown>;
    text(): Promise<string>;
    buffer(): Promise<Buffer>;
  }

  interface RequestInit {
    method?: string;
    headers?: Record<string, string>;
    body?: string | Buffer | NodeJS.ReadableStream;
    redirect?: 'follow' | 'manual' | 'error';
    signal?: AbortSignal;
    follow?: number;
    timeout?: number;
    size?: number;
    agent?: HttpAgent | HttpsAgent | ((parsedUrl: URL) => HttpAgent | HttpsAgent);
  }

  function fetch(url: string, init?: RequestInit): Promise<Response>;

  export default fetch;
  export type { Headers, RequestInit, Response };
}
