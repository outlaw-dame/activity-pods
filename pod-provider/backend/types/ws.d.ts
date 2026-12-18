// The part of ws 8 (package "ws") the TypeScript services use. Upstream ships no types; @types/ws isn't a dependency.
declare module 'ws' {
  import type { EventEmitter } from 'node:events';
  import type { ClientRequest, IncomingMessage } from 'node:http';

  namespace WebSocket {
    type RawData = Buffer | ArrayBuffer | Buffer[];
    interface ClientOptions {
      headers?: Record<string, string | string[]>;
      handshakeTimeout?: number;
    }
  }

  class WebSocket extends EventEmitter {
    static readonly CONNECTING: 0;
    static readonly OPEN: 1;
    static readonly CLOSING: 2;
    static readonly CLOSED: 3;
    constructor(address: string | URL, options?: WebSocket.ClientOptions);
    readonly readyState: 0 | 1 | 2 | 3;
    readonly bufferedAmount: number;
    send(data: WebSocket.RawData | string, options?: { binary?: boolean }): void;
    close(code?: number, reason?: string | Buffer): void;
    terminate(): void;
    on(event: 'message', listener: (data: WebSocket.RawData, isBinary: boolean) => void): this;
    on(event: 'unexpected-response', listener: (request: ClientRequest, response: IncomingMessage) => void): this;
    on(event: 'error', listener: (error: Error) => void): this;
    on(event: 'close', listener: (code: number, reason: Buffer) => void): this;
    on(event: 'open', listener: () => void): this;
    addEventListener(type: 'message', listener: (event: { data: WebSocket.RawData | string }) => void): void;
    addEventListener(type: 'close' | 'error', listener: (event: unknown) => void): void;
  }

  /** The server side, as mixins/websocket.mts uses it (noServer mode, upgrades handed over by the HTTP server). */
  export class WebSocketServer extends EventEmitter {
    constructor(options: { noServer?: boolean });
    handleUpgrade(
      request: IncomingMessage,
      socket: import('node:stream').Duplex,
      head: Buffer,
      callback: (webSocket: WebSocket, request: IncomingMessage) => void
    ): void;
  }

  export default WebSocket;
}
