// ioredis 4 ships without type declarations, and @types/ioredis is not a
// backend dependency. The parts the backend's TypeScript uses are declared here.
// Nothing checks these against the package, so update them when the package changes.
declare module 'ioredis' {
  class Redis {
    constructor(url?: string);
    on(event: 'error', listener: (error: Error) => void): this;
    publish(channel: string, message: string): Promise<number>;
    quit(): Promise<string>;
    disconnect(): void;
  }

  export = Redis;
}
