// ioredis 4 ships without type declarations, and @types/ioredis is not a
// backend dependency. The parts the backend's TypeScript uses are declared here.
// Nothing checks these against the package, so update them when the package changes.
declare module 'ioredis' {
  class Redis {
    constructor(url?: string, options?: Record<string, unknown>);
    /** The connection state, such as 'wait', 'connecting', 'ready' or 'end'. */
    status: string;
    connect(): Promise<void>;
    ping(): Promise<string>;
    on(event: 'error', listener: (error: Error) => void): this;
    publish(channel: string, message: string): Promise<number>;
    quit(): Promise<string>;
    disconnect(): void;
    pipeline(): {
      zadd(key: string, score: number, member: string): unknown;
      zremrangebyscore(key: string, min: string | number, max: string | number): unknown;
      zremrangebyrank(key: string, start: number, stop: number): unknown;
      expire(key: string, seconds: number): unknown;
      zscore(key: string, member: string): unknown;
      exec(): Promise<[Error | null, unknown][]>;
    };
    multi(): {
      zadd(key: string, score: number, member: string): unknown;
      zremrangebyscore(key: string, min: string | number, max: string | number): unknown;
      zcard(key: string): unknown;
      pexpire(key: string, milliseconds: number): unknown;
      exec(): Promise<[Error | null, unknown][]>;
    };
    del(...keys: string[]): Promise<number>;
    get(key: string): Promise<string | null>;
    getdel(key: string): Promise<string | null>;
    eval(script: string, numKeys: number, ...args: (string | number)[]): Promise<unknown>;
    scard(key: string): Promise<number>;
    sadd(key: string, ...members: string[]): Promise<number>;
    srem(key: string, ...members: string[]): Promise<number>;
    smembers(key: string): Promise<string[]>;
    set(key: string, value: string, ...args: (string | number)[]): Promise<string | null>;
    exists(...keys: string[]): Promise<number>;
    scan(cursor: string | number, ...args: (string | number)[]): Promise<[string, string[]]>;
    zrevrangebyscore(
      key: string,
      max: string | number,
      min: string | number,
      ...args: (string | number)[]
    ): Promise<string[]>;
    zrevrange(key: string, start: number, stop: number): Promise<string[]>;
    lpush(key: string, ...values: string[]): Promise<number>;
    ltrim(key: string, start: number, stop: number): Promise<string>;
    lrange(key: string, start: number, stop: number): Promise<string[]>;
    incr(key: string): Promise<number>;
    pexpire(key: string, milliseconds: number): Promise<number>;
    info(section?: string): Promise<string>;
    unlink(...keys: string[]): Promise<number>;
    dumpBuffer(key: string): Promise<Buffer | null>;
    restore(key: string, ttlMs: number, serializedValue: Buffer, ...args: string[]): Promise<string>;
  }

  export = Redis;
}
