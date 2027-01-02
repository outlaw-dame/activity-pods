// pg 8 ships without type declarations, and @types/pg is not a backend
// dependency. The parts the backend's TypeScript uses are declared here.
// Nothing checks these against the package, so update them when the package changes.
declare module 'pg' {
  namespace pg {
    interface QueryResult {
      // Rows are whatever the query selects.
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      rows: any[];
      rowCount: number | null;
    }

    class Client {
      constructor(config?: Record<string, unknown>);
      connect(): Promise<void>;
      query(sql: string, params?: unknown[]): Promise<QueryResult>;
      end(): Promise<void>;
    }
  }

  export = pg;
}
