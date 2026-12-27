// oidc-provider 8 ships without type declarations, and @types/oidc-provider is not a
// backend dependency. The parts the backend's TypeScript uses are declared here.
// Nothing checks these against the package, so update them when the package changes.
declare module 'oidc-provider' {
  import type { IncomingMessage, ServerResponse } from 'node:http';

  /** An authorization interaction, as interactionDetails answers it. */
  interface Interaction {
    uid: string;
    exp: number;
    returnTo: string;
    prompt?: { name?: string };
    result?: unknown;
    params: Record<string, string | undefined>;
  }

  class Provider {
    constructor(issuer: string, configuration: object);
    /** Whether the provider trusts reverse proxy headers. */
    proxy: boolean;
    /** The provider is an EventEmitter; server_error carries an error it answered with a bare 500. */
    on(event: 'server_error', listener: (ctx: unknown, err: unknown) => void): this;
    callback(): (req: IncomingMessage, res: ServerResponse, next?: (error?: unknown) => void) => unknown;
    interactionDetails(req: IncomingMessage, res: ServerResponse): Promise<Interaction>;
    interactionResult(
      req: IncomingMessage,
      res: ServerResponse,
      result: Record<string, unknown>,
      options?: { mergeWithLastSubmission?: boolean }
    ): Promise<string>;
  }

  const errors: {
    AccessDenied: new (description?: string) => Error;
  };

  export default Provider;
  /** The default interaction policy (a prompt collection) and the class its checks are made of. */
  const interactionPolicy: {
    base(): { get(name: string): { checks: { add(check: unknown): void } } | undefined };
    Check: {
      new (reason: string, description: string, error: string, check: (ctx: never) => Promise<boolean>): unknown;
      REQUEST_PROMPT: boolean;
      NO_NEED_TO_PROMPT: boolean;
    };
  };

  export { errors, interactionPolicy };
  export type { Interaction };
}
