// Characters Node.js refuses in an HTTP status message (checkInvalidHeaderChar in node:_http_common).
const INVALID_STATUS_MESSAGE_CHARS = /[^\t\x20-\x7e\x80-\xff]/g;

// A status line is not the place for a whole SPARQL error. Keep it short so an
// overloaded triplestore's multi-kilobyte message is not echoed to clients.
export const MAX_STATUS_MESSAGE_LENGTH = 256;

/** The parts of a Moleculer Context the middleware reads. */
interface StatusMessageContext {
  meta?: { $statusMessage?: unknown } | null;
}
type ActionHandler = (ctx: StatusMessageContext) => unknown;

export function sanitizeStatusMessage<T>(message: T): T | string {
  if (typeof message !== 'string') return message;
  const cleaned = message.replace(INVALID_STATUS_MESSAGE_CHARS, ' ');
  return cleaned.length > MAX_STATUS_MESSAGE_LENGTH ? cleaned.slice(0, MAX_STATUS_MESSAGE_LENGTH) : cleaned;
}

/**
 * Port of upstream ActivityPods 2b084319 (Oct 8, 2026).
 *
 * SemApps LDP API actions copy the error message into ctx.meta.$statusMessage.
 * A message Node.js refuses (for example a multi-line SPARQL error returned by an
 * overloaded Fuseki) made moleculer-web throw ERR_INVALID_CHAR outside its error
 * handler, which crashed the whole backend. Replace the refused characters.
 */
export function SanitizeStatusMessageMiddleware() {
  return {
    name: 'SanitizeStatusMessageMiddleware',
    localAction(next: ActionHandler) {
      return async function sanitizeStatusMessageHandler(ctx: StatusMessageContext) {
        try {
          return await next(ctx);
        } finally {
          if (ctx && ctx.meta && typeof ctx.meta.$statusMessage === 'string') {
            ctx.meta.$statusMessage = sanitizeStatusMessage(ctx.meta.$statusMessage);
          }
        }
      };
    }
  };
}
