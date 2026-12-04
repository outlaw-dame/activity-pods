'use strict';

// Characters Node.js refuses in an HTTP status message (checkInvalidHeaderChar in node:_http_common).
const INVALID_STATUS_MESSAGE_CHARS = /[^\t\x20-\x7e\x80-\xff]/g;

// A status line is not the place for a whole SPARQL error. Keep it short so an
// overloaded triplestore's multi-kilobyte message is not echoed to clients.
const MAX_STATUS_MESSAGE_LENGTH = 256;

function sanitizeStatusMessage(message) {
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
function SanitizeStatusMessageMiddleware() {
  return {
    name: 'SanitizeStatusMessageMiddleware',
    localAction(next) {
      return async function sanitizeStatusMessageHandler(ctx) {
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

module.exports = SanitizeStatusMessageMiddleware;
module.exports.sanitizeStatusMessage = sanitizeStatusMessage;
module.exports.MAX_STATUS_MESSAGE_LENGTH = MAX_STATUS_MESSAGE_LENGTH;
