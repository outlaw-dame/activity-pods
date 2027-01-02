/**
 * POST /api/internal/operator-alerts: the sidecar tells the people who run this server that something needs them,
 * such as a service that stopped reading from Redpanda. It is mailed to SEMAPPS_OPERATOR_EMAIL. Without that address
 * the alert is only logged, and the answer says so.
 */
import moleculer from 'moleculer';
import { internalTokenMatches, readInternalToken } from '../lib/internal-bearer-token.mts';

const { MoleculerError } = moleculer.Errors;

interface OperatorAlertContext {
  params: { title: string; lines: string[] };
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}
interface OperatorAlertServiceThis {
  settings: { auth: { bearerToken: string }; operatorEmail: string };
  broker: { call: (action: string, params: Record<string, unknown>) => Promise<unknown> };
  logger: { info: (message: string) => void; warn: (message: string) => void };
  sent: number[];
}

/** Mails an hour at most, so that a fault that comes and goes can't use up the mail quota. */
const HOURLY_LIMIT = 10;
const HOUR_MS = 3_600_000;
const oneLine = (text: string) => text.replace(/\s+/g, ' ').trim();

export const InternalOperatorAlertApiService = {
  name: 'internal-operator-alert-api',
  dependencies: ['api'],
  settings: {
    auth: { bearerToken: readInternalToken() },
    operatorEmail: (process.env.SEMAPPS_OPERATOR_EMAIL || '').trim(),
    // Kept out of what other services can list.
    $secureSettings: ['auth', 'operatorEmail']
  },

  created(this: OperatorAlertServiceThis) {
    this.sent = [];
  },

  async started(this: OperatorAlertServiceThis) {
    const { bearerToken } = this.settings.auth;
    await this.broker.call('api.addRoute', {
      route: {
        name: 'internal-operator-alert-api',
        path: '/api/internal/operator-alerts',
        authorization: false,
        authentication: false,
        bodyParsers: { json: { strict: true, limit: '32kb' } },
        onBeforeCall(_ctx: unknown, _route: unknown, req: { headers: { authorization?: string } }) {
          const token = /^Bearer\s+(\S+)$/i.exec((req.headers.authorization || '').trim())?.[1];
          if (!internalTokenMatches(token, bearerToken)) throw new MoleculerError('Unauthorized', 401, 'AUTH_FAILED');
        },
        aliases: { 'POST /': 'internal-operator-alert-api.receive' }
      },
      toBottom: false
    });
  },

  actions: {
    receive: {
      visibility: 'published',
      params: {
        title: { type: 'string', min: 1, max: 150 },
        lines: { type: 'array', min: 1, max: 50, items: { type: 'string', max: 500 } }
      },
      async handler(this: OperatorAlertServiceThis, ctx: OperatorAlertContext) {
        const title = oneLine(ctx.params.title);
        const lines = ctx.params.lines.map(oneLine);
        this.logger.warn(`[OperatorAlert] ${title}: ${lines.join(' ')}`);
        if (!this.settings.operatorEmail) return { sent: false };

        const now = Date.now();
        this.sent = this.sent.filter(at => now - at < HOUR_MS);
        if (this.sent.length >= HOURLY_LIMIT) throw new MoleculerError('Too many alerts', 429, 'TOO_MANY_ALERTS');
        this.sent.push(now);
        await ctx.call('mail-notifications.operatorAlert', { to: this.settings.operatorEmail, title, lines });
        return { sent: true };
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default InternalOperatorAlertApiService;
