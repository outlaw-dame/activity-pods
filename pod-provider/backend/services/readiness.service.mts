/**
 * GET /.well-known/ready: 200 once every service on this node has started, 503 before that and while it stops.
 *
 * moleculer-web answers as soon as the api service is up, while other services are still starting and adding their
 * routes, so requests that arrived early failed ("auth.authenticate is not registered", or an /api/... path read
 * as a Pod resource). A platform health check on this path (Railway's healthcheckPath) moves traffic to a new
 * deployment only when it can serve it. The path is under /.well-known, so no username can take it. Railway's
 * health check path takes only letters, digits, '/' and '_', so the same answer is also at /api/ready ("api" is a
 * reserved username).
 */

/** The parts of the broker the action reads. */
interface ReadinessBroker {
  started: boolean;
  stopping: boolean;
}
/** The parts of the service the lifecycle handler and the action use. */
interface ReadinessServiceThis {
  broker: ReadinessBroker & { call: (action: string, params: Record<string, unknown>) => Promise<unknown> };
}
/** The parts of a Moleculer Context the action uses. */
interface ReadinessContext {
  meta: { $statusCode?: number; $responseHeaders?: Record<string, string> };
}

export const READY_PATH = '/.well-known/ready';
export const HEALTHCHECK_PATH = '/api/ready';

/** Whether the node can serve requests: every local service started, and it is not stopping. */
export function isReady(broker: ReadinessBroker): boolean {
  return broker.started === true && broker.stopping !== true;
}

export const ReadinessService = {
  name: 'readiness',
  dependencies: ['api'],

  async started(this: ReadinessServiceThis) {
    for (const [name, path] of [
      ['readiness', READY_PATH],
      ['readiness-healthcheck', HEALTHCHECK_PATH]
    ]) {
      await this.broker.call('api.addRoute', {
        route: {
          name,
          path,
          authorization: false,
          authentication: false,
          aliases: {
            'GET /': 'readiness.get',
            'HEAD /': 'readiness.get'
          }
        },
        toBottom: false
      });
    }
  },

  actions: {
    get: {
      visibility: 'published',
      handler(this: ReadinessServiceThis, ctx: ReadinessContext) {
        const ready = isReady(this.broker);
        ctx.meta.$statusCode = ready ? 200 : 503;
        ctx.meta.$responseHeaders = {
          'Cache-Control': 'no-store',
          ...(ready ? {} : { 'Retry-After': '5' })
        };
        return { status: ready ? 'ready' : 'starting' };
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default ReadinessService;
