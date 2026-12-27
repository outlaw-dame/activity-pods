/**
 * Deploys moved traffic to a new backend before its services had started, and those requests failed. The readiness
 * route answers 200 only once every service on the node has started, so a health check can wait for it.
 */
const { ReadinessService, isReady, READY_PATH, HEALTHCHECK_PATH } = require('../services/readiness.service.mts');

interface Broker {
  started: boolean;
  stopping: boolean;
}
interface ReadinessMeta {
  $statusCode?: number;
  $responseHeaders?: Record<string, string>;
}
interface AddRouteParams {
  route: { path: string; aliases?: Record<string, string>; [key: string]: unknown };
  toBottom?: boolean;
}

function call(broker: Broker) {
  const ctx: { meta: ReadinessMeta } = { meta: {} };
  const body = ReadinessService.actions.get.handler.call({ broker }, ctx);
  return { body, status: ctx.meta.$statusCode, headers: ctx.meta.$responseHeaders };
}

test('503 while services are starting', () => {
  const res = call({ started: false, stopping: false });
  expect(res.status).toBe(503);
  expect(res.body).toEqual({ status: 'starting' });
  expect(res.headers).toEqual({ 'Cache-Control': 'no-store', 'Retry-After': '5' });
});

test('200 once every service has started', () => {
  const res = call({ started: true, stopping: false });
  expect(res.status).toBe(200);
  expect(res.body).toEqual({ status: 'ready' });
  expect(res.headers).toEqual({ 'Cache-Control': 'no-store' });
});

test('503 again while the node stops', () => {
  expect(isReady({ started: true, stopping: true })).toBe(false);
  expect(call({ started: true, stopping: true }).status).toBe(503);
});

test('the routes sit under /.well-known and /api/ready, open to the health check, before the catch-all routes', async () => {
  const calls: { action: string; params: AddRouteParams }[] = [];
  const broker = {
    started: false,
    stopping: false,
    call: async (action: string, params: AddRouteParams) => calls.push({ action, params })
  };
  await ReadinessService.started.call({ broker });
  expect(READY_PATH).toBe('/.well-known/ready');
  // Railway's health check path takes only letters, digits, '/' and '_'.
  expect(HEALTHCHECK_PATH).toMatch(/^[A-Za-z0-9/_]+$/);
  expect(calls.map(c => c.params.route.path)).toEqual([READY_PATH, HEALTHCHECK_PATH]);
  for (const { action, params } of calls) {
    expect(action).toBe('api.addRoute');
    expect(params.toBottom).toBe(false);
    expect(params.route).toMatchObject({ authentication: false, authorization: false });
    expect(params.route.aliases).toEqual({ 'GET /': 'readiness.get', 'HEAD /': 'readiness.get' });
  }
});
