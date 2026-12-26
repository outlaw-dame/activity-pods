jest.mock('node-fetch', () => jest.fn());
const fetch: jest.Mock = require('node-fetch');
const dns: typeof import('node:dns') = require('node:dns');
const {
  AtprotoVerificationService: serviceDefinition
}: typeof import('../services/core/atproto-verification.service.mts') = require('../services/core/atproto-verification.service.mts');

type VerificationServiceThis = ThisParameterType<typeof serviceDefinition.methods.resolveHandleToDid>;
type ServiceMethod = (this: unknown, ...args: unknown[]) => unknown;

function service(settings: Partial<VerificationServiceThis['settings']> = {}) {
  const svc: Record<string, unknown> = {
    settings: { ...serviceDefinition.settings, maxAttempts: 3, baseRetryDelayMs: 100, ...settings }
  };
  for (const [name, fn] of Object.entries(serviceDefinition.methods) as [string, ServiceMethod][])
    svc[name] = fn.bind(svc);
  svc.sleep = jest.fn(async () => undefined);
  return svc as unknown as VerificationServiceThis & { sleep: jest.Mock };
}

function response(status: number, body: unknown = '') {
  return {
    ok: status >= 200 && status < 300,
    status,
    text: async () => (typeof body === 'string' ? body : JSON.stringify(body)),
    json: async () => (typeof body === 'string' ? JSON.parse(body) : body)
  };
}

const DID = 'did:plc:abcdefghijklmnopqrstuvwx';

describe('atproto-verification: handle resolution through DNS', () => {
  let resolveTxt: jest.SpiedFunction<typeof dns.promises.resolveTxt>;
  beforeEach(() => {
    fetch.mockReset();
    resolveTxt = jest.spyOn(dns.promises, 'resolveTxt');
  });
  afterEach(() => resolveTxt.mockRestore());

  test('a handle with no well-known DID resolves through its _atproto TXT record', async () => {
    const svc = service();
    fetch.mockResolvedValue(response(404, 'not found'));
    resolveTxt.mockResolvedValue([['unrelated'], [`did=${DID}`]]);
    await expect(svc.resolveHandleToDid('alice.example.com')).resolves.toBe(DID);
    expect(resolveTxt).toHaveBeenCalledWith('_atproto.alice.example.com');
  });

  test('no TXT record is a resolution failure, not a crash', async () => {
    const svc = service();
    fetch.mockResolvedValue(response(404, 'not found'));
    resolveTxt.mockRejectedValue(Object.assign(new Error('nodata'), { code: 'ENODATA' }));
    await expect(svc.resolveHandleToDid('alice.example.com')).rejects.toMatchObject({
      code: 400,
      type: 'ATPROTO_HANDLE_RESOLUTION_FAILED'
    });
  });

  test('a transient DNS failure is retried', async () => {
    const svc = service();
    fetch.mockResolvedValue(response(404, 'not found'));
    resolveTxt
      .mockRejectedValueOnce(Object.assign(new Error('refused'), { code: 'ECONNREFUSED' }))
      .mockResolvedValueOnce([[`did=${DID}`]]);
    await expect(svc.resolveHandleToDid('alice.example.com')).resolves.toBe(DID);
    expect(resolveTxt).toHaveBeenCalledTimes(2);
    expect(svc.sleep).toHaveBeenCalledTimes(1);
  });

  test('a DNS failure that lasts every attempt is the remote-unavailable error', async () => {
    const svc = service();
    fetch.mockResolvedValue(response(404, 'not found'));
    resolveTxt.mockRejectedValue(Object.assign(new Error('timed out'), { code: 'ETIMEDOUT' }));
    await expect(svc.resolveHandleToDid('alice.example.com')).rejects.toMatchObject({
      code: 503,
      type: 'ATPROTO_REMOTE_UNAVAILABLE'
    });
    expect(resolveTxt).toHaveBeenCalledTimes(3);
  });
});

describe('atproto-verification: fetchWithRetry on a retryable status', () => {
  beforeEach(() => fetch.mockReset());

  test.each([408, 425, 429])('a %i on the last attempt is the remote-unavailable error', async status => {
    const svc = service();
    fetch.mockResolvedValue(response(status, { error: 'slow down' }));
    await expect(svc.resolveDidDocument(DID)).rejects.toMatchObject({
      code: 503,
      type: 'ATPROTO_REMOTE_UNAVAILABLE'
    });
    expect(fetch).toHaveBeenCalledTimes(3);
  });

  test('a 429 followed by a success still succeeds', async () => {
    const svc = service();
    fetch.mockResolvedValueOnce(response(429, '')).mockResolvedValueOnce(response(200, 'ok'));
    const result = await svc.fetchTextWithRetry('https://x.example/', {}, { responseLabel: 'x' });
    expect(result).toEqual({ status: 200, body: 'ok' });
  });

  test('an allowed status is still returned', async () => {
    const svc = service();
    fetch.mockResolvedValue(response(404, 'nope'));
    const result = await svc.fetchTextWithRetry('https://x.example/', {}, { allowStatuses: [404] });
    expect(result.status).toBe(404);
    expect(fetch).toHaveBeenCalledTimes(1);
  });
});
