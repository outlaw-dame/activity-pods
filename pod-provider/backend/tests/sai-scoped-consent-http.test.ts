const {
  makeDisposableConsentHttp,
  disposableConsentHttpEnabled
} = require('../services/utils/sai-scoped-consent-http.mts');
const env = {
  NODE_ENV: 'test',
  APODS_ATPROTO_TEST_STORAGE_DISPOSABLE: 'confirmed',
  APODS_SAI_SCOPED_ENDPOINT_DISPOSABLE: 'confirmed',
  APODS_SAI_SCOPED_CONSENT_HTTP_DISPOSABLE: 'confirmed',
  SEMAPPS_HOME_URL: 'https://paper-e2e.test:3443/'
};
const params = {
  shapeTreeUri: 'https://shapes.example/tree',
  resourceUri: 'https://paper-e2e.test:3443/p8ms1234567890123456/data/one',
  expectedRevision: 0,
  operationId: '00000000-0000-4000-8000-000000000001',
  authorizations: [{ grantee: 'https://app-e2e.test:3443/app', accessModes: ['acl:Read'] }],
  selection: { groupUri: 'https://app-e2e.test:3443/app#group', needUri: 'https://app-e2e.test:3443/app#need' }
};
// The parts of a Moleculer context the consent handler reads and writes.
interface FakeConsentContext {
  params: typeof params;
  meta: { webId?: string; $responseHeaders?: Record<string, string> };
  call: jest.Mock;
}
let saved: Record<string, string | undefined>;
beforeEach(() => {
  saved = Object.fromEntries(Object.keys(env).map(k => [k, process.env[k]]));
  Object.assign(process.env, env);
});
afterEach(() => {
  for (const [k, v] of Object.entries(saved)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
});
test('consent HTTP contract is separately gated and rejects extra caller authority fields', async () => {
  const flow = {
    reviewPublication: jest.fn(async () => ({ reviewDigest: 'a'.repeat(64) })),
    commitPublication: jest.fn(async () => ({
      permission: { outcome: 'committed-current' },
      publication: { outcome: 'recorded-current' }
    }))
  };
  const factory = jest.fn(async () => flow),
    handle = makeDisposableConsentHttp(factory);
  const ctx: FakeConsentContext = { params, meta: { webId: 'owner' }, call: jest.fn() };
  delete process.env.APODS_SAI_SCOPED_CONSENT_HTTP_DISPOSABLE;
  await expect(handle(ctx, false)).rejects.toMatchObject({ code: 403 });
  expect(factory).not.toHaveBeenCalled();
  Object.assign(process.env, env);
  expect(disposableConsentHttpEnabled({ ...env, NODE_ENV: 'production' })).toBe(false);
  expect(disposableConsentHttpEnabled({ ...env, SEMAPPS_HOME_URL: 'https://production.example/' })).toBe(false);
  for (const extra of [
    { dataset: 'settings' },
    { registrySetUri: 'https://foreign.example/set' },
    { manifest: {} },
    { timestamp: 'now' }
  ]) {
    await expect(handle({ ...ctx, params: { ...params, ...extra } }, false)).rejects.toMatchObject({ code: 403 });
  }
  expect(factory).not.toHaveBeenCalled();
  const reviewed = await handle(ctx, false);
  expect(reviewed.reviewDigest).toHaveLength(64);
  expect(ctx.meta.$responseHeaders).toMatchObject({ 'Cache-Control': 'no-store', Vary: 'Authorization, DPoP' });
  const original = { revision: 0, accessGrantUri: null };
  await handle({ ...ctx, params: { ...params, previous: original, reviewDigest: reviewed.reviewDigest } }, true, true);
  expect(flow.commitPublication).toHaveBeenCalledWith(
    expect.objectContaining({ params: expect.not.objectContaining({ selection: expect.anything() }), meta: ctx.meta }),
    params.selection,
    reviewed.reviewDigest,
    original,
    true
  );
});
test('consent HTTP contract limits concurrent resolver work and releases capacity after errors', async () => {
  // Assigned by the Promise executor below, which runs synchronously.
  let resolve!: (value: { reviewDigest: string }) => void;
  const waiting = new Promise(r => {
    resolve = r;
  });
  const flow = { reviewPublication: jest.fn(() => waiting) };
  const handle = makeDisposableConsentHttp(async () => flow);
  const ctx = () => ({ params, meta: {}, call: jest.fn() });
  const pending = Array.from({ length: 4 }, () => handle(ctx(), false));
  await expect(handle(ctx(), false)).rejects.toMatchObject({ code: 503 });
  resolve({ reviewDigest: 'a'.repeat(64) });
  await Promise.all(pending);
  flow.reviewPublication.mockRejectedValueOnce(Error('private error'));
  await expect(handle(ctx(), false)).rejects.toMatchObject({ code: 403, message: 'Scoped consent unavailable' });
  await expect(handle(ctx(), false)).resolves.toMatchObject({ reviewDigest: 'a'.repeat(64) });
});
