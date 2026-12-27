/** The Overview's System Health and Federation Status: what each part's answer means, and one part failing alone. */
process.env.SEMAPPS_AVAILABLE_LOCALES ||= 'en';
process.env.SEMAPPS_AUTH_RESERVED_USER_NAMES ||= '';
const { readFederation, readProviderStatus } = require('../lib/provider-status.mts');
const { UserSettingsApiService } = require('../services/dashboard/user-settings-api.service.mts');

const READY = {
  status: 'ready',
  atprotoRepo: { ready: true },
  queues: { outbound: { pending: 3 } },
  workers: { inbound: true, outbound: true }
};
const RUNNING = { state: 'ready', activitypub: 'running', atproto: 'running', deliveriesInProgress: 3 };
const DOWN = { state: 'down', activitypub: 'stopped', atproto: 'stopped', deliveriesInProgress: null };
const ok = async () => 'ok';
const fails = async () => {
  throw new Error('connect ECONNREFUSED 10.0.0.7:6379');
};
const hangs = () => new Promise(() => undefined);

describe('readFederation', () => {
  test.each([
    ['both networks up', READY, RUNNING],
    [
      'the ATProto repositories down',
      { ...READY, atprotoRepo: { ready: false, reason: 'shard-0' } },
      { ...RUNNING, atproto: 'stopped' }
    ],
    ['a server without ATProto', { ...READY, atprotoRepo: undefined }, { ...RUNNING, atproto: 'off' }],
    [
      'ActivityPub workers turned off',
      { ...READY, workers: { inbound: true, outbound: false } },
      { ...RUNNING, activitypub: 'off' }
    ],
    ['a server still starting', { status: 'starting' }, { ...DOWN, state: 'starting' }],
    ['a failed start', { status: 'startup_failed' }, DOWN],
    ['an answer that is not one', 'Bad gateway', DOWN],
    ['no answer', null, DOWN]
  ])('%s', (_what, answer, expected) => {
    expect(readFederation(answer)).toEqual(expected);
  });
});

describe('readProviderStatus', () => {
  test('reports a part that fails or never answers without losing the others', async () => {
    await expect(readProviderStatus({ storage: ok, cache: fails, federation: async () => READY }, 20)).resolves.toEqual(
      { storage: true, cache: false, federation: RUNNING }
    );
    await expect(readProviderStatus({ storage: hangs, cache: ok, federation: hangs }, 20)).resolves.toEqual({
      storage: false,
      cache: true,
      federation: DOWN
    });
  });

  test('stops a request to the federation server that takes too long', async () => {
    let aborted = false;
    const federation = (signal: AbortSignal) => {
      signal.addEventListener('abort', () => {
        aborted = true;
      });
      return hangs();
    };
    await readProviderStatus({ storage: ok, cache: ok, federation }, 20);
    expect(aborted).toBe(true);
  });
});

test('only a provider can read the status', async () => {
  const service = { ...UserSettingsApiService.methods, providerActors: new Set(['https://pods.example/host']) };
  const ctx = { meta: { webId: 'https://pods.example/alice' }, params: {}, call: jest.fn() };
  await expect(UserSettingsApiService.actions.providerStatus.call(service, ctx)).rejects.toMatchObject({ code: 403 });
  expect(ctx.call).not.toHaveBeenCalled();
});
