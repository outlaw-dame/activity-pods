// WHATWG URL writes an IPv6 host in brackets: new URL('http://[::1]:2583').hostname is '[::1]', never '::1'.
jest.mock('ioredis', () => jest.fn(), { virtual: true });
jest.mock('../config/config', () => ({ BASE_URL: 'https://pod.example', FRONTEND_URL: 'https://pod.example' }));

/** The parts of a PDS service definition these tests use (each is loaded by name below). */
interface PdsServiceDefinition {
  settings: Record<string, unknown>;
  methods: Record<string, (this: unknown, ...args: any[]) => unknown>;
}
/** A PDS service's methods bound to test settings. */
interface PdsServiceInstance {
  [name: string]: unknown;
  settings: Record<string, unknown>;
  normalizePdsUrl: (url: string) => string;
  didWebDocumentUrl: (did: string) => string;
}

const PDS_SERVICES = (
  [
    ['atproto-preferences-transfer', 'AtprotoPreferencesTransferService'],
    ['atproto-space-transfer', 'AtprotoSpaceTransferService'],
    ['atproto-service-auth', 'AtprotoServiceAuthService'],
    ['atproto-blob-transfer', 'AtprotoBlobTransferService'],
    ['atproto-identity-transfer', 'AtprotoIdentityTransferService'],
    ['atproto-repo-transfer', 'AtprotoRepoTransferService'],
    ['atproto-migration', 'AtprotoMigrationService'],
    ['atproto-verification', 'AtprotoVerificationService']
  ] satisfies [string, string][]
).map(([file, name]): [string, PdsServiceDefinition] => [file, require(`../services/core/${file}.service.mts`)[name]]);

function withSettings(definition: PdsServiceDefinition, settings: Record<string, unknown>) {
  const svc: Record<string, unknown> = { settings: { ...definition.settings, ...settings } };
  for (const [name, fn] of Object.entries(definition.methods)) svc[name] = fn.bind(svc);
  return svc as PdsServiceInstance;
}

describe.each(PDS_SERVICES)('%s normalizePdsUrl', (_file, definition) => {
  test('accepts http://[::1] when localhost over http is allowed', () => {
    const svc = withSettings(definition, { allowHttpLocalhost: true });
    expect(svc.normalizePdsUrl('http://[::1]:2583')).toBe('http://[::1]:2583');
    expect(svc.normalizePdsUrl('http://[::1]')).toBe('http://[::1]');
    expect(svc.normalizePdsUrl('http://localhost:2583')).toBe('http://localhost:2583');
    expect(svc.normalizePdsUrl('http://127.0.0.1:2583')).toBe('http://127.0.0.1:2583');
  });

  test('refuses http://[::1] when localhost over http is not allowed', () => {
    const svc = withSettings(definition, { allowHttpLocalhost: false });
    expect(() => svc.normalizePdsUrl('http://[::1]:2583')).toThrow(expect.objectContaining({ code: 400 }));
    expect(() => svc.normalizePdsUrl('http://localhost:2583')).toThrow(expect.objectContaining({ code: 400 }));
  });

  test('still refuses http to any other host', () => {
    const svc = withSettings(definition, { allowHttpLocalhost: true });
    for (const url of [
      'http://[::2]',
      'http://[::ffff:127.0.0.1]',
      'http://pds.example',
      'http://10.0.0.1',
      'http://localhost.example'
    ]) {
      expect(() => svc.normalizePdsUrl(url)).toThrow(expect.objectContaining({ code: 400 }));
    }
    expect(svc.normalizePdsUrl('https://pds.example')).toBe('https://pds.example');
  });
});

describe('atproto-verification didWebDocumentUrl', () => {
  const definition = PDS_SERVICES.find(([file]) => file === 'atproto-verification')![1];
  test('a did:web on [::1] is read over http when localhost over http is allowed', () => {
    const svc = withSettings(definition, { allowHttpLocalhost: true });
    expect(svc.didWebDocumentUrl('did:web:%5B%3A%3A1%5D')).toBe('http://[::1]/.well-known/did.json');
    expect(svc.didWebDocumentUrl('did:web:%5B%3A%3A2%5D')).toBe('https://[::2]/.well-known/did.json');
    expect(withSettings(definition, { allowHttpLocalhost: false }).didWebDocumentUrl('did:web:%5B%3A%3A1%5D')).toBe(
      'https://[::1]/.well-known/did.json'
    );
  });
});

describe('internal-activitypub-bridge-api normalizeMediaUrl', () => {
  const {
    InternalActivityPubBridgeApiService: bridge
  }: typeof import('../services/internal-activitypub-bridge-api.service.mts') = require('../services/internal-activitypub-bridge-api.service.mts');
  const normalizeMediaUrl = bridge.methods.normalizeMediaUrl;
  test('allows http only on localhost, [::1] included', () => {
    expect(normalizeMediaUrl('http://[::1]:3000/media/a.png')).toBe('http://[::1]:3000/media/a.png');
    expect(normalizeMediaUrl('http://localhost:3000/a.png')).toBe('http://localhost:3000/a.png');
    expect(normalizeMediaUrl('http://[::2]/a.png')).toBeNull();
    expect(normalizeMediaUrl('http://media.example/a.png')).toBeNull();
    expect(normalizeMediaUrl('https://media.example/a.png')).toBe('https://media.example/a.png');
  });
});

describe('passkeys-api validateSecurityConfiguration', () => {
  const {
    PasskeysApiService: definition
  }: typeof import('../services/passkeys-api.service.mts') = require('../services/passkeys-api.service.mts');
  function check(origin: string) {
    // Only the methods: validateSecurityConfiguration reads no settings, broker or logger.
    const svc = { ...definition.methods, ticketSecret: () => 'x'.repeat(40) } as unknown as ThisParameterType<
      typeof definition.methods.validateSecurityConfiguration
    >;
    return definition.methods.validateSecurityConfiguration.call(svc, origin);
  }
  test('an http origin on [::1] counts as local, as localhost does', () => {
    expect(check('http://[::1]:5000')).toEqual({ ok: true });
    expect(check('http://localhost:5000')).toEqual({ ok: true });
    expect(check('http://[::2]:5000')).toMatchObject({ ok: false, reason: expect.stringMatching(/must use https/) });
    expect(check('http://pods.example')).toMatchObject({ ok: false, reason: expect.stringMatching(/must use https/) });
  });
});

describe('reply-policies-api objectUri', () => {
  const {
    ReplyPoliciesApiService: definition
  }: typeof import('../services/reply-policies-api.service.mts') = require('../services/reply-policies-api.service.mts');
  // The account in these requests is one of this provider's.
  const home = process.env.SEMAPPS_HOME_URL;
  beforeAll(() => {
    process.env.SEMAPPS_HOME_URL = 'https://pod.example/';
  });
  afterAll(() => {
    if (home === undefined) delete process.env.SEMAPPS_HOME_URL;
    else process.env.SEMAPPS_HOME_URL = home;
  });
  function resolve(objectUri: string) {
    const call = jest.fn(async () => ({ ok: true }));
    // resolve reads only objectUri.
    const ctx = { params: { objectUri }, meta: { webId: 'https://pod.example/alice' }, call } as unknown as Parameters<
      typeof definition.actions.resolve.handler
    >[0];
    // toApiError passes the error through, so the test reads the error the handler raised.
    const service = { toApiError: (e: unknown) => e } as unknown as ThisParameterType<
      typeof definition.actions.resolve.handler
    >;
    return { call, result: definition.actions.resolve.handler.call(service, ctx) };
  }
  test('refuses https://[::1], as it refuses https://localhost', async () => {
    for (const uri of ['https://[::1]/notes/1', 'https://[::1]:8443/notes/1', 'https://localhost/notes/1']) {
      const { call, result } = resolve(uri);
      await expect(result).rejects.toMatchObject({ code: 400, type: 'INVALID_OBJECT_URI' });
      expect(call).not.toHaveBeenCalled();
    }
  });
  test('still accepts a public https object', async () => {
    const { call, result } = resolve('https://remote.example/notes/1');
    await expect(result).resolves.toEqual({ ok: true });
    expect(call).toHaveBeenCalledTimes(1);
  });
});
