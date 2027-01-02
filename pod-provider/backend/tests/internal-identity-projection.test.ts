import type { Context, ServiceBroker as Broker } from 'moleculer';
const { ServiceBroker }: typeof import('moleculer') = require('moleculer');

/** An identity binding as the identitybindings service returns it. */
interface IdentityBinding {
  canonicalAccountId: string;
  webId: string;
  atprotoDid: string;
  atprotoHandle: string;
  atSigningKeyRef: string;
  atRotationKeyRef: string;
  status: string;
  createdAt?: string;
  updatedAt?: string;
}
type Lookup<P> = jest.Mock<Promise<IdentityBinding | null>, [Context<P>]>;

describe('internal-identity-projection', () => {
  let broker: Broker;
  let getByDid: Lookup<{ atprotoDid: string }>;
  let getByHandle: Lookup<{ atprotoHandle: string }>;
  let getByCanonicalAccountId: Lookup<{ canonicalAccountId: string }>;

  beforeAll(async () => {
    broker = new ServiceBroker({ logger: false });

    getByCanonicalAccountId = jest.fn(async (ctx: Context<{ canonicalAccountId: string }>) => ({
      canonicalAccountId: ctx.params.canonicalAccountId,
      webId: ctx.params.canonicalAccountId,
      atprotoDid: 'did:plc:alice123',
      atprotoHandle: 'alice.test',
      atSigningKeyRef: 'key:commit',
      atRotationKeyRef: 'key:rotation',
      status: 'active',
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    }));
    getByDid = jest.fn(async (ctx: Context<{ atprotoDid: string }>) => ({
      canonicalAccountId: 'http://localhost:3000/alice/profile/card#me',
      webId: 'http://localhost:3000/alice/profile/card#me',
      atprotoDid: ctx.params.atprotoDid,
      atprotoHandle: 'alice.test',
      atSigningKeyRef: 'key:commit',
      atRotationKeyRef: 'key:rotation',
      status: 'active'
    }));
    getByHandle = jest.fn(async (ctx: Context<{ atprotoHandle: string }>) => ({
      canonicalAccountId: 'http://localhost:3000/bob/profile/card#me',
      webId: 'http://localhost:3000/bob/profile/card#me',
      atprotoDid: 'did:plc:bob123',
      atprotoHandle: ctx.params.atprotoHandle,
      atSigningKeyRef: 'key:commit',
      atRotationKeyRef: 'key:rotation',
      status: 'active'
    }));

    broker.createService({
      name: 'identitybindings',
      actions: {
        getByCanonicalAccountId,
        getByDid,
        getByHandle
      }
    });

    const { InternalIdentityProjectionService } = require('../services/internal-identity-projection.service.mts');
    broker.createService(InternalIdentityProjectionService);

    await broker.start();
  });

  beforeEach(() => {
    jest.clearAllMocks();
  });

  afterAll(async () => {
    await broker.stop();
  });

  test('returns normalized DTO by canonicalAccountId', async () => {
    const result: IdentityBinding = await broker.call('internal-identity-projection.getByCanonicalAccountId', {
      canonicalAccountId: 'http://localhost:3000/alice/profile/card#me'
    });

    expect(result.canonicalAccountId).toBe('http://localhost:3000/alice/profile/card#me');
    expect(result.webId).toBe('http://localhost:3000/alice/profile/card#me');
    expect(result.atprotoDid).toBe('did:plc:alice123');
    expect(result.atprotoHandle).toBe('alice.test');
    expect(result.atSigningKeyRef).toBe('key:commit');
    expect(result.atRotationKeyRef).toBe('key:rotation');
    expect(result.status).toBe('active');
    expect(getByCanonicalAccountId).toHaveBeenCalledTimes(1);
  });

  test('delegates DID resolution once to the authoritative identitybindings lookup', async () => {
    const result: IdentityBinding = await broker.call('internal-identity-projection.getByDid', {
      atprotoDid: ' did:plc:alice123 '
    });

    expect(result.atprotoDid).toBe('did:plc:alice123');
    expect(getByDid).toHaveBeenCalledTimes(1);
    expect(getByDid.mock.calls[0]![0].params).toEqual({ atprotoDid: 'did:plc:alice123' });
    expect(getByCanonicalAccountId).not.toHaveBeenCalled();
  });

  test('delegates normalized handle resolution once to identitybindings', async () => {
    const result: IdentityBinding = await broker.call('internal-identity-projection.getByHandle', {
      atprotoHandle: ' BOB.TEST '
    });

    expect(result.atprotoHandle).toBe('bob.test');
    expect(getByHandle).toHaveBeenCalledTimes(1);
    expect(getByHandle.mock.calls[0]![0].params).toEqual({ atprotoHandle: 'bob.test' });
    expect(getByCanonicalAccountId).not.toHaveBeenCalled();
  });

  test('returns null for not-found identitybindings results without a second lookup path', async () => {
    getByDid.mockImplementationOnce(async () => null);

    const result: IdentityBinding | null = await broker.call('internal-identity-projection.getByDid', {
      atprotoDid: 'did:plc:missing'
    });

    expect(result).toBeNull();
    expect(getByDid).toHaveBeenCalledTimes(1);
    expect(getByCanonicalAccountId).not.toHaveBeenCalled();
  });

  test('does not mask an infrastructure failure carrying a misleading NOT_FOUND type', async () => {
    const infrastructureFailure = Object.assign(new Error('settings/LDP unavailable'), {
      code: 503,
      type: 'NOT_FOUND'
    });
    getByDid.mockImplementationOnce(async () => {
      throw infrastructureFailure;
    });

    await expect(
      broker.call('internal-identity-projection.getByDid', { atprotoDid: 'did:plc:error' })
    ).rejects.toMatchObject({ code: 503 });
    expect(getByDid).toHaveBeenCalledTimes(1);
    expect(getByCanonicalAccountId).not.toHaveBeenCalled();
  });

  test('does not depend directly on triplestore', () => {
    const {
      InternalIdentityProjectionService: schema
    } = require('../services/internal-identity-projection.service.mts');
    expect(schema.dependencies).toEqual(['identitybindings']);
    expect(schema.methods.lookupIndexedBinding).toBeUndefined();
    expect(schema.methods.readQueryBinding).toBeUndefined();
  });
});

describe('the status the sidecar is given', () => {
  test('tells an account its owner turned off from one that was taken down', () => {
    const { InternalIdentityProjectionService } = require('../services/internal-identity-projection.service.mts');
    const { InternalIdentityChangesService } = require('../services/internal-identity-changes.service.mts');
    for (const { methods } of [InternalIdentityProjectionService, InternalIdentityChangesService]) {
      expect(['active', 'suspended', 'deactivated', undefined].map(status => methods.normalizeStatus(status))).toEqual([
        'active',
        'disabled',
        'deactivated',
        'pending'
      ]);
    }
  });
});
