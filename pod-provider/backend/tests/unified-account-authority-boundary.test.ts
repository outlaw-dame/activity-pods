'use strict';
import type { Context, ServiceBroker as Broker } from 'moleculer';

const { ServiceBroker }: typeof import('moleculer') = require('moleculer');
const { UnifiedAccountService: unified } = require('../services/unified-account.service.mts');
const { AtprotoProvisioningService: atproto } = require('../services/core/atproto-provisioning.mts');

describe('unified account: one authoritative signup and no fake production PDS', () => {
  const webId = 'https://pods.example/alice';
  const did = 'did:plc:abcdefghijklmnopqrstuvwx';
  // A provisioning journal action: answers at once, or rejects when a test makes it.
  type JournalAction = jest.Mock<{ ok: boolean } | Promise<{ ok: boolean }>, [ctx: Context<Record<string, unknown>>]>;
  // What unified-account.create answers, as far as the tests read it.
  interface CreatedAccount {
    webId: string;
    activitypub: { actorId: string };
    atproto: unknown;
  }
  let broker: Broker;
  let signups: jest.Mock<Promise<Record<string, unknown>>, [ctx: Context]>;
  let atprotoRepeat: jest.Mock<Promise<never>, []>;
  let markPhase: JournalAction;
  let finalize: JournalAction;
  const input = {
    username: 'alice',
    email: 'alice@example.test',
    password: 'correct-horse-example',
    profile: { displayName: 'Alice' }
  };
  beforeEach(async () => {
    signups = jest.fn<Promise<Record<string, unknown>>, [ctx: Context]>(async () => ({
      canonicalAccountId: webId,
      username: 'alice',
      status: 'active',
      signupProvisioning: {
        webId,
        actorId: webId,
        activityPubHandle: '@alice@pods.example',
        did,
        atprotoHandle: 'alice.pods.example',
        repoInitialized: true
      }
    }));
    atprotoRepeat = jest.fn(async () => {
      throw new Error('Repeated PLC provisioning is prohibited');
    });
    markPhase = jest.fn<ReturnType<JournalAction>, Parameters<JournalAction>>(() => ({ ok: true }));
    finalize = jest.fn<ReturnType<JournalAction>, Parameters<JournalAction>>(() => ({ ok: true }));
    broker = new ServiceBroker({ logger: false });
    broker.createService({
      name: 'provider-capabilities',
      actions: {
        assertAccountProvisioningGrant: () => ({ allowed: true })
      }
    });
    broker.createService({
      name: 'account-provisioning-state',
      actions: {
        begin: () => ({ provisioningId: 'prov-test' }),
        markPhase,
        finalize
      }
    });
    broker.createService({ name: 'accounts', actions: { create: signups } });
    broker.createService({
      name: 'webid-provisioning',
      actions: {
        create: () => ({ webId, podBaseUrl: 'https://pods.example/alice/data' })
      }
    });
    broker.createService({
      name: 'activitypub-provisioning',
      actions: {
        provisionForAccount: () => ({
          actorId: webId,
          handle: '@alice@pods.example',
          inbox: webId + '/inbox',
          outbox: webId + '/outbox'
        })
      }
    });
    broker.createService({
      name: 'identitybindings',
      actions: {
        getByCanonicalAccountId: () => ({
          webId,
          activityPubActorId: webId,
          atprotoDid: did,
          atprotoHandle: 'alice.pods.example',
          atprotoSource: 'local',
          atprotoManaged: true,
          repoInitialized: true,
          repoRootCid: 'bafyreigenesisplaceholder',
          repoRev: '0',
          atSigningKeyRef: 'commit:secret-ref',
          atRotationKeyRef: 'rotate:secret-ref',
          atprotoPdsUrl: 'https://pods.example'
        })
      }
    });
    broker.createService({
      name: 'atproto-provisioning',
      actions: {
        provisionForAccount: atprotoRepeat
      }
    });
    broker.createService(unified);
    await broker.start();
  });
  afterEach(async () => {
    await broker.stop();
  });
  it('does not call ATProto provisioning a second time when auth.signup supplied DID evidence', async () => {
    const result = await broker.call<CreatedAccount, typeof input>('unified-account.create', input, {
      meta: { accountProvisioning: { capabilityId: 'provider.account.provisioning' } }
    });
    expect(signups).toHaveBeenCalledTimes(1);
    expect(atprotoRepeat).not.toHaveBeenCalled();
    expect(result.webId).toBe(webId);
    expect(result.activitypub.actorId).toBe(webId);
    expect(result.atproto).toEqual({
      did,
      handle: 'alice.pods.example',
      repoInitialized: true,
      atprotoPdsUrl: 'https://pods.example'
    });
  });
  it('refuses inconsistent persisted DID evidence instead of reprovisioning', async () => {
    signups.mockResolvedValueOnce({
      canonicalAccountId: webId,
      signupProvisioning: {
        webId,
        actorId: webId,
        did: 'did:plc:bbbbbbbbbbbbbbbbbbbbbbbb',
        atprotoHandle: 'alice.pods.example',
        repoInitialized: true
      }
    });
    await expect(
      broker.call('unified-account.create', input, {
        meta: { accountProvisioning: { capabilityId: 'provider.account.provisioning' } }
      })
    ).rejects.toMatchObject({ code: 503 });
    expect(atprotoRepeat).not.toHaveBeenCalled();
  });
  it('keeps a pre-signup phase failure distinct from an uncertain PLC outcome', async () => {
    markPhase.mockRejectedValueOnce(new Error('Provisioning journal unavailable'));
    await expect(
      broker.call('unified-account.create', input, {
        meta: { accountProvisioning: { capabilityId: 'provider.account.provisioning' } }
      })
    ).rejects.toMatchObject({ type: 'UNIFIED_ACCOUNT_PROVISIONING_FAILED' });
    expect(signups).not.toHaveBeenCalled();
    expect(finalize.mock.calls[0]![0].params).toEqual(expect.objectContaining({ state: 'failed' }));
  });
  it('marks uncertain state instead of failed when signup RPC may have committed a PLC operation', async () => {
    signups.mockRejectedValueOnce(new Error('Transport closed after PLC submission'));
    await expect(
      broker.call('unified-account.create', input, {
        meta: { accountProvisioning: { capabilityId: 'provider.account.provisioning' } }
      })
    ).rejects.toMatchObject({
      code: 503,
      type: 'ACCOUNT_PROVISIONING_UNCERTAIN',
      data: { retryable: false }
    });
    expect(markPhase.mock.calls.at(-1)![0].params).toEqual(
      expect.objectContaining({
        phase: 'canonical_account',
        status: 'reconciliation_required'
      })
    );
    expect(finalize.mock.calls[0]![0].params).toEqual(
      expect.objectContaining({
        state: 'reconciliation_required'
      })
    );
    expect(atprotoRepeat).not.toHaveBeenCalled();
  });
  it('preserves the same uncertain state when persisted DID contradicts signup evidence', async () => {
    signups.mockResolvedValueOnce({
      canonicalAccountId: webId,
      signupProvisioning: {
        webId,
        actorId: webId,
        did: 'did:plc:bbbbbbbbbbbbbbbbbbbbbbbb',
        atprotoHandle: 'alice.pods.example',
        repoInitialized: true
      }
    });
    await expect(
      broker.call('unified-account.create', input, {
        meta: { accountProvisioning: { capabilityId: 'provider.account.provisioning' } }
      })
    ).rejects.toMatchObject({ type: 'ACCOUNT_PROVISIONING_UNCERTAIN', code: 503 });
    expect(finalize.mock.calls[0]![0].params).toEqual(
      expect.objectContaining({
        state: 'reconciliation_required'
      })
    );
  });
  it('does not treat metadata placeholders as real PDS bootstrap in production', async () => {
    const former = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    const mockCtx = { call: jest.fn() };
    try {
      await expect(
        atproto.methods.initializeRepoState.call({}, mockCtx, {
          canonicalAccountId: webId,
          did,
          handle: 'alice.pods.example'
        })
      ).rejects.toMatchObject({ type: 'ATPROTO_PDS_REPOSITORY_NOT_READY' });
      expect(mockCtx.call).not.toHaveBeenCalled();
      await expect(
        atproto.methods.verifyProvisionedState.call({}, mockCtx, {
          canonicalAccountId: webId,
          binding: { repoInitialized: true },
          didMethod: 'plc'
        })
      ).rejects.toMatchObject({ type: 'ATPROTO_PDS_REPOSITORY_NOT_READY' });
    } finally {
      if (former === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = former;
    }
  });
});
