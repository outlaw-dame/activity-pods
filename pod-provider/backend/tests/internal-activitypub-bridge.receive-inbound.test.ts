const {
  InternalActivityPubBridgeApiService: serviceDefinition
}: typeof import('../services/internal-activitypub-bridge-api.service.mts') = require('../services/internal-activitypub-bridge-api.service.mts');

type ReceiveInboundHandler = typeof serviceDefinition.actions.receiveInbound.handler;
type BridgeServiceThis = ThisParameterType<ReceiveInboundHandler>;
type BridgeContext = Parameters<ReceiveInboundHandler>[0];
type BridgeMeta = BridgeContext['meta'];
/** The fields of receiveInbound's answer that the tests read. */
interface ReceiveInboundResult {
  error?: string;
}

describe('internal-activitypub-bridge receiveInbound', () => {
  function createServiceContext(
    overrides: { settings?: Partial<BridgeServiceThis['settings']> } & Partial<Omit<BridgeServiceThis, 'settings'>> = {}
  ) {
    return {
      settings: {
        maxActivityBytes: 262144,
        localInboxOrigins: 'http://localhost:3000',
        ...(overrides.settings || {})
      },
      logger: {
        info: jest.fn(),
        warn: jest.fn(),
        error: jest.fn()
      },
      ...serviceDefinition.methods,
      ...overrides
    } as unknown as BridgeServiceThis;
  }

  test('accepts activity actor object form and forwards to inbox', async () => {
    const service = createServiceContext();
    const ctx = {
      params: {
        targetInbox: 'http://localhost:3000/alice/inbox',
        activity: {
          id: 'https://remote.example/activity/1',
          type: 'Create',
          actor: { id: 'https://remote.example/users/alice' },
          object: { type: 'Note', content: 'Hello' }
        },
        verifiedActorUri: 'https://remote.example/users/alice',
        receivedAt: Date.now(),
        remoteIp: '203.0.113.10'
      },
      meta: {} as BridgeMeta,
      call: jest.fn().mockResolvedValue({ ok: true })
    };

    const result = await serviceDefinition.actions.receiveInbound.handler.call(service, ctx);

    expect(result).toEqual({ success: true });
    expect(ctx.meta.$statusCode).toBe(202);
    expect(ctx.call).toHaveBeenCalledWith(
      'activitypub.inbox.post',
      expect.objectContaining({ collectionUri: 'http://localhost:3000/alice/inbox' }),
      { meta: { webId: 'https://remote.example/users/alice', skipSignatureValidation: true } }
    );
  });

  test('accepts benchmark misses as 202 when inbox owner is missing', async () => {
    const service = createServiceContext();
    const ctx = {
      params: {
        targetInbox: 'http://localhost:3000/alice/inbox',
        activity: {
          id: 'https://remote.example/activity/2',
          type: 'Announce',
          actor: 'https://remote.example/users/alice'
        },
        verifiedActorUri: 'https://remote.example/users/alice',
        receivedAt: Date.now(),
        remoteIp: '198.51.100.20',
        benchmark: 'true'
      },
      meta: {} as BridgeMeta,
      call: jest.fn().mockRejectedValue(new Error("Dataset alice doesn't exist"))
    };

    const result = await serviceDefinition.actions.receiveInbound.handler.call(service, ctx);

    expect(result).toEqual({ success: true, benchmarkAccepted: true, reason: 'not_found' });
    expect(ctx.meta.$statusCode).toBe(202);
  });

  test('rejects untrusted inbox origin', async () => {
    const service = createServiceContext();
    const ctx = {
      params: {
        targetInbox: 'https://evil.example/inbox',
        activity: {
          id: 'https://remote.example/activity/3',
          type: 'Like',
          actor: 'https://remote.example/users/alice'
        },
        verifiedActorUri: 'https://remote.example/users/alice',
        receivedAt: Date.now(),
        remoteIp: '203.0.113.10'
      },
      meta: {} as BridgeMeta,
      call: jest.fn()
    };

    const result = (await serviceDefinition.actions.receiveInbound.handler.call(service, ctx)) as ReceiveInboundResult;

    expect(result.error).toBe('invalid_request');
    expect(ctx.meta.$statusCode).toBe(400);
    expect(ctx.call).not.toHaveBeenCalled();
  });

  test('rejects invalid remoteIp', async () => {
    const service = createServiceContext();
    const ctx = {
      params: {
        targetInbox: 'http://localhost:3000/alice/inbox',
        activity: {
          id: 'https://remote.example/activity/4',
          type: 'Create',
          actor: 'https://remote.example/users/alice'
        },
        verifiedActorUri: 'https://remote.example/users/alice',
        receivedAt: Date.now(),
        remoteIp: 'not-an-ip'
      },
      meta: {} as BridgeMeta,
      call: jest.fn()
    };

    const result = (await serviceDefinition.actions.receiveInbound.handler.call(service, ctx)) as ReceiveInboundResult;

    expect(result.error).toBe('invalid_request');
    expect(ctx.meta.$statusCode).toBe(400);
    expect(ctx.call).not.toHaveBeenCalled();
  });

  describe('the shared inbox', () => {
    function sharedCtx(call: jest.Mock) {
      return {
        params: {
          targetInbox: 'http://localhost:3000/inbox',
          activity: {
            id: 'https://remote.example/activity/9',
            type: 'Create',
            actor: 'https://remote.example/users/alice',
            to: ['https://www.w3.org/ns/activitystreams#Public'],
            object: { type: 'Note', content: 'Hello' }
          },
          verifiedActorUri: 'https://remote.example/users/alice',
          receivedAt: Date.now(),
          remoteIp: '203.0.113.10'
        },
        meta: {} as BridgeMeta,
        call
      };
    }

    test('hands an activity for the shared inbox to the shared inbox fan-out, not to one inbox', async () => {
      const service = createServiceContext();
      const ctx = sharedCtx(jest.fn().mockResolvedValue({ accepted: true, recipients: 3, failed: 0 }));

      const result = await serviceDefinition.actions.receiveInbound.handler.call(service, ctx);

      expect(result).toEqual({ success: true, recipients: 3, failed: 0 });
      expect(ctx.meta.$statusCode).toBe(202);
      expect(ctx.call).toHaveBeenCalledTimes(1);
      expect(ctx.call).toHaveBeenCalledWith('activitypub-shared-inbox.deliverVerified', {
        activity: ctx.params.activity,
        verifiedActorUri: 'https://remote.example/users/alice'
      });
    });

    test('a refusal stays final and a failure on our side asks for a retry', async () => {
      const service = createServiceContext();
      const refused = sharedCtx(jest.fn().mockRejectedValue(Object.assign(new Error('nope'), { code: 400 })));
      await serviceDefinition.actions.receiveInbound.handler.call(service, refused);
      expect(refused.meta.$statusCode).toBe(400);

      const failed = sharedCtx(jest.fn().mockRejectedValue(Object.assign(new Error('down'), { code: 500 })));
      const result = await serviceDefinition.actions.receiveInbound.handler.call(service, failed);
      expect(failed.meta.$statusCode).toBe(500);
      expect(result).toMatchObject({ success: false, error: 'processing_error' });
    });
  });
});
