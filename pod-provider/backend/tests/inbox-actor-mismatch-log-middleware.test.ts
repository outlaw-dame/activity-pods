'use strict';

const {
  InboxActorMismatchLogMiddleware
}: typeof import('../middlewares/inbox-actor-mismatch-log.mts') = require('../middlewares/inbox-actor-mismatch-log.mts');

type InboxHandler = Parameters<ReturnType<typeof InboxActorMismatchLogMiddleware>['localAction']>[0];

const refuse = () => {
  const error: Error & { type?: string } = new Error('Unauthorized');
  error.type = 'INVALID_ACTOR';
  throw error;
};

describe('InboxActorMismatchLogMiddleware', () => {
  const setup = (handler: InboxHandler) => {
    const warn = jest.fn();
    const wrapped = InboxActorMismatchLogMiddleware({ logger: { warn } }).localAction(handler, {
      name: 'activitypub.inbox.post'
    });
    return { warn, wrapped };
  };

  test('logs the signer and the actor when the inbox refuses the actor, and rethrows', async () => {
    const { warn, wrapped } = setup(refuse);
    const ctx = {
      params: {
        collectionUri: 'https://pod.example/alice/inbox',
        type: 'Follow',
        actor: 'https://gts.example/users/a'
      },
      meta: { webId: 'https://gts.example/users/a/main-key' }
    };
    await expect(wrapped(ctx)).rejects.toMatchObject({ type: 'INVALID_ACTOR' });
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('refused'), {
      signer: 'https://gts.example/users/a/main-key',
      actor: 'https://gts.example/users/a',
      type: 'Follow',
      collectionUri: 'https://pod.example/alice/inbox'
    });
  });

  test('an actor given as an object is logged by its id', async () => {
    const { warn, wrapped } = setup(refuse);
    await expect(wrapped({ params: { actor: { id: 'https://a.example/u' } }, meta: {} })).rejects.toThrow();
    expect(warn.mock.calls[0][1]).toMatchObject({ actor: { kind: 'object', id: 'https://a.example/u' }, signer: null });
  });

  test('other errors, successes and other actions are left alone', async () => {
    const { warn, wrapped } = setup(async () => {
      throw new Error('boom');
    });
    await expect(wrapped({ params: {}, meta: {} })).rejects.toThrow('boom');
    const ok = setup(async () => 'done');
    await expect(ok.wrapped({ params: {}, meta: {} })).resolves.toBe('done');
    const handler = jest.fn();
    expect(InboxActorMismatchLogMiddleware().localAction(handler, { name: 'activitypub.outbox.post' })).toBe(handler);
    expect(warn).not.toHaveBeenCalled();
    expect(ok.warn).not.toHaveBeenCalled();
  });
});
